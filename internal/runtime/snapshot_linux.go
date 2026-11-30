//go:build linux

package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/proto"
	"golang.org/x/sys/unix"
)

func fileAllocatedBytes(st os.FileInfo) int64 {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Blocks > 0 {
		return sys.Blocks * 512
	}
	return st.Size()
}

func hardlinkOrClone(src, dst string) error {
	err := os.Link(src, dst)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EMLINK) {
		return cloneFile(src, dst)
	}
	return err
}

func forkDiskFromSnapshot(snap *Snapshot, snapDir, dstDir string) error {
	if snap.DiskFormat == "cow" {
		baseSrc := filepath.Join(snapDir, "base.img")
		cowSrc := filepath.Join(snapDir, "disk.cow")
		if err := requireRegularFile(baseSrc); err != nil {
			return err
		}
		if err := requireRegularFile(cowSrc); err != nil {
			return err
		}
		if err := hardlinkOrClone(baseSrc, filepath.Join(dstDir, "base.img")); err != nil {
			return err
		}
		// Prefer zero-copy reflink for the overlay; otherwise clone/copy.
		return cloneFile(cowSrc, filepath.Join(dstDir, "disk.cow"))
	}
	src := filepath.Join(snapDir, "disk.img")
	if err := requireRegularFile(src); err != nil {
		return err
	}
	ok, err := tryReflink(src, filepath.Join(dstDir, "disk.img"))
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	// On ext4 without reflinks, hardlink the snapshot's immutable raw disk as base.img
	// and layer a KIDOCOW2 overlay referencing its SHA-256 on top.
	basePath := filepath.Join(dstDir, "base.img")
	if err := os.Link(src, basePath); err == nil {
		st, serr := os.Lstat(basePath)
		if serr == nil && st.Mode().IsRegular() && st.Size() >= cowSectorSize {
			diskSize := (st.Size() / cowSectorSize) * cowSectorSize
			if baseSHA, herr := sha256FileNoFollow(basePath); herr == nil {
				if cerr := createCow2Overlay(filepath.Join(dstDir, "disk.cow"), diskSize, baseSHA); cerr == nil {
					return nil
				}
			}
		}
		os.Remove(basePath)
	}
	return cloneFile(src, filepath.Join(dstDir, "disk.img"))
}

func kvmRestoreArgs(info *Info, snapDir, mac string, agentPort int, pinCPUs []int, extraDisks []SnapshotDisk, cow bool, readyFD int) []string {
	args := []string{"--restore", snapDir}
	if info.DiskMode == DiskModeEphemeral {
		args = append(args, "--disk-mode", DiskModeEphemeral, "--disk-base", info.DiskBase)
		for _, layer := range info.DiskLayers {
			args = append(args, "--disk-layer", layer)
		}
		if info.DiskRAMBudget != "" {
			args = append(args, "--disk-ram-budget", info.DiskRAMBudget)
		}
		if info.DiskQuota != "" {
			args = append(args, "--disk-quota", info.DiskQuota)
		}
	} else if cow {
		args = append(args, "--disk-mode", DiskModePersistent, "--disk-base", "base.img", "--disk", "disk.cow")
		for _, layer := range info.DiskLayers {
			args = append(args, "--disk-layer", layer)
		}
	} else {
		args = append(args, "--disk", "disk.img")
	}
	args = append(args,
		"--cpus", strconv.Itoa(info.CPUs),
		"--memory", strconv.Itoa(info.MemoryMB),
		"--console-log", "console.log",
		"--state-file", "vmm.state",
		"--control-sock", "control.sock",
	)
	if readyFD >= 3 {
		args = append(args, "--ready-fd", strconv.Itoa(readyFD))
	}
	if mac != "" {
		args = append(args, "--mac", mac)
	}
	if len(pinCPUs) > 0 {
		args = append(args, "--pin-cpus", FormatCPUList(pinCPUs))
	}
	if info.Network == NetworkNone {
		args = append(args, "--restrict")
	}
	if path, ok := UnixNetworkPath(info.Network); ok {
		args = append(args, "--net-unix", path)
	}
	if info.Hugepages {
		args = append(args, "--hugepages")
	}
	if info.Isolation != "" && info.Isolation != IsolationStandard {
		args = append(args, "--isolation", info.Isolation)
	}
	args = append(args, "--forward", fmt.Sprintf("tcp:127.0.0.1:%d:%s:%d", agentPort, kvmGuestIP, proto.DefaultPort))
	for _, p := range info.Ports {
		args = append(args, "--forward", fmt.Sprintf("%s:%s:%d:%s:%d", p.Protocol, p.HostIP, p.HostPort, kvmGuestIP, p.GuestPort))
	}
	return append(args, extraDiskVMMArgs(extraDisks)...)
}

func (r *Runtime) kvmRestore(ctx context.Context, info *Info, snap *Snapshot, snapDir string, opts ForkOptions) error {
	mode, err := KVMModeFromEnv()
	if err != nil {
		return err
	}
	if mode == KVMModeTCG {
		return errors.New("KIDO_ACCEL=tcg is not supported by the kvm backend; unset KIDO_ACCEL")
	}
	vmm := r.vmmPath
	if vmm == "" {
		vmm = VMMPath()
	}
	if vmm == "" {
		return errors.New("the kvm backend needs kido-vmm: install it next to kido or in ../libexec/kido, or set KIDO_VMM")
	}
	if _, err := probeDevKVM(); err != nil {
		return err
	}
	plan, err := SelectLinuxKVMAffinity()
	if err != nil {
		return err
	}
	if plan.MaxCPUs > kvmMaxCPUs {
		plan.MaxCPUs = kvmMaxCPUs
	}
	if _, err := resolvePlanCPUs(info.CPUs, plan); err != nil {
		return err
	}

	dir := r.dir(info.ID)
	// Verify snapshot files exist directly in immutable read-only snapDir (zero hot-path hardlink/unlink!).
	if err := requireRegularFile(filepath.Join(snapDir, "ram.bin")); err != nil {
		return fmt.Errorf("snapshot ram.bin: %w", err)
	}
	if err := requireRegularFile(filepath.Join(snapDir, "state.bin")); err != nil {
		return fmt.Errorf("snapshot state.bin: %w", err)
	}

	agentPort, err := freePort("127.0.0.1", "tcp")
	if err != nil {
		return err
	}
	for _, f := range []string{"console.log", "vmm.log"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			return err
		}
	}

	cow := false
	if info.DiskMode != DiskModeEphemeral {
		if _, err := os.Lstat(filepath.Join(dir, "disk.cow")); err == nil {
			cow = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	// Assign a fresh unique MAC address for this forked VM (recorded on Info & passed to VMM + OpForkInit).
	forkMAC := kvmMAC(info.ID)
	forwards := make([]string, 0, 1+len(info.Ports))
	forwards = append(forwards, fmt.Sprintf("tcp:127.0.0.1:%d:%s:%d", agentPort, kvmGuestIP, proto.DefaultPort))
	for _, p := range info.Ports {
		forwards = append(forwards, fmt.Sprintf("%s:%s:%d:%s:%d", p.Protocol, p.HostIP, p.HostPort, kvmGuestIP, p.GuestPort))
	}

	var (
		pid      int
		pidStart int64
		readyCh  chan error
		exited   chan struct{}
		killFn   func()
	)

	// Mode B (Default): claim a pre-warmed one-shot empty hardware slot from kido-d.
	claimedViaDaemon := false
	if !opts.NoDaemon {
		ramBudget, _ := ParseByteSize(info.DiskRAMBudget, DefaultDiskRAMBudgetBytes)
		diskQuota, _ := ParseByteSize(info.DiskQuota, DefaultDiskQuotaBytes)
		claimReq := SlotClaimRPC{
			Op:            "claim",
			SnapDir:       snapDir,
			WorkDir:       dir,
			CPUs:          info.CPUs,
			DiskMode:      info.DiskMode,
			DiskRAMBudget: ramBudget,
			DiskQuota:     diskQuota,
			MAC:           forkMAC,
			Forwards:      forwards,
			Restrict:      info.Network == NetworkNone,
			ConsoleLog:    "console.log",
			StateFile:     "vmm.state",
			ControlSock:   "control.sock",
			PinCPUs:       FormatCPUList(plan.PinCPUs),
			Hugepages:     info.Hugepages,
			Isolation:     info.Isolation,
			ExtraDisks:    info.ExtraDisks,
		}
		if path, ok := UnixNetworkPath(info.Network); ok {
			claimReq.NetUnix = path
		}
		if info.DiskMode == DiskModeEphemeral {
			claimReq.DiskBase = info.DiskBase
			claimReq.DiskLayers = info.DiskLayers
		} else if cow {
			claimReq.DiskBase = "base.img"
			claimReq.DiskPath = "disk.cow"
			claimReq.DiskLayers = info.DiskLayers
		} else {
			claimReq.DiskPath = "disk.img"
		}
		if resp, derr := r.claimSlotViaDaemon(ctx, claimReq); derr == nil {
			claimedViaDaemon = true
			pid = resp.PID
			pidStart = resp.PIDStart
			if pidStart == 0 {
				pidStart = procStart(pid)
			}
			// Slot already signaled "CLAIMED ok" after binding listeners and spawning vCPUs.
			readyCh = make(chan error, 1)
			readyCh <- nil
			exited = make(chan struct{})
			killFn = func() {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				info.PID = 0
			}
		}
	}

	// Mode A (--no-daemon or daemon fallback): direct cold-process kido-vmm --restore <ro_snapDir>.
	if !claimedViaDaemon {
		vlog, err := os.OpenFile(filepath.Join(dir, "vmm.log"), os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer vlog.Close()

		readyR, readyW, err := os.Pipe()
		if err != nil {
			return fmt.Errorf("create readiness pipe: %w", err)
		}

		args := kvmRestoreArgs(info, snapDir, forkMAC, agentPort, plan.PinCPUs, info.ExtraDisks, cow, 3)
		cmd := exec.Command(vmm, args...)
		cmd.Dir = dir
		cmd.Stdout = vlog
		cmd.Stderr = vlog
		cmd.ExtraFiles = []*os.File{readyW}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			readyR.Close()
			readyW.Close()
			return fmt.Errorf("start %s: %w", vmm, err)
		}
		readyW.Close()

		exited = make(chan struct{})
		go func() {
			cmd.Wait()
			close(exited)
		}()
		readyCh = make(chan error, 1)
		go func() {
			readyCh <- waitReadyPipe(ctx, readyR, exited, forkReadyTimeout)
		}()

		pid = cmd.Process.Pid
		pidStart = procStart(pid)
		killFn = func() {
			cmd.Process.Kill()
			select {
			case <-exited:
			case <-time.After(5 * time.Second):
			}
			info.PID = 0
		}
	}

	info.PID = pid
	info.PIDStart = pidStart
	info.AgentPort = agentPort
	info.GuestIP = kvmGuestIP
	info.GuestGW = kvmGatewayIP
	info.GuestMask = "255.255.255.0"
	info.GuestMAC = forkMAC
	info.StartedAt = time.Now().UTC()
	info.FinishedAt = time.Time{}
	info.ExitCode = nil
	info.Error = ""
	info.Stopping = false

	if err := os.WriteFile(filepath.Join(dir, "agent.port"), []byte(strconv.Itoa(agentPort)), 0o600); err != nil {
		killFn()
		return err
	}
	if err := r.save(info); err != nil {
		killFn()
		return err
	}

	// Mandatory dual-layer Fork Uniqueness before marking Ready:
	// inject 64-byte CSPRNG entropy, fresh agent auth token, rotated host/agent keys, and hostname.
	err = r.waitAgentForkUnique(ctx, info.ID, snapDir, agentPort, forkUniqueParams{
		Hostname: info.Name,
		GuestIP:  info.GuestIP,
		GuestMAC: info.GuestMAC,
	}, readyCh, exited, forkReadyTimeout)
	if err == nil {
		return nil
	}
	killFn()
	if ctx.Err() != nil {
		return fmt.Errorf("fork interrupted: %w", ctx.Err())
	}
	msg := err.Error()
	if t := tail(filepath.Join(dir, "console.log"), 20); t != "" {
		msg += "\nconsole.log (last lines):\n" + t
	}
	return vzFailure(vmm, dir, msg)
}
