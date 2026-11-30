//go:build linux

package runtime

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kido-sh/kido/internal/engine"
)

func TestKVMMAC(t *testing.T) {
	if got := kvmMAC("a1b2c3d4e5f6"); got != "02:dc:72:a1:b2:c3" {
		t.Fatalf("kvmMAC = %q", got)
	}
	if got := kvmMAC("bad"); got != "02:dc:72:00:00:01" {
		t.Fatalf("kvmMAC fallback = %q", got)
	}
}

func TestKVMBootArgs(t *testing.T) {
	info := &Info{
		ID:       "a1b2c3d4e5f6",
		CPUs:     4,
		MemoryMB: 1024,
		Network:  NetworkNone,
		Ports: []engine.PortMapping{
			{Protocol: "tcp", HostIP: "127.0.0.1", HostPort: 8080, GuestPort: 80},
			{Protocol: "udp", HostIP: "127.0.0.1", HostPort: 9999, GuestPort: 9999},
		},
	}
	args := kvmBootArgs(info, "/img", "02:dc:72:a1:b2:c3", 41234, []int{4, 5, 6, 7}, []string{"--extra-disk", "m0.img", "--share", "m1=/srv/rw", "--share-ro", "m2=/srv/ro"}, false)
	for _, want := range []string{
		"--kernel", "/img/kernel",
		"--initrd", "/img/initrd.cpio",
		"--disk", "disk.img",
		"--cmdline-file", "boot-args",
		"--control-sock", "control.sock",
		"--pin-cpus", "4-7",
		"--restrict",
		"tcp:127.0.0.1:41234:10.0.2.15:1023",
		"tcp:127.0.0.1:8080:10.0.2.15:80",
		"udp:127.0.0.1:9999:10.0.2.15:9999",
		"--extra-disk", "m0.img",
		"--share", "m1=/srv/rw",
		"--share-ro", "m2=/srv/ro",
	} {
		if !slices.Contains(args, want) {
			t.Errorf("kvmBootArgs missing %q in %v", want, args)
		}
	}
	cowArgs := kvmBootArgs(info, "/img", "02:dc:72:a1:b2:c3", 41234, nil, nil, true)
	for _, want := range []string{"--disk-base", "base.img", "--disk", "disk.cow"} {
		if !slices.Contains(cowArgs, want) {
			t.Errorf("kvmBootArgs(cow) missing %q in %v", want, cowArgs)
		}
	}
	infoGPU := *info
	infoGPU.GPU = true
	infoGPU.GPUMemoryMB = 512

	// Without explicit worker or env vars, kido-vmm performs drop-in discovery itself.
	t.Setenv("KIDO_METAL_WORKER", "")
	t.Setenv("KIDO_VK_WORKER", "")
	autoArgs := kvmBootArgs(&infoGPU, "/img", "02:dc:72:a1:b2:c3", 41234, nil, nil, false)
	for _, want := range []string{"--gpu", "--gpu-memory", "512"} {
		if !slices.Contains(autoArgs, want) {
			t.Errorf("kvmBootArgs(gpu auto) missing %q in %v", want, autoArgs)
		}
	}
	if slices.Contains(autoArgs, "--gpu-worker") || slices.Contains(autoArgs, "--vk-worker") {
		t.Errorf("kvmBootArgs(gpu auto) unexpectedly forced worker flag: %v", autoArgs)
	}

	tmpDir := t.TempDir()
	tmpVKWorker := filepath.Join(tmpDir, "kido-vk-worker")
	tmpMetalWorker := filepath.Join(tmpDir, "custom-metal-worker")
	tmpFlagWorker := filepath.Join(tmpDir, "flag-metal-worker")
	for _, p := range []string{tmpVKWorker, tmpMetalWorker, tmpFlagWorker} {
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// KIDO_VK_WORKER is passed as --gpu-worker for backward compatibility.
	t.Setenv("KIDO_VK_WORKER", tmpVKWorker)
	gpuArgs := kvmBootArgs(&infoGPU, "/img", "02:dc:72:a1:b2:c3", 41234, nil, nil, false)
	for _, want := range []string{"--gpu", "--gpu-memory", "512", "--gpu-worker", tmpVKWorker} {
		if !slices.Contains(gpuArgs, want) {
			t.Errorf("kvmBootArgs(gpu vk env) missing %q in %v", want, gpuArgs)
		}
	}

	// KIDO_METAL_WORKER overrides KIDO_VK_WORKER.
	t.Setenv("KIDO_METAL_WORKER", tmpMetalWorker)
	metalArgs := kvmBootArgs(&infoGPU, "/img", "02:dc:72:a1:b2:c3", 41234, nil, nil, false)
	for _, want := range []string{"--gpu", "--gpu-memory", "512", "--gpu-worker", tmpMetalWorker} {
		if !slices.Contains(metalArgs, want) {
			t.Errorf("kvmBootArgs(gpu metal env) missing %q in %v", want, metalArgs)
		}
	}

	// Explicit --gpu-worker on container Info overrides both env vars.
	infoGPU.GPUWorker = tmpFlagWorker
	infoGPU.GPUTrace = filepath.Join(tmpDir, "trace.json")
	infoGPU.GPUMode = "compute"
	infoGPU.GPUMinMetal = "metal2"
	infoGPU.GPUMaxMetal = "metal3"
	infoGPU.GPUMinFamily = "common3"
	infoGPU.GPUMaxFamily = "apple7"
	flagArgs := kvmBootArgs(&infoGPU, "/img", "02:dc:72:a1:b2:c3", 41234, nil, nil, false)
	for _, want := range []string{
		"--gpu", "--gpu-memory", "512",
		"--gpu-worker", tmpFlagWorker,
		"--gpu-trace", infoGPU.GPUTrace,
		"--gpu-mode", "compute",
		"--gpu-min-metal", "metal2",
		"--gpu-max-metal", "metal3",
		"--gpu-min-family", "common3",
		"--gpu-max-family", "apple7",
	} {
		if !slices.Contains(flagArgs, want) {
			t.Errorf("kvmBootArgs(gpu flag) missing %q in %v", want, flagArgs)
		}
	}
}

func TestKVMArgsForUnixNetwork(t *testing.T) {
	info := &Info{ID: "a1b2c3d4e5f6", CPUs: 2, MemoryMB: 1024, Network: "unix:/run/proxy/net.sock"}
	boot := kvmBootArgs(info, "/img", "02:dc:72:a1:b2:c3", 41234, nil, nil, false)
	restore := kvmRestoreArgs(info, "/snap", "02:dc:72:a1:b2:c3", 41234, nil, nil, false, 0)
	for name, args := range map[string][]string{"boot": boot, "restore": restore} {
		at := slices.Index(args, "--net-unix")
		if at < 0 || args[at+1] != "/run/proxy/net.sock" {
			t.Errorf("%s args lack --net-unix /run/proxy/net.sock: %v", name, args)
		}
		if slices.Contains(args, "--restrict") {
			t.Errorf("%s args restrict a unix network: %v", name, args)
		}
		if !slices.Contains(args, "tcp:127.0.0.1:41234:10.0.2.15:1023") {
			t.Errorf("%s args lack the agent forward: %v", name, args)
		}
	}
	payload, err := formatSlotClaimPayload(SlotClaimRPC{Op: "claim", NetUnix: "/run/proxy/net.sock"}, false)
	if err != nil || !strings.Contains(payload, "net_unix=/run/proxy/net.sock\n") {
		t.Errorf("slot claim lacks net_unix: %q %v", payload, err)
	}
	for _, bad := range []string{"unix:net.sock", "unix:/run/../net.sock", "unix:"} {
		if err := checkUnixNetwork(bad, backendKVM); err == nil {
			t.Errorf("checkUnixNetwork(%q) accepted a bad path", bad)
		}
	}
	if err := checkUnixNetwork("unix:/run/proxy/net.sock", backendVZ); err == nil {
		t.Error("checkUnixNetwork accepted the vz backend")
	}
	if err := checkUnixNetwork("unix:/run/proxy/net.sock", backendKVM); err != nil {
		t.Errorf("checkUnixNetwork: %v", err)
	}
}

func TestVKWorkerPathAndGPUSupportedLinux(t *testing.T) {
	if err := gpuSupported(backendVZ, ""); err == nil {
		t.Fatal("expected gpuSupported(backendVZ) to fail on Linux")
	}

	dir := t.TempDir()
	nonExec := filepath.Join(dir, "kido-vk-worker-noexec")
	if err := os.WriteFile(nonExec, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KIDO_METAL_WORKER", "")
	t.Setenv("KIDO_VK_WORKER", nonExec)
	if got := VKWorkerPath(); got != "" {
		t.Fatalf("expected non-executable KIDO_VK_WORKER to return empty, got %q", got)
	}
	if err := gpuSupported(backendKVM, nonExec); err == nil {
		t.Fatal("expected non-executable --gpu-worker to fail gpuSupported")
	}

	execPath := filepath.Join(dir, "kido-vk-worker")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := gpuSupported(backendKVM, execPath); err != nil {
		t.Fatalf("expected executable --gpu-worker to pass gpuSupported, got %v", err)
	}
	t.Setenv("KIDO_VK_WORKER", execPath)
	if got := VKWorkerPath(); got != execPath {
		t.Fatalf("VKWorkerPath = %q, want %q", got, execPath)
	}

	metalExec := filepath.Join(dir, "native-metal-worker")
	if err := os.WriteFile(metalExec, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KIDO_METAL_WORKER", metalExec)
	if got := VKWorkerPath(); got != metalExec {
		t.Fatalf("VKWorkerPath with KIDO_METAL_WORKER = %q, want %q", got, metalExec)
	}
	if err := gpuSupported(backendKVM, ""); err != nil {
		t.Fatalf("expected executable KIDO_METAL_WORKER to pass gpuSupported, got %v", err)
	}

	t.Setenv("KIDO_METAL_WORKER", "")
	t.Setenv("KIDO_VK_WORKER", "")
	t.Setenv("KIDO_VMM", filepath.Join(dir, "kido-vmm"))
	if err := os.WriteFile(filepath.Join(dir, "kido-vmm"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := VKWorkerPath(); got != execPath {
		t.Fatalf("VKWorkerPath sibling = %q, want %q", got, execPath)
	}

	// Drop-in manifest under XDG_CONFIG_HOME enables gpuSupported even without /dev/dri.
	xdg := t.TempDir()
	mdir := filepath.Join(xdg, "kido", "metal-workers.d")
	if err := os.MkdirAll(mdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mdir, "10-test.json"), []byte(`{"api_version":1,"name":"test","exec":"/bin/true"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", xdg)
	if err := gpuSupported(backendKVM, ""); err != nil {
		t.Fatalf("expected drop-in manifest to satisfy gpuSupported, got %v", err)
	}
}

func TestKVMRestoreArgsAndPhase2Flags(t *testing.T) {
	info := &Info{
		ID:            "a1b2c3d4e5f6",
		CPUs:          4,
		MemoryMB:      1024,
		Network:       NetworkNone,
		DiskMode:      DiskModeEphemeral,
		DiskBase:      "/snap/base.img",
		DiskLayers:    []string{"/snap/disk.cow"},
		DiskRAMBudget: "64M",
		DiskQuota:     "512M",
		Hugepages:     true,
		Isolation:     IsolationStrict,
	}
	args := kvmRestoreArgs(info, "/var/lib/kido/snapshots/warm", "02:dc:72:a1:b2:c3", 41234, []int{4, 5, 6, 7}, nil, false, 3)
	for _, want := range []string{
		"--restore", "/var/lib/kido/snapshots/warm",
		"--disk-mode", "ephemeral",
		"--disk-base", "/snap/base.img",
		"--disk-layer", "/snap/disk.cow",
		"--disk-ram-budget", "64M",
		"--disk-quota", "512M",
		"--ready-fd", "3",
		"--mac", "02:dc:72:a1:b2:c3",
		"--hugepages",
		"--isolation", "strict",
		"--restrict",
	} {
		if !slices.Contains(args, want) {
			t.Errorf("kvmRestoreArgs(ephemeral) missing %q in %v", want, args)
		}
	}

	persistInfo := &Info{
		ID:        "a1b2c3d4e5f6",
		CPUs:      2,
		MemoryMB:  512,
		DiskMode:  DiskModePersistent,
		Isolation: IsolationStandard,
	}
	pArgs := kvmRestoreArgs(persistInfo, "/var/lib/kido/snapshots/warm", "02:dc:72:a1:b2:c3", 41235, nil, nil, true, 3)
	for _, want := range []string{"--restore", "/var/lib/kido/snapshots/warm", "--disk-mode", "persistent", "--disk-base", "base.img", "--disk", "disk.cow", "--ready-fd", "3"} {
		if !slices.Contains(pArgs, want) {
			t.Errorf("kvmRestoreArgs(persistent cow) missing %q in %v", want, pArgs)
		}
	}
	if slices.Contains(pArgs, "--hugepages") {
		t.Errorf("kvmRestoreArgs should default to MADV_NOHUGEPAGE (no --hugepages): %v", pArgs)
	}
	if slices.Contains(pArgs, "--isolation") {
		t.Errorf("kvmRestoreArgs should omit default standard isolation: %v", pArgs)
	}
}
