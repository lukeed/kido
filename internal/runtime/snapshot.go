package runtime

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	stdruntime "runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/imageref"
	"github.com/kido-sh/kido/internal/proto"
)

const (
	snapshotControlTimeout = 15 * time.Second
	snapshotSaveTimeout    = 120 * time.Second
	forkReadyTimeout       = 30 * time.Second
)

// ErrNoSnapshot is returned when a snapshot name does not exist.
var ErrNoSnapshot = errors.New("no such snapshot")

// SnapshotDisk describes an extra block device attached to a container or snapshot.
type SnapshotDisk struct {
	File      string `json:"file"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
	SizeBytes int64  `json:"sizeBytes,omitempty"`
}

// Snapshot is snapshots/<name>/snapshot.json: metadata for a saved VM memory snapshot.
type Snapshot struct {
	Name       string            `json:"name"`
	SourceID   string            `json:"sourceID"`
	SourceName string            `json:"sourceName"`
	Image      string            `json:"image"`
	RootUUID   string            `json:"rootUUID"`
	Backend    string            `json:"backend"`
	DiskFormat string            `json:"diskFormat"` // "cow" or "raw"
	CPUs       int               `json:"cpus"`
	MemoryMB   int               `json:"memoryMB"`
	Network    string            `json:"network,omitempty"`
	GuestIP    string            `json:"guestIP,omitempty"`
	GuestGW    string            `json:"guestGW,omitempty"`
	GuestMask  string            `json:"guestMask,omitempty"`
	GuestMAC   string            `json:"guestMAC,omitempty"`
	ExtraDisks []SnapshotDisk    `json:"extraDisks,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	Created    time.Time         `json:"created"`
	SizeBytes  int64             `json:"sizeBytes"`
}

// SnapshotOptions controls CreateSnapshot.
type SnapshotOptions struct {
	Stop bool // stop the source container after saving the snapshot instead of resuming it
}

// ForkOptions controls Fork.
type ForkOptions struct {
	Name          string
	Ports         []engine.PortMapping
	Network       string
	AutoRemove    bool   // --rm: routes --disk-mode=auto deterministically to ephemeral
	NoDaemon      bool   // --no-daemon: Mode A cold-process kido-vmm --restore
	DiskMode      string // auto, ephemeral, or persistent
	DiskRAMBudget string // soft RAM ceiling for ephemeral MemCowDisk (default 128M)
	DiskQuota     string // hard write quota for ephemeral MemCowDisk (default 2G)
	Hugepages     bool   // opt-in MADV_HUGEPAGE for forked VMs (default MADV_NOHUGEPAGE)
	Isolation     string // standard or strict
}

func (r *Runtime) snapshotsDir() string           { return filepath.Join(r.Home, "snapshots") }
func (r *Runtime) snapshotDir(name string) string { return filepath.Join(r.snapshotsDir(), name) }

func safeSubpath(root, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("invalid relative path %q", rel)
	}
	cleanRoot := filepath.Clean(root)
	joined := filepath.Clean(filepath.Join(cleanRoot, rel))
	if joined == cleanRoot || !strings.HasPrefix(joined, cleanRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes %s", rel, cleanRoot)
	}
	return joined, nil
}

func requireRegularFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}

func requireRealDir(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	return nil
}

func (r *Runtime) lockSnapshots() (func(), error) {
	if err := os.MkdirAll(r.snapshotsDir(), 0o700); err != nil {
		return nil, err
	}
	return lock(filepath.Join(r.snapshotsDir(), ".lock"))
}

func parseExtraDiskArgs(dir string, args []string) []SnapshotDisk {
	var out []SnapshotDisk
	for i := 0; i+1 < len(args); i++ {
		var ro bool
		switch args[i] {
		case "--extra-disk":
			ro = false
		case "--extra-disk-ro":
			ro = true
		default:
			continue
		}
		rel := args[i+1]
		var sz int64
		if dir != "" {
			if p, err := safeSubpath(dir, rel); err == nil {
				if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() {
					sz = st.Size()
				}
			}
		}
		out = append(out, SnapshotDisk{File: rel, ReadOnly: ro, SizeBytes: sz})
		i++
	}
	return out
}

func createSparseFile0600(path string, size int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := f.Truncate(size); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// vmmControl sends a single command line over dir/control.sock and returns the reply body
// after "OK" (or an error when the VMM replies with "ERR ...").
func vmmControl(dir, cmd string, timeout time.Duration) (string, error) {
	if strings.ContainsAny(cmd, "\r\n") {
		return "", errors.New("control command must not contain newlines")
	}
	path := filepath.Join(dir, "control.sock")
	if len(path) >= 104 {
		return "", fmt.Errorf("control socket path %s is too long for a unix socket; use a shorter KIDO_HOME", path)
	}
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("vmm control socket: %w", err)
	}
	defer conn.Close()
	if timeout <= 0 {
		timeout = snapshotControlTimeout
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	if _, err := io.WriteString(conn, cmd+"\n"); err != nil {
		return "", fmt.Errorf("vmm control write %s: %w", cmd, err)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 4096)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("vmm control read %s: %w", cmd, err)
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", fmt.Errorf("vmm control %s: empty response", cmd)
	}
	if line == "OK" {
		return "", nil
	}
	if body, ok := strings.CutPrefix(line, "OK "); ok {
		return body, nil
	}
	if msg, ok := strings.CutPrefix(line, "ERR "); ok {
		return "", errors.New(Sanitize(msg))
	}
	return "", fmt.Errorf("vmm control %s: unexpected reply %q", cmd, Sanitize(line))
}

// checkForkable enforces the non-forkable device invariant on a container before snapshot or fork.
func (r *Runtime) checkForkable(info *Info) error {
	if info.State != engine.StateRunning {
		return fmt.Errorf("container %s is not running (state: %s); live memory snapshots require a running container", info.Name, info.State)
	}
	if info.Backend != backendVZ && info.Backend != backendKVM {
		backend := info.Backend
		if backend == "" {
			backend = backendQEMU
		}
		return fmt.Errorf("container %s uses backend %q; memory snapshots and forks require the vz (macOS) or kvm (ARM64 Linux) backend", info.Name, backend)
	}
	sockPath := r.file(info.ID, "control.sock")
	sockSt, sockErr := os.Lstat(sockPath)
	if info.GPU {
		if sockErr != nil || sockSt.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("container %s uses --gpu; containers with GPU passthrough cannot be snapshotted or forked", info.Name)
		}
		devs, err := r.gpuListDir(context.Background(), r.dir(info.ID))
		if err != nil || len(devs) > 0 {
			return fmt.Errorf("container %s uses --gpu with %d active GPU(s); run 'kido gpu detach' before snapshotting or forking", info.Name, len(devs))
		}
	}
	mounts, err := r.Mounts(info.ID)
	if err != nil {
		return fmt.Errorf("container %s: check mounts: %w", info.Name, err)
	}
	var liveTargets []string
	for _, m := range mounts {
		if m.Mode == "live" {
			liveTargets = append(liveTargets, m.Target)
		}
	}
	if len(liveTargets) > 0 {
		return fmt.Errorf("container %s has live virtio-fs host mount(s) (%s); recreate with --copy-mounts to allow snapshots and forks", info.Name, strings.Join(liveTargets, ", "))
	}
	if sockErr != nil {
		if errors.Is(sockErr, os.ErrNotExist) {
			return fmt.Errorf("container %s has no VMM control socket; stop and start it again with a snapshot-capable kido", info.Name)
		}
		return sockErr
	}
	return nil
}

// CreateSnapshot pauses a running container, captures full VM memory/device/disk state under
// snapshots/<name>/, and resumes the container (or stops it when opts.Stop is set).
func (r *Runtime) CreateSnapshot(ctx context.Context, containerRef, name string, opts SnapshotOptions) (*Snapshot, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("invalid snapshot name %q: must match %s", name, nameRE)
	}
	info, err := r.Resolve(containerRef)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(r.snapshotsDir(), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(r.snapshotDir(name)); err == nil {
		return nil, fmt.Errorf("snapshot %q already exists", name)
	}
	tmpDir, err := os.MkdirTemp(r.snapshotsDir(), ".snap-"+name+"-*")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		os.RemoveAll(tmpDir)
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			os.RemoveAll(tmpDir)
		}
	}()

	commit := func() error {
		unlockSnaps, err := r.lockSnapshots()
		if err != nil {
			return err
		}
		defer unlockSnaps()
		dst := r.snapshotDir(name)
		if _, err := os.Lstat(dst); err == nil {
			return fmt.Errorf("snapshot %q already exists", name)
		}
		if err := os.Rename(tmpDir, dst); err != nil {
			return err
		}
		committed = true
		return nil
	}

	snap, err := r.createSnapshotToDir(ctx, info.ID, name, tmpDir, opts.Stop, commit)
	if err != nil {
		return nil, err
	}
	return snap, nil
}

func copyRegularFile0600(src, dst string, expectSize int64) error {
	f, err := openNoFollowReadOnly(src)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", src)
	}
	if expectSize > 0 && st.Size() != expectSize {
		return fmt.Errorf("%s has unexpected size %d (want %d)", src, st.Size(), expectSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return err
	}
	if expectSize > 0 && int64(len(data)) != expectSize {
		return fmt.Errorf("%s has unexpected length %d (want %d)", src, len(data), expectSize)
	}
	return writeFileAtomic(dst, data)
}

func dirAllocatedBytes(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if st, serr := d.Info(); serr == nil {
			total += fileAllocatedBytes(st)
		}
		return nil
	})
	return total
}

func (r *Runtime) createSnapshotToDir(ctx context.Context, containerID, snapName, tmpDir string, stopSource bool, commitFn func() error) (*Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	unlock, err := r.lockContainer(containerID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	info, err := r.load(containerID)
	if err != nil {
		return nil, err
	}
	if err := r.checkForkable(info); err != nil {
		return nil, err
	}
	if info.Backend == backendVZ && (info.GuestIP == "" || info.GuestGW == "" || info.GuestMAC == "") {
		return nil, fmt.Errorf("container %s is missing guest network metadata; stop and start it again", info.Name)
	}

	srcDir := r.dir(info.ID)
	if _, err := vmmControl(srcDir, "PAUSE", snapshotControlTimeout); err != nil {
		return nil, fmt.Errorf("pause container %s: %w", info.Name, err)
	}
	needResume := true
	defer func() {
		if needResume {
			_, _ = vmmControl(srcDir, "RESUME", snapshotControlTimeout)
		}
	}()

	switch info.Backend {
	case backendVZ:
		if _, err := vmmControl(srcDir, "SNAPSHOT "+filepath.Join(tmpDir, "vm.vzsave"), snapshotSaveTimeout); err != nil {
			return nil, fmt.Errorf("save VM state for %s: %w", info.Name, err)
		}
		if err := copyRegularFile0600(filepath.Join(srcDir, "machine.id"), filepath.Join(tmpDir, "machine.id"), 0); err != nil {
			return nil, fmt.Errorf("copy machine.id: %w", err)
		}
		// Clone kernel and initrd into the snapshot so restore stays self-contained even if
		// the parent image is removed later (zero-copy on APFS).
		if err := r.cloneVZBootFilesToSnapshot(info, srcDir, tmpDir); err != nil {
			return nil, err
		}
	case backendKVM:
		if _, err := vmmControl(srcDir, "SNAPSHOT "+tmpDir, snapshotSaveTimeout); err != nil {
			return nil, fmt.Errorf("save KVM state for %s: %w", info.Name, err)
		}
	default:
		return nil, fmt.Errorf("unsupported backend %q for snapshot", info.Backend)
	}

	// Copy agent credentials (0600) so forks authenticate immediately against the running agent.
	if err := copyRegularFile0600(filepath.Join(srcDir, "key"), filepath.Join(tmpDir, "key"), ed25519.SeedSize); err != nil {
		return nil, fmt.Errorf("copy host key: %w", err)
	}
	if err := copyRegularFile0600(filepath.Join(srcDir, "agent.pub"), filepath.Join(tmpDir, "agent.pub"), ed25519.PublicKeySize); err != nil {
		return nil, fmt.Errorf("copy agent identity: %w", err)
	}

	// Snapshot root disk.
	diskFormat := "raw"
	promotedCow := filepath.Join(tmpDir, "disk.cow")
	cowPath := filepath.Join(srcDir, "disk.cow")
	if info.DiskMode == DiskModeEphemeral && info.Backend == backendKVM {
		// kido-vmm's SNAPSHOT command already promoted MemCowDisk dirty blocks into tmpDir/disk.cow.
		if err := requireRegularFile(promotedCow); err != nil {
			return nil, fmt.Errorf("snapshot promoted ephemeral disk: %w", err)
		}
		diskFormat = "cow"
		basePath := info.DiskBase
		if basePath == "" {
			basePath = filepath.Join(srcDir, "base.img")
		}
		if err := requireRegularFile(basePath); err != nil {
			return nil, fmt.Errorf("snapshot ephemeral base disk: %w", err)
		}
		if err := hardlinkOrClone(basePath, filepath.Join(tmpDir, "base.img")); err != nil {
			return nil, fmt.Errorf("snapshot ephemeral base disk: %w", err)
		}
	} else if st, err := os.Lstat(cowPath); err == nil {
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("container %s: disk.cow is not a regular file", info.Name)
		}
		diskFormat = "cow"
		basePath := filepath.Join(srcDir, "base.img")
		if info.DiskBase != "" {
			if _, berr := os.Lstat(basePath); errors.Is(berr, os.ErrNotExist) {
				basePath = info.DiskBase
			}
		}
		if err := requireRegularFile(basePath); err != nil {
			return nil, fmt.Errorf("snapshot base disk: %w", err)
		}
		if err := hardlinkOrClone(basePath, filepath.Join(tmpDir, "base.img")); err != nil {
			return nil, fmt.Errorf("snapshot base disk: %w", err)
		}
		if err := cloneFile(cowPath, filepath.Join(tmpDir, "disk.cow")); err != nil {
			return nil, fmt.Errorf("snapshot CoW overlay: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else {
		rawPath := filepath.Join(srcDir, "disk.img")
		if err := requireRegularFile(rawPath); err != nil {
			return nil, fmt.Errorf("snapshot root disk: %w", err)
		}
		if err := cloneFile(rawPath, filepath.Join(tmpDir, "disk.img")); err != nil {
			return nil, fmt.Errorf("snapshot root disk: %w", err)
		}
	}

	var snapExtras []SnapshotDisk
	if len(info.ExtraDisks) > 0 {
		extraDir := filepath.Join(tmpDir, "extra")
		if err := os.MkdirAll(extraDir, 0o700); err != nil {
			return nil, err
		}
		for i, d := range info.ExtraDisks {
			srcExtra, err := safeSubpath(srcDir, d.File)
			if err != nil {
				return nil, fmt.Errorf("snapshot extra disk %q: %w", d.File, err)
			}
			rel := filepath.Join("extra", fmt.Sprintf("extra-%d.img", i))
			dstExtra := filepath.Join(tmpDir, rel)
			sizeBytes := d.SizeBytes
			if err := requireRegularFile(srcExtra); err != nil {
				if errors.Is(err, os.ErrNotExist) && d.ReadOnly && d.SizeBytes > 0 {
					if err := createSparseFile0600(dstExtra, d.SizeBytes); err != nil {
						return nil, fmt.Errorf("snapshot extra disk %s: %w", d.File, err)
					}
				} else {
					return nil, fmt.Errorf("snapshot extra disk %q: %w", d.File, err)
				}
			} else {
				if st, serr := os.Lstat(srcExtra); serr == nil {
					sizeBytes = st.Size()
				}
				if err := cloneFile(srcExtra, dstExtra); err != nil {
					return nil, fmt.Errorf("snapshot extra disk %s: %w", d.File, err)
				}
			}
			snapExtras = append(snapExtras, SnapshotDisk{File: rel, ReadOnly: d.ReadOnly, SizeBytes: sizeBytes})
		}
	}

	labels := maps.Clone(info.Labels)
	guestIP, guestGW, guestMask, guestMAC := info.GuestIP, info.GuestGW, info.GuestMask, info.GuestMAC
	if info.Backend == backendKVM {
		if guestIP == "" {
			guestIP = "10.0.2.15"
		}
		if guestGW == "" {
			guestGW = "10.0.2.2"
		}
		if guestMask == "" {
			guestMask = "255.255.255.0"
		}
	}
	if info.Backend == backendVZ && guestMask == "" {
		guestMask = "255.255.255.0"
	}

	snap := &Snapshot{
		Name:       snapName,
		SourceID:   info.ID,
		SourceName: info.Name,
		Image:      info.Image,
		RootUUID:   info.RootUUID,
		Backend:    info.Backend,
		DiskFormat: diskFormat,
		CPUs:       info.CPUs,
		MemoryMB:   info.MemoryMB,
		Network:    info.Network,
		GuestIP:    guestIP,
		GuestGW:    guestGW,
		GuestMask:  guestMask,
		GuestMAC:   guestMAC,
		ExtraDisks: snapExtras,
		Labels:     labels,
		Created:    time.Now().UTC(),
	}
	snap.SizeBytes = dirAllocatedBytes(tmpDir)
	if err := writeJSON(filepath.Join(tmpDir, "snapshot.json"), snap); err != nil {
		return nil, err
	}
	if commitFn != nil {
		if err := commitFn(); err != nil {
			return nil, err
		}
	}

	if stopSource {
		if err := killQEMU(info); err != nil {
			return nil, fmt.Errorf("stop container %s after snapshot: %w", info.Name, err)
		}
		needResume = false
		info.PID = 0
		info.FinishedAt = time.Now().UTC()
		info.Stopping = false
		for _, f := range []string{"control.sock", "agent.port"} {
			os.Remove(filepath.Join(srcDir, f))
		}
		if err := r.save(info); err != nil {
			return nil, err
		}
	} else {
		if _, err := vmmControl(srcDir, "RESUME", snapshotControlTimeout); err != nil {
			return nil, fmt.Errorf("resume container %s after snapshot: %w", info.Name, err)
		}
		needResume = false
	}

	return snap, nil
}

func (r *Runtime) cloneVZBootFilesToSnapshot(info *Info, srcDir, tmpDir string) error {
	var kernelSrc, initrdSrc string
	if ref, err := imageref.Parse(info.Image); err == nil {
		k, i := vzBootFiles(ref.Dir(r.Home))
		if _, kerr := os.Stat(k); kerr == nil {
			kernelSrc = k
		}
		if _, ierr := os.Stat(i); ierr == nil {
			initrdSrc = i
		}
	}
	if kernelSrc == "" {
		cand := filepath.Join(srcDir, "kernel")
		if _, err := os.Stat(cand); err == nil {
			kernelSrc = cand
		}
	}
	if initrdSrc == "" {
		cand := filepath.Join(srcDir, "initrd.cpio")
		if _, err := os.Stat(cand); err == nil {
			initrdSrc = cand
		}
	}
	if kernelSrc == "" || initrdSrc == "" {
		return fmt.Errorf("cannot locate kernel/initrd for image %s", info.Image)
	}
	if err := cloneFile(kernelSrc, filepath.Join(tmpDir, "kernel")); err != nil {
		return fmt.Errorf("snapshot kernel: %w", err)
	}
	if err := cloneFile(initrdSrc, filepath.Join(tmpDir, "initrd.cpio")); err != nil {
		return fmt.Errorf("snapshot initrd: %w", err)
	}
	return nil
}

func (r *Runtime) loadSnapshotDir(dir, expectName string) (*Snapshot, error) {
	if err := requireRealDir(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNoSnapshot, expectName)
		}
		return nil, fmt.Errorf("snapshot %s: %w", expectName, err)
	}
	f, err := openNoFollowReadOnly(filepath.Join(dir, "snapshot.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNoSnapshot, expectName)
		}
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("snapshot %s: snapshot.json is not a regular file", expectName)
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	var snap Snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return nil, fmt.Errorf("snapshot %s: %w", expectName, err)
	}
	if expectName != "" && snap.Name != expectName {
		return nil, fmt.Errorf("snapshot %s: snapshot.json names %q", expectName, snap.Name)
	}
	if snap.Name != "" && !ValidName(snap.Name) {
		return nil, fmt.Errorf("snapshot %s: invalid name %q", expectName, snap.Name)
	}
	return &snap, nil
}

// GetSnapshot loads metadata for a named snapshot.
func (r *Runtime) GetSnapshot(name string) (*Snapshot, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("%w: %s", ErrNoSnapshot, name)
	}
	return r.loadSnapshotDir(r.snapshotDir(name), name)
}

// ListSnapshots returns all named snapshots, newest first.
func (r *Runtime) ListSnapshots() ([]*Snapshot, error) {
	entries, err := os.ReadDir(r.snapshotsDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Snapshot
	for _, e := range entries {
		if !e.IsDir() || !ValidName(e.Name()) {
			continue
		}
		snap, err := r.loadSnapshotDir(r.snapshotDir(e.Name()), e.Name())
		if err != nil {
			continue
		}
		out = append(out, snap)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// RemoveSnapshot deletes a named snapshot atomically.
func (r *Runtime) RemoveSnapshot(name string) error {
	if !ValidName(name) {
		return fmt.Errorf("%w: %s", ErrNoSnapshot, name)
	}
	unlock, err := r.lockSnapshots()
	if err != nil {
		return err
	}
	defer unlock()
	dir := r.snapshotDir(name)
	if err := requireRealDir(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrNoSnapshot, name)
		}
		return fmt.Errorf("refusing to remove %s: %w", name, err)
	}
	if err := requireRegularFile(filepath.Join(dir, "snapshot.json")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrNoSnapshot, name)
		}
		return err
	}
	if filepath.Dir(filepath.Clean(dir)) != filepath.Clean(r.snapshotsDir()) {
		return fmt.Errorf("refusing to remove %s", dir)
	}
	tomb := filepath.Join(r.snapshotsDir(), ".rm-"+name+"-"+randomHex(4))
	if err := os.Rename(dir, tomb); err != nil {
		return err
	}
	return os.RemoveAll(tomb)
}

// Fork creates and immediately resumes a new isolated container from either an existing snapshot
// name or a running container reference.
func (r *Runtime) Fork(ctx context.Context, sourceRef string, opts ForkOptions) (*engine.Container, error) {
	if sourceRef == "" {
		return nil, errors.New("fork source must not be empty")
	}
	if opts.Name != "" && !ValidName(opts.Name) {
		return nil, fmt.Errorf("invalid container name %q: must match %s", opts.Name, nameRE)
	}
	ports, err := resolvePorts(opts.Ports)
	if err != nil {
		return nil, err
	}
	diskMode, err := ResolveDiskMode(opts.DiskMode, opts.AutoRemove)
	if err != nil {
		return nil, err
	}
	isolation, err := NormalizeIsolation(opts.Isolation)
	if err != nil {
		return nil, err
	}
	if _, err := ParseByteSize(opts.DiskRAMBudget, DefaultDiskRAMBudgetBytes); err != nil {
		return nil, fmt.Errorf("--disk-ram-budget: %w", err)
	}
	if _, err := ParseByteSize(opts.DiskQuota, DefaultDiskQuotaBytes); err != nil {
		return nil, fmt.Errorf("--disk-quota: %w", err)
	}

	var (
		snap     *Snapshot
		snapDir  string
		ephemDir string
	)
	if s, serr := r.GetSnapshot(sourceRef); serr == nil {
		snap = s
		snapDir = r.snapshotDir(s.Name)
	} else if errors.Is(serr, ErrNoSnapshot) {
		srcInfo, cerr := r.Resolve(sourceRef)
		if cerr != nil {
			if errors.Is(cerr, ErrNotFound) {
				return nil, fmt.Errorf("no such snapshot or container: %s", sourceRef)
			}
			return nil, cerr
		}
		if err := r.checkForkable(srcInfo); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(r.snapshotsDir(), 0o700); err != nil {
			return nil, err
		}
		ephemDir, err = os.MkdirTemp(r.snapshotsDir(), ".ephem-*")
		if err != nil {
			return nil, err
		}
		if err := os.Chmod(ephemDir, 0o700); err != nil {
			os.RemoveAll(ephemDir)
			return nil, err
		}
		defer os.RemoveAll(ephemDir)
		snap, err = r.createSnapshotToDir(ctx, srcInfo.ID, "", ephemDir, false, nil)
		if err != nil {
			return nil, err
		}
		snapDir = ephemDir
	} else {
		return nil, serr
	}

	// Verify backend matches the current platform.
	switch snap.Backend {
	case backendVZ:
		if stdruntime.GOOS != "darwin" {
			return nil, errors.New("vz snapshots can only be forked on macOS")
		}
	case backendKVM:
		if stdruntime.GOOS != "linux" {
			return nil, errors.New("kvm snapshots can only be forked on ARM64 Linux")
		}
	default:
		return nil, fmt.Errorf("snapshot backend %q cannot be forked", snap.Backend)
	}

	// Resolve target network: empty inherits source network; "default"/"bridge" selects default NAT.
	targetNet := snap.Network
	switch opts.Network {
	case "":
		// Inherit snap.Network.
	case "default", "bridge":
		targetNet = ""
	case NetworkNone:
		targetNet = NetworkNone
	default:
		targetNet = opts.Network
	}
	if err := checkUnixNetwork(targetNet, snap.Backend); err != nil {
		return nil, err
	}
	if _, unix := UnixNetworkPath(targetNet); targetNet != "" && targetNet != NetworkNone && !unix {
		if snap.Backend != backendVZ {
			return nil, fmt.Errorf("--network %s: user networks require the vz backend; the kvm backend supports default and none", targetNet)
		}
		n, err := r.GetNetwork(targetNet)
		if err != nil {
			if opts.Network == "" {
				return nil, fmt.Errorf("snapshot network %q no longer exists; pass --network to choose another", targetNet)
			}
			return nil, err
		}
		targetNet = n.Name
	}
	if targetNet != "" && snap.Backend == backendVZ {
		if err := vmnetSupported(); err != nil {
			return nil, fmt.Errorf("--network %s: %w", targetNet, err)
		}
	}

	labels := maps.Clone(snap.Labels)
	info, err := r.allocate(opts.Name, func(info *Info) error {
		info.Image = snap.Image
		info.RootUUID = snap.RootUUID
		info.Ports = ports
		info.Network = targetNet
		info.CPUs = snap.CPUs
		info.MemoryMB = snap.MemoryMB
		info.Labels = labels
		info.Backend = snap.Backend
		info.Detached = true
		info.AutoRemove = opts.AutoRemove
		info.DiskMode = diskMode
		info.DiskRAMBudget = opts.DiskRAMBudget
		info.DiskQuota = opts.DiskQuota
		info.Hugepages = opts.Hugepages
		info.Isolation = isolation
		if info.Backend != backendVZ || info.Network == "" {
			return nil
		}
		all, err := r.all()
		if err != nil {
			return err
		}
		return r.vmnetPlace(info, all)
	})
	if err != nil {
		return nil, err
	}

	dstDir := r.dir(info.ID)
	cleanupOnErr := func() {
		if info.PID > 0 {
			_ = killQEMU(info)
		}
		if idRE.MatchString(info.ID) {
			os.RemoveAll(dstDir)
		}
	}

	// Prepare root disk:
	// - Ephemeral KVM mode: zero filesystem disk copy; MemCowDisk layers directly in RAM over RO base.
	// - Persistent mode: FICLONE reflink or KIDOCOW2 multi-layer overlay.
	if snap.Backend == backendKVM && diskMode == DiskModeEphemeral {
		if snap.DiskFormat == "cow" {
			baseSrc := filepath.Join(snapDir, "base.img")
			cowSrc := filepath.Join(snapDir, "disk.cow")
			if err := requireRegularFile(baseSrc); err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("ephemeral fork base disk: %w", err)
			}
			if err := requireRegularFile(cowSrc); err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("ephemeral fork parent overlay: %w", err)
			}
			if ephemDir != "" {
				// Live-container ephemeral fork: ephemDir is removed after Fork returns,
				// so retain hardlinks inside dstDir so base/layer stay accessible for mid-run promote.
				dstBase := filepath.Join(dstDir, "base.img")
				dstLayer := filepath.Join(dstDir, "parent.cow")
				if err := hardlinkOrClone(baseSrc, dstBase); err != nil {
					cleanupOnErr()
					return nil, fmt.Errorf("link ephemeral base disk: %w", err)
				}
				if err := hardlinkOrClone(cowSrc, dstLayer); err != nil {
					cleanupOnErr()
					return nil, fmt.Errorf("link ephemeral parent layer: %w", err)
				}
				info.DiskBase = dstBase
				info.DiskLayers = []string{dstLayer}
			} else {
				info.DiskBase = baseSrc
				info.DiskLayers = []string{cowSrc}
			}
		} else {
			rawSrc := filepath.Join(snapDir, "disk.img")
			if err := requireRegularFile(rawSrc); err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("ephemeral fork raw disk: %w", err)
			}
			if ephemDir != "" {
				dstBase := filepath.Join(dstDir, "base.img")
				if err := hardlinkOrClone(rawSrc, dstBase); err != nil {
					cleanupOnErr()
					return nil, fmt.Errorf("link ephemeral raw disk: %w", err)
				}
				info.DiskBase = dstBase
			} else {
				info.DiskBase = rawSrc
			}
		}
	} else {
		if err := forkDiskFromSnapshot(snap, snapDir, dstDir); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("clone root disk: %w", err)
		}
	}
	var dstExtras []SnapshotDisk
	if len(snap.ExtraDisks) > 0 {
		extraDir := filepath.Join(dstDir, "extra")
		if err := os.MkdirAll(extraDir, 0o700); err != nil {
			cleanupOnErr()
			return nil, err
		}
		for i, d := range snap.ExtraDisks {
			srcExtra, err := safeSubpath(snapDir, d.File)
			if err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("clone extra disk %d: %w", i, err)
			}
			if err := requireRegularFile(srcExtra); err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("clone extra disk %d: %w", i, err)
			}
			rel := filepath.Join("extra", fmt.Sprintf("extra-%d.img", i))
			if err := cloneFile(srcExtra, filepath.Join(dstDir, rel)); err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("clone extra disk %d: %w", i, err)
			}
			dstExtras = append(dstExtras, SnapshotDisk{File: rel, ReadOnly: d.ReadOnly, SizeBytes: d.SizeBytes})
		}
	}
	info.ExtraDisks = dstExtras

	if snap.Backend == backendVZ {
		// VZ copies pinned agent credentials (0600) before restore.
		if err := copyRegularFile0600(filepath.Join(snapDir, "key"), filepath.Join(dstDir, "key"), ed25519.SeedSize); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("copy host key: %w", err)
		}
		if err := copyRegularFile0600(filepath.Join(snapDir, "agent.pub"), filepath.Join(dstDir, "agent.pub"), ed25519.PublicKeySize); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("copy agent identity: %w", err)
		}
	}

	switch snap.Backend {
	case backendVZ:
		err = r.vzRestore(ctx, info, snap, snapDir)
	case backendKVM:
		err = r.kvmRestore(ctx, info, snap, snapDir, opts)
	}
	if err != nil {
		cleanupOnErr()
		return nil, err
	}

	loaded, err := r.load(info.ID)
	if err != nil {
		return info.container(), nil
	}
	return loaded.container(), nil
}

func extraDiskVMMArgs(disks []SnapshotDisk) []string {
	var args []string
	for _, d := range disks {
		flag := "--extra-disk"
		if d.ReadOnly {
			flag = "--extra-disk-ro"
		}
		args = append(args, flag, d.File)
	}
	return args
}

// vzRestore launches a restored macOS Virtualization.framework VM with a stateless 1:1 NAT proxy
// so N simultaneous forks keep the frozen guest IP/MAC inside the VM without colliding on vmnet.
func (r *Runtime) vzRestore(ctx context.Context, info *Info, snap *Snapshot, snapDir string) error {
	if snap.GuestIP == "" || snap.GuestGW == "" || snap.GuestMAC == "" {
		return errors.New("snapshot is missing guest network parameters (guestIP/guestGW/guestMAC)")
	}
	origMask := snap.GuestMask
	if origMask == "" {
		origMask = "255.255.255.0"
	}
	vmm := VMMPath()
	if vmm == "" {
		return errors.New("the vz backend needs kido-vmm: install it next to kido or in ../libexec/kido (make install does), or set KIDO_VMM")
	}
	dir := r.dir(info.ID)

	if err := copyRegularFile0600(filepath.Join(snapDir, "machine.id"), filepath.Join(dir, "machine.id"), 0); err != nil {
		return fmt.Errorf("copy machine.id: %w", err)
	}
	srcSave := filepath.Join(snapDir, "vm.vzsave")
	if err := requireRegularFile(srcSave); err != nil {
		return fmt.Errorf("clone vm.vzsave: %w", err)
	}
	if err := cloneFile(srcSave, filepath.Join(dir, "vm.vzsave")); err != nil {
		return fmt.Errorf("clone vm.vzsave: %w", err)
	}

	kernelPath := filepath.Join(dir, "kernel")
	initrdPath := filepath.Join(dir, "initrd.cpio")
	srcKernel := filepath.Join(snapDir, "kernel")
	srcInitrd := filepath.Join(snapDir, "initrd.cpio")
	if err := requireRegularFile(srcKernel); err == nil {
		if err := requireRegularFile(srcInitrd); err != nil {
			return fmt.Errorf("clone initrd: %w", err)
		}
		if err := cloneFile(srcKernel, kernelPath); err != nil {
			return fmt.Errorf("clone kernel: %w", err)
		}
		if err := cloneFile(srcInitrd, initrdPath); err != nil {
			return fmt.Errorf("clone initrd: %w", err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		ref, err := imageref.Parse(info.Image)
		if err != nil {
			return err
		}
		kernelPath, initrdPath = vzBootFiles(ref.Dir(r.Home))
	} else {
		return fmt.Errorf("clone kernel: %w", err)
	}

	var nw *vzNetwork
	var err error
	if info.Network == "" {
		nw, err = r.vzAddress(info.ID)
	} else {
		nw, err = r.vmnetAddress(info)
	}
	if err != nil {
		return err
	}
	var users *os.File
	var netPath string
	if info.Network != "" {
		if users, netPath, err = r.vmnetJoin(ctx, info); err != nil {
			return err
		}
		defer users.Close()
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
	vlog, err := os.OpenFile(filepath.Join(dir, "vmm.log"), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer vlog.Close()

	netProxy := fmt.Sprintf("%s:%s:%s:%s:%s", snap.GuestIP, snap.GuestGW, origMask, nw.Guest, nw.Gateway)
	args := []string{
		"--kernel", kernelPath,
		"--initrd", initrdPath,
		"--disk", "disk.img",
		"--restore-state", "vm.vzsave",
		"--machine-id", "machine.id",
		"--control-sock", "control.sock",
		"--cpus", strconv.Itoa(info.CPUs),
		"--memory", strconv.Itoa(info.MemoryMB),
		"--mac", snap.GuestMAC,
		"--net-proxy", netProxy,
		"--console", "console.log",
		"--state-file", "vmm.state",
		"--forward", fmt.Sprintf("tcp:127.0.0.1:%d:%s:%d", agentPort, nw.Guest, proto.DefaultPort),
	}
	for _, p := range info.Ports {
		args = append(args, "--forward", fmt.Sprintf("%s:%s:%d:%s:%d", p.Protocol, p.HostIP, p.HostPort, nw.Guest, p.GuestPort))
	}
	args = append(args, extraDiskVMMArgs(info.ExtraDisks)...)
	var extra []*os.File
	if users != nil {
		args = append(args, "--network", netPath)
		extra = append(extra, users)
	}

	cmd := exec.Command(vmm, args...)
	cmd.Dir = dir
	cmd.Stdout = vlog
	cmd.Stderr = vlog
	cmd.ExtraFiles = extra
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", vmm, err)
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()

	// Preserve in-guest IP/GW/Mask/MAC so nested snapshots of this fork know the guest's frozen address.
	info.PID = cmd.Process.Pid
	info.PIDStart = procStart(info.PID)
	info.AgentPort = agentPort
	info.GuestIP = snap.GuestIP
	info.GuestGW = snap.GuestGW
	info.GuestMask = origMask
	info.GuestMAC = snap.GuestMAC
	info.StartedAt = time.Now().UTC()
	info.FinishedAt = time.Time{}
	info.ExitCode = nil
	info.Error = ""
	info.Stopping = false
	killChild := func() {
		cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
		info.PID = 0
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.port"), []byte(strconv.Itoa(agentPort)), 0o600); err != nil {
		killChild()
		return err
	}
	if err := r.save(info); err != nil {
		killChild()
		return err
	}

	err = r.waitAgentPinned(ctx, info.ID, agentPort, exited, forkReadyTimeout)
	if err == nil {
		os.Remove(filepath.Join(dir, "vm.vzsave"))
		return nil
	}
	killChild()
	if ctx.Err() != nil {
		return fmt.Errorf("fork interrupted: %w", ctx.Err())
	}
	return vzFailure(vmm, dir, err.Error())
}
