package runtime

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"golang.org/x/sys/unix"
)

const (
	DefaultSlotPoolSize    = 2
	DefaultSlotIdleTimeout = 10 * time.Minute
	DefaultSlotMaxRAMMiB   = 4096

	snapshotStateMagic      = "KIDOSNP1"
	snapshotStateVersion    = 1
	snapshotStateHeaderSize = 20
	snapshotMaxStatePayload = 16 << 20
	snapshotArchAArch64     = 1
	snapshotRAMBase         = 0x4000_0000
	snapshotMinRAMBytes     = 64 << 20
	snapshotMaxRAMBytes     = 64 << 30
	snapshotMaxCPUs         = 32

	hotsetMagic            = "KIDOHOT1"
	hotsetVersion          = 1
	hotsetHeaderSize       = 20
	hotsetMaxExtents       = 4096
	hotsetMaxPrefaultBytes = 64 << 20

	maxCachedSnapshots = 32
	maxSlotClaimRPC    = 64 << 10
)

// DefaultSlotPoolShapes returns the default vCPU shapes pre-warmed by kido-d.
func DefaultSlotPoolShapes() []int {
	return []int{2, 4}
}

// ForkRPCRequest carries the parameters for a direct kido-d FORK RPC.
type ForkRPCRequest struct {
	Source        string               `json:"source"`
	Name          string               `json:"name,omitempty"`
	Ports         []engine.PortMapping `json:"ports,omitempty"`
	Network       string               `json:"network,omitempty"`
	AutoRemove    bool                 `json:"autoRemove,omitempty"`
	NoDaemon      bool                 `json:"noDaemon,omitempty"`
	DiskMode      string               `json:"diskMode,omitempty"`
	DiskRAMBudget string               `json:"diskRamBudget,omitempty"`
	DiskQuota     string               `json:"diskQuota,omitempty"`
	Hugepages     bool                 `json:"hugepages,omitempty"`
	Isolation     string               `json:"isolation,omitempty"`
}

// ForkRPCResult describes the running forked container returned by a direct kido-d FORK RPC.
type ForkRPCResult struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	State          string `json:"state"`
	Backend        string `json:"backend,omitempty"`
	PID            int    `json:"pid,omitempty"`
	AgentPort      int    `json:"agentPort,omitempty"`
	GuestIP        string `json:"guestIP,omitempty"`
	GuestMAC       string `json:"guestMAC,omitempty"`
	DiskMode       string `json:"diskMode,omitempty"`
	Isolation      string `json:"isolation,omitempty"`
	ForkDurationNs int64  `json:"forkDurationNs,omitempty"`
}

// SlotClaimRPC is the local JSON RPC request sent by kido CLI or DaemonClient to kido-d.
type SlotClaimRPC struct {
	Op            string          `json:"op"`
	Source        string          `json:"source,omitempty"`
	SnapDir       string          `json:"snapDir,omitempty"`
	WorkDir       string          `json:"workDir,omitempty"`
	CPUs          int             `json:"cpus,omitempty"`
	DiskMode      string          `json:"diskMode,omitempty"`
	DiskPath      string          `json:"diskPath,omitempty"`
	DiskBase      string          `json:"diskBase,omitempty"`
	DiskLayers    []string        `json:"diskLayers,omitempty"`
	CowStore      string          `json:"cowStore,omitempty"`
	DiskRAMBudget int64           `json:"diskRamBudget,omitempty"`
	DiskQuota     int64           `json:"diskQuota,omitempty"`
	MAC           string          `json:"mac,omitempty"`
	Forwards      []string        `json:"forwards,omitempty"`
	Restrict      bool            `json:"restrict,omitempty"`
	NetUnix       string          `json:"netUnix,omitempty"`
	ConsoleLog    string          `json:"consoleLog,omitempty"`
	StateFile     string          `json:"stateFile,omitempty"`
	ControlSock   string          `json:"controlSock,omitempty"`
	PinCPUs       string          `json:"pinCPUs,omitempty"`
	Hugepages     bool            `json:"hugepages,omitempty"`
	Isolation     string          `json:"isolation,omitempty"`
	ExtraDisks    []SnapshotDisk  `json:"extraDisks,omitempty"`
	Fork          *ForkRPCRequest `json:"fork,omitempty"`
}

// SlotClaimResponse is the reply from kido-d to kido CLI or DaemonClient.
type SlotClaimResponse struct {
	OK       bool              `json:"ok"`
	Error    string            `json:"error,omitempty"`
	PID      int               `json:"pid,omitempty"`
	PIDStart int64             `json:"pidStart,omitempty"`
	Status   *SlotDaemonStatus `json:"status,omitempty"`
	Fork     *ForkRPCResult    `json:"fork,omitempty"`
}

// SlotDaemonStatus summarizes live kido-d slot pool and snapshot cache state.
type SlotDaemonStatus struct {
	PID             int         `json:"pid"`
	Socket          string      `json:"socket"`
	PoolSize        int         `json:"poolSize"`
	MaxRAMMiB       int         `json:"maxRamMiB"`
	Isolation       string      `json:"isolation"`
	WarmSlots       map[int]int `json:"warmSlots"`
	CachedSnapshots int         `json:"cachedSnapshots"`
	CacheHits       uint64      `json:"cacheHits"`
	CacheMisses     uint64      `json:"cacheMisses"`
	ClaimsServed    uint64      `json:"claimsServed"`
	ForksServed     uint64      `json:"forksServed"`
	StartedAt       time.Time   `json:"startedAt"`
}

// WarmSlot represents a single pre-warmed, empty, one-shot KVM VM process waiting on CtrlFD.
// Slots are NEVER recycled after a VM exits.
type WarmSlot struct {
	PID       int
	PIDStart  int64
	CPUs      int
	GIC       string
	IPABits   int
	PageSize  int
	MaxRAMMiB int
	CtrlFD    int
	CreatedAt time.Time
	CloseFn   func()

	mu     sync.Mutex
	closed bool
}

// Detach closes the daemon's control socket after a successful claim handoff.
// The claimed VM continues running independently until exit and is never returned to the pool.
func (s *WarmSlot) Detach() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.CtrlFD >= 0 {
		_ = unix.Close(s.CtrlFD)
		s.CtrlFD = -1
	}
}

// CloseAndDiscard closes CtrlFD (causing an unclaimed slot to exit cleanly on EOF) and runs CloseFn.
func (s *WarmSlot) CloseAndDiscard() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	fd := s.CtrlFD
	s.CtrlFD = -1
	fn := s.CloseFn
	s.mu.Unlock()

	if fd >= 0 {
		_ = unix.Close(fd)
	}
	if fn != nil {
		fn()
	}
}

// SlotSpawner creates one pre-warmed empty slot for the requested vCPU shape.
type SlotSpawner func(ctx context.Context, cfg SlotPoolConfig, cpus int) (*WarmSlot, error)

// ForkRPCHandler overrides direct FORK RPC execution for testing.
type ForkRPCHandler func(ctx context.Context, req *ForkRPCRequest) (*ForkRPCResult, error)

// SlotPoolConfig configures SlotPoolDaemon.
type SlotPoolConfig struct {
	Home        string
	SocketPath  string
	VMMPath     string
	PoolSize    int
	Shapes      []int
	MaxRAMMiB   int
	IdleTimeout time.Duration
	Isolation   string
	Spawner     SlotSpawner
	ForkHandler ForkRPCHandler
}

// CachedSnapshot holds immutable validated metadata and a pinned read-only directory fd for a snapshot.
type CachedSnapshot struct {
	SnapDir    string
	DirFD      int
	DirDev     uint64
	DirIno     uint64
	StateIno   uint64
	StateSize  int64
	StateMtime int64
	RAMIno     uint64
	RAMSize    uint64
	NumCPUs    int
	GICVersion string
	IPABits    uint32
	PageSize   uint32
	HasHotset  bool
	HotsetIno  uint64
	HotsetSize int64
}

// OpenClaimFDs opens fresh per-claim read-only O_NOFOLLOW fds anchored to the pinned snapshot DirFD
// so every concurrent fork receives independent file offsets starting at 0 without re-traversing paths.
func (c *CachedSnapshot) OpenClaimFDs() (ramFD, stateFD, hotsetFD int, err error) {
	hotsetFD = -1
	ramFD, ramSt, err := openAtNoFollowRO(c.DirFD, "ram.bin")
	if err != nil {
		return -1, -1, -1, fmt.Errorf("open snapshot ram.bin: %w", err)
	}
	if uint64(ramSt.Ino) != c.RAMIno || uint64(ramSt.Size) != c.RAMSize {
		_ = unix.Close(ramFD)
		return -1, -1, -1, errors.New("snapshot ram.bin changed on disk; refusing stale cache entry")
	}
	stateFD, stateSt, err := openAtNoFollowRO(c.DirFD, "state.bin")
	if err != nil {
		_ = unix.Close(ramFD)
		return -1, -1, -1, fmt.Errorf("open snapshot state.bin: %w", err)
	}
	if uint64(stateSt.Ino) != c.StateIno || stateSt.Size != c.StateSize {
		_ = unix.Close(ramFD)
		_ = unix.Close(stateFD)
		return -1, -1, -1, errors.New("snapshot state.bin changed on disk; refusing stale cache entry")
	}
	if c.HasHotset {
		var hSt unix.Stat_t
		hotsetFD, hSt, err = openAtNoFollowRO(c.DirFD, "hotset.bin")
		if err != nil {
			_ = unix.Close(ramFD)
			_ = unix.Close(stateFD)
			return -1, -1, -1, fmt.Errorf("open snapshot hotset.bin: %w", err)
		}
		if uint64(hSt.Ino) != c.HotsetIno || hSt.Size != c.HotsetSize {
			_ = unix.Close(ramFD)
			_ = unix.Close(stateFD)
			_ = unix.Close(hotsetFD)
			return -1, -1, -1, errors.New("snapshot hotset.bin changed on disk; refusing stale cache entry")
		}
	}
	return ramFD, stateFD, hotsetFD, nil
}

func (c *CachedSnapshot) closeFD() {
	if c.DirFD >= 0 {
		_ = unix.Close(c.DirFD)
		c.DirFD = -1
	}
}

// SnapshotPoolCache validates snapshot metadata once per unique snapshot directory and caches
// immutable descriptors with bounded LRU eviction.
type SnapshotPoolCache struct {
	mu      sync.Mutex
	max     int
	entries map[string]*CachedSnapshot
	order   []string
	hits    uint64
	misses  uint64
}

// NewSnapshotPoolCache constructs a bounded immutable snapshot cache.
func NewSnapshotPoolCache(maxEntries int) *SnapshotPoolCache {
	if maxEntries <= 0 {
		maxEntries = maxCachedSnapshots
	}
	return &SnapshotPoolCache{
		max:     maxEntries,
		entries: make(map[string]*CachedSnapshot, maxEntries),
	}
}

// Close releases all pinned snapshot directory fds.
func (c *SnapshotPoolCache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries {
		e.closeFD()
	}
	c.entries = make(map[string]*CachedSnapshot)
	c.order = nil
}

// Stats returns (count, hits, misses).
func (c *SnapshotPoolCache) Stats() (int, uint64, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries), c.hits, c.misses
}

// GetOrLoad returns a validated immutable snapshot entry, validating from disk only on cache miss.
func (c *SnapshotPoolCache) GetOrLoad(snapDir string) (*CachedSnapshot, bool, error) {
	clean := filepath.Clean(snapDir)
	if !filepath.IsAbs(clean) {
		return nil, false, fmt.Errorf("snapshot dir %q must be absolute", snapDir)
	}

	dirFD, dirSt, err := openDirNoFollowRO(clean)
	if err != nil {
		return nil, false, fmt.Errorf("open read-only snapshot dir %s: %w", clean, err)
	}
	stateSt, err := fstatAtNoFollow(dirFD, "state.bin")
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, false, fmt.Errorf("stat snapshot state.bin: %w", err)
	}
	if stateSt.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(dirFD)
		return nil, false, errors.New("snapshot state.bin is not a regular file")
	}

	c.mu.Lock()
	if existing, ok := c.entries[clean]; ok &&
		existing.DirDev == uint64(dirSt.Dev) &&
		existing.DirIno == uint64(dirSt.Ino) &&
		existing.StateIno == uint64(stateSt.Ino) &&
		existing.StateSize == stateSt.Size &&
		existing.StateMtime == statMtimeNano(stateSt) {
		_ = unix.Close(dirFD)
		c.hits++
		c.touchLocked(clean)
		c.mu.Unlock()
		return existing, true, nil
	}
	c.mu.Unlock()

	loaded, err := loadAndValidateSnapshotDir(clean, dirFD, dirSt)
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, false, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.misses++
	if old, ok := c.entries[clean]; ok {
		old.closeFD()
		delete(c.entries, clean)
		c.removeOrderLocked(clean)
	}
	for len(c.entries) >= c.max && len(c.order) > 0 {
		victim := c.order[0]
		c.order = c.order[1:]
		if v, ok := c.entries[victim]; ok {
			v.closeFD()
			delete(c.entries, victim)
		}
	}
	c.entries[clean] = loaded
	c.order = append(c.order, clean)
	return loaded, false, nil
}

func (c *SnapshotPoolCache) touchLocked(key string) {
	c.removeOrderLocked(key)
	c.order = append(c.order, key)
}

func (c *SnapshotPoolCache) removeOrderLocked(key string) {
	for i, k := range c.order {
		if k == key {
			c.order = append(c.order[:i], c.order[i+1:]...)
			return
		}
	}
}

func loadAndValidateSnapshotDir(clean string, dirFD int, dirSt unix.Stat_t) (*CachedSnapshot, error) {
	stateFD, stateSt, err := openAtNoFollowRO(dirFD, "state.bin")
	if err != nil {
		return nil, fmt.Errorf("open snapshot state.bin: %w", err)
	}
	stateRaw, readErr := readFDAllBounded(stateFD, snapshotStateHeaderSize+snapshotMaxStatePayload)
	_ = unix.Close(stateFD)
	if readErr != nil {
		return nil, fmt.Errorf("read snapshot state.bin: %w", readErr)
	}
	meta, err := validateSnapshotStateHeaderAndMeta(stateRaw)
	if err != nil {
		return nil, fmt.Errorf("validate snapshot state.bin: %w", err)
	}

	ramFD, ramSt, err := openAtNoFollowRO(dirFD, "ram.bin")
	if err != nil {
		return nil, fmt.Errorf("open snapshot ram.bin: %w", err)
	}
	_ = unix.Close(ramFD)
	if uint64(ramSt.Size) != meta.ramSize {
		return nil, fmt.Errorf("snapshot ram.bin size %d does not match state.bin ram_size %d", ramSt.Size, meta.ramSize)
	}

	entry := &CachedSnapshot{
		SnapDir:    clean,
		DirFD:      dirFD,
		DirDev:     uint64(dirSt.Dev),
		DirIno:     uint64(dirSt.Ino),
		StateIno:   uint64(stateSt.Ino),
		StateSize:  stateSt.Size,
		StateMtime: statMtimeNano(stateSt),
		RAMIno:     uint64(ramSt.Ino),
		RAMSize:    meta.ramSize,
		NumCPUs:    meta.numCPUs,
		GICVersion: meta.gicVersion,
		IPABits:    meta.ipaBits,
		PageSize:   meta.pageSize,
	}

	hotFD, hotSt, err := openAtNoFollowRO(dirFD, "hotset.bin")
	if err == nil {
		hotRaw, hErr := readFDAllBounded(hotFD, hotsetHeaderSize+hotsetMaxExtents*16)
		_ = unix.Close(hotFD)
		if hErr != nil {
			return nil, fmt.Errorf("read snapshot hotset.bin: %w", hErr)
		}
		if err := validateHotSetBytes(hotRaw, meta.ramSize); err != nil {
			return nil, fmt.Errorf("validate snapshot hotset.bin: %w", err)
		}
		entry.HasHotset = true
		entry.HotsetIno = uint64(hotSt.Ino)
		entry.HotsetSize = hotSt.Size
	} else if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("open snapshot hotset.bin: %w", err)
	}

	return entry, nil
}

type parsedSnapMeta struct {
	gicVersion string
	pageSize   uint32
	ipaBits    uint32
	ramSize    uint64
	numCPUs    int
}

// validateSnapshotStateHeaderAndMeta validates KIDOSNP1 header, CRC32C, and SnapshotMeta bounds.
func validateSnapshotStateHeaderAndMeta(raw []byte) (parsedSnapMeta, error) {
	if len(raw) < snapshotStateHeaderSize {
		return parsedSnapMeta{}, fmt.Errorf("state.bin too small (%d bytes)", len(raw))
	}
	if string(raw[0:8]) != snapshotStateMagic {
		return parsedSnapMeta{}, errors.New("invalid snapshot magic (expected KIDOSNP1)")
	}
	ver := binary.LittleEndian.Uint32(raw[8:12])
	if ver != snapshotStateVersion {
		return parsedSnapMeta{}, fmt.Errorf("unsupported snapshot version %d", ver)
	}
	payloadLen := binary.LittleEndian.Uint32(raw[12:16])
	if payloadLen > snapshotMaxStatePayload {
		return parsedSnapMeta{}, fmt.Errorf("snapshot payload %d exceeds limit %d", payloadLen, snapshotMaxStatePayload)
	}
	wantCRC := binary.LittleEndian.Uint32(raw[16:20])
	if uint64(len(raw)) != uint64(snapshotStateHeaderSize)+uint64(payloadLen) {
		return parsedSnapMeta{}, fmt.Errorf("snapshot size mismatch: got %d, header declares %d", len(raw), snapshotStateHeaderSize+int(payloadLen))
	}
	payload := raw[snapshotStateHeaderSize:]
	gotCRC := crc32.Checksum(payload, castagnoliTable)
	if gotCRC != wantCRC {
		return parsedSnapMeta{}, fmt.Errorf("snapshot checksum mismatch: expected %#08x, got %#08x", wantCRC, gotCRC)
	}

	// SnapshotMeta prefix layout (57 bytes before MAC + disk sizes):
	// arch_id(4) + gic(1) + host_page_size(4) + ipa_bits(4) + ecam_base(8) + ecam_size(8)
	// + ram_base(8) + ram_size(8) + ram_nonzero_pages(8) + num_cpus(4)
	const metaPrefixBytes = 4 + 1 + 4 + 4 + 8 + 8 + 8 + 8 + 8 + 4
	if len(payload) < metaPrefixBytes {
		return parsedSnapMeta{}, errors.New("snapshot payload truncated in metadata")
	}
	archID := binary.LittleEndian.Uint32(payload[0:4])
	if archID != snapshotArchAArch64 {
		return parsedSnapMeta{}, fmt.Errorf("unsupported snapshot arch %d", archID)
	}
	var gic string
	switch payload[4] {
	case 2:
		gic = "v2"
	case 3:
		gic = "v3"
	default:
		return parsedSnapMeta{}, fmt.Errorf("invalid snapshot gic version %d", payload[4])
	}
	pageSize := binary.LittleEndian.Uint32(payload[5:9])
	if pageSize == 0 || pageSize&(pageSize-1) != 0 || pageSize > 65536 {
		return parsedSnapMeta{}, fmt.Errorf("invalid snapshot host_page_size %d", pageSize)
	}
	ipaBits := binary.LittleEndian.Uint32(payload[9:13])
	if ipaBits < 32 || ipaBits > 52 {
		return parsedSnapMeta{}, fmt.Errorf("invalid snapshot ipa_bits %d", ipaBits)
	}
	ecamBase := binary.LittleEndian.Uint64(payload[13:21])
	ecamSize := binary.LittleEndian.Uint64(payload[21:29])
	if ecamSize == 0 || ecamBase+ecamSize < ecamBase {
		return parsedSnapMeta{}, errors.New("invalid snapshot ECAM range")
	}
	ramBase := binary.LittleEndian.Uint64(payload[29:37])
	ramSize := binary.LittleEndian.Uint64(payload[37:45])
	numCPUs := binary.LittleEndian.Uint32(payload[53:57])
	if ramBase != snapshotRAMBase {
		return parsedSnapMeta{}, fmt.Errorf("unsupported snapshot ram_base %#x", ramBase)
	}
	if ramSize < snapshotMinRAMBytes || ramSize > snapshotMaxRAMBytes || ramSize&0xfff != 0 {
		return parsedSnapMeta{}, fmt.Errorf("invalid snapshot ram_size %#x", ramSize)
	}
	if numCPUs == 0 || numCPUs > snapshotMaxCPUs {
		return parsedSnapMeta{}, fmt.Errorf("invalid snapshot num_cpus %d", numCPUs)
	}
	return parsedSnapMeta{
		gicVersion: gic,
		pageSize:   pageSize,
		ipaBits:    ipaBits,
		ramSize:    ramSize,
		numCPUs:    int(numCPUs),
	}, nil
}

// validateHotSetBytes validates a KIDOHOT1 hotset file against snapshot ramSize.
func validateHotSetBytes(raw []byte, ramSize uint64) error {
	if len(raw) < hotsetHeaderSize {
		return fmt.Errorf("hotset too small (%d bytes)", len(raw))
	}
	if string(raw[0:8]) != hotsetMagic {
		return errors.New("invalid hotset magic (expected KIDOHOT1)")
	}
	ver := binary.LittleEndian.Uint32(raw[8:12])
	if ver != hotsetVersion {
		return fmt.Errorf("unsupported hotset version %d", ver)
	}
	count := binary.LittleEndian.Uint32(raw[12:16])
	if count > hotsetMaxExtents {
		return fmt.Errorf("hotset extent count %d exceeds maximum %d", count, hotsetMaxExtents)
	}
	wantCRC := binary.LittleEndian.Uint32(raw[16:20])
	wantLen := uint64(hotsetHeaderSize) + uint64(count)*16
	if uint64(len(raw)) != wantLen {
		return fmt.Errorf("hotset size mismatch: got %d, expected %d", len(raw), wantLen)
	}
	payload := raw[hotsetHeaderSize:]
	if got := crc32.Checksum(payload, castagnoliTable); got != wantCRC {
		return fmt.Errorf("hotset checksum mismatch: expected %#08x, got %#08x", wantCRC, got)
	}
	var prevEnd uint64
	var totalBytes uint64
	for i := range int(count) {
		off := binary.LittleEndian.Uint64(payload[i*16 : i*16+8])
		ln := binary.LittleEndian.Uint64(payload[i*16+8 : i*16+16])
		if ln == 0 || off&0xfff != 0 || ln&0xfff != 0 {
			return fmt.Errorf("hotset extent %d must be non-empty and 4 KiB aligned", i)
		}
		if off+ln < off || off+ln > ramSize {
			return fmt.Errorf("hotset extent %d out of snapshot RAM range", i)
		}
		if i > 0 && off < prevEnd {
			return fmt.Errorf("hotset extent %d overlaps or is unsorted", i)
		}
		totalBytes += ln
		if totalBytes > hotsetMaxPrefaultBytes {
			return fmt.Errorf("hotset total prefault size %d exceeds limit %d", totalBytes, hotsetMaxPrefaultBytes)
		}
		prevEnd = off + ln
	}
	return nil
}

func readFDAllBounded(fd int, maxBytes int64) ([]byte, error) {
	var out []byte
	buf := make([]byte, 32*1024)
	for {
		n, err := unix.Read(fd, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return out, nil
		}
		if int64(len(out))+int64(n) > maxBytes {
			return nil, fmt.Errorf("file exceeds maximum allowed size %d", maxBytes)
		}
		out = append(out, buf[:n]...)
	}
}

func checkClaimFieldSafe(k, v string) error {
	if strings.ContainsAny(v, "\r\n\x00") {
		return fmt.Errorf("slot claim field %s contains invalid control character", k)
	}
	return nil
}

// formatSlotClaimPayload formats the framed text Claim message expected by kido-vmm --slot-wait.
func formatSlotClaimPayload(req SlotClaimRPC, hasHotset bool) (string, error) {
	var b strings.Builder
	b.WriteString("CLAIM\n")
	writeKV := func(k, v string) error {
		if v == "" {
			return nil
		}
		if err := checkClaimFieldSafe(k, v); err != nil {
			return err
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
		b.WriteByte('\n')
		return nil
	}
	if err := writeKV("work_dir", req.WorkDir); err != nil {
		return "", err
	}
	mode := req.DiskMode
	if mode == "" {
		mode = DiskModePersistent
	}
	if err := writeKV("disk_mode", mode); err != nil {
		return "", err
	}
	if err := writeKV("disk", req.DiskPath); err != nil {
		return "", err
	}
	if err := writeKV("disk_base", req.DiskBase); err != nil {
		return "", err
	}
	if len(req.DiskLayers) > cowMaxChainDepth {
		return "", fmt.Errorf("disk layer count %d exceeds maximum %d", len(req.DiskLayers), cowMaxChainDepth)
	}
	for _, layer := range req.DiskLayers {
		if err := writeKV("disk_layer", layer); err != nil {
			return "", err
		}
	}
	if err := writeKV("cow_store", req.CowStore); err != nil {
		return "", err
	}
	if req.DiskRAMBudget > 0 {
		b.WriteString("disk_ram_budget=")
		b.WriteString(strconv.FormatInt(req.DiskRAMBudget, 10))
		b.WriteByte('\n')
	}
	if req.DiskQuota > 0 {
		b.WriteString("disk_quota=")
		b.WriteString(strconv.FormatInt(req.DiskQuota, 10))
		b.WriteByte('\n')
	}
	for _, d := range req.ExtraDisks {
		k := "extra_disk"
		if d.ReadOnly {
			k = "extra_disk_ro"
		}
		if err := writeKV(k, d.File); err != nil {
			return "", err
		}
	}
	if err := writeKV("mac", req.MAC); err != nil {
		return "", err
	}
	for _, fwd := range req.Forwards {
		if err := writeKV("forward", fwd); err != nil {
			return "", err
		}
	}
	if req.Restrict {
		b.WriteString("restrict=1\n")
	}
	if err := writeKV("net_unix", req.NetUnix); err != nil {
		return "", err
	}
	if err := writeKV("console_log", req.ConsoleLog); err != nil {
		return "", err
	}
	if err := writeKV("state_file", req.StateFile); err != nil {
		return "", err
	}
	if err := writeKV("control_sock", req.ControlSock); err != nil {
		return "", err
	}
	if err := writeKV("pin_cpus", req.PinCPUs); err != nil {
		return "", err
	}
	if req.Hugepages {
		b.WriteString("hugepages=1\n")
	}
	iso := req.Isolation
	if iso == "" {
		iso = IsolationStandard
	}
	if err := writeKV("isolation", iso); err != nil {
		return "", err
	}
	if hasHotset {
		b.WriteString("has_hotset=1\n")
	} else {
		b.WriteString("has_hotset=0\n")
	}
	b.WriteString("END\n")
	return b.String(), nil
}

// parseSlotReadyLine parses "SLOT_READY cpus=N gic=v3 ipa_bits=40 page_size=4096 max_ram_mib=4096".
func parseSlotReadyLine(line string) (cpus int, gic string, ipaBits, pageSize, maxRAMMiB int, err error) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "SLOT_READY ") {
		return 0, "", 0, 0, 0, fmt.Errorf("unexpected slot ready line %q", Sanitize(line))
	}
	for _, field := range strings.Fields(line[len("SLOT_READY "):]) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch k {
		case "cpus":
			cpus, _ = strconv.Atoi(v)
		case "gic":
			gic = v
		case "ipa_bits":
			ipaBits, _ = strconv.Atoi(v)
		case "page_size":
			pageSize, _ = strconv.Atoi(v)
		case "max_ram_mib":
			maxRAMMiB, _ = strconv.Atoi(v)
		}
	}
	if cpus <= 0 {
		return 0, "", 0, 0, 0, fmt.Errorf("slot ready line missing valid cpus: %q", Sanitize(line))
	}
	return cpus, gic, ipaBits, pageSize, maxRAMMiB, nil
}

// SlotPoolDaemon manages one-shot pre-warmed empty KVM slots and an immutable snapshot descriptor cache.
type SlotPoolDaemon struct {
	cfg       SlotPoolConfig
	spawner   SlotSpawner
	cache     *SnapshotPoolCache
	startedAt time.Time

	mu      sync.Mutex
	pools   map[int][]*WarmSlot
	inFill  map[int]int
	conns   map[*net.UnixConn]struct{}
	closing bool
	ln      *net.UnixListener

	rtMu sync.Mutex
	rt   *Runtime

	lastActivity atomic.Int64
	claimsServed atomic.Uint64
	forksServed  atomic.Uint64

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewSlotPoolDaemon creates a configured SlotPoolDaemon. Call Serve(ctx) to run it.
func NewSlotPoolDaemon(cfg SlotPoolConfig) (*SlotPoolDaemon, error) {
	if cfg.PoolSize <= 0 {
		cfg.PoolSize = DefaultSlotPoolSize
	}
	if cfg.MaxRAMMiB <= 0 {
		cfg.MaxRAMMiB = DefaultSlotMaxRAMMiB
	}
	if len(cfg.Shapes) == 0 {
		cfg.Shapes = DefaultSlotPoolShapes()
	} else {
		cfg.Shapes = slices.Clone(cfg.Shapes)
	}
	for _, cpus := range cfg.Shapes {
		if cpus < 1 || cpus > snapshotMaxCPUs {
			return nil, fmt.Errorf("invalid slot shape cpus=%d (want 1..%d)", cpus, snapshotMaxCPUs)
		}
	}
	iso, err := NormalizeIsolation(cfg.Isolation)
	if err != nil {
		return nil, err
	}
	cfg.Isolation = iso
	if cfg.SocketPath == "" {
		home := cfg.Home
		if home == "" {
			home = DefaultHome()
		}
		cfg.Home = home
		cfg.SocketPath = SlotDaemonSocketPath(home)
	}
	spawner := cfg.Spawner
	if spawner == nil {
		spawner = spawnEmptyKVMSlot
	}
	d := &SlotPoolDaemon{
		cfg:       cfg,
		spawner:   spawner,
		cache:     NewSnapshotPoolCache(maxCachedSnapshots),
		startedAt: time.Now().UTC(),
		pools:     make(map[int][]*WarmSlot),
		inFill:    make(map[int]int),
		conns:     make(map[*net.UnixConn]struct{}),
		stopCh:    make(chan struct{}),
	}
	d.touchActivity()
	return d, nil
}

func (d *SlotPoolDaemon) touchActivity() {
	d.lastActivity.Store(time.Now().UnixNano())
}

// SocketPath returns the bound Unix socket path.
func (d *SlotPoolDaemon) SocketPath() string {
	return d.cfg.SocketPath
}

// Serve binds the Unix socket, pre-warms empty slots, and serves RPCs until ctx is cancelled,
// a stop RPC arrives, or IdleTimeout elapses with no activity.
func (d *SlotPoolDaemon) Serve(ctx context.Context) error {
	sockPath := d.cfg.SocketPath
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return fmt.Errorf("create daemon dir: %w", err)
	}
	// If another daemon is already listening on sockPath, refuse to steal it.
	if _, err := os.Lstat(sockPath); err == nil {
		probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		resp, derr := SlotDaemonRPC(probeCtx, sockPath, SlotClaimRPC{Op: "status"})
		cancel()
		if derr == nil && resp != nil && resp.OK {
			return fmt.Errorf("kido-d is already running on %s (pid %d)", sockPath, resp.Status.PID)
		}
		_ = os.Remove(sockPath)
	}

	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		return err
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		ln.Close()
		os.Remove(sockPath)
		return err
	}
	d.mu.Lock()
	d.ln = ln
	d.mu.Unlock()

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// Pre-warm initial empty slots in parallel.
	for _, cpus := range d.cfg.Shapes {
		d.scheduleRefill(runCtx, cpus)
	}

	// Watch for external cancellation or idle timeout.
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		var tick *time.Ticker
		var tickC <-chan time.Time
		if d.cfg.IdleTimeout > 0 {
			interval := d.cfg.IdleTimeout / 4
			if interval < 20*time.Millisecond {
				interval = 20 * time.Millisecond
			}
			if interval > 10*time.Second {
				interval = 10 * time.Second
			}
			tick = time.NewTicker(interval)
			defer tick.Stop()
			tickC = tick.C
		}
		for {
			select {
			case <-runCtx.Done():
				d.Stop()
				return
			case <-d.stopCh:
				cancelRun()
				return
			case <-tickC:
				last := time.Unix(0, d.lastActivity.Load())
				if time.Since(last) >= d.cfg.IdleTimeout {
					d.Stop()
					cancelRun()
					return
				}
			}
		}
	}()

	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			select {
			case <-d.stopCh:
				d.cleanup()
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				d.cleanup()
				return nil
			}
			continue
		}
		d.touchActivity()
		d.wg.Add(1)
		go func(c *net.UnixConn) {
			defer d.wg.Done()
			d.handleConn(runCtx, c)
		}(conn)
	}
}

// Stop initiates graceful shutdown of the daemon and all unclaimed warm slots.
func (d *SlotPoolDaemon) Stop() {
	d.stopOnce.Do(func() {
		d.mu.Lock()
		d.closing = true
		ln := d.ln
		active := make([]*net.UnixConn, 0, len(d.conns))
		for c := range d.conns {
			active = append(active, c)
		}
		d.mu.Unlock()
		close(d.stopCh)
		if ln != nil {
			_ = ln.Close()
		}
		for _, c := range active {
			_ = c.Close()
		}
	})
}

func (d *SlotPoolDaemon) cleanup() {
	d.Stop()
	d.wg.Wait()

	d.mu.Lock()
	var leftover []*WarmSlot
	for cpus, slots := range d.pools {
		leftover = append(leftover, slots...)
		delete(d.pools, cpus)
	}
	d.mu.Unlock()

	for _, slot := range leftover {
		slot.CloseAndDiscard()
	}
	d.cache.Close()
	_ = os.Remove(d.cfg.SocketPath)
}

func (d *SlotPoolDaemon) ensureShape(cpus int) bool {
	if cpus < 1 || cpus > snapshotMaxCPUs {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !slices.Contains(d.cfg.Shapes, cpus) {
		d.cfg.Shapes = append(d.cfg.Shapes, cpus)
	}
	return true
}

func (d *SlotPoolDaemon) scheduleRefill(ctx context.Context, cpus int) {
	d.mu.Lock()
	if d.closing || !slices.Contains(d.cfg.Shapes, cpus) {
		d.mu.Unlock()
		return
	}
	need := d.cfg.PoolSize - (len(d.pools[cpus]) + d.inFill[cpus])
	if need <= 0 {
		d.mu.Unlock()
		return
	}
	d.inFill[cpus] += need
	d.mu.Unlock()

	for range need {
		d.wg.Add(1)
		go func(shape int) {
			defer d.wg.Done()
			slot, err := d.spawner(ctx, d.cfg, shape)
			d.mu.Lock()
			d.inFill[shape]--
			if err != nil || slot == nil || d.closing || len(d.pools[shape]) >= d.cfg.PoolSize {
				d.mu.Unlock()
				if slot != nil {
					slot.CloseAndDiscard()
				}
				return
			}
			d.pools[shape] = append(d.pools[shape], slot)
			d.mu.Unlock()
		}(cpus)
	}
}

func (d *SlotPoolDaemon) popWarmSlot(cpus int, minRAMBytes uint64) *WarmSlot {
	minMiB := int((minRAMBytes + (1<<20 - 1)) >> 20)
	d.mu.Lock()
	defer d.mu.Unlock()
	list := d.pools[cpus]
	for i, s := range list {
		if s.MaxRAMMiB == 0 || s.MaxRAMMiB >= minMiB {
			d.pools[cpus] = append(list[:i], list[i+1:]...)
			return s
		}
	}
	return nil
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(line)+len(frag) > maxBytes {
			return nil, fmt.Errorf("request exceeds maximum size of %d bytes", maxBytes)
		}
		line = append(line, frag...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return line, err
	}
}

func (d *SlotPoolDaemon) handleConn(ctx context.Context, conn *net.UnixConn) {
	d.mu.Lock()
	if d.closing {
		d.mu.Unlock()
		conn.Close()
		return
	}
	d.conns[conn] = struct{}{}
	d.mu.Unlock()

	defer func() {
		d.mu.Lock()
		delete(d.conns, conn)
		d.mu.Unlock()
		conn.Close()
	}()

	if err := checkPeerUID(conn); err != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		writeSlotRPCResp(conn, SlotClaimResponse{OK: false, Error: "unauthorized peer: " + err.Error()})
		return
	}

	br := bufio.NewReaderSize(conn, 8192)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		line, err := readBoundedLine(br, maxSlotClaimRPC)
		trimmed := strings.TrimSpace(string(line))
		if err != nil {
			if errors.Is(err, io.EOF) && trimmed == "" {
				return
			}
			if trimmed == "" {
				return
			}
		}
		if trimmed == "" {
			if err != nil {
				return
			}
			continue
		}

		var req SlotClaimRPC
		if jerr := json.Unmarshal([]byte(trimmed), &req); jerr != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			writeSlotRPCResp(conn, SlotClaimResponse{OK: false, Error: "decode request: " + jerr.Error()})
			return
		}
		d.touchActivity()

		op := strings.ToLower(strings.TrimSpace(req.Op))
		switch op {
		case "status":
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			writeSlotRPCResp(conn, SlotClaimResponse{OK: true, Status: d.status()})
		case "stop", "shutdown":
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			writeSlotRPCResp(conn, SlotClaimResponse{OK: true})
			d.Stop()
			return
		case "prewarm":
			resp := d.handlePrewarm(ctx, req)
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			writeSlotRPCResp(conn, resp)
		case "claim":
			resp := d.handleClaim(ctx, req)
			_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			writeSlotRPCResp(conn, resp)
		case "fork":
			resp := d.handleFork(ctx, req)
			_ = conn.SetWriteDeadline(time.Now().Add(forkReadyTimeout + 15*time.Second))
			writeSlotRPCResp(conn, resp)
		default:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			writeSlotRPCResp(conn, SlotClaimResponse{OK: false, Error: fmt.Sprintf("unknown op %q", req.Op)})
		}

		if err != nil {
			return
		}
	}
}

func (d *SlotPoolDaemon) daemonRuntime() (*Runtime, error) {
	d.rtMu.Lock()
	defer d.rtMu.Unlock()
	if d.rt != nil {
		return d.rt, nil
	}
	home := d.cfg.Home
	if home == "" {
		home = DefaultHome()
	}
	rt, err := New(home)
	if err != nil {
		return nil, err
	}
	rt.vmmPath = d.cfg.VMMPath
	rt.slotClaimer = func(ctx context.Context, req SlotClaimRPC) (*SlotClaimResponse, error) {
		resp := d.handleClaim(ctx, req)
		if !resp.OK {
			if resp.Error != "" {
				return &resp, errors.New(resp.Error)
			}
			return &resp, errors.New("in-process slot claim failed")
		}
		return &resp, nil
	}
	d.rt = rt
	return rt, nil
}

func (d *SlotPoolDaemon) handlePrewarm(ctx context.Context, req SlotClaimRPC) SlotClaimResponse {
	snapDir := req.SnapDir
	if snapDir == "" && req.Source != "" {
		if !ValidName(req.Source) {
			return SlotClaimResponse{OK: false, Error: fmt.Sprintf("invalid snapshot name %q", req.Source)}
		}
		home := d.cfg.Home
		if home == "" {
			home = DefaultHome()
		}
		snapDir = filepath.Join(home, "snapshots", req.Source)
	}

	targetCPUs := req.CPUs
	if snapDir != "" {
		cached, _, err := d.cache.GetOrLoad(snapDir)
		if err != nil {
			return SlotClaimResponse{OK: false, Error: err.Error()}
		}
		if targetCPUs == 0 {
			targetCPUs = cached.NumCPUs
		}
	}
	if targetCPUs > 0 {
		if !d.ensureShape(targetCPUs) {
			return SlotClaimResponse{OK: false, Error: fmt.Sprintf("invalid cpus %d (want 1..%d)", targetCPUs, snapshotMaxCPUs)}
		}
		d.scheduleRefill(ctx, targetCPUs)
	} else {
		d.mu.Lock()
		shapes := slices.Clone(d.cfg.Shapes)
		d.mu.Unlock()
		for _, s := range shapes {
			d.scheduleRefill(ctx, s)
		}
	}
	return SlotClaimResponse{OK: true, Status: d.status()}
}

func (d *SlotPoolDaemon) handleFork(ctx context.Context, req SlotClaimRPC) SlotClaimResponse {
	if req.Fork == nil {
		return SlotClaimResponse{OK: false, Error: "fork RPC requires fork parameters"}
	}
	fReq := req.Fork
	if strings.TrimSpace(fReq.Source) == "" {
		return SlotClaimResponse{OK: false, Error: "fork source must not be empty"}
	}

	start := time.Now()
	if d.cfg.ForkHandler != nil {
		res, err := d.cfg.ForkHandler(ctx, fReq)
		if err != nil {
			return SlotClaimResponse{OK: false, Error: err.Error()}
		}
		if res == nil {
			return SlotClaimResponse{OK: false, Error: "fork handler returned nil result"}
		}
		if res.ForkDurationNs == 0 {
			res.ForkDurationNs = time.Since(start).Nanoseconds()
		}
		d.forksServed.Add(1)
		d.touchActivity()
		return SlotClaimResponse{OK: true, PID: res.PID, Fork: res}
	}

	rt, err := d.daemonRuntime()
	if err != nil {
		return SlotClaimResponse{OK: false, Error: "init daemon runtime: " + err.Error()}
	}
	forkOpts := ForkOptions{
		Name:          fReq.Name,
		Ports:         fReq.Ports,
		Network:       fReq.Network,
		AutoRemove:    fReq.AutoRemove,
		NoDaemon:      fReq.NoDaemon,
		DiskMode:      fReq.DiskMode,
		DiskRAMBudget: fReq.DiskRAMBudget,
		DiskQuota:     fReq.DiskQuota,
		Hugepages:     fReq.Hugepages,
		Isolation:     fReq.Isolation,
	}
	ctr, err := rt.Fork(ctx, fReq.Source, forkOpts)
	if err != nil {
		return SlotClaimResponse{OK: false, Error: err.Error()}
	}
	elapsed := time.Since(start)
	res := &ForkRPCResult{
		ID:             ctr.ID,
		Name:           ctr.Name,
		State:          string(ctr.State),
		ForkDurationNs: elapsed.Nanoseconds(),
	}
	if info, ierr := rt.load(ctr.ID); ierr == nil {
		res.Backend = info.Backend
		res.PID = info.PID
		res.AgentPort = info.AgentPort
		res.GuestIP = info.GuestIP
		res.GuestMAC = info.GuestMAC
		res.DiskMode = info.DiskMode
		res.Isolation = info.Isolation
	}
	d.forksServed.Add(1)
	d.touchActivity()
	return SlotClaimResponse{
		OK:   true,
		PID:  res.PID,
		Fork: res,
	}
}

func (d *SlotPoolDaemon) status() *SlotDaemonStatus {
	d.mu.Lock()
	warm := make(map[int]int, len(d.pools))
	for _, shape := range d.cfg.Shapes {
		warm[shape] = len(d.pools[shape])
	}
	for k, v := range d.pools {
		warm[k] = len(v)
	}
	d.mu.Unlock()
	cached, hits, misses := d.cache.Stats()
	return &SlotDaemonStatus{
		PID:             os.Getpid(),
		Socket:          d.cfg.SocketPath,
		PoolSize:        d.cfg.PoolSize,
		MaxRAMMiB:       d.cfg.MaxRAMMiB,
		Isolation:       d.cfg.Isolation,
		WarmSlots:       warm,
		CachedSnapshots: cached,
		CacheHits:       hits,
		CacheMisses:     misses,
		ClaimsServed:    d.claimsServed.Load(),
		ForksServed:     d.forksServed.Load(),
		StartedAt:       d.startedAt,
	}
}

func (d *SlotPoolDaemon) handleClaim(ctx context.Context, req SlotClaimRPC) SlotClaimResponse {
	if req.SnapDir == "" || !filepath.IsAbs(req.SnapDir) {
		return SlotClaimResponse{OK: false, Error: "snapDir must be an absolute path"}
	}
	if req.WorkDir == "" || !filepath.IsAbs(req.WorkDir) {
		return SlotClaimResponse{OK: false, Error: "workDir must be an absolute path"}
	}
	cached, _, err := d.cache.GetOrLoad(req.SnapDir)
	if err != nil {
		return SlotClaimResponse{OK: false, Error: err.Error()}
	}
	cpus := req.CPUs
	if cpus == 0 {
		cpus = cached.NumCPUs
	}
	if cpus != cached.NumCPUs {
		return SlotClaimResponse{
			OK:    false,
			Error: fmt.Sprintf("requested cpus=%d does not match snapshot cpus=%d", cpus, cached.NumCPUs),
		}
	}

	ramFD, stateFD, hotsetFD, err := cached.OpenClaimFDs()
	if err != nil {
		return SlotClaimResponse{OK: false, Error: err.Error()}
	}
	defer func() {
		_ = unix.Close(ramFD)
		_ = unix.Close(stateFD)
		if hotsetFD >= 0 {
			_ = unix.Close(hotsetFD)
		}
	}()

	payload, err := formatSlotClaimPayload(req, hotsetFD >= 0)
	if err != nil {
		return SlotClaimResponse{OK: false, Error: err.Error()}
	}

	slot := d.popWarmSlot(cpus, cached.RAMSize)
	if slot != nil {
		// Replenish immediately in background so the next fork gets a warm slot.
		d.scheduleRefill(ctx, cpus)
	} else {
		spawnCfg := d.cfg
		minMiB := int((cached.RAMSize + (1<<20 - 1)) >> 20)
		if minMiB > spawnCfg.MaxRAMMiB {
			spawnCfg.MaxRAMMiB = minMiB
		}
		slot, err = d.spawner(ctx, spawnCfg, cpus)
		if err != nil {
			return SlotClaimResponse{OK: false, Error: "spawn slot: " + err.Error()}
		}
	}

	fds := []int{ramFD, stateFD}
	if hotsetFD >= 0 {
		fds = append(fds, hotsetFD)
	}
	if err := sendSlotClaimFDs(slot.CtrlFD, []byte(payload), fds); err != nil {
		slot.CloseAndDiscard()
		return SlotClaimResponse{OK: false, Error: "send claim to slot: " + err.Error()}
	}

	reply, err := readLineFromFD(slot.CtrlFD, 15*time.Second)
	if err != nil {
		slot.CloseAndDiscard()
		return SlotClaimResponse{OK: false, Error: "read slot claim ack: " + err.Error()}
	}
	reply = strings.TrimSpace(reply)
	if reply != "CLAIMED ok" {
		slot.CloseAndDiscard()
		msg := strings.TrimPrefix(reply, "ERR ")
		if msg == "" {
			msg = "slot claim failed"
		}
		return SlotClaimResponse{OK: false, Error: Sanitize(msg)}
	}

	pid := slot.PID
	pidStart := slot.PIDStart
	// One-shot slot lifecycle: detach control fd and NEVER recycle this process.
	slot.Detach()
	d.claimsServed.Add(1)
	d.touchActivity()

	return SlotClaimResponse{
		OK:       true,
		PID:      pid,
		PIDStart: pidStart,
	}
}

func writeSlotRPCResp(conn net.Conn, resp SlotClaimResponse) {
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = conn.Write(b)
}

// SlotDaemonSocketPath returns the Unix socket path for kido-d under home, falling back to a short
// hashed path in os.TempDir() if home is too long for sun_path.
func SlotDaemonSocketPath(home string) string {
	p := filepath.Join(home, "kido-d.sock")
	if len(p) < 100 {
		return p
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(filepath.Clean(home)))
	return filepath.Join(os.TempDir(), fmt.Sprintf("kido-d-%x.sock", h.Sum64()))
}

// SlotDaemonRPC sends a single request to kido-d over sockPath and returns the decoded response.
func SlotDaemonRPC(ctx context.Context, sockPath string, req SlotClaimRPC) (*SlotClaimResponse, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline := time.Now().Add(20 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if _, err := conn.Write(b); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, maxSlotClaimRPC)).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(line) == 0 {
		return nil, errors.New("kido-d closed connection without response")
	}
	var resp SlotClaimResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("invalid kido-d response: %w", err)
	}
	if !resp.OK {
		if resp.Error != "" {
			return &resp, errors.New(resp.Error)
		}
		return &resp, errors.New("kido-d request failed")
	}
	return &resp, nil
}

// FindSlotDaemonBinary locates a standalone kido-d binary next to kido, in ../libexec/kido, or PATH.
func FindSlotDaemonBinary() string {
	if p := os.Getenv("KIDO_DAEMON"); p != "" {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p
		}
		return ""
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		if real, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			exe = real
		}
		dir := filepath.Dir(exe)
		for _, cand := range []string{
			filepath.Join(dir, "kido-d"),
			filepath.Join(dir, "..", "libexec", "kido", "kido-d"),
		} {
			if st, serr := os.Stat(cand); serr == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
				return cand
			}
		}
	}
	if p, err := exec.LookPath("kido-d"); err == nil {
		return p
	}
	return ""
}

// EnsureSlotDaemon checks whether kido-d is reachable for home and lazily auto-spawns one with an
// idle auto-exit timeout when absent.
func EnsureSlotDaemon(ctx context.Context, home string) (string, error) {
	sock := SlotDaemonSocketPath(home)
	probeCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	_, err := SlotDaemonRPC(probeCtx, sock, SlotClaimRPC{Op: "status"})
	cancel()
	if err == nil {
		return sock, nil
	}

	var cmd *exec.Cmd
	if bin := FindSlotDaemonBinary(); bin != "" {
		cmd = exec.Command(bin,
			"--home", home,
			"--socket", sock,
			"--idle-timeout", DefaultSlotIdleTimeout.String(),
		)
	} else if exe, eerr := os.Executable(); eerr == nil && exe != "" {
		cmd = exec.Command(exe, "__daemon",
			"--home", home,
			"--socket", sock,
			"--idle-timeout", DefaultSlotIdleTimeout.String(),
		)
	} else {
		return "", errors.New("cannot locate kido-d or kido binary for slot daemon")
	}

	cmd.Env = append(os.Environ(), "KIDO_HOME="+home)
	if devNull, nerr := os.OpenFile(os.DevNull, os.O_RDWR, 0); nerr == nil {
		cmd.Stdin = devNull
		cmd.Stdout = devNull
		cmd.Stderr = devNull
		defer devNull.Close()
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("auto-spawn kido-d: %w", err)
	}
	_ = cmd.Process.Release()

	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		pCtx, pCancel := context.WithTimeout(ctx, 100*time.Millisecond)
		_, perr := SlotDaemonRPC(pCtx, sock, SlotClaimRPC{Op: "status"})
		pCancel()
		if perr == nil {
			return sock, nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return "", fmt.Errorf("kido-d did not become ready on %s", sock)
}

func (r *Runtime) claimSlotViaDaemon(ctx context.Context, req SlotClaimRPC) (*SlotClaimResponse, error) {
	if r.slotClaimer != nil {
		return r.slotClaimer(ctx, req)
	}
	sock, err := EnsureSlotDaemon(ctx, r.Home)
	if err != nil {
		return nil, err
	}
	return SlotDaemonRPC(ctx, sock, req)
}

// ParseSlotShapes parses a comma-separated list of vCPU counts (for example "2,4").
func ParseSlotShapes(raw string) ([]int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultSlotPoolShapes(), nil
	}
	var out []int
	seen := make(map[int]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > snapshotMaxCPUs {
			return nil, fmt.Errorf("invalid slot shape %q (want 1..%d)", part, snapshotMaxCPUs)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one vCPU shape is required")
	}
	return out, nil
}
