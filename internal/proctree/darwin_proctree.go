//go:build darwin

// Package proctree implements Darwin process-tree tracking (sysctl KERN_PROC_ALL + lsof)
// with Setsid isolation, (pid, start_time_us) PID-reuse protection, ordered termination,
// and fail-closed ExitProof verification (R5-04).
package proctree

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/moretea-egg/linger-runner/internal/isolation"
)

const (
	// StartTimeToleranceUS bounds clock/rounding drift when matching (pid, start_time_us)
	// across Darwin sysctl samples to guard against OS PID reuse.
	StartTimeToleranceUS int64 = 1000

	// DefaultLsofPath is the macOS lsof binary path.
	DefaultLsofPath = "/usr/sbin/lsof"
)

// TrackedProc identifies a specific process instance by (pid, start_time_us).
type TrackedProc struct {
	PID         int    `json:"pid"`
	PPID        int    `json:"ppid"`
	PGID        int    `json:"pgid"`
	UID         uint32 `json:"uid"`
	StartTimeUS int64  `json:"start_time_us"`
	Comm        string `json:"comm"`
}

// OpenFDRecord describes a process holding an open file descriptor inside a ticket worktree.
type OpenFDRecord struct {
	PID  int    `json:"pid"`
	Comm string `json:"comm"`
	FD   string `json:"fd"`
	Path string `json:"path"`
}

// PortListener describes a process listening on an allocated TCP port.
type PortListener struct {
	PID     int    `json:"pid"`
	Comm    string `json:"comm"`
	Port    int    `json:"port"`
	Address string `json:"address"`
}

// SignalEvent logs a termination signal emitted during stop verification.
type SignalEvent struct {
	Target string `json:"target"`
	Signal string `json:"signal"`
	PID    int    `json:"pid"`
	SentAt string `json:"sent_at"`
}

// ProcessCensus captures the independent post-termination Darwin sysctl + lsof verification census.
type ProcessCensus struct {
	SysctlSucceeded    bool           `json:"sysctl_succeeded"`
	LsofSucceeded      bool           `json:"lsof_succeeded"`
	SysctlError        string         `json:"sysctl_error,omitempty"`
	LsofError          string         `json:"lsof_error,omitempty"`
	TrackedDescendants []TrackedProc  `json:"tracked_descendants"`
	RemainingInPGID    []int          `json:"remaining_in_pgid"`
	RemainingTracked   []TrackedProc  `json:"remaining_tracked"`
	OpenWorktreeFDs    []OpenFDRecord `json:"open_worktree_fds"`
	PortListeners      []PortListener `json:"port_listeners"`
}

// SysOps abstracts Darwin process table, signal, and lsof syscalls for deterministic fault-injection tests.
type SysOps interface {
	ListProcs(ctx context.Context) ([]TrackedProc, error)
	HasEnvVar(pid int, key, value string) (bool, error)
	ScanWorktreeFDs(ctx context.Context, worktreePath string) ([]OpenFDRecord, error)
	ScanPortListeners(ctx context.Context, ports []int) ([]PortListener, error)
	Kill(target int, sig syscall.Signal) error
}

// DarwinSysOps implements SysOps using native Darwin sysctl, kill(2), and /usr/sbin/lsof.
type DarwinSysOps struct {
	LsofPath string
}

// DefaultSysOps returns the live Darwin SysOps implementation.
func DefaultSysOps() SysOps {
	return &DarwinSysOps{LsofPath: DefaultLsofPath}
}

// FormatProcessRef formats the canonical process_ref persisted in SQLite runs.
func FormatProcessRef(pid, pgid int, startTimeUS int64) string {
	return fmt.Sprintf("pid:%d;pgid:%d;start:%d", pid, pgid, startTimeUS)
}

// ParseProcessRef parses "pid:<pid>;pgid:<pgid>;start:<us>".
func ParseProcessRef(ref string) (pid, pgid int, startTimeUS int64, err error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return 0, 0, 0, fmt.Errorf("process_ref is empty")
	}
	var gotPID, gotPGID, gotStart bool
	for _, part := range strings.Split(trimmed, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), ":", 2)
		if len(kv) != 2 {
			return 0, 0, 0, fmt.Errorf("invalid process_ref segment %q", part)
		}
		switch kv[0] {
		case "pid":
			v, perr := strconv.Atoi(kv[1])
			if perr != nil || v <= 0 {
				return 0, 0, 0, fmt.Errorf("invalid pid in process_ref: %q", kv[1])
			}
			pid = v
			gotPID = true
		case "pgid":
			v, perr := strconv.Atoi(kv[1])
			if perr != nil || v <= 0 {
				return 0, 0, 0, fmt.Errorf("invalid pgid in process_ref: %q", kv[1])
			}
			pgid = v
			gotPGID = true
		case "start":
			v, perr := strconv.ParseInt(kv[1], 10, 64)
			if perr != nil || v < 0 {
				return 0, 0, 0, fmt.Errorf("invalid start in process_ref: %q", kv[1])
			}
			startTimeUS = v
			gotStart = true
		default:
			return 0, 0, 0, fmt.Errorf("unknown process_ref key %q", kv[0])
		}
	}
	if !gotPID || !gotPGID || !gotStart {
		return 0, 0, 0, fmt.Errorf("incomplete process_ref %q", ref)
	}
	return pid, pgid, startTimeUS, nil
}

// SameProcess returns true iff a and b share the same PID and start_time_us within +/-1000us.
func SameProcess(a, b TrackedProc) bool {
	if a.PID <= 0 || a.PID != b.PID {
		return false
	}
	diff := a.StartTimeUS - b.StartTimeUS
	if diff < 0 {
		diff = -diff
	}
	return diff <= StartTimeToleranceUS
}

func kinfoToTrackedProc(kp unix.KinfoProc) TrackedProc {
	startUS := int64(kp.Proc.P_starttime.Sec)*1_000_000 + int64(kp.Proc.P_starttime.Usec)
	return TrackedProc{
		PID:         int(kp.Proc.P_pid),
		PPID:        int(kp.Eproc.Ppid),
		PGID:        int(kp.Eproc.Pgid),
		UID:         kp.Eproc.Ucred.Uid,
		StartTimeUS: startUS,
		Comm:        cString(kp.Proc.P_comm[:]),
	}
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}

// LookupProcess queries a single process via kern.proc.pid.
func LookupProcess(pid int) (TrackedProc, bool, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
			return TrackedProc{}, false, nil
		}
		return TrackedProc{}, false, err
	}
	if kp == nil || kp.Proc.P_pid == 0 {
		return TrackedProc{}, false, nil
	}
	return kinfoToTrackedProc(*kp), true, nil
}

// ListProcs queries Darwin KERN_PROC_ALL via unix.SysctlKinfoProcSlice.
func (d *DarwinSysOps) ListProcs(ctx context.Context) ([]TrackedProc, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	kps, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, fmt.Errorf("sysctl kern.proc.all: %w", err)
	}
	procs := make([]TrackedProc, 0, len(kps))
	for _, kp := range kps {
		if kp.Proc.P_pid <= 0 {
			continue
		}
		procs = append(procs, kinfoToTrackedProc(kp))
	}
	return procs, nil
}

// HasEnvVar reads Darwin KERN_PROCARGS2 for pid and checks whether key=value is set.
func (d *DarwinSysOps) HasEnvVar(pid int, key, value string) (bool, error) {
	if pid <= 0 || key == "" {
		return false, nil
	}
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EINVAL) {
			return false, nil
		}
		return false, err
	}
	envs := ParseProcArgs2Env(raw)
	got, ok := envs[key]
	return ok && got == value, nil
}

// ParseProcArgs2Env extracts KEY=VALUE environment pairs from a Darwin KERN_PROCARGS2 buffer.
func ParseProcArgs2Env(raw []byte) map[string]string {
	envs := make(map[string]string)
	if len(raw) < 4 {
		return envs
	}
	argc := int(binary.LittleEndian.Uint32(raw[:4]))
	if argc < 0 || argc > 65536 {
		return envs
	}
	pos := 4

	// Skip exec_path\0.
	nul := bytes.IndexByte(raw[pos:], 0)
	if nul < 0 {
		return envs
	}
	pos += nul + 1

	// Skip NUL alignment padding bytes.
	for pos < len(raw) && raw[pos] == 0 {
		pos++
	}

	// Skip argc argv strings.
	for i := 0; i < argc && pos < len(raw); i++ {
		n := bytes.IndexByte(raw[pos:], 0)
		if n < 0 {
			return envs
		}
		pos += n + 1
	}

	// Read NUL-terminated env entries until empty string or buffer end.
	for pos < len(raw) {
		n := bytes.IndexByte(raw[pos:], 0)
		if n < 0 {
			break
		}
		if n == 0 {
			pos++
			continue
		}
		entry := string(raw[pos : pos+n])
		pos += n + 1
		if eq := strings.IndexByte(entry, '='); eq > 0 {
			envs[entry[:eq]] = entry[eq+1:]
		}
	}
	return envs
}

// ScanWorktreeFDs runs lsof +D against canonical worktreePath to discover open FDs.
func (d *DarwinSysOps) ScanWorktreeFDs(ctx context.Context, worktreePath string) ([]OpenFDRecord, error) {
	if strings.TrimSpace(worktreePath) == "" {
		return []OpenFDRecord{}, nil
	}
	canonWT, err := isolation.CanonicalPath(worktreePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []OpenFDRecord{}, nil
		}
		return nil, fmt.Errorf("canonical worktree path %s: %w", worktreePath, err)
	}
	info, err := os.Stat(canonWT)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []OpenFDRecord{}, nil
		}
		return nil, fmt.Errorf("stat worktree %s: %w", canonWT, err)
	}
	if !info.IsDir() {
		return []OpenFDRecord{}, nil
	}

	out, err := d.runLsof(ctx, "-w", "-n", "-P", "-F", "pcfn", "+D", canonWT)
	if err != nil {
		return nil, err
	}
	return ParseLsofFDs(out), nil
}

// ScanPortListeners runs lsof to find any processes listening on the specified TCP ports.
func (d *DarwinSysOps) ScanPortListeners(ctx context.Context, ports []int) ([]PortListener, error) {
	var validPorts []int
	seen := make(map[int]struct{})
	for _, p := range ports {
		if p >= 1024 && p <= 65535 {
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				validPorts = append(validPorts, p)
			}
		}
	}
	if len(validPorts) == 0 {
		return []PortListener{}, nil
	}

	portArgs := make([]string, 0, len(validPorts))
	for _, p := range validPorts {
		portArgs = append(portArgs, strconv.Itoa(p))
	}
	args := []string{"-w", "-n", "-P", "-F", "pcn", "-iTCP:" + strings.Join(portArgs, ","), "-sTCP:LISTEN"}
	out, err := d.runLsof(ctx, args...)
	if err != nil {
		return nil, err
	}
	return ParseLsofPortListeners(out), nil
}

func (d *DarwinSysOps) runLsof(ctx context.Context, args ...string) ([]byte, error) {
	lsofBin := d.LsofPath
	if strings.TrimSpace(lsofBin) == "" {
		lsofBin = DefaultLsofPath
	}
	cmd := exec.CommandContext(ctx, lsofBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && stdout.Len() == 0 {
		errText := strings.TrimSpace(stderr.String())
		// Darwin lsof exits 1 with empty stdout when zero matching entries exist.
		if errText == "" || !strings.Contains(strings.ToLower(errText), "fatal") {
			return nil, nil
		}
	}
	return nil, fmt.Errorf("lsof %v failed: %w (%s)", args, err, strings.TrimSpace(stderr.String()))
}

// Kill delivers sig to target PID or negative PGID via unix.Kill.
func (d *DarwinSysOps) Kill(target int, sig syscall.Signal) error {
	return unix.Kill(target, sig)
}

// ParseLsofFDs parses `lsof -F pcfn` output into OpenFDRecord items.
func ParseLsofFDs(raw []byte) []OpenFDRecord {
	var records []OpenFDRecord
	var curPID int
	var curComm, curFD string

	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) < 2 {
			continue
		}
		tag := line[0]
		val := line[1:]
		switch tag {
		case 'p':
			pid, err := strconv.Atoi(val)
			if err == nil {
				curPID = pid
				curComm = ""
				curFD = ""
			}
		case 'c':
			curComm = val
		case 'f':
			curFD = val
		case 'n':
			if curPID > 0 && curFD != "" {
				records = append(records, OpenFDRecord{
					PID:  curPID,
					Comm: curComm,
					FD:   curFD,
					Path: val,
				})
			}
		}
	}
	return records
}

// ParseLsofPortListeners parses `lsof -F pcn -iTCP:... -sTCP:LISTEN` output.
func ParseLsofPortListeners(raw []byte) []PortListener {
	var listeners []PortListener
	var curPID int
	var curComm string

	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) < 2 {
			continue
		}
		tag := line[0]
		val := line[1:]
		switch tag {
		case 'p':
			pid, err := strconv.Atoi(val)
			if err == nil {
				curPID = pid
				curComm = ""
			}
		case 'c':
			curComm = val
		case 'n':
			if curPID > 0 {
				port := parsePortFromLsofName(val)
				listeners = append(listeners, PortListener{
					PID:     curPID,
					Comm:    curComm,
					Port:    port,
					Address: val,
				})
			}
		}
	}
	return listeners
}

func parsePortFromLsofName(name string) int {
	// Formats like "127.0.0.1:41001", "*:41001", "[::1]:41001"
	idx := strings.LastIndexByte(name, ':')
	if idx < 0 || idx+1 >= len(name) {
		return 0
	}
	p, err := strconv.Atoi(name[idx+1:])
	if err != nil {
		return 0
	}
	return p
}

// Tracker maintains a KnownTreeSet keyed by (pid, start_time_us) across the run lifecycle,
// capturing descendants even if they self-setsid or get reparented to PID 1 launchd.
type Tracker struct {
	mu           sync.Mutex
	runID        string
	root         TrackedProc
	worktreePath string
	ports        []int
	uid          uint32
	ops          SysOps
	known        []TrackedProc
}

// NewTracker initializes a Darwin process-tree tracker for a supervised run.
func NewTracker(runID string, root TrackedProc, worktreePath string, ports []int, ops SysOps) *Tracker {
	if ops == nil {
		ops = DefaultSysOps()
	}
	var known []TrackedProc
	if root.PID > 0 {
		known = append(known, root)
	}
	return &Tracker{
		runID:        runID,
		root:         root,
		worktreePath: worktreePath,
		ports:        append([]int(nil), ports...),
		uid:          root.UID,
		ops:          ops,
		known:        known,
	}
}

func (t *Tracker) absorbLocked(p TrackedProc) bool {
	if p.PID <= 0 {
		return false
	}
	for _, existing := range t.known {
		if SameProcess(existing, p) {
			return false
		}
	}
	t.known = append(t.known, p)
	return true
}

func (t *Tracker) isKnownLocked(pid int, startUS int64) bool {
	for _, k := range t.known {
		if k.PID == pid {
			if startUS < 0 || abs64(k.StartTimeUS-startUS) <= StartTimeToleranceUS {
				return true
			}
		}
	}
	return false
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// Snapshot samples Darwin sysctl KERN_PROC_ALL, KERN_PROCARGS2 env tags, and lsof,
// performing fixed-point absorption of all matching descendants into KnownTreeSet.
func (t *Tracker) Snapshot(ctx context.Context) ([]TrackedProc, error) {
	procs, err := t.ops.ListProcs(ctx)
	if err != nil {
		return nil, err
	}

	var fdPIDs map[int]struct{}
	if strings.TrimSpace(t.worktreePath) != "" {
		if fds, fdErr := t.ops.ScanWorktreeFDs(ctx, t.worktreePath); fdErr == nil {
			fdPIDs = make(map[int]struct{}, len(fds))
			for _, rec := range fds {
				fdPIDs[rec.PID] = struct{}{}
			}
		}
	}
	var portPIDs map[int]struct{}
	if len(t.ports) > 0 {
		if pls, pErr := t.ops.ScanPortListeners(ctx, t.ports); pErr == nil {
			portPIDs = make(map[int]struct{}, len(pls))
			for _, pl := range pls {
				portPIDs[pl.PID] = struct{}{}
			}
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	byPID := make(map[int]TrackedProc, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}

	// Absorb processes matching env tag LINGER_RUN_ID, worktree FDs, or port listeners.
	for _, p := range procs {
		if t.root.PID > 0 && p.UID != t.uid {
			continue
		}
		if t.root.PID > 0 && SameProcess(t.root, p) {
			t.absorbLocked(p)
		}
		if t.root.PGID > 0 && p.PGID == t.root.PGID {
			t.absorbLocked(p)
		}
		if _, ok := fdPIDs[p.PID]; ok {
			t.absorbLocked(p)
		}
		if _, ok := portPIDs[p.PID]; ok {
			t.absorbLocked(p)
		}
		if t.runID != "" {
			if has, eErr := t.ops.HasEnvVar(p.PID, "LINGER_RUN_ID", t.runID); eErr == nil && has {
				t.absorbLocked(p)
			}
		}
	}

	// Fixed-point PPID propagation to capture grandchildren before intermediate parents exit.
	for {
		added := false
		for _, p := range procs {
			if t.root.PID > 0 && p.UID != t.uid {
				continue
			}
			if parent, ok := byPID[p.PPID]; ok && t.isKnownLocked(parent.PID, parent.StartTimeUS) {
				if t.absorbLocked(p) {
					added = true
				}
			} else if p.PPID > 1 {
				// Also match if parent was already known even after exiting.
				for _, k := range t.known {
					if k.PID == p.PPID && p.StartTimeUS >= k.StartTimeUS-StartTimeToleranceUS {
						if t.absorbLocked(p) {
							added = true
						}
						break
					}
				}
			}
		}
		if !added {
			break
		}
	}

	out := make([]TrackedProc, len(t.known))
	copy(out, t.known)
	return out, nil
}

// Tracked returns a copy of all processes recorded in KnownTreeSet so far.
func (t *Tracker) Tracked() []TrackedProc {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]TrackedProc, len(t.known))
	copy(out, t.known)
	return out
}

// StartPeriodic launches a background goroutine sampling Snapshot every interval until stopped.
func (t *Tracker) StartPeriodic(ctx context.Context, interval time.Duration) func() {
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	snapCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = t.Snapshot(snapCtx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-snapCtx.Done():
				return
			case <-ticker.C:
				_, _ = t.Snapshot(snapCtx)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
}
