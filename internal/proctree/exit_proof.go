//go:build darwin

package proctree

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/moretea-egg/linger-runner/internal/state"
)

// ExitProof is the persisted verification artifact proving whether an entire
// managed process tree exited (or failed verification -> unverifiable/frozen).
type ExitProof struct {
	ExitProofRef string        `json:"exit_proof_ref"`
	RunID        string        `json:"run_id"`
	TicketID     string        `json:"ticket_id"`
	ProofKind    string        `json:"proof_kind"`
	RootPID      int           `json:"root_pid"`
	PGID         int           `json:"pgid"`
	StartTimeUS  int64         `json:"start_time_us"`
	ExitCode     *int          `json:"exit_code,omitempty"`
	TermSignal   string        `json:"term_signal,omitempty"`
	SignalsSent  []SignalEvent `json:"signals_sent"`
	Census       ProcessCensus `json:"census"`
	VerifiedAt   string        `json:"verified_at"`
}

// WaitOutcome carries the result from the single goroutine owning cmd.Wait().
type WaitOutcome struct {
	Observed   bool
	ExitCode   int
	TermSignal string
	Err        error
}

// StopTimings parameterizes the ordered shutdown sequence (injectable for fast tests).
type StopTimings struct {
	StdinGrace   time.Duration
	TermGrace    time.Duration
	KillRounds   int
	KillInterval time.Duration
	PollInterval time.Duration
}

// DefaultStopTimings returns RFC §4.4 production stop timings.
func DefaultStopTimings() StopTimings {
	return StopTimings{
		StdinGrace:   2 * time.Second,
		TermGrace:    5 * time.Second,
		KillRounds:   3,
		KillInterval: 500 * time.Millisecond,
		PollInterval: 25 * time.Millisecond,
	}
}

func (t StopTimings) withDefaults() StopTimings {
	d := DefaultStopTimings()
	if t.StdinGrace <= 0 {
		t.StdinGrace = d.StdinGrace
	}
	if t.TermGrace <= 0 {
		t.TermGrace = d.TermGrace
	}
	if t.KillRounds <= 0 {
		t.KillRounds = d.KillRounds
	}
	if t.KillInterval <= 0 {
		t.KillInterval = d.KillInterval
	}
	if t.PollInterval <= 0 {
		t.PollInterval = d.PollInterval
	}
	return t
}

// TerminateConfig drives TerminateAndProve for both live supervised processes and
// standalone verify-exit / crash-recovery verification.
type TerminateConfig struct {
	RunID        string
	TicketID     string
	RootPID      int
	PGID         int
	StartTimeUS  int64
	UID          uint32
	WorktreePath string
	Ports        []int
	Tracker      *Tracker
	CloseStdin   func() error
	WaitOutcome  <-chan WaitOutcome
	ForceStop    bool
	Timings      StopTimings
	Ops          SysOps
}

// TerminateAndProve executes the ordered Darwin termination, reaping, and
// post-kill sysctl + lsof verification census, returning a fail-closed ExitProof.
func TerminateAndProve(ctx context.Context, cfg TerminateConfig) (ExitProof, error) {
	ops := cfg.Ops
	if ops == nil {
		ops = DefaultSysOps()
	}
	timings := cfg.Timings.withDefaults()

	rootProc := TrackedProc{
		PID:         cfg.RootPID,
		PGID:        cfg.PGID,
		UID:         cfg.UID,
		StartTimeUS: cfg.StartTimeUS,
	}
	tracker := cfg.Tracker
	if tracker == nil {
		tracker = NewTracker(cfg.RunID, rootProc, cfg.WorktreePath, cfg.Ports, ops)
	}

	var observedOutcome *WaitOutcome
	pullWaitOutcome := func() {
		if observedOutcome != nil || cfg.WaitOutcome == nil {
			return
		}
		select {
		case out, ok := <-cfg.WaitOutcome:
			if ok {
				observedOutcome = &out
			}
		default:
		}
	}

	pullWaitOutcome()

	// Step 1: Take initial snapshot of live process tree before closing stdin / signaling.
	_, _ = tracker.Snapshot(ctx)

	var signalsSent []SignalEvent

	// Step 2: Close child stdin and await graceful exit within StdinGrace (unless force-stopping immediately or already exited).
	if observedOutcome == nil && cfg.CloseStdin != nil {
		_ = cfg.CloseStdin()
		if !cfg.ForceStop {
			deadline := time.Now().Add(timings.StdinGrace)
			for time.Now().Before(deadline) {
				pullWaitOutcome()
				if observedOutcome != nil {
					break
				}
				if cfg.WaitOutcome == nil && !anyTrackedAlive(ctx, ops, tracker, cfg.PGID) {
					break
				}
				select {
				case <-ctx.Done():
					break
				case <-time.After(timings.PollInterval):
				}
			}
		}
	}

	pullWaitOutcome()
	_, _ = tracker.Snapshot(ctx)

	// Step 3: If root is unwaited or any tracked descendant/PGID member remains alive, send SIGTERM.
	needsTerm := (cfg.WaitOutcome != nil && observedOutcome == nil) || anyTrackedAlive(ctx, ops, tracker, cfg.PGID)
	if needsTerm {
		signalsSent = append(signalsSent, signalTree(ctx, ops, tracker, cfg.PGID, syscall.SIGTERM)...)
		deadline := time.Now().Add(timings.TermGrace)
		for time.Now().Before(deadline) {
			pullWaitOutcome()
			_, _ = tracker.Snapshot(ctx)
			rootDone := cfg.WaitOutcome == nil || observedOutcome != nil
			if rootDone && !anyTrackedAlive(ctx, ops, tracker, cfg.PGID) {
				break
			}
			select {
			case <-ctx.Done():
				break
			case <-time.After(timings.PollInterval):
			}
		}
	}

	// Step 4: Up to KillRounds (default 3) of SIGKILL against -pgid and surviving tracked (pid, start_time_us).
	for round := 0; round < timings.KillRounds; round++ {
		pullWaitOutcome()
		_, _ = tracker.Snapshot(ctx)
		rootDone := cfg.WaitOutcome == nil || observedOutcome != nil
		if rootDone && !anyTrackedAlive(ctx, ops, tracker, cfg.PGID) {
			break
		}
		signalsSent = append(signalsSent, signalTree(ctx, ops, tracker, cfg.PGID, syscall.SIGKILL)...)
		waitUntil := time.Now().Add(timings.KillInterval)
		for time.Now().Before(waitUntil) {
			pullWaitOutcome()
			if (cfg.WaitOutcome == nil || observedOutcome != nil) && !anyTrackedAlive(ctx, ops, tracker, cfg.PGID) {
				break
			}
			select {
			case <-ctx.Done():
				break
			case <-time.After(timings.PollInterval):
			}
		}
	}

	pullWaitOutcome()

	// Step 5: Independent post-kill verification census (sysctl + lsof FDs + lsof ports).
	census := runVerificationCensus(ctx, ops, tracker, cfg.PGID, cfg.WorktreePath, cfg.Ports)

	proof := ExitProof{
		ExitProofRef: fmt.Sprintf("ep_%s_%d", cfg.RunID, time.Now().UTC().UnixNano()),
		RunID:        cfg.RunID,
		TicketID:     cfg.TicketID,
		RootPID:      cfg.RootPID,
		PGID:         cfg.PGID,
		StartTimeUS:  cfg.StartTimeUS,
		SignalsSent:  signalsSent,
		Census:       census,
		VerifiedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}

	// Step 6: Fail-closed classification.
	hasSurvivors := len(census.RemainingInPGID) > 0 ||
		len(census.RemainingTracked) > 0 ||
		len(census.OpenWorktreeFDs) > 0 ||
		len(census.PortListeners) > 0

	if !census.SysctlSucceeded || !census.LsofSucceeded || hasSurvivors {
		proof.ProofKind = state.ProofKindUnverifiable
		if observedOutcome != nil && observedOutcome.Observed {
			code := observedOutcome.ExitCode
			proof.ExitCode = &code
			proof.TermSignal = observedOutcome.TermSignal
		}
		return proof, nil
	}

	if observedOutcome != nil && observedOutcome.Observed {
		code := observedOutcome.ExitCode
		proof.ExitCode = &code
		proof.TermSignal = observedOutcome.TermSignal
		if len(signalsSent) == 0 && observedOutcome.TermSignal == "" {
			proof.ProofKind = state.ProofKindExitObserved
		} else {
			proof.ProofKind = state.ProofKindProcessTreeAbsent
			if proof.TermSignal == "" && len(signalsSent) > 0 {
				proof.TermSignal = signalsSent[len(signalsSent)-1].Signal
			}
		}
		return proof, nil
	}

	if cfg.WaitOutcome != nil && (observedOutcome == nil || !observedOutcome.Observed) {
		// WaitOutcome was expected for an in-process child, but no exit confirmation was observed.
		proof.ProofKind = state.ProofKindUnverifiable
		return proof, nil
	}

	// Out-of-band verify-exit: root and full tracked tree + worktree FDs + ports verified absent.
	proof.ProofKind = state.ProofKindProcessTreeAbsent
	if len(signalsSent) > 0 {
		proof.TermSignal = signalsSent[len(signalsSent)-1].Signal
	}
	return proof, nil
}

func anyTrackedAlive(ctx context.Context, ops SysOps, tracker *Tracker, pgid int) bool {
	procs, err := ops.ListProcs(ctx)
	if err != nil {
		// Fail-closed: assume alive if process table unreadable.
		return true
	}
	selfPID := os.Getpid()
	tracked := tracker.Tracked()
	for _, p := range procs {
		if p.PID == selfPID {
			continue
		}
		if pgid > 0 && p.PGID == pgid {
			return true
		}
		for _, tp := range tracked {
			if SameProcess(tp, p) {
				return true
			}
		}
	}
	return false
}

func signalTree(ctx context.Context, ops SysOps, tracker *Tracker, pgid int, sig syscall.Signal) []SignalEvent {
	var events []SignalEvent
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	sigName := signalName(sig)
	selfPID := os.Getpid()
	selfPGID := syscall.Getpgrp()

	if pgid > 1 && pgid != selfPGID {
		err := ops.Kill(-pgid, sig)
		if err == nil || !errors.Is(err, unix.ESRCH) {
			events = append(events, SignalEvent{
				Target: fmt.Sprintf("pgid:%d", pgid),
				Signal: sigName,
				PID:    -pgid,
				SentAt: ts,
			})
		}
	}

	procs, err := ops.ListProcs(ctx)
	if err != nil {
		return events
	}
	byPID := make(map[int]TrackedProc, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}
	for _, tp := range tracker.Tracked() {
		if tp.PID <= 1 || tp.PID == selfPID {
			continue
		}
		live, ok := byPID[tp.PID]
		if !ok {
			continue
		}
		// Enforce (pid, start_time_us) verification before sending any signal to avoid PID-reuse kills.
		if !SameProcess(tp, live) {
			continue
		}
		if kErr := ops.Kill(live.PID, sig); kErr == nil || !errors.Is(kErr, unix.ESRCH) {
			events = append(events, SignalEvent{
				Target: fmt.Sprintf("pid:%d", live.PID),
				Signal: sigName,
				PID:    live.PID,
				SentAt: ts,
			})
		}
	}
	return events
}

func signalName(sig syscall.Signal) string {
	switch sig {
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGKILL:
		return "SIGKILL"
	default:
		return fmt.Sprintf("SIG(%d)", sig)
	}
}

func runVerificationCensus(ctx context.Context, ops SysOps, tracker *Tracker, pgid int, worktreePath string, ports []int) ProcessCensus {
	census := ProcessCensus{
		TrackedDescendants: tracker.Tracked(),
		RemainingInPGID:    []int{},
		RemainingTracked:   []TrackedProc{},
		OpenWorktreeFDs:    []OpenFDRecord{},
		PortListeners:      []PortListener{},
	}

	procs, sysErr := ops.ListProcs(ctx)
	if sysErr != nil {
		census.SysctlSucceeded = false
		census.SysctlError = sysErr.Error()
	} else {
		census.SysctlSucceeded = true
		selfPID := os.Getpid()
		for _, p := range procs {
			if p.PID == selfPID {
				continue
			}
			if pgid > 0 && p.PGID == pgid {
				census.RemainingInPGID = append(census.RemainingInPGID, p.PID)
			}
			for _, tp := range census.TrackedDescendants {
				if SameProcess(tp, p) {
					census.RemainingTracked = append(census.RemainingTracked, p)
					break
				}
			}
		}
	}

	lsofOK := true
	var lsofErrs []string

	fds, fdErr := ops.ScanWorktreeFDs(ctx, worktreePath)
	if fdErr != nil {
		lsofOK = false
		lsofErrs = append(lsofErrs, fdErr.Error())
	} else if fds != nil {
		census.OpenWorktreeFDs = fds
	}

	pls, pErr := ops.ScanPortListeners(ctx, ports)
	if pErr != nil {
		lsofOK = false
		lsofErrs = append(lsofErrs, pErr.Error())
	} else if pls != nil {
		census.PortListeners = pls
	}

	census.LsofSucceeded = lsofOK
	if len(lsofErrs) > 0 {
		census.LsofError = strings.Join(lsofErrs, "; ")
	}
	return census
}

// PersistExitProof writes artifacts/<ticket_id>/<run_id>/exit_proof.json (0444) and
// atomically persists the ExitProof into SQLite state.db (freezing on unverifiable).
func PersistExitProof(ctx context.Context, store *state.Store, layout *state.HomeLayout, proof ExitProof) error {
	if store == nil {
		return fmt.Errorf("store is required")
	}
	if strings.TrimSpace(proof.ExitProofRef) == "" {
		proof.ExitProofRef = fmt.Sprintf("ep_%s_%d", proof.RunID, time.Now().UTC().UnixNano())
	}

	if layout != nil && strings.TrimSpace(layout.ArtifactsDir) != "" {
		runArtDir := filepath.Join(layout.ArtifactsDir, proof.TicketID, proof.RunID)
		if err := os.MkdirAll(runArtDir, 0o700); err != nil {
			return fmt.Errorf("create exit_proof artifact dir: %w", err)
		}
		proofPath := filepath.Join(runArtDir, "exit_proof.json")
		if _, statErr := os.Lstat(proofPath); statErr == nil {
			_ = os.Chmod(proofPath, 0o600)
		}
		raw, err := json.MarshalIndent(proof, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal exit_proof.json: %w", err)
		}
		tmpPath := proofPath + ".tmp"
		if err := os.WriteFile(tmpPath, append(raw, '\n'), 0o444); err != nil {
			return fmt.Errorf("write exit_proof.json.tmp: %w", err)
		}
		if err := os.Rename(tmpPath, proofPath); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("rename exit_proof.json: %w", err)
		}
		_ = os.Chmod(proofPath, 0o444)
	}

	censusBytes, err := json.Marshal(proof.Census)
	if err != nil {
		return fmt.Errorf("marshal exit_proof census: %w", err)
	}
	signals := proof.SignalsSent
	if signals == nil {
		signals = []SignalEvent{}
	}
	signalsBytes, err := json.Marshal(signals)
	if err != nil {
		return fmt.Errorf("marshal exit_proof signals: %w", err)
	}

	var rootPIDPtr, pgidPtr *int
	var startPtr *int64
	if proof.RootPID > 0 {
		v := proof.RootPID
		rootPIDPtr = &v
	}
	if proof.PGID > 0 {
		v := proof.PGID
		pgidPtr = &v
	}
	if proof.StartTimeUS > 0 {
		v := proof.StartTimeUS
		startPtr = &v
	}

	return store.RecordExitProof(ctx, state.ExitProofRecord{
		ExitProofRef:    proof.ExitProofRef,
		RunID:           proof.RunID,
		TicketID:        proof.TicketID,
		RootPID:         rootPIDPtr,
		PGID:            pgidPtr,
		StartTimeUS:     startPtr,
		ProofKind:       proof.ProofKind,
		ExitCode:        proof.ExitCode,
		TermSignal:      proof.TermSignal,
		CensusJSON:      string(censusBytes),
		SignalsSentJSON: string(signalsBytes),
	})
}
