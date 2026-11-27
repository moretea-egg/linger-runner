package pool_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/moretea-egg/linger-runner/internal/pool"
	"github.com/moretea-egg/linger-runner/internal/state"
)

func TestACPPool4SlotCapAndFIFOPromotion(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	acpMgr := pool.NewACPManager(store)

	// Fill all 4 slots with Stage 2 and Stage 4A runs.
	var runIDs []string
	for i := 1; i <= 4; i++ {
		stage := "2"
		role := "frontend_implementation"
		if i%2 == 0 {
			stage = "4A"
			role = "test_author_or_fixer"
		}
		res, err := store.Admit(ctx, state.DispatchRequest{
			RequestID:         fmt.Sprintf("req_pool_%d", i),
			CallerFingerprint: "test",
			TicketID:          fmt.Sprintf("HQ-POOL-%d", i),
			Stage:             stage,
			ExecutionRole:     role,
			WorkerCLI:         "agy",
			AuthorizationRef:  fmt.Sprintf("auth_pool_%d", i),
			SpecVersion:       "v1",
			CommitSHA:         "1111111111111111111111111111111111111111",
			RepoPath:          "/tmp/repo",
			WorktreePath:      fmt.Sprintf("/tmp/wt-pool-%d", i),
		})
		if err != nil {
			t.Fatalf("Admit %d: %v", i, err)
		}
		if !res.Admitted || res.Queued || res.ACPSlotID == nil {
			t.Fatalf("unexpected admit %d: %+v", i, res)
		}
		runIDs = append(runIDs, res.RunID)
	}

	// 5th and 6th requests queue FIFO.
	res5, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_pool_5",
		CallerFingerprint: "test",
		TicketID:          "HQ-POOL-5",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_pool_5",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-pool-5",
	})
	if err != nil {
		t.Fatalf("Admit 5: %v", err)
	}
	if res5.Admitted || !res5.Queued || res5.Reason != "acp_pool_full_4_of_4" {
		t.Fatalf("expected queued_for_acp_pool, got %+v", res5)
	}

	res6, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_pool_6",
		CallerFingerprint: "test",
		TicketID:          "HQ-POOL-6",
		Stage:             "4A",
		ExecutionRole:     "test_author_or_fixer",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_pool_6",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-pool-6",
	})
	if err != nil {
		t.Fatalf("Admit 6: %v", err)
	}
	if !res6.Queued {
		t.Fatalf("expected 6th to be queued, got %+v", res6)
	}

	// Cannot release slot 1 before ExitProof.
	if _, _, err := acpMgr.ReleaseSlotWithExitProof(ctx, runIDs[0]); !errors.Is(err, state.ErrExitProofRequiredForRelease) {
		t.Fatalf("expected ErrExitProofRequiredForRelease, got %v", err)
	}

	// Unverifiable exit proof freezes slot 2 and does NOT release it.
	if err := store.RecordExitProof(ctx, state.ExitProofRecord{
		RunID:     runIDs[1],
		TicketID:  "HQ-POOL-2",
		ProofKind: state.ProofKindUnverifiable,
	}); err != nil {
		t.Fatalf("RecordExitProof unverifiable: %v", err)
	}
	if _, _, err := acpMgr.ReleaseSlotWithExitProof(ctx, runIDs[1]); !errors.Is(err, state.ErrExitProofRequiredForRelease) {
		t.Fatalf("expected ErrExitProofRequiredForRelease for unverifiable slot, got %v", err)
	}

	// Transition slot 3 to awaiting_human; slot remains held.
	if err := store.TransitionTicket(ctx, "HQ-POOL-3", state.StatusAwaitingHuman, "evt_wait_3", "", &runIDs[2], nil); err != nil {
		t.Fatalf("TransitionTicket awaiting_human: %v", err)
	}

	// Prove exit on slot 1 -> frees slot 1 and promotes HQ-POOL-5 FIFO (leaving HQ-POOL-6 waiting).
	zero := 0
	if err := store.RecordExitProof(ctx, state.ExitProofRecord{
		RunID:     runIDs[0],
		TicketID:  "HQ-POOL-1",
		ProofKind: state.ProofKindExitObserved,
		ExitCode:  &zero,
	}); err != nil {
		t.Fatalf("RecordExitProof slot 1: %v", err)
	}
	promoted, _, err := acpMgr.ReleaseSlotWithExitProof(ctx, runIDs[0])
	if err != nil {
		t.Fatalf("ReleaseSlotWithExitProof: %v", err)
	}
	if promoted == nil || promoted.TicketID != "HQ-POOL-5" || !promoted.Admitted || promoted.ACPSlotID == nil || *promoted.ACPSlotID != 1 {
		t.Fatalf("expected HQ-POOL-5 promoted into slot 1, got %+v", promoted)
	}

	q, err := acpMgr.ListWaitQueue(ctx)
	if err != nil {
		t.Fatalf("ListWaitQueue: %v", err)
	}
	if len(q) != 2 || q[0].Status != "dispatched" || q[1].Status != "waiting" || q[1].TicketID != "HQ-POOL-6" {
		t.Fatalf("unexpected wait queue state: %+v", q)
	}
}

func TestPortsAllocationHostBindingAndRelease(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Bind a real ephemeral localhost port to verify OS-bound port rejection and auto-skip.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral: %v", err)
	}
	defer func() { _ = ln.Close() }()
	busyPort := ln.Addr().(*net.TCPAddr).Port

	_, err = store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_busy_port",
		CallerFingerprint: "test",
		TicketID:          "HQ-PORT-BUSY",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_pb",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-busy",
		WorktreePort:      &busyPort,
	})
	if !errors.Is(err, state.ErrPortInUseOnHost) {
		t.Fatalf("expected ErrPortInUseOnHost for OS-bound port %d, got %v", busyPort, err)
	}

	pm := pool.NewPortManager(store)
	targetPort := 41555
	res1, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_p1",
		CallerFingerprint: "test",
		TicketID:          "HQ-PORT-1",
		Stage:             "3",
		ExecutionRole:     "regular_implementation",
		WorkerCLI:         "pi",
		AuthorizationRef:  "auth_p1",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-p1",
		WorktreePort:      &targetPort,
	})
	if err != nil {
		t.Fatalf("Admit p1: %v", err)
	}

	// Cross-ticket contention on same port fails.
	if _, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_p2",
		CallerFingerprint: "test",
		TicketID:          "HQ-PORT-2",
		Stage:             "3",
		ExecutionRole:     "regular_implementation",
		WorkerCLI:         "pi",
		AuthorizationRef:  "auth_p2",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-p2",
		WorktreePort:      &targetPort,
	}); !errors.Is(err, state.ErrPortConflict) {
		t.Fatalf("expected ErrPortConflict, got %v", err)
	}

	// Cannot release without exit proof.
	if err := pm.ReleaseTicketPorts(ctx, "HQ-PORT-1", false); !errors.Is(err, state.ErrExitProofRequiredForRelease) {
		t.Fatalf("expected ErrExitProofRequiredForRelease, got %v", err)
	}

	// Prove exit and release ports -> HQ-PORT-2 can now claim targetPort.
	zero := 0
	if err := store.RecordExitProof(ctx, state.ExitProofRecord{
		RunID:     res1.RunID,
		TicketID:  "HQ-PORT-1",
		ProofKind: state.ProofKindExitObserved,
		ExitCode:  &zero,
	}); err != nil {
		t.Fatalf("RecordExitProof p1: %v", err)
	}
	if err := pm.ReleaseTicketPorts(ctx, "HQ-PORT-1", true); err != nil {
		t.Fatalf("ReleaseTicketPorts: %v", err)
	}

	if _, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_p2_retry",
		CallerFingerprint: "test",
		TicketID:          "HQ-PORT-2",
		Stage:             "3",
		ExecutionRole:     "regular_implementation",
		WorkerCLI:         "pi",
		AuthorizationRef:  "auth_p2r",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-p2",
		WorktreePort:      &targetPort,
	}); err != nil {
		t.Fatalf("Admit p2 after release failed: %v", err)
	}
}

func TestCodexHomeLockPathAndInitTimeout(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	locksDir := filepath.Join(tmp, "locks")
	realHome := filepath.Join(tmp, "real-codex-home")
	if err := os.MkdirAll(realHome, 0o700); err != nil {
		t.Fatalf("mkdir realHome: %v", err)
	}
	symlinkHome := filepath.Join(tmp, "alias-codex-home")
	if err := os.Symlink(realHome, symlinkHome); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	lk1, err := pool.AcquireCodexHomeLock(ctx, locksDir, symlinkHome, 150*time.Millisecond)
	if err != nil {
		t.Fatalf("AcquireCodexHomeLock: %v", err)
	}
	defer func() { _ = lk1.Release() }()

	// Alias and realpath must map to the identical lock file.
	expectedPath := pool.LockKeyPath(locksDir, "codex-home", lk1.CanonicalHome)
	if lk1.LockPath != expectedPath {
		t.Fatalf("lock path = %s, want %s", lk1.LockPath, expectedPath)
	}

	// While held, TryLock on the realpath lock must report ErrLockBusy.
	if _, err := pool.TryLock(expectedPath); !errors.Is(err, pool.ErrLockBusy) {
		t.Fatalf("expected ErrLockBusy while CodexHomeLock held, got %v", err)
	}

	// Wait for initTimeout auto-release guard to fire.
	deadline := time.Now().Add(2 * time.Second)
	for !lk1.Released() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !lk1.Released() {
		t.Fatalf("expected CodexHomeLock init timeout to release lock automatically")
	}

	lk2, err := pool.AcquireCodexHomeLock(ctx, locksDir, realHome, 5*time.Second)
	if err != nil {
		t.Fatalf("reacquire after timeout: %v", err)
	}
	if err := lk2.Release(); err != nil {
		t.Fatalf("Release lk2: %v", err)
	}
}
