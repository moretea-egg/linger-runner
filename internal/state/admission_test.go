package state_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/moretea-egg/linger-runner/internal/state"
)

func sampleDispatchReq(reqID, ticketID string) state.DispatchRequest {
	port := 41010
	return state.DispatchRequest{
		RequestID:         reqID,
		CallerFingerprint: "devscheduler:test",
		TicketID:          ticketID,
		Stage:             "1",
		ExecutionRole:     "spec_review",
		WorkerCLI:         "codex",
		Model:             "codex-default",
		AuthorFamily:      "openai_codex",
		AuthorizationRef:  "auth_" + ticketID,
		SpecVersion:       "spec-v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/sample-repo",
		WorktreePort:      &port,
		ChunkRefs:         []string{"spec:v1#sec-1"},
	}
}

func TestR5_03_ConcurrentAdmitIdempotencySingleStore(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	var errCount atomic.Int32
	var freshCount atomic.Int32
	var replayCount atomic.Int32
	results := make([]state.AdmissionResult, workers)
	errs := make([]error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := sampleDispatchReq("req_concurrent_same", "HQ-R503-1")
			// Varying transient timestamp must produce identical canonical payload hash.
			req.RequestedAt = "2026-11-27T10:00:0" + string(rune('0'+(idx%9))) + "Z"
			<-start
			res, err := store.Admit(ctx, req)
			if err != nil {
				errCount.Add(1)
				errs[idx] = err
				return
			}
			results[idx] = res
			if res.IdempotentReplay {
				replayCount.Add(1)
			} else {
				freshCount.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if errCount.Load() != 0 {
		t.Fatalf("expected 0 errors (0 SQLITE_BUSY), got %d; errs=%v", errCount.Load(), errs)
	}
	if freshCount.Load() != 1 || replayCount.Load() != workers-1 {
		t.Fatalf("fresh=%d replay=%d, want fresh=1 replay=%d", freshCount.Load(), replayCount.Load(), workers-1)
	}

	firstRunID := results[0].RunID
	for i, res := range results {
		if res.RunID != firstRunID {
			t.Fatalf("worker %d got run_id=%q, want %q", i, res.RunID, firstRunID)
		}
	}

	var runCount, receiptCount int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE ticket_id = 'HQ-R503-1'`).Scan(&runCount); err != nil {
		t.Fatalf("count runs: %v", err)
	}
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM mutation_receipts WHERE request_id = 'req_concurrent_same'`).Scan(&receiptCount); err != nil {
		t.Fatalf("count receipts: %v", err)
	}
	if runCount != 1 || receiptCount != 1 {
		t.Fatalf("runs=%d receipts=%d, want 1 and 1", runCount, receiptCount)
	}
}

func TestR5_03_ConcurrentAdmitMultiStoreHandles(t *testing.T) {
	ctx := context.Background()
	layout, primary, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = primary.Close() }()

	stores := []*state.Store{primary}
	for i := 0; i < 3; i++ {
		s, err := state.OpenStore(ctx, layout.DBPath)
		if err != nil {
			t.Fatalf("OpenStore %d: %v", i, err)
		}
		defer func(st *state.Store) { _ = st.Close() }(s)
		stores = append(stores, s)
	}

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, workers)
	runIDs := make([]string, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st := stores[idx%len(stores)]
			req := sampleDispatchReq("req_multihandle_same", "HQ-R503-MULTI")
			<-start
			res, err := st.Admit(ctx, req)
			errs[idx] = err
			runIDs[idx] = res.RunID
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d failed (expected 0 SQLITE_BUSY): %v", i, err)
		}
		if runIDs[i] == "" || runIDs[i] != runIDs[0] {
			t.Fatalf("worker %d runID=%q want %q", i, runIDs[i], runIDs[0])
		}
	}

	var runCount int
	if err := primary.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE ticket_id = 'HQ-R503-MULTI'`).Scan(&runCount); err != nil {
		t.Fatalf("count runs: %v", err)
	}
	if runCount != 1 {
		t.Fatalf("runs=%d, want 1", runCount)
	}
}

func TestR5_03_PayloadMismatchRejected(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	req := sampleDispatchReq("req_mismatch_1", "HQ-R503-MISMATCH")
	res, err := store.Admit(ctx, req)
	if err != nil {
		t.Fatalf("initial Admit: %v", err)
	}

	mutated := req
	mutated.CommitSHA = "2222222222222222222222222222222222222222"
	_, err = store.Admit(ctx, mutated)
	if !errors.Is(err, state.ErrRequestPayloadMismatch) {
		t.Fatalf("expected ErrRequestPayloadMismatch, got %v", err)
	}

	// Ensure original run and receipt remain intact and a rejection event was logged.
	var runCount int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE ticket_id = 'HQ-R503-MISMATCH'`).Scan(&runCount); err != nil {
		t.Fatalf("count runs: %v", err)
	}
	if runCount != 1 {
		t.Fatalf("runs=%d, want 1", runCount)
	}
	var rejectedEvents int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM run_events WHERE ticket_id = 'HQ-R503-MISMATCH' AND event_type = 'RUN_ADMISSION_REJECTED'`).Scan(&rejectedEvents); err != nil {
		t.Fatalf("count rejected events: %v", err)
	}
	if rejectedEvents != 1 {
		t.Fatalf("rejectedEvents=%d, want 1 (run=%s)", rejectedEvents, res.RunID)
	}
}

func TestR5_03_ActiveRunFrozenAndRetryGuards(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	// 1. Active run conflict blocks a second request_id.
	req1 := sampleDispatchReq("req_act_1", "HQ-R503-ACT")
	res1, err := store.Admit(ctx, req1)
	if err != nil {
		t.Fatalf("Admit req1: %v", err)
	}

	req2 := sampleDispatchReq("req_act_2", "HQ-R503-ACT")
	if _, err := store.Admit(ctx, req2); !errors.Is(err, state.ErrActiveRunExists) {
		t.Fatalf("expected ErrActiveRunExists, got %v", err)
	}

	// 2. Unverifiable exit proof freezes ticket and blocks retries/redispatch.
	if err := store.MarkSpawningInFlight(ctx, res1.RunID); err != nil {
		t.Fatalf("MarkSpawningInFlight: %v", err)
	}
	if err := store.MarkSpawned(ctx, res1.RunID, "pid:100;pgid:100;start:1"); err != nil {
		t.Fatalf("MarkSpawned: %v", err)
	}
	err = store.RecordExitProof(ctx, state.ExitProofRecord{
		ExitProofRef: "ep_unverifiable_1",
		RunID:        res1.RunID,
		TicketID:     "HQ-R503-ACT",
		ProofKind:    state.ProofKindUnverifiable,
	})
	if err != nil {
		t.Fatalf("RecordExitProof unverifiable: %v", err)
	}

	req3 := sampleDispatchReq("req_act_3", "HQ-R503-ACT")
	if _, err := store.Admit(ctx, req3); !errors.Is(err, state.ErrTicketFrozen) {
		t.Fatalf("expected ErrTicketFrozen, got %v", err)
	}

	// 3. Separate ticket: retry without prior_exit_proof_ref, citing missing ref, or citing unverifiable proof must fail.
	reqB1 := sampleDispatchReq("req_b_1", "HQ-R503-RETRY")
	resB1, err := store.Admit(ctx, reqB1)
	if err != nil {
		t.Fatalf("Admit B1: %v", err)
	}
	if err := store.MarkSpawningInFlight(ctx, resB1.RunID); err != nil {
		t.Fatalf("MarkSpawningInFlight B1: %v", err)
	}
	if err := store.MarkSpawned(ctx, resB1.RunID, "pid:200;pgid:200;start:2"); err != nil {
		t.Fatalf("MarkSpawned B1: %v", err)
	}
	exitZero := 0
	if err := store.RecordExitProof(ctx, state.ExitProofRecord{
		ExitProofRef: "ep_proven_b1",
		RunID:        resB1.RunID,
		TicketID:     "HQ-R503-RETRY",
		ProofKind:    state.ProofKindExitObserved,
		ExitCode:     &exitZero,
	}); err != nil {
		t.Fatalf("RecordExitProof proven: %v", err)
	}
	if err := store.TransitionTicket(ctx, "HQ-R503-RETRY", state.StatusRetryPending, "evt_retry_1", "", &resB1.RunID, nil); err != nil {
		t.Fatalf("TransitionTicket retry_pending: %v", err)
	}

	reqNoProof := sampleDispatchReq("req_b_no_proof", "HQ-R503-RETRY")
	reqNoProof.IsRetry = true
	if _, err := store.Admit(ctx, reqNoProof); !errors.Is(err, state.ErrRetryMissingExitProof) {
		t.Fatalf("expected ErrRetryMissingExitProof, got %v", err)
	}

	reqMissingRef := sampleDispatchReq("req_b_missing_ref", "HQ-R503-RETRY")
	reqMissingRef.IsRetry = true
	reqMissingRef.PriorExitProofRef = "ep_does_not_exist"
	if _, err := store.Admit(ctx, reqMissingRef); !errors.Is(err, state.ErrRetryMissingExitProof) {
		t.Fatalf("expected ErrRetryMissingExitProof for unknown ref, got %v", err)
	}

	reqCrossProof := sampleDispatchReq("req_b_cross_proof", "HQ-R503-RETRY")
	reqCrossProof.IsRetry = true
	reqCrossProof.PriorExitProofRef = "ep_unverifiable_1" // belongs to another ticket + is unverifiable
	if _, err := store.Admit(ctx, reqCrossProof); !errors.Is(err, state.ErrRetryMissingExitProof) {
		t.Fatalf("expected ErrRetryMissingExitProof for cross-ticket ref, got %v", err)
	}

	// Valid retry with new request_id and valid proven exit_proof_ref must succeed.
	reqValidRetry := sampleDispatchReq("req_b_valid_retry", "HQ-R503-RETRY")
	reqValidRetry.IsRetry = true
	reqValidRetry.PriorExitProofRef = "ep_proven_b1"
	reqValidRetry.AuthorizationRef = "auth_retry_2"
	resB2, err := store.Admit(ctx, reqValidRetry)
	if err != nil {
		t.Fatalf("valid retry Admit failed: %v", err)
	}
	if resB2.RunID == resB1.RunID {
		t.Fatalf("retry must allocate a fresh run_id")
	}

	// Cross-stage dialogue carryover must be rejected.
	reqCarry := sampleDispatchReq("req_carry", "HQ-R503-CARRY")
	reqCarry.Stage = "4A"
	reqCarry.WorkerCLI = "agy"
	reqCarry.CarryOverDialogue = true
	if _, err := store.Admit(ctx, reqCarry); !errors.Is(err, state.ErrCrossStageDialogueForbidden) {
		t.Fatalf("expected ErrCrossStageDialogueForbidden, got %v", err)
	}
}

func TestPhaseBAndAbortBeforeSpawn(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	req := sampleDispatchReq("req_abort_1", "HQ-ABORT-1")
	res, err := store.Admit(ctx, req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	if err := store.AbortBeforeSpawn(ctx, res.RunID, "ep_abort_1", "preflight_failed"); err != nil {
		t.Fatalf("AbortBeforeSpawn: %v", err)
	}

	view, err := store.GetTicketState27(ctx, "HQ-ABORT-1")
	if err != nil {
		t.Fatalf("GetTicketState27: %v", err)
	}
	if view.Liveness != state.LivenessExitProven {
		t.Fatalf("liveness = %q, want exit_proven", view.Liveness)
	}
	if view.ExitProofRef == nil || *view.ExitProofRef != "ep_abort_1" {
		t.Fatalf("exit_proof_ref = %v, want ep_abort_1", view.ExitProofRef)
	}

	// Verify unverifiable proof belonging to same ticket cannot be reused for retry.
	reqC := sampleDispatchReq("req_unv_1", "HQ-UNV-1")
	resC, err := store.Admit(ctx, reqC)
	if err != nil {
		t.Fatalf("Admit C: %v", err)
	}
	if err := store.MarkSpawningInFlight(ctx, resC.RunID); err != nil {
		t.Fatalf("MarkSpawningInFlight C: %v", err)
	}
	if err := store.RecordExitProof(ctx, state.ExitProofRecord{
		ExitProofRef: "ep_unv_c",
		RunID:        resC.RunID,
		TicketID:     "HQ-UNV-1",
		ProofKind:    state.ProofKindUnverifiable,
	}); err != nil {
		t.Fatalf("RecordExitProof C: %v", err)
	}
	if err := store.TransitionTicket(ctx, "HQ-UNV-1", state.StatusRetryPending, "evt_unv_retry", "", &resC.RunID, nil); err != nil {
		t.Fatalf("TransitionTicket frozen->retry_pending: %v", err)
	}
	// Clear active_slot_held check only conceptually; here active_slot_held is still 1 because unverifiable wasn't proven,
	// so Admit fails closed on active run or unverifiable proof.
	reqC2 := sampleDispatchReq("req_unv_2", "HQ-UNV-1")
	reqC2.IsRetry = true
	reqC2.PriorExitProofRef = "ep_unv_c"
	_, err = store.Admit(ctx, reqC2)
	if err == nil || (!strings.Contains(err.Error(), "active run") && !strings.Contains(err.Error(), "exit_proof")) {
		t.Fatalf("expected fail-closed error when retrying unverifiable run, got %v", err)
	}
}
