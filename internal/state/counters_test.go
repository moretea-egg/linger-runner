package state_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/moretea-egg/linger-runner/internal/state"
)

func TestR5_10_InfraFailureDeduplication(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	res, err := store.Admit(ctx, sampleDispatchReq("req_c_dedup", "HQ-R510-DEDUP"))
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	for i := 0; i < 3; i++ {
		cr, err := store.RecordInfraFailure(ctx, "HQ-R510-DEDUP", res.RunID, "fault_same_1")
		if err != nil {
			t.Fatalf("RecordInfraFailure iter %d: %v", i, err)
		}
		if i == 0 {
			if cr.Deduplicated || !cr.Counted || cr.InfraFailureCount != 1 {
				t.Fatalf("first fault iter got %+v", cr)
			}
		} else {
			if !cr.Deduplicated || cr.Counted || cr.InfraFailureCount != 1 {
				t.Fatalf("replay iter %d got %+v, want deduplicated count=1", i, cr)
			}
		}
	}
}

func TestR5_10_SampleATripsInfraAt3WhileFixRound1(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	res, err := store.Admit(ctx, sampleDispatchReq("req_sample_a", "HQ-R510-A"))
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	// 1 fix round (still red, below limit 3).
	fix1, err := store.RecordFixRound(ctx, state.FixRoundInput{
		TicketID:    "HQ-R510-A",
		RunID:       res.RunID,
		FixRoundRef: "fix_a_1",
		StillRed:    true,
	})
	if err != nil {
		t.Fatalf("fix1: %v", err)
	}
	if fix1.FixRoundCount != 1 || fix1.InfraFailureCount != 0 || fix1.Status != state.StatusRunning {
		t.Fatalf("unexpected after fix1: %+v", fix1)
	}

	// 3 distinct infra failures trip circuit breaker to paused.
	for i, ref := range []string{"fault_a_1", "fault_a_2", "fault_a_3"} {
		cr, err := store.RecordInfraFailure(ctx, "HQ-R510-A", res.RunID, ref)
		if err != nil {
			t.Fatalf("infra %d: %v", i+1, err)
		}
		if cr.FixRoundCount != 1 {
			t.Fatalf("cross-bleed detected: fix_round_count=%d want 1", cr.FixRoundCount)
		}
		if i < 2 && (cr.Tripped || cr.Status != state.StatusRunning) {
			t.Fatalf("tripped too early at %d: %+v", i+1, cr)
		}
		if i == 2 && (!cr.Tripped || cr.Status != state.StatusPaused || cr.InfraFailureCount != 3) {
			t.Fatalf("expected trip to paused at (3, 1), got %+v", cr)
		}
	}

	view, err := store.GetTicketState27(ctx, "HQ-R510-A")
	if err != nil {
		t.Fatalf("GetTicketState27: %v", err)
	}
	if view.InfraFailureCount != 3 || view.FixRoundCount != 1 || view.Status != state.StatusPaused {
		t.Fatalf("final view = (%d, %d, %s), want (3, 1, paused)", view.InfraFailureCount, view.FixRoundCount, view.Status)
	}
}

func TestR5_10_SampleBTripsFixRoundAt3WhileInfra1(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	res, err := store.Admit(ctx, sampleDispatchReq("req_sample_b", "HQ-R510-B"))
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	// Initial red must NOT increment fix_round_count.
	initRed, err := store.RecordFixRound(ctx, state.FixRoundInput{
		TicketID:     "HQ-R510-B",
		RunID:        res.RunID,
		FixRoundRef:  "init_red_ignored",
		IsInitialRed: true,
		StillRed:     true,
	})
	if err != nil {
		t.Fatalf("initRed: %v", err)
	}
	if initRed.Counted || initRed.FixRoundCount != 0 {
		t.Fatalf("initial red should not count: %+v", initRed)
	}

	// Infra failure flagged inside RecordFixRound must NOT increment fix_round_count.
	infraFlagged, err := store.RecordFixRound(ctx, state.FixRoundInput{
		TicketID:       "HQ-R510-B",
		RunID:          res.RunID,
		FixRoundRef:    "infra_ignored",
		IsInfraFailure: true,
		StillRed:       true,
	})
	if err != nil {
		t.Fatalf("infraFlagged: %v", err)
	}
	if infraFlagged.Counted || infraFlagged.FixRoundCount != 0 {
		t.Fatalf("infra failure should not count as fix round: %+v", infraFlagged)
	}

	// 1 infra failure recorded on infra_failure_count.
	inf1, err := store.RecordInfraFailure(ctx, "HQ-R510-B", res.RunID, "fault_b_1")
	if err != nil {
		t.Fatalf("RecordInfraFailure: %v", err)
	}
	if inf1.InfraFailureCount != 1 || inf1.FixRoundCount != 0 {
		t.Fatalf("unexpected after inf1: %+v", inf1)
	}

	// 3 distinct still-red fix rounds trip to paused.
	for i, ref := range []string{"fix_b_1", "fix_b_2", "fix_b_3"} {
		cr, err := store.RecordFixRound(ctx, state.FixRoundInput{
			TicketID:    "HQ-R510-B",
			RunID:       res.RunID,
			FixRoundRef: ref,
			StillRed:    true,
		})
		if err != nil {
			t.Fatalf("fix round %d: %v", i+1, err)
		}
		if cr.InfraFailureCount != 1 {
			t.Fatalf("cross-bleed detected: infra_failure_count=%d want 1", cr.InfraFailureCount)
		}
		if i == 2 && (!cr.Tripped || cr.Status != state.StatusPaused || cr.FixRoundCount != 3) {
			t.Fatalf("expected trip to paused at (1, 3), got %+v", cr)
		}
	}

	// Replay fix_b_3 must deduplicate cleanly.
	replay, err := store.RecordFixRound(ctx, state.FixRoundInput{
		TicketID:    "HQ-R510-B",
		RunID:       res.RunID,
		FixRoundRef: "fix_b_3",
		StillRed:    true,
	})
	if err != nil {
		t.Fatalf("replay fix_b_3: %v", err)
	}
	if !replay.Deduplicated || replay.FixRoundCount != 3 || replay.InfraFailureCount != 1 {
		t.Fatalf("unexpected replay state: %+v", replay)
	}
}

func TestR5_10_FrozenTakesPrecedenceOverPausedTrip(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	res, err := store.Admit(ctx, sampleDispatchReq("req_frozen_prio", "HQ-R510-FRZ"))
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if err := store.RecordExitProof(ctx, state.ExitProofRecord{
		ExitProofRef: "ep_frz",
		RunID:        res.RunID,
		TicketID:     "HQ-R510-FRZ",
		ProofKind:    state.ProofKindUnverifiable,
	}); err != nil {
		t.Fatalf("RecordExitProof: %v", err)
	}

	for _, ref := range []string{"f1", "f2", "f3"} {
		cr, err := store.RecordInfraFailure(ctx, "HQ-R510-FRZ", res.RunID, ref)
		if err != nil {
			t.Fatalf("RecordInfraFailure %s: %v", ref, err)
		}
		if cr.Status != state.StatusFrozen || !cr.FrozenPreserved {
			t.Fatalf("frozen must not be overwritten by counter trip: %+v", cr)
		}
	}
}
