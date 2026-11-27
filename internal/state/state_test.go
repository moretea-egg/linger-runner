package state_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/moretea-egg/linger-runner/internal/state"
	"github.com/moretea-egg/linger-runner/schemas"
)

func TestInitHomePermissionsAndSchema(t *testing.T) {
	ctx := context.Background()
	homeDir := filepath.Join(t.TempDir(), "runner-home")

	layout, store, err := state.InitHome(ctx, homeDir)
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	homeInfo, err := os.Stat(layout.Root)
	if err != nil {
		t.Fatalf("stat home root: %v", err)
	}
	if perm := homeInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("home perm = %04o, want 0700", perm)
	}

	dbInfo, err := os.Stat(layout.DBPath)
	if err != nil {
		t.Fatalf("stat state.db: %v", err)
	}
	if perm := dbInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("state.db perm = %04o, want 0600", perm)
	}

	policyInfo, err := os.Stat(layout.PolicyPath)
	if err != nil {
		t.Fatalf("stat policy.r5.json: %v", err)
	}
	if perm := policyInfo.Mode().Perm(); perm != 0o444 {
		t.Fatalf("policy.r5.json perm = %04o, want 0444", perm)
	}

	subdirs := []string{
		layout.ConfigDir,
		layout.LocksDir,
		layout.RunCtlDir,
		layout.ArtifactsDir,
		layout.WorktreesDir,
		layout.EvalCheckoutsDir,
		layout.TmpDir,
		layout.OutboxDir,
	}
	for _, d := range subdirs {
		info, err := os.Stat(d)
		if err != nil {
			t.Fatalf("stat %s: %v", d, err)
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("%s isDir=%v perm=%04o, want dir 0700", d, info.IsDir(), info.Mode().Perm())
		}
	}

	pragmas, err := store.CheckPragmas(ctx)
	if err != nil {
		t.Fatalf("CheckPragmas: %v", err)
	}
	if !strings.EqualFold(pragmas.JournalMode, "wal") {
		t.Fatalf("journal_mode = %q, want wal", pragmas.JournalMode)
	}
	if pragmas.Synchronous != 2 {
		t.Fatalf("synchronous = %d, want 2 (FULL)", pragmas.Synchronous)
	}
	if pragmas.ForeignKeys != 1 {
		t.Fatalf("foreign_keys = %d, want 1", pragmas.ForeignKeys)
	}
	if pragmas.BusyTimeout < 5000 {
		t.Fatalf("busy_timeout = %d, want >= 5000", pragmas.BusyTimeout)
	}

	slots, err := store.ACPSlotCount(ctx)
	if err != nil {
		t.Fatalf("ACPSlotCount: %v", err)
	}
	if slots != 4 {
		t.Fatalf("acp_pool_slots = %d, want 4", slots)
	}

	// Idempotent re-init should succeed cleanly.
	_, store2, err := state.InitHome(ctx, homeDir)
	if err != nil {
		t.Fatalf("second InitHome failed: %v", err)
	}
	_ = store2.Close()
}

func TestView27ExactColumns(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	policy, err := schemas.LoadEmbeddedPolicy()
	if err != nil {
		t.Fatalf("LoadEmbeddedPolicy: %v", err)
	}

	cols, err := store.ViewColumns(ctx)
	if err != nil {
		t.Fatalf("ViewColumns: %v", err)
	}
	if !slices.Equal(cols, policy.State.RecordFields) {
		t.Fatalf("v_ticket_state_27 columns mismatch:\n got:  %v\n want: %v", cols, policy.State.RecordFields)
	}
}

func TestAllowedTransitionsMatchesPolicy(t *testing.T) {
	policy, err := schemas.LoadEmbeddedPolicy()
	if err != nil {
		t.Fatalf("LoadEmbeddedPolicy: %v", err)
	}

	policyTransitions := policy.State.AllowedStatusTransitions
	if len(state.AllowedTransitions) != len(policyTransitions) {
		t.Fatalf("status count = %d, policy has %d", len(state.AllowedTransitions), len(policyTransitions))
	}
	for from, wantTargets := range policyTransitions {
		gotTargets, ok := state.AllowedTransitions[from]
		if !ok {
			t.Fatalf("missing status %q in state.AllowedTransitions", from)
		}
		gotSorted := slices.Clone(gotTargets)
		wantSorted := slices.Clone(wantTargets)
		slices.Sort(gotSorted)
		slices.Sort(wantSorted)
		if !slices.Equal(gotSorted, wantSorted) {
			t.Fatalf("transitions for %q mismatch: got %v want %v", from, gotSorted, wantSorted)
		}
		for _, to := range wantTargets {
			if !state.CanTransition(from, to) {
				t.Fatalf("CanTransition(%q, %q) = false, want true", from, to)
			}
		}
	}

	if len(state.AllowedTransitions[state.StatusClosed]) != 0 {
		t.Fatalf("closed status must have zero outgoing transitions")
	}
	if state.CanTransition(state.StatusClosed, state.StatusQueued) {
		t.Fatalf("closed -> queued must be illegal")
	}
	if state.CanTransition(state.StatusFrozen, state.StatusQueued) {
		t.Fatalf("frozen -> queued must be illegal (must pass through retry_pending or paused)")
	}
	if !state.CanTransition(state.StatusFrozen, state.StatusRetryPending) || !state.CanTransition(state.StatusFrozen, state.StatusPaused) {
		t.Fatalf("frozen must allow transitions to retry_pending and paused")
	}
}

func TestTransitionTicketValidation(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	admitRes, err := store.Admit(ctx, sampleDispatchReq("req_tr_1", "HQ-TR-1"))
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	// Illegal: running -> closed directly.
	if err := store.TransitionTicket(ctx, "HQ-TR-1", state.StatusClosed, "evt_bad_1", "", &admitRes.RunID, nil); !errors.Is(err, state.ErrIllegalStatusTransition) {
		t.Fatalf("expected ErrIllegalStatusTransition for running -> closed, got %v", err)
	}

	// Legal: running -> awaiting_human.
	if err := store.TransitionTicket(ctx, "HQ-TR-1", state.StatusAwaitingHuman, "evt_ok_1", "", &admitRes.RunID, nil); err != nil {
		t.Fatalf("running -> awaiting_human: %v", err)
	}
	rec, err := store.GetTicketState27(ctx, "HQ-TR-1")
	if err != nil {
		t.Fatalf("GetTicketState27: %v", err)
	}
	if rec.Status != state.StatusAwaitingHuman {
		t.Fatalf("status = %q, want awaiting_human", rec.Status)
	}
}

func TestRunsImmutableInputsTrigger(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	req := sampleDispatchReq("req_imm_1", "HQ-IMM-1")
	port := 41001
	req.WorktreePath = "/tmp/wt-imm"
	req.WorktreePort = &port
	req.Model = "codex-model"

	res, err := store.Admit(ctx, req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	immutableUpdates := []struct {
		name string
		sql  string
		arg  any
	}{
		{"stage", "UPDATE runs SET stage = ? WHERE run_id = ?", "2"},
		{"execution_role", "UPDATE runs SET execution_role = ? WHERE run_id = ?", "other_role"},
		{"worker_cli", "UPDATE runs SET worker_cli = ? WHERE run_id = ?", "agy"},
		{"model", "UPDATE runs SET model = ? WHERE run_id = ?", "other-model"},
		{"repo_path", "UPDATE runs SET repo_path = ? WHERE run_id = ?", "/tmp/other-repo"},
		{"worktree_path", "UPDATE runs SET worktree_path = ? WHERE run_id = ?", "/tmp/other-wt"},
		{"worktree_port", "UPDATE runs SET worktree_port = ? WHERE run_id = ?", 41002},
		{"spec_version", "UPDATE runs SET spec_version = ? WHERE run_id = ?", "spec-v2"},
		{"commit_sha", "UPDATE runs SET commit_sha = ? WHERE run_id = ?", "deadbeef"},
		{"chunk_refs_json", "UPDATE runs SET chunk_refs_json = ? WHERE run_id = ?", `["hacked"]`},
		{"request_id", "UPDATE runs SET request_id = ? WHERE run_id = ?", "req_other"},
		{"payload_hash", "UPDATE runs SET payload_hash = ? WHERE run_id = ?", "0000"},
		{"authorization_ref", "UPDATE runs SET authorization_ref = ? WHERE run_id = ?", "auth_hacked"},
	}
	for _, tc := range immutableUpdates {
		_, err := store.DB().ExecContext(ctx, tc.sql, tc.arg, res.RunID)
		if err == nil || !strings.Contains(err.Error(), "INVARIANT_VIOLATION") {
			t.Fatalf("updating immutable column %s unexpectedly succeeded or wrong err: %v", tc.name, err)
		}
	}

	// Updating mutable runtime columns must succeed.
	if _, err := store.DB().ExecContext(ctx, `UPDATE runs SET session_ref = ?, candidate_sha = ? WHERE run_id = ?`, "sess_1", "abc123", res.RunID); err != nil {
		t.Fatalf("updating mutable columns failed: %v", err)
	}
}
