//go:build darwin

package supervisor_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/moretea-egg/linger-runner/internal/adapters"
	"github.com/moretea-egg/linger-runner/internal/state"
	"github.com/moretea-egg/linger-runner/internal/supervisor"
)

func TestWatchdogValidFramesNoiseAndPauseResume(t *testing.T) {
	wd := supervisor.NewWatchdog(90*time.Millisecond, "run_wd_1", "sess_wd_1")
	defer wd.Stop()

	// Invalid / non-attributable frames must NEVER reset watchdog.
	if wd.Feed(supervisor.FrameAttribution{Valid: false}) {
		t.Fatalf("invalid frame must not reset watchdog")
	}
	if wd.Feed(supervisor.FrameAttribution{Valid: true, RunID: "run_OTHER"}) {
		t.Fatalf("wrong run_id frame must not reset watchdog")
	}
	if wd.Feed(supervisor.FrameAttribution{Valid: true, RunID: "run_wd_1", SessionID: "sess_OTHER"}) {
		t.Fatalf("wrong session_id frame must not reset watchdog")
	}

	// Valid attributable frame keeps watchdog alive past initial 90ms window.
	time.Sleep(55 * time.Millisecond)
	if !wd.Feed(supervisor.FrameAttribution{Valid: true, RunID: "run_wd_1", SessionID: "sess_wd_1"}) {
		t.Fatalf("valid attributable frame failed to reset watchdog")
	}
	time.Sleep(55 * time.Millisecond)
	select {
	case <-wd.Expired():
		t.Fatalf("watchdog expired prematurely despite valid frame feed")
	default:
	}

	// Pause during awaiting_human suspends expiration past timeout.
	wd.Pause()
	time.Sleep(130 * time.Millisecond)
	select {
	case <-wd.Expired():
		t.Fatalf("paused watchdog must not expire during awaiting_human")
	default:
	}

	// Resume without subsequent valid frames triggers expiration.
	wd.Resume()
	select {
	case <-wd.Expired():
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected watchdog expiration after resume with no valid frames")
	}
}

func TestUDS0600PermissionsAnd5TupleValidation(t *testing.T) {
	ctx := context.Background()
	layout, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	res, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_uds_1",
		CallerFingerprint: "test",
		TicketID:          "HQ-UDS-1",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_uds_1",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-uds",
	})
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if err := store.MarkSpawningInFlight(ctx, res.RunID); err != nil {
		t.Fatalf("MarkSpawningInFlight: %v", err)
	}
	if err := store.MarkSpawned(ctx, res.RunID, "pid:101;pgid:101;start:100"); err != nil {
		t.Fatalf("MarkSpawned: %v", err)
	}

	optsJSON, _ := json.Marshal([]adapters.PermissionOption{
		{OptionID: "allow_once", Label: "Allow once"},
		{OptionID: "deny", Label: "Deny"},
	})
	if err := store.CreateInteractionRequest(ctx, state.InteractionRecord{
		TicketID:            "HQ-UDS-1",
		Stage:               "2",
		ExecutionRole:       "frontend_implementation",
		RunID:               res.RunID,
		ToolCallID:          "interaction_confirm_1",
		RequestKind:         "execute",
		RedactedContextJSON: `{"cmd":"echo ok"}`,
		AllowedOptionsJSON:  string(optsJSON),
	}); err != nil {
		t.Fatalf("CreateInteractionRequest: %v", err)
	}

	var deliveredOpt string
	srv, err := supervisor.StartControlServer(ctx, store, layout.RunCtlDir, res.RunID, func(_ context.Context, toolCallID, opt string) error {
		deliveredOpt = opt
		return nil
	}, nil, nil)
	if err != nil {
		t.Fatalf("StartControlServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// Verify 0600 permissions on bound socket file.
	info, err := os.Stat(srv.BindPath())
	if err != nil {
		t.Fatalf("stat bind socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("UDS socket perm = %04o, want 0600", perm)
	}

	// Mismatched ticket_id, stage, option, auth_ref all fail.
	badReceipts := []supervisor.HumanReceipt{
		{TicketID: "HQ-WRONG", Stage: "2", ExecutionRole: "frontend_implementation", RunID: res.RunID, OriginalInteractionRequest: "interaction_confirm_1", AuthorizationRef: "auth_uds_1", SelectedOptionID: "allow_once"},
		{TicketID: "HQ-UDS-1", Stage: "4A", ExecutionRole: "frontend_implementation", RunID: res.RunID, OriginalInteractionRequest: "interaction_confirm_1", AuthorizationRef: "auth_uds_1", SelectedOptionID: "allow_once"},
		{TicketID: "HQ-UDS-1", Stage: "2", ExecutionRole: "frontend_implementation", RunID: res.RunID, OriginalInteractionRequest: "interaction_confirm_1", AuthorizationRef: "auth_STALE", SelectedOptionID: "allow_once"},
		{TicketID: "HQ-UDS-1", Stage: "2", ExecutionRole: "frontend_implementation", RunID: res.RunID, OriginalInteractionRequest: "interaction_confirm_1", AuthorizationRef: "auth_uds_1", SelectedOptionID: "freestyle_override"},
	}
	for i, br := range badReceipts {
		if _, err := supervisor.SubmitHumanReceipt(ctx, store, layout, br); err == nil {
			t.Fatalf("bad receipt %d unexpectedly succeeded", i)
		}
	}

	// Valid exact 5-tuple receipt succeeds and returns ticket to running.
	resp, err := supervisor.SubmitHumanReceipt(ctx, store, layout, supervisor.HumanReceipt{
		TicketID:                   "HQ-UDS-1",
		Stage:                      "2",
		ExecutionRole:              "frontend_implementation",
		RunID:                      res.RunID,
		OriginalInteractionRequest: "interaction_confirm_1",
		AuthorizationRef:           "auth_uds_1",
		SelectedOptionID:           "allow_once",
	})
	if err != nil || !resp.OK || deliveredOpt != "allow_once" {
		t.Fatalf("valid receipt failed: err=%v resp=%+v delivered=%q", err, resp, deliveredOpt)
	}

	view, err := store.GetTicketState27(ctx, "HQ-UDS-1")
	if err != nil {
		t.Fatalf("GetTicketState27: %v", err)
	}
	if view.Status != state.StatusRunning {
		t.Fatalf("status after valid receipt = %q, want running", view.Status)
	}
}

func TestRecoverCrashMatrix(t *testing.T) {
	ctx := context.Background()
	layout, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	// 1. intent_recorded -> confirmed not_started & ACP slot freed.
	r1, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_rec_1",
		CallerFingerprint: "test",
		TicketID:          "HQ-REC-1",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_rec_1",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-rec-1",
	})
	if err != nil {
		t.Fatalf("Admit 1: %v", err)
	}

	// 2. spawning_in_flight (process_ref IS NULL) -> MUST NOT assume not started -> unverifiable -> frozen!
	r2, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_rec_2",
		CallerFingerprint: "test",
		TicketID:          "HQ-REC-2",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_rec_2",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-rec-2",
	})
	if err != nil {
		t.Fatalf("Admit 2: %v", err)
	}
	if err := store.MarkSpawningInFlight(ctx, r2.RunID); err != nil {
		t.Fatalf("MarkSpawningInFlight 2: %v", err)
	}

	// 3. spawned with absent process (PID 999999) -> process_tree_absent & retry_pending.
	r3, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_rec_3",
		CallerFingerprint: "test",
		TicketID:          "HQ-REC-3",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_rec_3",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-rec-3",
	})
	if err != nil {
		t.Fatalf("Admit 3: %v", err)
	}
	if err := store.MarkSpawningInFlight(ctx, r3.RunID); err != nil {
		t.Fatalf("MarkSpawningInFlight 3: %v", err)
	}
	if err := store.MarkSpawned(ctx, r3.RunID, "pid:999999;pgid:999999;start:12345"); err != nil {
		t.Fatalf("MarkSpawned 3: %v", err)
	}

	actions, err := supervisor.Recover(ctx, store, layout, supervisor.RecoverOptions{})
	if err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if len(actions) != 3 {
		t.Fatalf("expected 3 recovery actions, got %d (%+v)", len(actions), actions)
	}

	v1, _ := store.GetTicketState27(ctx, "HQ-REC-1")
	if v1.Liveness != state.LivenessExitProven || v1.ExitProofRef == nil {
		t.Fatalf("HQ-REC-1 expected exit_proven, got %+v", v1)
	}
	v2, _ := store.GetTicketState27(ctx, "HQ-REC-2")
	if v2.Status != state.StatusFrozen || v2.Liveness != state.LivenessUnverifiable {
		t.Fatalf("HQ-REC-2 spawning_in_flight must freeze as unverifiable, got status=%s liveness=%s", v2.Status, v2.Liveness)
	}
	// Frozen ticket cannot be redispatched.
	if _, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_rec_2_retry",
		CallerFingerprint: "test",
		TicketID:          "HQ-REC-2",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_rec_2b",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-rec-2",
	}); !errors.Is(err, state.ErrTicketFrozen) {
		t.Fatalf("expected ErrTicketFrozen on frozen ticket, got %v", err)
	}

	v3, _ := store.GetTicketState27(ctx, "HQ-REC-3")
	if v3.Status != state.StatusRetryPending || v3.Liveness != state.LivenessExitProven {
		t.Fatalf("HQ-REC-3 expected retry_pending/exit_proven, got status=%s liveness=%s", v3.Status, v3.Liveness)
	}
	_ = r1
}
