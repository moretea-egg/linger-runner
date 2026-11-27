package outbox_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/moretea-egg/linger-runner/internal/outbox"
	"github.com/moretea-egg/linger-runner/internal/state"
)

func TestOutboxSanitizationAndIdempotency(t *testing.T) {
	ctx := context.Background()
	_, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	_, err = store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_out_1",
		CallerFingerprint: "devscheduler:test",
		TicketID:          "HQ-OUT-1",
		Stage:             "1",
		ExecutionRole:     "spec_review",
		WorkerCLI:         "codex",
		AuthorizationRef:  "auth_out_1",
		SpecVersion:       "spec-v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
	})
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	// Secret-bearing payload must be rejected prior to inserting into ledger_outbox.
	_, err = outbox.EnqueueSanitized(ctx, store, outbox.EnqueueInput{
		EventKey:       "evt_secret_1",
		TicketID:       "HQ-OUT-1",
		ProjectionKind: "status_transition",
		Payload: map[string]any{
			"note": "leaked " + "gh" + "p_1234567890abcdef",
		},
	})
	if !errors.Is(err, outbox.ErrOutboxSecretDetected) {
		t.Fatalf("expected ErrOutboxSecretDetected, got %v", err)
	}

	// Env value passed in ExtraEnvValues must also be blocked.
	_, err = outbox.EnqueueSanitized(ctx, store, outbox.EnqueueInput{
		EventKey:       "evt_env_secret_1",
		TicketID:       "HQ-OUT-1",
		ProjectionKind: "status_transition",
		Payload: map[string]any{
			"note": "env_secret_sample_value",
		},
		ExtraEnvValues: []string{"env_secret_sample_value"},
	})
	if !errors.Is(err, outbox.ErrOutboxSecretDetected) {
		t.Fatalf("expected ErrOutboxSecretDetected for env value, got %v", err)
	}

	// Clean payload succeeds and replays idempotently.
	cleanPayload := map[string]any{
		"ticket_id":   "HQ-OUT-1",
		"from_status": "queued",
		"to_status":   "running",
	}
	res1, err := outbox.EnqueueSanitized(ctx, store, outbox.EnqueueInput{
		EventKey:       "evt_clean_1",
		TicketID:       "HQ-OUT-1",
		ProjectionKind: "status_transition",
		Payload:        cleanPayload,
	})
	if err != nil {
		t.Fatalf("clean EnqueueSanitized: %v", err)
	}
	if res1.IdempotentReplay || res1.State != "pending" {
		t.Fatalf("unexpected res1: %+v", res1)
	}

	res2, err := outbox.EnqueueSanitized(ctx, store, outbox.EnqueueInput{
		EventKey:       "evt_clean_1",
		TicketID:       "HQ-OUT-1",
		ProjectionKind: "status_transition",
		Payload:        cleanPayload,
	})
	if err != nil {
		t.Fatalf("replay EnqueueSanitized: %v", err)
	}
	if !res2.IdempotentReplay || res2.OutboxID != res1.OutboxID {
		t.Fatalf("unexpected replay res2: %+v", res2)
	}

	// Different payload with same event_key must be rejected.
	_, err = outbox.EnqueueSanitized(ctx, store, outbox.EnqueueInput{
		EventKey:       "evt_clean_1",
		TicketID:       "HQ-OUT-1",
		ProjectionKind: "status_transition",
		Payload:        map[string]any{"to_status": "paused"},
	})
	if !errors.Is(err, outbox.ErrOutboxPayloadMismatch) {
		t.Fatalf("expected ErrOutboxPayloadMismatch, got %v", err)
	}

	pending, err := outbox.ListPending(ctx, store, "HQ-OUT-1")
	if err != nil {
		t.Fatalf("ListPending: %v", err)
	}
	if len(pending) != 1 || pending[0].EventKey != "evt_clean_1" {
		t.Fatalf("unexpected pending entries: %+v", pending)
	}

	marker := outbox.FormatEventMarker("evt_clean_1")
	if !outbox.HasEventMarker([]string{"summary\n" + marker}, "evt_clean_1") {
		t.Fatalf("HasEventMarker failed to detect %s", marker)
	}

	if err := outbox.MarkAcked(ctx, store, "evt_clean_1", "comment_42"); err != nil {
		t.Fatalf("MarkAcked: %v", err)
	}
	pendingAfter, err := outbox.ListPending(ctx, store, "HQ-OUT-1")
	if err != nil {
		t.Fatalf("ListPending after ack: %v", err)
	}
	if len(pendingAfter) != 0 {
		t.Fatalf("expected 0 pending entries after ack, got %d", len(pendingAfter))
	}
}
