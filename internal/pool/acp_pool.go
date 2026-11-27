package pool

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/moretea-egg/linger-runner/internal/state"
)

// ACPManager coordinates the shared 4-slot ACP pool (Stage 2 and Stage 4A)
// and its FIFO wait queue backed by SQLite state.db.
type ACPManager struct {
	store *state.Store
}

// NewACPManager creates an ACPManager bound to store.
func NewACPManager(store *state.Store) *ACPManager {
	return &ACPManager{store: store}
}

// ListSlots returns all 4 ACP pool slots ordered by slot_id.
func (m *ACPManager) ListSlots(ctx context.Context) ([]state.ACPSlotRecord, error) {
	snap, err := m.store.GetPoolSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return snap.ACPPoolSlots, nil
}

// ListWaitQueue returns all acp_wait_queue rows ordered FIFO by queue_id.
func (m *ACPManager) ListWaitQueue(ctx context.Context) ([]state.ACPWaitQueueEntry, error) {
	snap, err := m.store.GetPoolSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return snap.ACPWaitQueue, nil
}

// ReleaseSlotWithExitProof verifies that runID has a proven exit_proofs record
// (exit_observed, process_tree_absent, or not_started_confirmed), releases its
// ACP pool slot if held, and promotes the oldest FIFO waiting entry if one exists.
func (m *ACPManager) ReleaseSlotWithExitProof(ctx context.Context, runID string) (*state.AdmissionResult, *state.DispatchRequest, error) {
	if strings.TrimSpace(runID) == "" {
		return nil, nil, fmt.Errorf("run_id is required")
	}

	tx, err := m.store.BeginImmediate(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("begin immediate ReleaseSlotWithExitProof: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var proofKind string
	err = tx.QueryRowContext(ctx, `SELECT proof_kind FROM exit_proofs WHERE run_id = ?`, runID).Scan(&proofKind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, fmt.Errorf("%w: run_id=%s has no exit_proofs record", state.ErrExitProofRequiredForRelease, runID)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("query exit_proof for run %s: %w", runID, err)
	}
	switch proofKind {
	case state.ProofKindExitObserved, state.ProofKindProcessTreeAbsent, state.ProofKindNotStartedConfirmed:
	default:
		return nil, nil, fmt.Errorf("%w: run_id=%s proof_kind=%s", state.ErrExitProofRequiredForRelease, runID, proofKind)
	}

	var liveness string
	if err := tx.QueryRowContext(ctx, `SELECT liveness FROM runs WHERE run_id = ?`, runID).Scan(&liveness); err != nil {
		return nil, nil, fmt.Errorf("query run %s liveness: %w", runID, err)
	}
	if liveness != state.LivenessExitProven {
		return nil, nil, fmt.Errorf("%w: run_id=%s liveness=%s", state.ErrExitProofRequiredForRelease, runID, liveness)
	}

	ts := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `
		UPDATE acp_pool_slots
		SET holder_ticket_id = NULL,
			holder_run_id = NULL,
			holder_stage = NULL,
			holder_session_ref = NULL,
			state = 'free',
			acquired_at = NULL,
			updated_at = ?
		WHERE holder_run_id = ?`, ts, runID); err != nil {
		return nil, nil, fmt.Errorf("free acp slot for run %s: %w", runID, err)
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("commit ReleaseSlotWithExitProof: %w", err)
	}

	return m.store.PromoteNextACPWaiter(ctx)
}
