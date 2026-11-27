package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
)

// Ticket status values defined in policy.r5.json.
const (
	StatusQueued              = "queued"
	StatusRunning             = "running"
	StatusAwaitingHuman       = "awaiting_human"
	StatusFrozen              = "frozen"
	StatusRetryPending        = "retry_pending"
	StatusFixPending          = "fix_pending"
	StatusPaused              = "paused"
	StatusReadyForCloseReview = "ready_for_close_review"
	StatusClosed              = "closed"
)

// Run liveness values defined in policy.r5.json.
const (
	LivenessNotStarted   = "not_started"
	LivenessRunning      = "running"
	LivenessExitProven   = "exit_proven"
	LivenessUnverifiable = "unverifiable"
)

// Spawn intent states used for two-phase crash recovery.
const (
	SpawnIntentRecorded     = "intent_recorded"
	SpawnInFlight           = "spawning_in_flight"
	Spawned                 = "spawned"
	SpawnAbortedBeforeSpawn = "aborted_before_spawn"
)

// Exit proof kinds recorded in exit_proofs.
const (
	ProofKindExitObserved        = "exit_observed"
	ProofKindProcessTreeAbsent   = "process_tree_absent"
	ProofKindNotStartedConfirmed = "not_started_confirmed"
	ProofKindUnverifiable        = "unverifiable"
)

// ErrIllegalStatusTransition indicates an attempt to move a ticket outside allowed r5 edges.
var ErrIllegalStatusTransition = errors.New("illegal ticket status transition")

// AllowedTransitions maps every r5 status to its strictly permitted target statuses.
// Kept 1:1 with schemas/policy.r5.json state.allowed_status_transitions.
var AllowedTransitions = map[string][]string{
	StatusQueued:              {StatusRunning, StatusAwaitingHuman, StatusFrozen, StatusPaused},
	StatusRunning:             {StatusAwaitingHuman, StatusFrozen, StatusRetryPending, StatusFixPending, StatusQueued, StatusPaused, StatusReadyForCloseReview},
	StatusAwaitingHuman:       {StatusQueued, StatusRunning, StatusFrozen, StatusRetryPending, StatusPaused, StatusReadyForCloseReview},
	StatusFrozen:              {StatusRetryPending, StatusPaused},
	StatusRetryPending:        {StatusQueued, StatusPaused},
	StatusFixPending:          {StatusQueued, StatusPaused},
	StatusPaused:              {StatusQueued},
	StatusReadyForCloseReview: {StatusQueued, StatusPaused, StatusClosed},
	StatusClosed:              {},
}

// CanTransition returns true if from -> to is explicitly permitted by r5 policy.
func CanTransition(from, to string) bool {
	targets, ok := AllowedTransitions[from]
	if !ok {
		return false
	}
	return slices.Contains(targets, to)
}

// ValidateTransition checks whether transitioning from -> to is legal under r5 policy.
func ValidateTransition(from, to string) error {
	if !CanTransition(from, to) {
		return fmt.Errorf("%w: %s -> %s", ErrIllegalStatusTransition, from, to)
	}
	return nil
}

// TransitionTicket atomically validates and applies a ticket status transition inside BEGIN IMMEDIATE,
// writing an audit row to run_events.
func (s *Store) TransitionTicket(
	ctx context.Context,
	ticketID string,
	toStatus string,
	eventKey string,
	eventType string,
	runID *string,
	payload any,
) error {
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate transition: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var currentStatus string
	err = tx.QueryRowContext(ctx, `SELECT status FROM tickets WHERE ticket_id = ?`, ticketID).Scan(&currentStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s", ErrTicketNotFound, ticketID)
	}
	if err != nil {
		return fmt.Errorf("read ticket status: %w", err)
	}

	if err := ValidateTransition(currentStatus, toStatus); err != nil {
		return err
	}

	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `UPDATE tickets SET status = ?, updated_at = ? WHERE ticket_id = ?`, toStatus, ts, ticketID); err != nil {
		return fmt.Errorf("update ticket status: %w", err)
	}

	if eventType == "" {
		eventType = "TICKET_STATUS_TRANSITION"
	}
	if payload == nil {
		payload = map[string]any{"from_status": currentStatus, "to_status": toStatus}
	}
	if err := insertRunEventTx(ctx, tx, eventKey, ticketID, runID, eventType, &currentStatus, &toStatus, payload, ts); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transition: %w", err)
	}
	return nil
}
