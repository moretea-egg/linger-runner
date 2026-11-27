package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Counter thresholds defined by DevScheduler r5 section 5.3 and policy.r5.json.
const (
	MaxInfraFailures = 3
	MaxFixRounds     = 3

	counterKindInfraFailure = "infra_failure"
	counterKindFixRound     = "fix_round"
)

// FixRoundInput describes a candidate fix-round evaluation outcome.
type FixRoundInput struct {
	TicketID       string
	RunID          string
	FixRoundRef    string
	IsInitialRed   bool
	IsInfraFailure bool
	StillRed       bool
}

// CounterResult reports updated ticket dual-counter state after applying or deduplicating an event.
type CounterResult struct {
	TicketID          string `json:"ticket_id"`
	InfraFailureCount int    `json:"infra_failure_count"`
	FixRoundCount     int    `json:"fix_round_count"`
	Status            string `json:"status"`
	Deduplicated      bool   `json:"deduplicated"`
	Counted           bool   `json:"counted"`
	Tripped           bool   `json:"tripped"`
	FrozenPreserved   bool   `json:"frozen_preserved"`
}

// RecordInfraFailure increments infra_failure_count once per (ticket_id, fault_ref),
// tripping the ticket to paused at 3 unless already frozen (frozen has highest priority).
func (s *Store) RecordInfraFailure(ctx context.Context, ticketID, runID, faultRef string) (CounterResult, error) {
	if strings.TrimSpace(ticketID) == "" {
		return CounterResult{}, fmt.Errorf("ticket_id is required")
	}
	if strings.TrimSpace(faultRef) == "" {
		return CounterResult{}, fmt.Errorf("fault_ref is required")
	}

	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return CounterResult{}, fmt.Errorf("begin immediate RecordInfraFailure: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	ticket, err := readTicketCountersTx(ctx, tx, ticketID)
	if err != nil {
		return CounterResult{}, err
	}

	resolvedRunID := strings.TrimSpace(runID)
	if resolvedRunID == "" && ticket.currentRunID.Valid {
		resolvedRunID = ticket.currentRunID.String
	}
	if resolvedRunID == "" {
		return CounterResult{}, fmt.Errorf("run_id is required to record infra failure for ticket %s", ticketID)
	}

	dedupExists, err := counterDedupExistsTx(ctx, tx, ticketID, counterKindInfraFailure, faultRef)
	if err != nil {
		return CounterResult{}, err
	}
	if dedupExists {
		return CounterResult{
			TicketID:          ticketID,
			InfraFailureCount: ticket.infraCount,
			FixRoundCount:     ticket.fixCount,
			Status:            ticket.status,
			Deduplicated:      true,
			Counted:           false,
			Tripped:           ticket.infraCount >= MaxInfraFailures && ticket.status == StatusPaused,
			FrozenPreserved:   ticket.status == StatusFrozen,
		}, nil
	}

	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ticket_counter_dedup (ticket_id, counter_kind, dedup_ref, run_id, applied_at)
		VALUES (?, ?, ?, ?, ?)`,
		ticketID, counterKindInfraFailure, faultRef, resolvedRunID, ts,
	); err != nil {
		return CounterResult{}, fmt.Errorf("insert infra_failure dedup: %w", err)
	}

	nextInfra := min(ticket.infraCount+1, MaxInfraFailures)
	nextStatus := ticket.status
	tripped := false
	frozenPreserved := false

	if ticket.status == StatusFrozen {
		frozenPreserved = true
	} else if nextInfra >= MaxInfraFailures && ticket.status != StatusPaused {
		if err := ValidateTransition(ticket.status, StatusPaused); err != nil {
			return CounterResult{}, err
		}
		nextStatus = StatusPaused
		tripped = true
	} else if nextInfra >= MaxInfraFailures && ticket.status == StatusPaused {
		tripped = true
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE tickets
		SET infra_failure_count = ?,
			latest_fault_ref = ?,
			status = ?,
			updated_at = ?
		WHERE ticket_id = ?`,
		nextInfra, faultRef, nextStatus, ts, ticketID,
	); err != nil {
		return CounterResult{}, fmt.Errorf("update ticket infra_failure_count: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `UPDATE runs SET fault_ref = ? WHERE run_id = ?`, faultRef, resolvedRunID); err != nil {
		return CounterResult{}, fmt.Errorf("update run fault_ref: %w", err)
	}

	fromStatus := ticket.status
	toStatus := nextStatus
	if err := insertRunEventTx(ctx, tx, "", ticketID, &resolvedRunID, "INFRA_FAILURE_RECORDED", &fromStatus, &toStatus, map[string]any{
		"fault_ref":           faultRef,
		"infra_failure_count": nextInfra,
		"tripped":             tripped,
		"frozen_preserved":    frozenPreserved,
	}, ts); err != nil {
		return CounterResult{}, err
	}

	if err := tx.Commit(); err != nil {
		return CounterResult{}, fmt.Errorf("commit RecordInfraFailure: %w", err)
	}

	return CounterResult{
		TicketID:          ticketID,
		InfraFailureCount: nextInfra,
		FixRoundCount:     ticket.fixCount,
		Status:            nextStatus,
		Deduplicated:      false,
		Counted:           true,
		Tripped:           tripped,
		FrozenPreserved:   frozenPreserved,
	}, nil
}

// RecordFixRound increments fix_round_count once per (ticket_id, fix_round_ref),
// ignoring initial red lights and pure infra failures, and tripping to paused on round 3 if still red.
func (s *Store) RecordFixRound(ctx context.Context, in FixRoundInput) (CounterResult, error) {
	if strings.TrimSpace(in.TicketID) == "" {
		return CounterResult{}, fmt.Errorf("ticket_id is required")
	}

	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return CounterResult{}, fmt.Errorf("begin immediate RecordFixRound: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	ticket, err := readTicketCountersTx(ctx, tx, in.TicketID)
	if err != nil {
		return CounterResult{}, err
	}

	if in.IsInitialRed || in.IsInfraFailure {
		return CounterResult{
			TicketID:          in.TicketID,
			InfraFailureCount: ticket.infraCount,
			FixRoundCount:     ticket.fixCount,
			Status:            ticket.status,
			Deduplicated:      false,
			Counted:           false,
			FrozenPreserved:   ticket.status == StatusFrozen,
		}, nil
	}

	if strings.TrimSpace(in.FixRoundRef) == "" {
		return CounterResult{}, fmt.Errorf("fix_round_ref is required")
	}
	resolvedRunID := strings.TrimSpace(in.RunID)
	if resolvedRunID == "" && ticket.currentRunID.Valid {
		resolvedRunID = ticket.currentRunID.String
	}
	if resolvedRunID == "" {
		return CounterResult{}, fmt.Errorf("run_id is required to record fix round for ticket %s", in.TicketID)
	}

	dedupExists, err := counterDedupExistsTx(ctx, tx, in.TicketID, counterKindFixRound, in.FixRoundRef)
	if err != nil {
		return CounterResult{}, err
	}
	if dedupExists {
		return CounterResult{
			TicketID:          in.TicketID,
			InfraFailureCount: ticket.infraCount,
			FixRoundCount:     ticket.fixCount,
			Status:            ticket.status,
			Deduplicated:      true,
			Counted:           false,
			Tripped:           ticket.fixCount >= MaxFixRounds && ticket.status == StatusPaused,
			FrozenPreserved:   ticket.status == StatusFrozen,
		}, nil
	}

	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ticket_counter_dedup (ticket_id, counter_kind, dedup_ref, run_id, applied_at)
		VALUES (?, ?, ?, ?, ?)`,
		in.TicketID, counterKindFixRound, in.FixRoundRef, resolvedRunID, ts,
	); err != nil {
		return CounterResult{}, fmt.Errorf("insert fix_round dedup: %w", err)
	}

	nextFix := min(ticket.fixCount+1, MaxFixRounds)
	nextStatus := ticket.status
	tripped := false
	frozenPreserved := false

	if ticket.status == StatusFrozen {
		frozenPreserved = true
	} else if in.StillRed && nextFix >= MaxFixRounds && ticket.status != StatusPaused {
		if err := ValidateTransition(ticket.status, StatusPaused); err != nil {
			return CounterResult{}, err
		}
		nextStatus = StatusPaused
		tripped = true
	} else if in.StillRed && nextFix >= MaxFixRounds && ticket.status == StatusPaused {
		tripped = true
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE tickets
		SET fix_round_count = ?,
			latest_fix_round_ref = ?,
			status = ?,
			updated_at = ?
		WHERE ticket_id = ?`,
		nextFix, in.FixRoundRef, nextStatus, ts, in.TicketID,
	); err != nil {
		return CounterResult{}, fmt.Errorf("update ticket fix_round_count: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `UPDATE runs SET fix_round_ref = ? WHERE run_id = ?`, in.FixRoundRef, resolvedRunID); err != nil {
		return CounterResult{}, fmt.Errorf("update run fix_round_ref: %w", err)
	}

	fromStatus := ticket.status
	toStatus := nextStatus
	if err := insertRunEventTx(ctx, tx, "", in.TicketID, &resolvedRunID, "FIX_ROUND_RECORDED", &fromStatus, &toStatus, map[string]any{
		"fix_round_ref":    in.FixRoundRef,
		"fix_round_count":  nextFix,
		"still_red":        in.StillRed,
		"tripped":          tripped,
		"frozen_preserved": frozenPreserved,
	}, ts); err != nil {
		return CounterResult{}, err
	}

	if err := tx.Commit(); err != nil {
		return CounterResult{}, fmt.Errorf("commit RecordFixRound: %w", err)
	}

	return CounterResult{
		TicketID:          in.TicketID,
		InfraFailureCount: ticket.infraCount,
		FixRoundCount:     nextFix,
		Status:            nextStatus,
		Deduplicated:      false,
		Counted:           true,
		Tripped:           tripped,
		FrozenPreserved:   frozenPreserved,
	}, nil
}

type ticketCounterRow struct {
	status       string
	infraCount   int
	fixCount     int
	currentRunID sql.NullString
}

func readTicketCountersTx(ctx context.Context, tx *sql.Tx, ticketID string) (ticketCounterRow, error) {
	var row ticketCounterRow
	err := tx.QueryRowContext(ctx, `
		SELECT status, infra_failure_count, fix_round_count, current_run_id
		FROM tickets
		WHERE ticket_id = ?`, ticketID).Scan(&row.status, &row.infraCount, &row.fixCount, &row.currentRunID)
	if errors.Is(err, sql.ErrNoRows) {
		return row, fmt.Errorf("%w: %s", ErrTicketNotFound, ticketID)
	}
	if err != nil {
		return row, fmt.Errorf("read ticket counters %s: %w", ticketID, err)
	}
	return row, nil
}

func counterDedupExistsTx(ctx context.Context, tx *sql.Tx, ticketID, kind, dedupRef string) (bool, error) {
	var one int
	err := tx.QueryRowContext(ctx, `
		SELECT 1 FROM ticket_counter_dedup
		WHERE ticket_id = ? AND counter_kind = ? AND dedup_ref = ?`,
		ticketID, kind, dedupRef).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check counter dedup: %w", err)
	}
	return true, nil
}
