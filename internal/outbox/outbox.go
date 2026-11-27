// Package outbox implements the D5 sanitized, idempotent ledger_outbox foundation.
// Actual GitHub ledger projection is deferred to Milestone M2.
package outbox

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/state"
)

// DefaultLedgerRepo is the ledger repository defined in policy.r5.json.
const DefaultLedgerRepo = "moretea-egg/linger-hq"

// Outbox sentinel errors.
var (
	ErrOutboxSecretDetected  = errors.New("outbox payload failed secret sanitization check")
	ErrOutboxPayloadMismatch = errors.New("outbox event_key already exists with a different payload_sha256")
	ErrInvalidProjectionKind = errors.New("invalid outbox projection_kind")
)

// EnqueueInput holds a candidate ledger projection event before sanitization and persistence.
type EnqueueInput struct {
	EventKey          string
	TicketID          string
	TargetRepo        string
	TargetIssueNumber *int
	ProjectionKind    string
	Payload           any
	ExtraEnvValues    []string
}

// EnqueueResult reports the persisted outbox record and deduplication status.
type EnqueueResult struct {
	OutboxID         int64  `json:"outbox_id"`
	EventKey         string `json:"event_key"`
	PayloadSHA256    string `json:"payload_sha256"`
	State            string `json:"state"`
	IdempotentReplay bool   `json:"idempotent_replay"`
}

// Entry represents a row in ledger_outbox.
type Entry struct {
	OutboxID             int64   `json:"outbox_id"`
	EventKey             string  `json:"event_key"`
	TicketID             string  `json:"ticket_id"`
	TargetRepo           string  `json:"target_repo"`
	TargetIssueNumber    *int    `json:"target_issue_number,omitempty"`
	ProjectionKind       string  `json:"projection_kind"`
	SanitizedPayloadJSON string  `json:"sanitized_payload_json"`
	PayloadSHA256        string  `json:"payload_sha256"`
	State                string  `json:"state"`
	RemoteCommentID      *string `json:"remote_comment_id,omitempty"`
	Attempts             int     `json:"attempts"`
	LastError            *string `json:"last_error,omitempty"`
	CreatedAt            string  `json:"created_at"`
	AckedAt              *string `json:"acked_at,omitempty"`
}

// FormatEventMarker formats the HTML comment marker embedded in remote ledger comments
// for check-before-write idempotency.
func FormatEventMarker(eventKey string) string {
	return fmt.Sprintf("<!-- linger-event-key:%s -->", strings.TrimSpace(eventKey))
}

// HasEventMarker reports whether any remote comment already carries eventKey's idempotency marker.
func HasEventMarker(remoteComments []string, eventKey string) bool {
	marker := FormatEventMarker(eventKey)
	for _, comment := range remoteComments {
		if strings.Contains(comment, marker) {
			return true
		}
	}
	return false
}

// EnqueueSanitized validates, secret-scans, and idempotently persists a ledger_outbox item.
func EnqueueSanitized(ctx context.Context, store *state.Store, in EnqueueInput) (EnqueueResult, error) {
	if strings.TrimSpace(in.EventKey) == "" {
		return EnqueueResult{}, fmt.Errorf("event_key is required")
	}
	if strings.TrimSpace(in.TicketID) == "" {
		return EnqueueResult{}, fmt.Errorf("ticket_id is required")
	}
	switch in.ProjectionKind {
	case "status_transition", "stage_evidence_summary", "escalation", "close_ready", "closed_receipt":
	default:
		return EnqueueResult{}, fmt.Errorf("%w: %q", ErrInvalidProjectionKind, in.ProjectionKind)
	}
	targetRepo := strings.TrimSpace(in.TargetRepo)
	if targetRepo == "" {
		targetRepo = DefaultLedgerRepo
	}

	rawJSON, err := json.Marshal(in.Payload)
	if err != nil {
		return EnqueueResult{}, fmt.Errorf("marshal outbox payload: %w", err)
	}

	findings := isolation.ScanForSecrets(string(rawJSON), in.ExtraEnvValues)
	if len(findings) > 0 {
		kinds := make([]string, 0, len(findings))
		for _, f := range findings {
			kinds = append(kinds, f.Kind)
		}
		return EnqueueResult{}, fmt.Errorf("%w: detected %s", ErrOutboxSecretDetected, strings.Join(kinds, ","))
	}

	sum := sha256.Sum256(rawJSON)
	payloadSHA := hex.EncodeToString(sum[:])

	tx, err := store.BeginImmediate(ctx)
	if err != nil {
		return EnqueueResult{}, fmt.Errorf("begin immediate EnqueueSanitized: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var existingID int64
	var existingSHA, existingState string
	err = tx.QueryRowContext(ctx, `
		SELECT outbox_id, payload_sha256, state
		FROM ledger_outbox
		WHERE event_key = ?`, in.EventKey).Scan(&existingID, &existingSHA, &existingState)
	if err == nil {
		if existingSHA != payloadSHA {
			return EnqueueResult{}, fmt.Errorf("%w: event_key=%s", ErrOutboxPayloadMismatch, in.EventKey)
		}
		return EnqueueResult{
			OutboxID:         existingID,
			EventKey:         in.EventKey,
			PayloadSHA256:    existingSHA,
			State:            existingState,
			IdempotentReplay: true,
		}, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return EnqueueResult{}, fmt.Errorf("lookup outbox event_key: %w", err)
	}

	ts := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := tx.ExecContext(ctx, `
		INSERT INTO ledger_outbox (
			event_key, ticket_id, target_repo, target_issue_number, projection_kind,
			sanitized_payload_json, payload_sha256, state, attempts, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?)`,
		in.EventKey, in.TicketID, targetRepo, in.TargetIssueNumber, in.ProjectionKind,
		string(rawJSON), payloadSHA, ts,
	)
	if err != nil {
		return EnqueueResult{}, fmt.Errorf("insert ledger_outbox: %w", err)
	}
	outboxID, err := res.LastInsertId()
	if err != nil {
		return EnqueueResult{}, fmt.Errorf("read outbox_id: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return EnqueueResult{}, fmt.Errorf("commit EnqueueSanitized: %w", err)
	}
	return EnqueueResult{
		OutboxID:         outboxID,
		EventKey:         in.EventKey,
		PayloadSHA256:    payloadSHA,
		State:            "pending",
		IdempotentReplay: false,
	}, nil
}

// ListPending returns all pending ledger_outbox entries (optionally filtered by ticketID).
func ListPending(ctx context.Context, store *state.Store, ticketID string) ([]Entry, error) {
	query := `
		SELECT outbox_id, event_key, ticket_id, target_repo, target_issue_number,
			projection_kind, sanitized_payload_json, payload_sha256, state,
			remote_comment_id, attempts, last_error, created_at, acked_at
		FROM ledger_outbox
		WHERE state = 'pending'`
	var args []any
	if strings.TrimSpace(ticketID) != "" {
		query += ` AND ticket_id = ?`
		args = append(args, ticketID)
	}
	query += ` ORDER BY outbox_id ASC`

	rows, err := store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query pending outbox: %w", err)
	}
	defer rows.Close()

	var entries []Entry
	for rows.Next() {
		var e Entry
		var issueNum sql.NullInt64
		var commentID, lastErr, ackedAt sql.NullString
		if err := rows.Scan(
			&e.OutboxID, &e.EventKey, &e.TicketID, &e.TargetRepo, &issueNum,
			&e.ProjectionKind, &e.SanitizedPayloadJSON, &e.PayloadSHA256, &e.State,
			&commentID, &e.Attempts, &lastErr, &e.CreatedAt, &ackedAt,
		); err != nil {
			return nil, fmt.Errorf("scan outbox row: %w", err)
		}
		if issueNum.Valid {
			v := int(issueNum.Int64)
			e.TargetIssueNumber = &v
		}
		if commentID.Valid {
			v := commentID.String
			e.RemoteCommentID = &v
		}
		if lastErr.Valid {
			v := lastErr.String
			e.LastError = &v
		}
		if ackedAt.Valid {
			v := ackedAt.String
			e.AckedAt = &v
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// MarkAcked records remote confirmation for an outbox entry.
func MarkAcked(ctx context.Context, store *state.Store, eventKey, remoteCommentID string) error {
	tx, err := store.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate MarkAcked: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	ts := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := tx.ExecContext(ctx, `
		UPDATE ledger_outbox
		SET state = 'acked',
			remote_comment_id = ?,
			acked_at = ?,
			attempts = attempts + 1
		WHERE event_key = ?`,
		remoteCommentID, ts, eventKey,
	)
	if err != nil {
		return fmt.Errorf("ack outbox entry: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("outbox event_key %s not found", eventKey)
	}
	return tx.Commit()
}
