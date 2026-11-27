package state

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// Port allocation range defaults for app servers and isolated headless Playwright instances.
const (
	DefaultAppPortMin        = 41000
	DefaultAppPortMax        = 41999
	DefaultPlaywrightPortMin = 42000
	DefaultPlaywrightPortMax = 42999
)

// Admission and lifecycle sentinel errors.
var (
	ErrRequestPayloadMismatch      = errors.New("request_id already exists with a different payload_hash")
	ErrTicketFrozen                = errors.New("ticket is frozen: must escalate and verify exit before any redispatch")
	ErrIllegalDispatchStatus       = errors.New("ticket status does not permit run admission")
	ErrActiveRunExists             = errors.New("ticket already holds an active run slot")
	ErrPriorRunMissingExitProof    = errors.New("prior run lacks proven exit_proof")
	ErrRetryMissingExitProof       = errors.New("retry requires valid prior_exit_proof_ref")
	ErrRetryUnverifiableExitProof  = errors.New("retry cannot cite an unverifiable exit proof")
	ErrCrossStageDialogueForbidden = errors.New("cross-stage dialogue carryover is forbidden")
	ErrCrossStageSessionForbidden  = errors.New("cross-stage or mismatched session_ref reuse is forbidden")
	ErrInvalidDispatchRequest      = errors.New("invalid dispatch request")
	ErrInvalidSpawnState           = errors.New("invalid spawn intent state transition")
	ErrWorktreeLeaseConflict       = errors.New("worktree lease conflict")
	ErrLeaseFrozen                 = errors.New("worktree lease is frozen")
	ErrPortConflict                = errors.New("port allocation conflict")
	ErrPortFrozen                  = errors.New("port allocation is frozen")
	ErrPortInUseOnHost             = errors.New("requested port is already bound on localhost")
	ErrExitProofRequiredForRelease = errors.New("proven exit_proof is required before releasing slot or port")
)

// DispatchRequest holds the authorized inputs for admitting a single Runner execution.
type DispatchRequest struct {
	RequestID         string   `json:"request_id"`
	CallerFingerprint string   `json:"caller_fingerprint"`
	TicketID          string   `json:"ticket_id"`
	Stage             string   `json:"stage"`
	ExecutionRole     string   `json:"execution_role"`
	WorkerCLI         string   `json:"worker_cli"`
	Model             string   `json:"model,omitempty"`
	AuthorFamily      string   `json:"author_family,omitempty"`
	SessionRef        string   `json:"session_ref,omitempty"`
	AuthorizationRef  string   `json:"authorization_ref"`
	SpecVersion       string   `json:"spec_version"`
	CommitSHA         string   `json:"commit_sha"`
	RepoPath          string   `json:"repo_path"`
	WorktreePath      string   `json:"worktree_path,omitempty"`
	WorktreePort      *int     `json:"worktree_port,omitempty"`
	PlaywrightPort    *int     `json:"playwright_port,omitempty"`
	BranchName        string   `json:"branch_name,omitempty"`
	ChunkRefs         []string `json:"chunk_refs,omitempty"`
	PromptFile        string   `json:"prompt_file,omitempty"`
	BinaryPath        string   `json:"binary_path,omitempty"`
	CodexHome         string   `json:"codex_home,omitempty"`
	KapitsaEndpoint   string   `json:"kapitsa_endpoint,omitempty"`
	ReserveResources  bool     `json:"reserve_resources,omitempty"`
	IsRetry           bool     `json:"is_retry,omitempty"`
	PriorExitProofRef string   `json:"prior_exit_proof_ref,omitempty"`
	CarryOverDialogue bool     `json:"carry_over_dialogue,omitempty"`
	// RequestedAt is a transient transport timestamp stripped prior to payload hashing.
	RequestedAt string `json:"requested_at,omitempty"`
}

// AdmissionResult describes the outcome of Phase A atomic admission.
type AdmissionResult struct {
	Admitted         bool   `json:"admitted"`
	Queued           bool   `json:"queued,omitempty"`
	Reason           string `json:"reason,omitempty"`
	QueueID          *int64 `json:"queue_id,omitempty"`
	IdempotentReplay bool   `json:"idempotent_replay"`
	TicketID         string `json:"ticket_id"`
	RunID            string `json:"run_id"`
	RequestID        string `json:"request_id"`
	PayloadHash      string `json:"payload_hash"`
	Status           string `json:"status"`
	Liveness         string `json:"liveness"`
	SpawnIntentState string `json:"spawn_intent_state"`
	LeaseRef         string `json:"lease_ref,omitempty"`
	WorktreePort     *int   `json:"worktree_port,omitempty"`
	PlaywrightPort   *int   `json:"playwright_port,omitempty"`
	ACPSlotID        *int   `json:"acp_slot_id,omitempty"`
}

// ExitProofRecord holds the structured exit-proof record persisted for a run.
type ExitProofRecord struct {
	ExitProofRef    string `json:"exit_proof_ref"`
	RunID           string `json:"run_id"`
	TicketID        string `json:"ticket_id"`
	RootPID         *int   `json:"root_pid,omitempty"`
	PGID            *int   `json:"pgid,omitempty"`
	StartTimeUS     *int64 `json:"start_time_us,omitempty"`
	ProofKind       string `json:"proof_kind"`
	ExitCode        *int   `json:"exit_code,omitempty"`
	TermSignal      string `json:"term_signal,omitempty"`
	CensusJSON      string `json:"census_json"`
	SignalsSentJSON string `json:"signals_sent_json"`
}

// CanonicalPayloadSHA256 computes a deterministic SHA-256 digest of the semantic dispatch payload.
// Transient fields (such as requested_at) are omitted, nil slices are normalized to [],
// and encoding/json sorts map keys lexicographically for byte-identical determinism.
func CanonicalPayloadSHA256(req DispatchRequest) (string, error) {
	chunkRefs := req.ChunkRefs
	if chunkRefs == nil {
		chunkRefs = []string{}
	}

	canonical := map[string]any{
		"ticket_id":            strings.TrimSpace(req.TicketID),
		"stage":                strings.TrimSpace(req.Stage),
		"execution_role":       strings.TrimSpace(req.ExecutionRole),
		"worker_cli":           strings.TrimSpace(req.WorkerCLI),
		"model":                strings.TrimSpace(req.Model),
		"author_family":        strings.TrimSpace(req.AuthorFamily),
		"authorization_ref":    strings.TrimSpace(req.AuthorizationRef),
		"spec_version":         strings.TrimSpace(req.SpecVersion),
		"commit_sha":           strings.TrimSpace(req.CommitSHA),
		"repo_path":            strings.TrimSpace(req.RepoPath),
		"worktree_path":        strings.TrimSpace(req.WorktreePath),
		"worktree_port":        req.WorktreePort,
		"branch_name":          strings.TrimSpace(req.BranchName),
		"chunk_refs":           chunkRefs,
		"is_retry":             req.IsRetry,
		"prior_exit_proof_ref": strings.TrimSpace(req.PriorExitProofRef),
		"carry_over_dialogue":  req.CarryOverDialogue,
	}
	if req.PlaywrightPort != nil {
		canonical["playwright_port"] = req.PlaywrightPort
	}
	if s := strings.TrimSpace(req.SessionRef); s != "" {
		canonical["session_ref"] = s
	}
	if s := strings.TrimSpace(req.PromptFile); s != "" {
		canonical["prompt_file"] = s
	}
	if s := strings.TrimSpace(req.BinaryPath); s != "" {
		canonical["binary_path"] = s
	}
	if s := strings.TrimSpace(req.CodexHome); s != "" {
		canonical["codex_home"] = s
	}
	if s := strings.TrimSpace(req.KapitsaEndpoint); s != "" {
		canonical["kapitsa_endpoint"] = s
	}
	if req.ReserveResources {
		canonical["reserve_resources"] = true
	}

	raw, err := json.Marshal(canonical)
	if err != nil {
		return "", fmt.Errorf("marshal canonical payload: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func validateDispatchRequest(req DispatchRequest) error {
	if strings.TrimSpace(req.RequestID) == "" {
		return fmt.Errorf("%w: request_id is required", ErrInvalidDispatchRequest)
	}
	if strings.TrimSpace(req.TicketID) == "" {
		return fmt.Errorf("%w: ticket_id is required", ErrInvalidDispatchRequest)
	}
	switch req.Stage {
	case "1", "2", "3", "4A", "4B", "5":
	default:
		return fmt.Errorf("%w: invalid stage %q", ErrInvalidDispatchRequest, req.Stage)
	}
	if strings.TrimSpace(req.ExecutionRole) == "" {
		return fmt.Errorf("%w: execution_role is required", ErrInvalidDispatchRequest)
	}
	switch req.WorkerCLI {
	case "", "codex", "agy", "pi", "code_analysis":
	default:
		return fmt.Errorf("%w: invalid worker_cli %q", ErrInvalidDispatchRequest, req.WorkerCLI)
	}
	if strings.TrimSpace(req.AuthorizationRef) == "" {
		return fmt.Errorf("%w: authorization_ref is required", ErrInvalidDispatchRequest)
	}
	if strings.TrimSpace(req.SpecVersion) == "" {
		return fmt.Errorf("%w: spec_version is required", ErrInvalidDispatchRequest)
	}
	if strings.TrimSpace(req.CommitSHA) == "" {
		return fmt.Errorf("%w: commit_sha is required", ErrInvalidDispatchRequest)
	}
	if strings.TrimSpace(req.RepoPath) == "" {
		return fmt.Errorf("%w: repo_path is required", ErrInvalidDispatchRequest)
	}
	if req.WorktreePort != nil && (*req.WorktreePort < 1024 || *req.WorktreePort > 65535) {
		return fmt.Errorf("%w: worktree_port %d out of range [1024, 65535]", ErrInvalidDispatchRequest, *req.WorktreePort)
	}
	if req.PlaywrightPort != nil && (*req.PlaywrightPort < 1024 || *req.PlaywrightPort > 65535) {
		return fmt.Errorf("%w: playwright_port %d out of range [1024, 65535]", ErrInvalidDispatchRequest, *req.PlaywrightPort)
	}
	if req.WorktreePort != nil && req.PlaywrightPort != nil && *req.WorktreePort == *req.PlaywrightPort {
		return fmt.Errorf("%w: worktree_port and playwright_port cannot be identical (%d)", ErrInvalidDispatchRequest, *req.WorktreePort)
	}
	if req.ReserveResources && strings.TrimSpace(req.WorktreePath) == "" {
		return fmt.Errorf("%w: worktree_path is required when reserve_resources is enabled", ErrInvalidDispatchRequest)
	}
	return nil
}

// Admit performs Phase A two-phase atomic run admission inside a BEGIN IMMEDIATE transaction.
func (s *Store) Admit(ctx context.Context, req DispatchRequest) (AdmissionResult, error) {
	if err := validateDispatchRequest(req); err != nil {
		return AdmissionResult{}, err
	}
	payloadHash, err := CanonicalPayloadSHA256(req)
	if err != nil {
		return AdmissionResult{}, err
	}

	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return AdmissionResult{}, fmt.Errorf("begin immediate admit: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// 1. Idempotency receipt check (INV-12).
	var existingHash, existingResponseJSON, existingTicketID string
	err = tx.QueryRowContext(ctx, `
		SELECT payload_hash, COALESCE(response_json, ''), ticket_id
		FROM mutation_receipts
		WHERE request_id = ?`, req.RequestID).Scan(&existingHash, &existingResponseJSON, &existingTicketID)
	if err == nil {
		if existingHash != payloadHash {
			if existingTicketID != "" {
				var exists int
				if qErr := tx.QueryRowContext(ctx, `SELECT 1 FROM tickets WHERE ticket_id = ?`, existingTicketID).Scan(&exists); qErr == nil {
					_ = insertRunEventTx(ctx, tx, "", existingTicketID, nil, "RUN_ADMISSION_REJECTED", nil, nil, map[string]any{
						"reason":                "request_payload_mismatch",
						"request_id":            req.RequestID,
						"expected_payload_hash": existingHash,
						"received_payload_hash": payloadHash,
					}, nowRFC3339())
					_ = tx.Commit()
				}
			}
			return AdmissionResult{}, fmt.Errorf("%w: request_id=%s", ErrRequestPayloadMismatch, req.RequestID)
		}
		var replayed AdmissionResult
		if existingResponseJSON != "" {
			if unmarshalErr := json.Unmarshal([]byte(existingResponseJSON), &replayed); unmarshalErr != nil {
				return AdmissionResult{}, fmt.Errorf("decode existing mutation_receipt response: %w", unmarshalErr)
			}
		}
		replayed.IdempotentReplay = true
		return replayed, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return AdmissionResult{}, fmt.Errorf("lookup mutation_receipt: %w", err)
	}

	// 2. Cross-stage dialogue carryover and session binding guard (INV-09 / R5-15).
	if req.CarryOverDialogue {
		return AdmissionResult{}, ErrCrossStageDialogueForbidden
	}
	if err := validateSessionBindingTx(ctx, tx, req); err != nil {
		return AdmissionResult{}, err
	}

	ts := nowRFC3339()

	// 3. Load or initialize ticket record.
	var ticketStatus string
	var currentRunID sql.NullString
	ticketFound := true
	err = tx.QueryRowContext(ctx, `SELECT status, current_run_id FROM tickets WHERE ticket_id = ?`, req.TicketID).Scan(&ticketStatus, &currentRunID)
	if errors.Is(err, sql.ErrNoRows) {
		ticketFound = false
		ticketStatus = StatusQueued
	} else if err != nil {
		return AdmissionResult{}, fmt.Errorf("query ticket %s: %w", req.TicketID, err)
	}

	// 4. Fail-closed frozen and terminal/paused status checks (INV-05).
	if ticketStatus == StatusFrozen {
		return AdmissionResult{}, fmt.Errorf("%w: ticket_id=%s", ErrTicketFrozen, req.TicketID)
	}
	if ticketStatus == StatusPaused || ticketStatus == StatusClosed {
		return AdmissionResult{}, fmt.Errorf("%w: ticket_id=%s status=%s", ErrIllegalDispatchStatus, req.TicketID, ticketStatus)
	}

	// 5. Enforce single active run per ticket (INV-02) and prevent duplicate waiting ACP queue entries.
	var activeRunID string
	err = tx.QueryRowContext(ctx, `SELECT run_id FROM runs WHERE ticket_id = ? AND active_slot_held = 1 LIMIT 1`, req.TicketID).Scan(&activeRunID)
	if err == nil {
		return AdmissionResult{}, fmt.Errorf("%w: ticket_id=%s active_run_id=%s", ErrActiveRunExists, req.TicketID, activeRunID)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return AdmissionResult{}, fmt.Errorf("check active run: %w", err)
	}
	var waitingReqID string
	err = tx.QueryRowContext(ctx, `SELECT request_id FROM acp_wait_queue WHERE ticket_id = ? AND status = 'waiting' LIMIT 1`, req.TicketID).Scan(&waitingReqID)
	if err == nil {
		return AdmissionResult{}, fmt.Errorf("%w: ticket_id=%s already waiting in acp_wait_queue (request_id=%s)", ErrActiveRunExists, req.TicketID, waitingReqID)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return AdmissionResult{}, fmt.Errorf("check acp_wait_queue: %w", err)
	}

	// 6. Verify prior run exit proof when a prior run exists (INV-04).
	var priorExitProofRef sql.NullString
	if currentRunID.Valid && currentRunID.String != "" {
		var priorLiveness string
		err = tx.QueryRowContext(ctx, `SELECT liveness, exit_proof_ref FROM runs WHERE run_id = ?`, currentRunID.String).Scan(&priorLiveness, &priorExitProofRef)
		if err != nil {
			return AdmissionResult{}, fmt.Errorf("query prior run %s: %w", currentRunID.String, err)
		}
		if priorLiveness != LivenessExitProven {
			return AdmissionResult{}, fmt.Errorf("%w: prior_run_id=%s liveness=%s", ErrPriorRunMissingExitProof, currentRunID.String, priorLiveness)
		}
	}

	// 7. Retry guard: verify prior_exit_proof_ref exists for this ticket and is not unverifiable (INV-12).
	requiresRetryProof := req.IsRetry || strings.TrimSpace(req.PriorExitProofRef) != "" || ticketStatus == StatusRetryPending
	if requiresRetryProof {
		ref := strings.TrimSpace(req.PriorExitProofRef)
		if ref == "" {
			return AdmissionResult{}, fmt.Errorf("%w: ticket_id=%s", ErrRetryMissingExitProof, req.TicketID)
		}
		var proofKind string
		err = tx.QueryRowContext(ctx, `SELECT proof_kind FROM exit_proofs WHERE exit_proof_ref = ? AND ticket_id = ?`, ref, req.TicketID).Scan(&proofKind)
		if errors.Is(err, sql.ErrNoRows) {
			return AdmissionResult{}, fmt.Errorf("%w: ref=%s ticket_id=%s", ErrRetryMissingExitProof, ref, req.TicketID)
		}
		if err != nil {
			return AdmissionResult{}, fmt.Errorf("lookup prior exit_proof %s: %w", ref, err)
		}
		if proofKind == ProofKindUnverifiable {
			return AdmissionResult{}, fmt.Errorf("%w: ref=%s", ErrRetryUnverifiableExitProof, ref)
		}
		if priorExitProofRef.Valid && priorExitProofRef.String != "" && priorExitProofRef.String != ref {
			return AdmissionResult{}, fmt.Errorf("%w: got %s want %s", ErrRetryMissingExitProof, ref, priorExitProofRef.String)
		}
	}

	// 8. Validate transition path into running.
	switch ticketStatus {
	case StatusQueued:
		if err := ValidateTransition(StatusQueued, StatusRunning); err != nil {
			return AdmissionResult{}, err
		}
	case StatusRetryPending, StatusFixPending:
		if err := ValidateTransition(ticketStatus, StatusQueued); err != nil {
			return AdmissionResult{}, err
		}
		if err := ValidateTransition(StatusQueued, StatusRunning); err != nil {
			return AdmissionResult{}, err
		}
	default:
		return AdmissionResult{}, fmt.Errorf("%w: cannot admit run from status %q", ErrIllegalDispatchStatus, ticketStatus)
	}

	// 9. Ensure ticket row exists (current_run_id=NULL initially to respect FK tickets <-> runs).
	if !ticketFound {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO tickets (
				ticket_id, repo_path, current_stage, current_run_id,
				spec_version, base_commit_sha, latest_authorization_ref,
				pending_request_id, pending_payload_hash, status,
				infra_failure_count, fix_round_count, created_at, updated_at
			) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?)`,
			req.TicketID, req.RepoPath, req.Stage,
			req.SpecVersion, req.CommitSHA, req.AuthorizationRef,
			req.RequestID, payloadHash, StatusQueued, ts, ts,
		)
		if err != nil {
			return AdmissionResult{}, fmt.Errorf("insert ticket %s: %w", req.TicketID, err)
		}
	}

	// 10. Reserve worktree lease & ports when worktree_path or ReserveResources is provided (INV-02 / R5-06).
	var leaseRef string
	var allocatedAppPort, allocatedPWPort *int
	if strings.TrimSpace(req.WorktreePath) != "" || req.ReserveResources {
		leaseRef, err = s.reserveWorktreeLeaseTx(ctx, tx, req, ts)
		if err != nil {
			return AdmissionResult{}, err
		}
		appPort, pwPort, err := s.reserveTicketPortsTx(ctx, tx, req, leaseRef, ts)
		if err != nil {
			return AdmissionResult{}, err
		}
		allocatedAppPort = &appPort
		allocatedPWPort = &pwPort
	} else {
		allocatedAppPort = req.WorktreePort
		allocatedPWPort = req.PlaywrightPort
	}

	callerFP := strings.TrimSpace(req.CallerFingerprint)
	if callerFP == "" {
		callerFP = "devscheduler:default"
	}

	// 11. Shared 4-slot ACP pool check for Stage 2 and Stage 4A (INV-01 / R5-07).
	var claimedSlotID *int
	if req.WorkerCLI == "agy" {
		if req.Stage != "2" && req.Stage != "4A" {
			return AdmissionResult{}, fmt.Errorf("%w: worker_cli=agy is only valid for stages 2 and 4A (got %s)", ErrInvalidDispatchRequest, req.Stage)
		}
		var freeSlot int
		err = tx.QueryRowContext(ctx, `SELECT slot_id FROM acp_pool_slots WHERE state = 'free' ORDER BY slot_id ASC LIMIT 1`).Scan(&freeSlot)
		if errors.Is(err, sql.ErrNoRows) {
			// All 4 slots occupied (holding_until_exit_proven or frozen) -> enqueue FIFO, do not start process.
			if ticketStatus == StatusRetryPending || ticketStatus == StatusFixPending {
				if _, err := tx.ExecContext(ctx, `
					UPDATE tickets
					SET status = ?, pending_request_id = ?, pending_payload_hash = ?, updated_at = ?
					WHERE ticket_id = ?`,
					StatusQueued, req.RequestID, payloadHash, ts, req.TicketID); err != nil {
					return AdmissionResult{}, fmt.Errorf("update ticket queued for acp wait: %w", err)
				}
				ticketStatus = StatusQueued
			} else {
				if _, err := tx.ExecContext(ctx, `
					UPDATE tickets
					SET pending_request_id = ?, pending_payload_hash = ?, updated_at = ?
					WHERE ticket_id = ?`,
					req.RequestID, payloadHash, ts, req.TicketID); err != nil {
					return AdmissionResult{}, fmt.Errorf("update ticket pending request for acp wait: %w", err)
				}
			}

			qRes, err := tx.ExecContext(ctx, `
				INSERT INTO acp_wait_queue (ticket_id, stage, request_id, payload_hash, status, enqueued_at)
				VALUES (?, ?, ?, ?, 'waiting', ?)`,
				req.TicketID, req.Stage, req.RequestID, payloadHash, ts,
			)
			if err != nil {
				return AdmissionResult{}, fmt.Errorf("enqueue acp_wait_queue: %w", err)
			}
			qID, err := qRes.LastInsertId()
			if err != nil {
				return AdmissionResult{}, fmt.Errorf("read acp_wait_queue id: %w", err)
			}

			queuedRes := AdmissionResult{
				Admitted:         false,
				Queued:           true,
				Reason:           "acp_pool_full_4_of_4",
				QueueID:          &qID,
				TicketID:         req.TicketID,
				RequestID:        req.RequestID,
				PayloadHash:      payloadHash,
				Status:           StatusQueued,
				Liveness:         LivenessNotStarted,
				SpawnIntentState: SpawnIntentRecorded,
				LeaseRef:         leaseRef,
				WorktreePort:     allocatedAppPort,
				PlaywrightPort:   allocatedPWPort,
			}
			queuedJSON, err := json.Marshal(queuedRes)
			if err != nil {
				return AdmissionResult{}, fmt.Errorf("marshal queued admission result: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO mutation_receipts (
					request_id, caller_fingerprint, method, payload_hash, state,
					ticket_id, run_id, response_json, created_at, updated_at
				) VALUES (?, ?, 'admit', ?, 'pending', ?, NULL, ?, ?, ?)`,
				req.RequestID, callerFP, payloadHash, req.TicketID, string(queuedJSON), ts, ts,
			); err != nil {
				return AdmissionResult{}, fmt.Errorf("insert queued mutation_receipt: %w", err)
			}

			reqCopy := req
			reqCopy.WorktreePort = allocatedAppPort
			reqCopy.PlaywrightPort = allocatedPWPort
			if err := insertRunEventTx(ctx, tx, "", req.TicketID, nil, "ACP_WAIT_ENQUEUED", nil, nil, map[string]any{
				"queue_id":         qID,
				"request_id":       req.RequestID,
				"reason":           "acp_pool_full_4_of_4",
				"dispatch_request": reqCopy,
			}, ts); err != nil {
				return AdmissionResult{}, err
			}

			if err := tx.Commit(); err != nil {
				return AdmissionResult{}, fmt.Errorf("commit queued admission: %w", err)
			}
			return queuedRes, nil
		}
		if err != nil {
			return AdmissionResult{}, fmt.Errorf("query free acp_pool_slots: %w", err)
		}
		claimedSlotID = &freeSlot
	}

	// 12. Insert run, bind lease/ports/ACP slot, update ticket -> running, record receipt & events.
	res, err := s.insertAdmittedRunTx(ctx, tx, req, payloadHash, callerFP, ticketStatus, leaseRef, allocatedAppPort, allocatedPWPort, claimedSlotID, ts)
	if err != nil {
		return AdmissionResult{}, err
	}

	if err := tx.Commit(); err != nil {
		return AdmissionResult{}, fmt.Errorf("commit admission: %w", err)
	}
	return res, nil
}

func (s *Store) insertAdmittedRunTx(
	ctx context.Context,
	tx *sql.Tx,
	req DispatchRequest,
	payloadHash string,
	callerFP string,
	ticketStatus string,
	leaseRef string,
	appPort *int,
	pwPort *int,
	claimedSlotID *int,
	ts string,
) (AdmissionResult, error) {
	chunkRefs := req.ChunkRefs
	if chunkRefs == nil {
		chunkRefs = []string{}
	}
	chunkRefsBytes, err := json.Marshal(chunkRefs)
	if err != nil {
		return AdmissionResult{}, fmt.Errorf("marshal chunk_refs: %w", err)
	}

	runID := newRandomID("run")
	_, err = tx.ExecContext(ctx, `
		INSERT INTO runs (
			run_id, ticket_id, stage, execution_role, worker_cli, model, author_family,
			session_ref, repo_path, worktree_path, worktree_port, spec_version, commit_sha,
			chunk_refs_json, evidence_paths_json, request_id, payload_hash, authorization_ref,
			prior_exit_proof_ref, liveness, spawn_intent_state, active_slot_held, lease_ref, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		runID, req.TicketID, req.Stage, req.ExecutionRole,
		nullableString(req.WorkerCLI), nullableString(req.Model), nullableString(req.AuthorFamily),
		nullableString(req.SessionRef), req.RepoPath, nullableString(req.WorktreePath), nullableInt(appPort),
		req.SpecVersion, req.CommitSHA, string(chunkRefsBytes),
		req.RequestID, payloadHash, req.AuthorizationRef,
		nullableString(req.PriorExitProofRef),
		LivenessNotStarted, SpawnIntentRecorded, nullableString(leaseRef), ts,
	)
	if err != nil {
		return AdmissionResult{}, fmt.Errorf("insert run %s: %w", runID, err)
	}

	if leaseRef != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE worktree_leases SET holder_run_id = ?, updated_at = ? WHERE lease_ref = ?`, runID, ts, leaseRef); err != nil {
			return AdmissionResult{}, fmt.Errorf("bind worktree_lease holder_run_id: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE port_allocations SET holder_run_id = ?, state = 'reserved' WHERE lease_ref = ? AND state != 'released'`, runID, leaseRef); err != nil {
			return AdmissionResult{}, fmt.Errorf("bind port_allocations holder_run_id: %w", err)
		}
	}

	if claimedSlotID != nil {
		slotRes, err := tx.ExecContext(ctx, `
			UPDATE acp_pool_slots
			SET holder_ticket_id = ?,
				holder_run_id = ?,
				holder_stage = ?,
				holder_session_ref = ?,
				state = 'holding_until_exit_proven',
				acquired_at = ?,
				updated_at = ?
			WHERE slot_id = ? AND state = 'free'`,
			req.TicketID, runID, req.Stage, nullableString(req.SessionRef), ts, ts, *claimedSlotID,
		)
		if err != nil {
			return AdmissionResult{}, fmt.Errorf("claim acp_pool_slot %d: %w", *claimedSlotID, err)
		}
		aff, err := slotRes.RowsAffected()
		if err != nil || aff != 1 {
			return AdmissionResult{}, fmt.Errorf("failed to claim acp_pool_slot %d atomically", *claimedSlotID)
		}
	}

	if ticketStatus == StatusRetryPending || ticketStatus == StatusFixPending {
		queued := StatusQueued
		if err := insertRunEventTx(ctx, tx, "", req.TicketID, &runID, "TICKET_REQUEUED_FOR_DISPATCH", &ticketStatus, &queued, map[string]any{
			"request_id":           req.RequestID,
			"prior_exit_proof_ref": req.PriorExitProofRef,
		}, ts); err != nil {
			return AdmissionResult{}, err
		}
		ticketStatus = StatusQueued
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE tickets
		SET current_stage = ?,
			current_run_id = ?,
			spec_version = ?,
			latest_authorization_ref = ?,
			pending_request_id = ?,
			pending_payload_hash = ?,
			status = ?,
			updated_at = ?
		WHERE ticket_id = ?`,
		req.Stage, runID, req.SpecVersion, req.AuthorizationRef,
		req.RequestID, payloadHash, StatusRunning, ts, req.TicketID,
	); err != nil {
		return AdmissionResult{}, fmt.Errorf("update ticket %s: %w", req.TicketID, err)
	}

	res := AdmissionResult{
		Admitted:         true,
		IdempotentReplay: false,
		TicketID:         req.TicketID,
		RunID:            runID,
		RequestID:        req.RequestID,
		PayloadHash:      payloadHash,
		Status:           StatusRunning,
		Liveness:         LivenessNotStarted,
		SpawnIntentState: SpawnIntentRecorded,
		LeaseRef:         leaseRef,
		WorktreePort:     appPort,
		PlaywrightPort:   pwPort,
		ACPSlotID:        claimedSlotID,
	}
	resJSON, err := json.Marshal(res)
	if err != nil {
		return AdmissionResult{}, fmt.Errorf("marshal admission result: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO mutation_receipts (
			request_id, caller_fingerprint, method, payload_hash, state,
			ticket_id, run_id, response_json, created_at, updated_at
		) VALUES (?, ?, 'admit', ?, 'pending', ?, ?, ?, ?, ?)
		ON CONFLICT(request_id) DO UPDATE SET
			run_id = excluded.run_id,
			response_json = excluded.response_json,
			updated_at = excluded.updated_at`,
		req.RequestID, callerFP, payloadHash, req.TicketID, runID, string(resJSON), ts, ts,
	)
	if err != nil {
		return AdmissionResult{}, fmt.Errorf("upsert mutation_receipt %s: %w", req.RequestID, err)
	}

	running := StatusRunning
	if err := insertRunEventTx(ctx, tx, "", req.TicketID, &runID, "RUN_ADMITTED_PHASE_A", &ticketStatus, &running, map[string]any{
		"request_id":      req.RequestID,
		"payload_hash":    payloadHash,
		"stage":           req.Stage,
		"lease_ref":       leaseRef,
		"worktree_port":   appPort,
		"playwright_port": pwPort,
		"acp_slot_id":     claimedSlotID,
	}, ts); err != nil {
		return AdmissionResult{}, err
	}

	return res, nil
}

func validateSessionBindingTx(ctx context.Context, tx *sql.Tx, req DispatchRequest) error {
	sess := strings.TrimSpace(req.SessionRef)
	if sess == "" {
		return nil
	}
	if req.Stage == "4A" || req.Stage == "5" {
		return fmt.Errorf("%w: stage %s requires a fresh session (got session_ref=%s)", ErrCrossStageSessionForbidden, req.Stage, sess)
	}
	var ownerTicket, ownerStage, ownerRole, ownerRun string
	err := tx.QueryRowContext(ctx, `
		SELECT ticket_id, stage, execution_role, run_id
		FROM runs
		WHERE session_ref = ?
		ORDER BY created_at DESC
		LIMIT 1`, sess).Scan(&ownerTicket, &ownerStage, &ownerRole, &ownerRun)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("query session_ref owner: %w", err)
	}
	if ownerTicket != req.TicketID || ownerStage != req.Stage || ownerRole != req.ExecutionRole {
		return fmt.Errorf("%w: session_ref %s belongs to (%s, stage=%s, role=%s, run=%s), not (%s, stage=%s, role=%s)",
			ErrCrossStageSessionForbidden, sess, ownerTicket, ownerStage, ownerRole, ownerRun,
			req.TicketID, req.Stage, req.ExecutionRole)
	}
	return nil
}

func (s *Store) reserveWorktreeLeaseTx(ctx context.Context, tx *sql.Tx, req DispatchRequest, ts string) (string, error) {
	wtPath := filepath.Clean(strings.TrimSpace(req.WorktreePath))
	if wtPath == "" || wtPath == "." {
		return "", fmt.Errorf("%w: invalid worktree_path %q", ErrInvalidDispatchRequest, req.WorktreePath)
	}
	branchName := strings.TrimSpace(req.BranchName)
	if branchName == "" {
		branchName = "ticket/" + strings.ToLower(req.TicketID)
	}

	// Ensure no other ticket owns an active or frozen lease on this path or branch.
	var conflictTicket, conflictState string
	err := tx.QueryRowContext(ctx, `
		SELECT ticket_id, state
		FROM worktree_leases
		WHERE ticket_id != ? AND state != 'released' AND (worktree_path = ? OR branch_name = ?)
		LIMIT 1`, req.TicketID, wtPath, branchName).Scan(&conflictTicket, &conflictState)
	if err == nil {
		if conflictState == "frozen" {
			return "", fmt.Errorf("%w: worktree/branch held frozen by ticket %s", ErrLeaseFrozen, conflictTicket)
		}
		return "", fmt.Errorf("%w: worktree/branch already held by ticket %s", ErrWorktreeLeaseConflict, conflictTicket)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("check worktree_lease conflict: %w", err)
	}

	var existingLeaseRef, existingState string
	var holderRun sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT lease_ref, state, holder_run_id
		FROM worktree_leases
		WHERE ticket_id = ?`, req.TicketID).Scan(&existingLeaseRef, &existingState, &holderRun)
	if err == nil {
		if existingState == "frozen" {
			return "", fmt.Errorf("%w: ticket %s", ErrLeaseFrozen, req.TicketID)
		}
		if existingState == "active" && holderRun.Valid && holderRun.String != "" {
			return "", fmt.Errorf("%w: ticket %s already bound to run %s", ErrWorktreeLeaseConflict, req.TicketID, holderRun.String)
		}
		if existingState == "released" {
			// Remove any stale released port_allocations referencing this released lease before re-activating.
			if _, err := tx.ExecContext(ctx, `DELETE FROM port_allocations WHERE ticket_id = ? AND state = 'released'`, req.TicketID); err != nil {
				return "", fmt.Errorf("cleanup released port_allocations: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE worktree_leases
			SET repo_path = ?, worktree_path = ?, branch_name = ?,
				holder_run_id = NULL, state = 'active', updated_at = ?, released_at = NULL
			WHERE lease_ref = ?`,
			req.RepoPath, wtPath, branchName, ts, existingLeaseRef,
		); err != nil {
			return "", fmt.Errorf("reactivate worktree_lease %s: %w", existingLeaseRef, err)
		}
		return existingLeaseRef, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("query ticket worktree_lease: %w", err)
	}

	leaseRef := newRandomID("lease")
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO worktree_leases (
			lease_ref, ticket_id, repo_path, worktree_path, branch_name,
			holder_run_id, state, acquired_at, updated_at
		) VALUES (?, ?, ?, ?, ?, NULL, 'active', ?, ?)`,
		leaseRef, req.TicketID, req.RepoPath, wtPath, branchName, ts, ts,
	); err != nil {
		return "", fmt.Errorf("insert worktree_lease: %w", err)
	}
	return leaseRef, nil
}

func (s *Store) reserveTicketPortsTx(ctx context.Context, tx *sql.Tx, req DispatchRequest, leaseRef, ts string) (int, int, error) {
	appPort, err := s.allocateSinglePortTx(ctx, tx, req.TicketID, leaseRef, "app", req.WorktreePort, 0, DefaultAppPortMin, DefaultAppPortMax, ts)
	if err != nil {
		return 0, 0, err
	}
	pwPort, err := s.allocateSinglePortTx(ctx, tx, req.TicketID, leaseRef, "playwright", req.PlaywrightPort, appPort, DefaultPlaywrightPortMin, DefaultPlaywrightPortMax, ts)
	if err != nil {
		return 0, 0, err
	}
	return appPort, pwPort, nil
}

func (s *Store) allocateSinglePortTx(
	ctx context.Context,
	tx *sql.Tx,
	ticketID string,
	leaseRef string,
	purpose string,
	requested *int,
	excludePort int,
	rangeMin int,
	rangeMax int,
	ts string,
) (int, error) {
	// Check if this ticket already has a non-released port for this purpose.
	var curPort int
	var curState string
	err := tx.QueryRowContext(ctx, `
		SELECT worktree_port, state
		FROM port_allocations
		WHERE ticket_id = ? AND purpose = ?`, ticketID, purpose).Scan(&curPort, &curState)
	if err == nil && curState != "released" {
		if curState == "frozen" {
			return 0, fmt.Errorf("%w: ticket=%s purpose=%s port=%d", ErrPortFrozen, ticketID, purpose, curPort)
		}
		if requested == nil || *requested == curPort {
			return curPort, nil
		}
		// Caller asked for a specific different port while ticket already owns one.
		if _, err := tx.ExecContext(ctx, `DELETE FROM port_allocations WHERE ticket_id = ? AND purpose = ? AND state = 'reserved'`, ticketID, purpose); err != nil {
			return 0, fmt.Errorf("replace reserved port: %w", err)
		}
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("query existing %s port: %w", purpose, err)
	} else if err == nil && curState == "released" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM port_allocations WHERE ticket_id = ? AND purpose = ? AND state = 'released'`, ticketID, purpose); err != nil {
			return 0, fmt.Errorf("clean released ticket port: %w", err)
		}
	}

	chosen := 0
	if requested != nil {
		p := *requested
		if excludePort != 0 && p == excludePort {
			return 0, fmt.Errorf("%w: %s port %d collides with app port", ErrPortConflict, purpose, p)
		}
		var ownerTicket, ownerState string
		pErr := tx.QueryRowContext(ctx, `SELECT ticket_id, state FROM port_allocations WHERE worktree_port = ?`, p).Scan(&ownerTicket, &ownerState)
		if pErr == nil {
			if ownerState == "frozen" {
				return 0, fmt.Errorf("%w: port=%d ticket=%s", ErrPortFrozen, p, ownerTicket)
			}
			if ownerState != "released" {
				return 0, fmt.Errorf("%w: port=%d already owned by ticket=%s (state=%s)", ErrPortConflict, p, ownerTicket, ownerState)
			}
			if _, delErr := tx.ExecContext(ctx, `DELETE FROM port_allocations WHERE worktree_port = ? AND state = 'released'`, p); delErr != nil {
				return 0, fmt.Errorf("remove released port row %d: %w", p, delErr)
			}
		} else if !errors.Is(pErr, sql.ErrNoRows) {
			return 0, fmt.Errorf("check port %d ownership: %w", p, pErr)
		}
		if !s.checkPortAvailable(p) {
			return 0, fmt.Errorf("%w: port=%d", ErrPortInUseOnHost, p)
		}
		chosen = p
	} else {
		used := make(map[int]string)
		rows, qErr := tx.QueryContext(ctx, `SELECT worktree_port, state FROM port_allocations`)
		if qErr != nil {
			return 0, fmt.Errorf("scan port_allocations: %w", qErr)
		}
		for rows.Next() {
			var p int
			var st string
			if sErr := rows.Scan(&p, &st); sErr != nil {
				_ = rows.Close()
				return 0, sErr
			}
			used[p] = st
		}
		if rErr := rows.Err(); rErr != nil {
			_ = rows.Close()
			return 0, rErr
		}
		_ = rows.Close()

		for p := rangeMin; p <= rangeMax; p++ {
			if p == excludePort {
				continue
			}
			if st, exists := used[p]; exists && st != "released" {
				continue
			}
			if !s.checkPortAvailable(p) {
				continue
			}
			if st, exists := used[p]; exists && st == "released" {
				if _, delErr := tx.ExecContext(ctx, `DELETE FROM port_allocations WHERE worktree_port = ? AND state = 'released'`, p); delErr != nil {
					return 0, fmt.Errorf("remove released port row %d: %w", p, delErr)
				}
			}
			chosen = p
			break
		}
		if chosen == 0 {
			return 0, fmt.Errorf("%w: no free %s ports in [%d, %d]", ErrPortConflict, purpose, rangeMin, rangeMax)
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO port_allocations (worktree_port, purpose, ticket_id, lease_ref, holder_run_id, state, allocated_at)
		VALUES (?, ?, ?, ?, NULL, 'reserved', ?)`,
		chosen, purpose, ticketID, leaseRef, ts,
	); err != nil {
		return 0, fmt.Errorf("insert %s port allocation %d: %w", purpose, chosen, err)
	}
	return chosen, nil
}

// MarkSpawningInFlight transitions a run from intent_recorded to spawning_in_flight right before fork/exec.
func (s *Store) MarkSpawningInFlight(ctx context.Context, runID string) error {
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate MarkSpawningInFlight: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var ticketID, spawnState string
	err = tx.QueryRowContext(ctx, `SELECT ticket_id, spawn_intent_state FROM runs WHERE run_id = ?`, runID).Scan(&ticketID, &spawnState)
	if err != nil {
		return fmt.Errorf("lookup run %s: %w", runID, err)
	}
	if spawnState != SpawnIntentRecorded {
		return fmt.Errorf("%w: expected %s got %s", ErrInvalidSpawnState, SpawnIntentRecorded, spawnState)
	}

	if _, err := tx.ExecContext(ctx, `UPDATE runs SET spawn_intent_state = ? WHERE run_id = ?`, SpawnInFlight, runID); err != nil {
		return fmt.Errorf("update spawn_intent_state: %w", err)
	}

	ts := nowRFC3339()
	if err := insertRunEventTx(ctx, tx, "", ticketID, &runID, "RUN_SPAWNING_IN_FLIGHT", nil, nil, map[string]any{
		"run_id": runID,
	}, ts); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkSpawned records the launched process reference and transitions the run into live running state.
func (s *Store) MarkSpawned(ctx context.Context, runID, processRef string) error {
	if strings.TrimSpace(processRef) == "" {
		return fmt.Errorf("process_ref is required")
	}

	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate MarkSpawned: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var ticketID, requestID, spawnState string
	err = tx.QueryRowContext(ctx, `SELECT ticket_id, request_id, spawn_intent_state FROM runs WHERE run_id = ?`, runID).Scan(&ticketID, &requestID, &spawnState)
	if err != nil {
		return fmt.Errorf("lookup run %s: %w", runID, err)
	}
	if spawnState != SpawnInFlight {
		return fmt.Errorf("%w: expected %s got %s", ErrInvalidSpawnState, SpawnInFlight, spawnState)
	}

	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `
		UPDATE runs
		SET spawn_intent_state = ?,
			liveness = ?,
			process_ref = ?,
			started_at = ?
		WHERE run_id = ?`,
		Spawned, LivenessRunning, processRef, ts, runID,
	); err != nil {
		return fmt.Errorf("update run spawned: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE port_allocations
		SET state = 'bound'
		WHERE holder_run_id = ? AND state = 'reserved'`, runID); err != nil {
		return fmt.Errorf("bind port_allocations: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE mutation_receipts
		SET state = 'completed', updated_at = ?
		WHERE request_id = ?`, ts, requestID); err != nil {
		return fmt.Errorf("complete mutation_receipt: %w", err)
	}

	if err := insertRunEventTx(ctx, tx, "", ticketID, &runID, "RUN_SPAWNED", nil, nil, map[string]any{
		"process_ref": processRef,
	}, ts); err != nil {
		return err
	}
	return tx.Commit()
}

// AbortBeforeSpawn confirms that a process was never forked, records not_started_confirmed,
// releases the active slot and ACP slot, and updates the mutation_receipt to completed.
func (s *Store) AbortBeforeSpawn(ctx context.Context, runID, exitProofRef, reason string) error {
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate AbortBeforeSpawn: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var ticketID, requestID, spawnState string
	err = tx.QueryRowContext(ctx, `SELECT ticket_id, request_id, spawn_intent_state FROM runs WHERE run_id = ?`, runID).Scan(&ticketID, &requestID, &spawnState)
	if err != nil {
		return fmt.Errorf("lookup run %s: %w", runID, err)
	}
	if spawnState != SpawnIntentRecorded {
		return fmt.Errorf("%w: expected %s got %s", ErrInvalidSpawnState, SpawnIntentRecorded, spawnState)
	}
	if strings.TrimSpace(exitProofRef) == "" {
		exitProofRef = newRandomID("ep")
	}

	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO exit_proofs (
			exit_proof_ref, run_id, ticket_id, proof_kind,
			census_json, signals_sent_json, verified_at
		) VALUES (?, ?, ?, ?, '{}', '[]', ?)`,
		exitProofRef, runID, ticketID, ProofKindNotStartedConfirmed, ts,
	); err != nil {
		return fmt.Errorf("insert not_started_confirmed exit_proof: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE runs
		SET spawn_intent_state = ?,
			liveness = ?,
			exit_proof_ref = ?,
			semantic_failure_reason = ?,
			active_slot_held = 0,
			ended_at = ?
		WHERE run_id = ?`,
		SpawnAbortedBeforeSpawn, LivenessExitProven, exitProofRef, nullableString(reason), ts, runID,
	); err != nil {
		return fmt.Errorf("update aborted_before_spawn run: %w", err)
	}

	if err := releaseRunResourcesTx(ctx, tx, runID, ts); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE mutation_receipts
		SET state = 'completed', updated_at = ?
		WHERE request_id = ?`, ts, requestID); err != nil {
		return fmt.Errorf("update mutation_receipt: %w", err)
	}

	if err := insertRunEventTx(ctx, tx, "", ticketID, &runID, "RUN_ABORTED_BEFORE_SPAWN", nil, nil, map[string]any{
		"exit_proof_ref": exitProofRef,
		"reason":         reason,
	}, ts); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordExitProof persists a run's ExitProof atomically. If proof_kind is unverifiable,
// the run stays active-slot-held with liveness=unverifiable, resources freeze, an immediate
// escalation outbox entry is queued, and the ticket transitions to frozen.
// If proof_kind is proven and an unverifiable proof already exists for run_id, it upgrades that proof
// and releases frozen ACP slots and run bindings.
func (s *Store) RecordExitProof(ctx context.Context, proof ExitProofRecord) error {
	if strings.TrimSpace(proof.RunID) == "" || strings.TrimSpace(proof.TicketID) == "" {
		return fmt.Errorf("run_id and ticket_id are required")
	}
	switch proof.ProofKind {
	case ProofKindExitObserved, ProofKindProcessTreeAbsent, ProofKindNotStartedConfirmed, ProofKindUnverifiable:
	default:
		return fmt.Errorf("invalid proof_kind %q", proof.ProofKind)
	}
	if strings.TrimSpace(proof.ExitProofRef) == "" {
		proof.ExitProofRef = newRandomID("ep")
	}
	if strings.TrimSpace(proof.CensusJSON) == "" {
		proof.CensusJSON = "{}"
	}
	if strings.TrimSpace(proof.SignalsSentJSON) == "" {
		proof.SignalsSentJSON = "[]"
	}

	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate RecordExitProof: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var ticketStatus string
	err = tx.QueryRowContext(ctx, `SELECT status FROM tickets WHERE ticket_id = ?`, proof.TicketID).Scan(&ticketStatus)
	if err != nil {
		return fmt.Errorf("lookup ticket %s: %w", proof.TicketID, err)
	}

	ts := nowRFC3339()

	// Check if an exit_proof already exists for this run_id (to allow upgrading unverifiable -> proven).
	var existingRef, existingKind string
	epErr := tx.QueryRowContext(ctx, `SELECT exit_proof_ref, proof_kind FROM exit_proofs WHERE run_id = ?`, proof.RunID).Scan(&existingRef, &existingKind)
	switch {
	case errors.Is(epErr, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO exit_proofs (
				exit_proof_ref, run_id, ticket_id, root_pid, pgid, start_time_us,
				proof_kind, exit_code, term_signal, census_json, signals_sent_json, verified_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			proof.ExitProofRef, proof.RunID, proof.TicketID,
			proof.RootPID, proof.PGID, proof.StartTimeUS,
			proof.ProofKind, proof.ExitCode, nullableString(proof.TermSignal),
			proof.CensusJSON, proof.SignalsSentJSON, ts,
		); err != nil {
			return fmt.Errorf("insert exit_proof: %w", err)
		}
	case epErr == nil:
		if existingKind != ProofKindUnverifiable || proof.ProofKind == ProofKindUnverifiable {
			return fmt.Errorf("exit_proof already exists for run %s (ref=%s kind=%s)", proof.RunID, existingRef, existingKind)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE exit_proofs
			SET exit_proof_ref = ?, root_pid = ?, pgid = ?, start_time_us = ?,
				proof_kind = ?, exit_code = ?, term_signal = ?, census_json = ?, signals_sent_json = ?, verified_at = ?
			WHERE run_id = ? AND proof_kind = ?`,
			proof.ExitProofRef, proof.RootPID, proof.PGID, proof.StartTimeUS,
			proof.ProofKind, proof.ExitCode, nullableString(proof.TermSignal),
			proof.CensusJSON, proof.SignalsSentJSON, ts, proof.RunID, ProofKindUnverifiable,
		); err != nil {
			return fmt.Errorf("upgrade unverifiable exit_proof: %w", err)
		}
	default:
		return fmt.Errorf("query existing exit_proof: %w", epErr)
	}

	if proof.ProofKind == ProofKindUnverifiable {
		// INV-05: unverifiable -> frozen immediately (bypassing 3-failure threshold), retain lease/port/ACP slot.
		if _, err := tx.ExecContext(ctx, `
			UPDATE runs
			SET liveness = ?,
				exit_proof_ref = ?,
				active_slot_held = 1
			WHERE run_id = ?`,
			LivenessUnverifiable, proof.ExitProofRef, proof.RunID,
		); err != nil {
			return fmt.Errorf("mark run unverifiable: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE worktree_leases SET state = 'frozen', updated_at = ? WHERE ticket_id = ? AND state != 'released'`, ts, proof.TicketID); err != nil {
			return fmt.Errorf("freeze worktree_lease: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE port_allocations SET state = 'frozen' WHERE ticket_id = ? AND state != 'released'`, proof.TicketID); err != nil {
			return fmt.Errorf("freeze port_allocations: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE acp_pool_slots SET state = 'frozen', updated_at = ? WHERE holder_run_id = ? OR holder_ticket_id = ?`, ts, proof.RunID, proof.TicketID); err != nil {
			return fmt.Errorf("freeze acp_pool_slots: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE interaction_requests SET state = 'invalidated', resolved_at = ? WHERE run_id = ? AND state = 'pending'`, ts, proof.RunID); err != nil {
			return fmt.Errorf("invalidate interactions on freeze: %w", err)
		}

		if ticketStatus != StatusFrozen {
			if err := ValidateTransition(ticketStatus, StatusFrozen); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE tickets SET status = ?, updated_at = ? WHERE ticket_id = ?`, StatusFrozen, ts, proof.TicketID); err != nil {
				return fmt.Errorf("freeze ticket %s: %w", proof.TicketID, err)
			}
			frozen := StatusFrozen
			if err := insertRunEventTx(ctx, tx, "", proof.TicketID, &proof.RunID, "TICKET_FROZEN_UNVERIFIABLE_EXIT", &ticketStatus, &frozen, map[string]any{
				"exit_proof_ref": proof.ExitProofRef,
				"escalate_to":    "Jiachen",
			}, ts); err != nil {
				return err
			}
		}

		if err := enqueueFreezeEscalationTx(ctx, tx, proof.TicketID, proof.RunID, proof.ExitProofRef, ts); err != nil {
			return err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `
			UPDATE runs
			SET liveness = ?,
				exit_proof_ref = ?,
				exit_code = ?,
				term_signal = ?,
				active_slot_held = 0,
				ended_at = COALESCE(ended_at, ?)
			WHERE run_id = ?`,
			LivenessExitProven, proof.ExitProofRef, proof.ExitCode, nullableString(proof.TermSignal), ts, proof.RunID,
		); err != nil {
			return fmt.Errorf("mark run exit_proven: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE interaction_requests SET state = 'invalidated', resolved_at = ? WHERE run_id = ? AND state = 'pending'`, ts, proof.RunID); err != nil {
			return fmt.Errorf("invalidate pending interactions on exit: %w", err)
		}
		if err := releaseRunResourcesTx(ctx, tx, proof.RunID, ts); err != nil {
			return err
		}
		if err := insertRunEventTx(ctx, tx, "", proof.TicketID, &proof.RunID, "RUN_EXIT_PROVEN", nil, nil, map[string]any{
			"exit_proof_ref": proof.ExitProofRef,
			"proof_kind":     proof.ProofKind,
		}, ts); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func releaseRunResourcesTx(ctx context.Context, tx *sql.Tx, runID, ts string) error {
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
		return fmt.Errorf("release acp_pool_slot for run %s: %w", runID, err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE worktree_leases
		SET holder_run_id = NULL,
			state = CASE WHEN state = 'frozen' THEN 'active' ELSE state END,
			updated_at = ?
		WHERE holder_run_id = ?`, ts, runID); err != nil {
		return fmt.Errorf("clear worktree_lease holder_run_id: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE port_allocations
		SET holder_run_id = NULL,
			state = CASE WHEN state = 'frozen' THEN 'reserved' ELSE state END
		WHERE holder_run_id = ?`, runID); err != nil {
		return fmt.Errorf("clear port_allocations holder_run_id: %w", err)
	}
	return nil
}

func enqueueFreezeEscalationTx(ctx context.Context, tx *sql.Tx, ticketID, runID, exitProofRef, ts string) error {
	payload := map[string]any{
		"ticket_id":             ticketID,
		"run_id":                runID,
		"exit_proof_ref":        exitProofRef,
		"status":                StatusFrozen,
		"liveness":              LivenessUnverifiable,
		"escalate_to":           "Jiachen",
		"bypass_3_failure_rule": true,
		"reason":                "unverifiable_process_tree_exit",
	}
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal freeze escalation payload: %w", err)
	}
	sum := sha256.Sum256(rawJSON)
	payloadSHA := hex.EncodeToString(sum[:])
	eventKey := fmt.Sprintf("escalation:frozen:%s:%s:%s", ticketID, runID, exitProofRef)

	if _, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO ledger_outbox (
			event_key, ticket_id, target_repo, projection_kind,
			sanitized_payload_json, payload_sha256, state, attempts, created_at
		) VALUES (?, ?, 'moretea-egg/linger-hq', 'escalation', ?, ?, 'pending', 0, ?)`,
		eventKey, ticketID, string(rawJSON), payloadSHA, ts,
	); err != nil {
		return fmt.Errorf("insert freeze escalation outbox: %w", err)
	}
	return nil
}

// UnfreezeTicket transitions a frozen ticket to retry_pending or paused ONLY if its current run
// now has exit_proven and a fresh authorization_ref is provided.
func (s *Store) UnfreezeTicket(ctx context.Context, ticketID, toStatus, authorizationRef, reason string) error {
	if strings.TrimSpace(ticketID) == "" || strings.TrimSpace(authorizationRef) == "" {
		return fmt.Errorf("ticket_id and authorization_ref are required")
	}
	if toStatus != StatusRetryPending && toStatus != StatusPaused {
		return fmt.Errorf("%w: frozen can only transition to retry_pending or paused (got %s)", ErrIllegalStatusTransition, toStatus)
	}

	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate UnfreezeTicket: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var status string
	var currentRunID sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT status, current_run_id FROM tickets WHERE ticket_id = ?`, ticketID).Scan(&status, &currentRunID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s", ErrTicketNotFound, ticketID)
	}
	if err != nil {
		return fmt.Errorf("query ticket %s: %w", ticketID, err)
	}
	if status != StatusFrozen {
		return fmt.Errorf("%w: ticket %s status is %s, not frozen", ErrIllegalStatusTransition, ticketID, status)
	}
	if currentRunID.Valid && currentRunID.String != "" {
		var liveness string
		if err := tx.QueryRowContext(ctx, `SELECT liveness FROM runs WHERE run_id = ?`, currentRunID.String).Scan(&liveness); err != nil {
			return fmt.Errorf("query run liveness: %w", err)
		}
		if liveness != LivenessExitProven {
			return fmt.Errorf("%w: run %s liveness=%s", ErrPriorRunMissingExitProof, currentRunID.String, liveness)
		}
	}

	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `
		UPDATE tickets
		SET status = ?, latest_authorization_ref = ?, updated_at = ?
		WHERE ticket_id = ?`, toStatus, authorizationRef, ts, ticketID); err != nil {
		return fmt.Errorf("unfreeze ticket %s: %w", ticketID, err)
	}

	var runPtr *string
	if currentRunID.Valid && currentRunID.String != "" {
		r := currentRunID.String
		runPtr = &r
	}
	frozen := StatusFrozen
	if err := insertRunEventTx(ctx, tx, "", ticketID, runPtr, "TICKET_UNFROZEN", &frozen, &toStatus, map[string]any{
		"authorization_ref": authorizationRef,
		"reason":            reason,
	}, ts); err != nil {
		return err
	}
	return tx.Commit()
}

// PromoteNextACPWaiter claims the oldest waiting entry from acp_wait_queue when a slot in
// acp_pool_slots is free, atomically creating its run and updating mutation_receipts.
func (s *Store) PromoteNextACPWaiter(ctx context.Context) (*AdmissionResult, *DispatchRequest, error) {
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("begin immediate PromoteNextACPWaiter: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var freeSlot int
	err = tx.QueryRowContext(ctx, `SELECT slot_id FROM acp_pool_slots WHERE state = 'free' ORDER BY slot_id ASC LIMIT 1`).Scan(&freeSlot)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("query free acp_pool_slot: %w", err)
	}

	var queueID int64
	var ticketID, stage, requestID, payloadHash string
	err = tx.QueryRowContext(ctx, `
		SELECT queue_id, ticket_id, stage, request_id, payload_hash
		FROM acp_wait_queue
		WHERE status = 'waiting'
		ORDER BY queue_id ASC
		LIMIT 1`).Scan(&queueID, &ticketID, &stage, &requestID, &payloadHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("query acp_wait_queue: %w", err)
	}

	// Reconstruct the stored DispatchRequest from the matching ACP_WAIT_ENQUEUED event.
	rows, err := tx.QueryContext(ctx, `
		SELECT payload_json
		FROM run_events
		WHERE ticket_id = ? AND event_type = 'ACP_WAIT_ENQUEUED'
		ORDER BY event_id DESC`, ticketID)
	if err != nil {
		return nil, nil, fmt.Errorf("query ACP_WAIT_ENQUEUED event: %w", err)
	}
	var req *DispatchRequest
	for rows.Next() {
		var raw string
		if sErr := rows.Scan(&raw); sErr != nil {
			_ = rows.Close()
			return nil, nil, sErr
		}
		var env struct {
			RequestID       string          `json:"request_id"`
			DispatchRequest DispatchRequest `json:"dispatch_request"`
		}
		if uErr := json.Unmarshal([]byte(raw), &env); uErr == nil && env.RequestID == requestID {
			req = &env.DispatchRequest
			break
		}
	}
	_ = rows.Close()
	if req == nil {
		return nil, nil, fmt.Errorf("missing dispatch_request payload for queued request_id=%s", requestID)
	}

	var callerFP string
	err = tx.QueryRowContext(ctx, `SELECT caller_fingerprint FROM mutation_receipts WHERE request_id = ?`, requestID).Scan(&callerFP)
	if err != nil {
		callerFP = "devscheduler:default"
	}
	var ticketStatus string
	err = tx.QueryRowContext(ctx, `SELECT status FROM tickets WHERE ticket_id = ?`, ticketID).Scan(&ticketStatus)
	if err != nil {
		return nil, nil, fmt.Errorf("query queued ticket %s: %w", ticketID, err)
	}

	ts := nowRFC3339()
	var leaseRef string
	var appPort, pwPort *int
	if strings.TrimSpace(req.WorktreePath) != "" || req.ReserveResources {
		leaseRef, err = s.reserveWorktreeLeaseTx(ctx, tx, *req, ts)
		if err != nil {
			return nil, nil, err
		}
		ap, pp, err := s.reserveTicketPortsTx(ctx, tx, *req, leaseRef, ts)
		if err != nil {
			return nil, nil, err
		}
		appPort = &ap
		pwPort = &pp
	} else {
		appPort = req.WorktreePort
		pwPort = req.PlaywrightPort
	}

	res, err := s.insertAdmittedRunTx(ctx, tx, *req, payloadHash, callerFP, ticketStatus, leaseRef, appPort, pwPort, &freeSlot, ts)
	if err != nil {
		return nil, nil, err
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE acp_wait_queue
		SET status = 'dispatched', dequeued_at = ?
		WHERE queue_id = ?`, ts, queueID); err != nil {
		return nil, nil, fmt.Errorf("mark acp_wait_queue dispatched: %w", err)
	}

	if err := insertRunEventTx(ctx, tx, "", ticketID, &res.RunID, "ACP_WAIT_PROMOTED", nil, nil, map[string]any{
		"queue_id":   queueID,
		"slot_id":    freeSlot,
		"request_id": requestID,
	}, ts); err != nil {
		return nil, nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("commit PromoteNextACPWaiter: %w", err)
	}
	return &res, req, nil
}
