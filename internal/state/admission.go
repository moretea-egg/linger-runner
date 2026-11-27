package state

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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
	ErrInvalidDispatchRequest      = errors.New("invalid dispatch request")
	ErrInvalidSpawnState           = errors.New("invalid spawn intent state transition")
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
	AuthorizationRef  string   `json:"authorization_ref"`
	SpecVersion       string   `json:"spec_version"`
	CommitSHA         string   `json:"commit_sha"`
	RepoPath          string   `json:"repo_path"`
	WorktreePath      string   `json:"worktree_path,omitempty"`
	WorktreePort      *int     `json:"worktree_port,omitempty"`
	BranchName        string   `json:"branch_name,omitempty"`
	ChunkRefs         []string `json:"chunk_refs,omitempty"`
	IsRetry           bool     `json:"is_retry,omitempty"`
	PriorExitProofRef string   `json:"prior_exit_proof_ref,omitempty"`
	CarryOverDialogue bool     `json:"carry_over_dialogue,omitempty"`
	// RequestedAt is a transient transport timestamp stripped prior to payload hashing.
	RequestedAt string `json:"requested_at,omitempty"`
}

// AdmissionResult describes the outcome of Phase A atomic admission.
type AdmissionResult struct {
	Admitted         bool   `json:"admitted"`
	IdempotentReplay bool   `json:"idempotent_replay"`
	TicketID         string `json:"ticket_id"`
	RunID            string `json:"run_id"`
	RequestID        string `json:"request_id"`
	PayloadHash      string `json:"payload_hash"`
	Status           string `json:"status"`
	Liveness         string `json:"liveness"`
	SpawnIntentState string `json:"spawn_intent_state"`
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
			// Record rejection audit event safely when the ticket already exists; never mutate receipts or runs.
			if existingTicketID != "" {
				var exists int
				if qErr := tx.QueryRowContext(ctx, `SELECT 1 FROM tickets WHERE ticket_id = ?`, existingTicketID).Scan(&exists); qErr == nil {
					_ = insertRunEventTx(ctx, tx, "", existingTicketID, nil, "RUN_ADMISSION_REJECTED", nil, nil, map[string]any{
						"reason":               "request_payload_mismatch",
						"request_id":           req.RequestID,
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

	// 2. Cross-stage dialogue carryover guard (INV-09 / R5-15).
	if req.CarryOverDialogue {
		return AdmissionResult{}, ErrCrossStageDialogueForbidden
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

	// 5. Enforce single active run per ticket (INV-02).
	var activeRunID string
	err = tx.QueryRowContext(ctx, `SELECT run_id FROM runs WHERE ticket_id = ? AND active_slot_held = 1 LIMIT 1`, req.TicketID).Scan(&activeRunID)
	if err == nil {
		return AdmissionResult{}, fmt.Errorf("%w: ticket_id=%s active_run_id=%s", ErrActiveRunExists, req.TicketID, activeRunID)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return AdmissionResult{}, fmt.Errorf("check active run: %w", err)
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

	// 9. Create ticket if new (current_run_id=NULL first to respect FK tickets <-> runs),
	// insert run in intent_recorded, link ticket -> run, record mutation_receipt & run_events.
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
			repo_path, worktree_path, worktree_port, spec_version, commit_sha,
			chunk_refs_json, evidence_paths_json, request_id, payload_hash, authorization_ref,
			prior_exit_proof_ref, liveness, spawn_intent_state, active_slot_held, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, 1, ?)`,
		runID, req.TicketID, req.Stage, req.ExecutionRole,
		nullableString(req.WorkerCLI), nullableString(req.Model), nullableString(req.AuthorFamily),
		req.RepoPath, nullableString(req.WorktreePath), nullableInt(req.WorktreePort),
		req.SpecVersion, req.CommitSHA, string(chunkRefsBytes),
		req.RequestID, payloadHash, req.AuthorizationRef,
		nullableString(req.PriorExitProofRef),
		LivenessNotStarted, SpawnIntentRecorded, ts,
	)
	if err != nil {
		return AdmissionResult{}, fmt.Errorf("insert run %s: %w", runID, err)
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

	_, err = tx.ExecContext(ctx, `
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
	)
	if err != nil {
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
	}
	resJSON, err := json.Marshal(res)
	if err != nil {
		return AdmissionResult{}, fmt.Errorf("marshal admission result: %w", err)
	}

	callerFP := strings.TrimSpace(req.CallerFingerprint)
	if callerFP == "" {
		callerFP = "devscheduler:default"
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO mutation_receipts (
			request_id, caller_fingerprint, method, payload_hash, state,
			ticket_id, run_id, response_json, created_at, updated_at
		) VALUES (?, ?, 'admit', ?, 'pending', ?, ?, ?, ?, ?)`,
		req.RequestID, callerFP, payloadHash, req.TicketID, runID, string(resJSON), ts, ts,
	)
	if err != nil {
		return AdmissionResult{}, fmt.Errorf("insert mutation_receipt %s: %w", req.RequestID, err)
	}

	running := StatusRunning
	if err := insertRunEventTx(ctx, tx, "", req.TicketID, &runID, "RUN_ADMITTED_PHASE_A", &ticketStatus, &running, map[string]any{
		"request_id":   req.RequestID,
		"payload_hash": payloadHash,
		"stage":        req.Stage,
	}, ts); err != nil {
		return AdmissionResult{}, err
	}

	if err := tx.Commit(); err != nil {
		return AdmissionResult{}, fmt.Errorf("commit admission: %w", err)
	}
	return res, nil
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
// releases the active slot, and updates the mutation_receipt to completed.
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
// the run stays active-slot-held with liveness=unverifiable and the ticket transitions to frozen.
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

	if proof.ProofKind == ProofKindUnverifiable {
		// INV-05: unverifiable -> frozen, keep active slot held and block redispatch/cleanup.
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
			}, ts); err != nil {
				return err
			}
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
		if err := insertRunEventTx(ctx, tx, "", proof.TicketID, &proof.RunID, "RUN_EXIT_PROVEN", nil, nil, map[string]any{
			"exit_proof_ref": proof.ExitProofRef,
			"proof_kind":     proof.ProofKind,
		}, ts); err != nil {
			return err
		}
	}

	return tx.Commit()
}
