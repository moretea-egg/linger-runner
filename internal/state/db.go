// Package state implements the 03 explicit SQLite WAL state store, state machine,
// two-phase atomic run admission, and deduplicated dual counters.
package state

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/moretea-egg/linger-runner/schemas"
)

//go:embed schema.sql
var schemaSQL string

// Sentinel query errors.
var (
	ErrTicketNotFound      = errors.New("ticket not found")
	ErrRunNotFound         = errors.New("run not found")
	ErrInteractionNotFound = errors.New("pending interaction request not found")
)

// HomeLayout describes the controlled 0700 directory tree of a linger-runner home.
type HomeLayout struct {
	Root             string `json:"root"`
	ConfigDir        string `json:"config_dir"`
	LocksDir         string `json:"locks_dir"`
	RunCtlDir        string `json:"run_ctl_dir"`
	ArtifactsDir     string `json:"artifacts_dir"`
	WorktreesDir     string `json:"worktrees_dir"`
	EvalCheckoutsDir string `json:"eval_checkouts_dir"`
	TmpDir           string `json:"tmp_dir"`
	OutboxDir        string `json:"outbox_dir"`
	DBPath           string `json:"db_path"`
	PolicyPath       string `json:"policy_path"`
}

// PragmaStatus reports live SQLite WAL configuration on an opened connection.
type PragmaStatus struct {
	JournalMode string `json:"journal_mode"`
	Synchronous int    `json:"synchronous"`
	ForeignKeys int    `json:"foreign_keys"`
	BusyTimeout int    `json:"busy_timeout"`
}

// TicketState27 mirrors the exact 27-column v_ticket_state_27 view from r5 section 5.2.
type TicketState27 struct {
	TicketID          string   `json:"ticket_id"`
	RepoPath          string   `json:"repo_path"`
	WorktreePath      *string  `json:"worktree_path"`
	WorktreePort      *int     `json:"worktree_port"`
	Stage             *string  `json:"stage"`
	ExecutionRole     *string  `json:"execution_role"`
	RunID             *string  `json:"run_id"`
	WorkerCLI         *string  `json:"worker_cli"`
	Model             *string  `json:"model"`
	SessionRef        *string  `json:"session_ref"`
	SpecVersion       string   `json:"spec_version"`
	CommitSHA         string   `json:"commit_sha"`
	CandidateSHA      *string  `json:"candidate_sha"`
	ChunkRefs         []string `json:"chunk_refs"`
	EvidencePaths     []string `json:"evidence_paths"`
	RequestID         *string  `json:"request_id"`
	PayloadHash       *string  `json:"payload_hash"`
	AuthorizationRef  string   `json:"authorization_ref"`
	Status            string   `json:"status"`
	Liveness          string   `json:"liveness"`
	ProcessRef        *string  `json:"process_ref"`
	LeaseRef          *string  `json:"lease_ref"`
	ExitProofRef      *string  `json:"exit_proof_ref"`
	InfraFailureCount int      `json:"infra_failure_count"`
	FixRoundCount     int      `json:"fix_round_count"`
	FaultRef          *string  `json:"fault_ref"`
	FixRoundRef       *string  `json:"fix_round_ref"`
}

// RunRecord captures the persisted row of a dispatched run from runs.
type RunRecord struct {
	RunID                 string   `json:"run_id"`
	TicketID              string   `json:"ticket_id"`
	Stage                 string   `json:"stage"`
	ExecutionRole         string   `json:"execution_role"`
	WorkerCLI             *string  `json:"worker_cli,omitempty"`
	Model                 *string  `json:"model,omitempty"`
	AuthorFamily          *string  `json:"author_family,omitempty"`
	SessionRef            *string  `json:"session_ref,omitempty"`
	RepoPath              string   `json:"repo_path"`
	WorktreePath          *string  `json:"worktree_path,omitempty"`
	WorktreePort          *int     `json:"worktree_port,omitempty"`
	SpecVersion           string   `json:"spec_version"`
	CommitSHA             string   `json:"commit_sha"`
	CandidateSHA          *string  `json:"candidate_sha,omitempty"`
	ChunkRefs             []string `json:"chunk_refs"`
	EvidencePaths         []string `json:"evidence_paths"`
	RequestID             string   `json:"request_id"`
	PayloadHash           string   `json:"payload_hash"`
	AuthorizationRef      string   `json:"authorization_ref"`
	PriorExitProofRef     *string  `json:"prior_exit_proof_ref,omitempty"`
	Liveness              string   `json:"liveness"`
	SpawnIntentState      string   `json:"spawn_intent_state"`
	ActiveSlotHeld        bool     `json:"active_slot_held"`
	ProcessRef            *string  `json:"process_ref,omitempty"`
	LeaseRef              *string  `json:"lease_ref,omitempty"`
	ExitProofRef          *string  `json:"exit_proof_ref,omitempty"`
	FaultRef              *string  `json:"fault_ref,omitempty"`
	FixRoundRef           *string  `json:"fix_round_ref,omitempty"`
	SemanticFailureReason *string  `json:"semantic_failure_reason,omitempty"`
	ExitCode              *int     `json:"exit_code,omitempty"`
	TermSignal            *string  `json:"term_signal,omitempty"`
	LastValidFrameAt      *string  `json:"last_valid_frame_at,omitempty"`
	CreatedAt             string   `json:"created_at"`
	StartedAt             *string  `json:"started_at,omitempty"`
	EndedAt               *string  `json:"ended_at,omitempty"`
}

// InteractionRecord represents a row in interaction_requests.
type InteractionRecord struct {
	InteractionID       string  `json:"interaction_id"`
	TicketID            string  `json:"ticket_id"`
	Stage               string  `json:"stage"`
	ExecutionRole       string  `json:"execution_role"`
	RunID               string  `json:"run_id"`
	ToolCallID          string  `json:"tool_call_id"`
	RequestKind         string  `json:"request_kind"`
	RedactedContextJSON string  `json:"redacted_context_json"`
	AllowedOptionsJSON  string  `json:"allowed_options_json"`
	SecurityWarning     *string `json:"security_warning,omitempty"`
	State               string  `json:"state"`
	SelectedOptionID    *string `json:"selected_option_id,omitempty"`
	HumanReceiptJSON    *string `json:"human_receipt_json,omitempty"`
	AuthorizationRef    *string `json:"authorization_ref,omitempty"`
	CreatedAt           string  `json:"created_at"`
	ResolvedAt          *string `json:"resolved_at,omitempty"`
}

// ACPSlotRecord mirrors a row in acp_pool_slots (slots 1..4).
type ACPSlotRecord struct {
	SlotID           int     `json:"slot_id"`
	HolderTicketID   *string `json:"holder_ticket_id,omitempty"`
	HolderRunID      *string `json:"holder_run_id,omitempty"`
	HolderStage      *string `json:"holder_stage,omitempty"`
	HolderSessionRef *string `json:"holder_session_ref,omitempty"`
	State            string  `json:"state"`
	AcquiredAt       *string `json:"acquired_at,omitempty"`
	UpdatedAt        string  `json:"updated_at"`
}

// ACPWaitQueueEntry mirrors a row in acp_wait_queue.
type ACPWaitQueueEntry struct {
	QueueID     int64   `json:"queue_id"`
	TicketID    string  `json:"ticket_id"`
	Stage       string  `json:"stage"`
	RequestID   string  `json:"request_id"`
	PayloadHash string  `json:"payload_hash"`
	Status      string  `json:"status"`
	EnqueuedAt  string  `json:"enqueued_at"`
	DequeuedAt  *string `json:"dequeued_at,omitempty"`
}

// WorktreeLeaseRecord mirrors a row in worktree_leases.
type WorktreeLeaseRecord struct {
	LeaseRef       string  `json:"lease_ref"`
	TicketID       string  `json:"ticket_id"`
	RepoPath       string  `json:"repo_path"`
	WorktreePath   string  `json:"worktree_path"`
	BranchName     string  `json:"branch_name"`
	HolderRunID    *string `json:"holder_run_id,omitempty"`
	State          string  `json:"state"`
	EnvCowVerified bool    `json:"env_cow_verified"`
	TrustPreseeded bool    `json:"trust_preseeded"`
	DirtyRetained  bool    `json:"dirty_retained"`
	AcquiredAt     string  `json:"acquired_at"`
	UpdatedAt      string  `json:"updated_at"`
	ReleasedAt     *string `json:"released_at,omitempty"`
}

// PortAllocationRecord mirrors a row in port_allocations.
type PortAllocationRecord struct {
	WorktreePort int     `json:"worktree_port"`
	Purpose      string  `json:"purpose"`
	TicketID     string  `json:"ticket_id"`
	LeaseRef     string  `json:"lease_ref"`
	HolderRunID  *string `json:"holder_run_id,omitempty"`
	State        string  `json:"state"`
	AllocatedAt  string  `json:"allocated_at"`
	ReleasedAt   *string `json:"released_at,omitempty"`
}

// OutboxSummary mirrors a sanitized ledger_outbox entry for pool/status inspection.
type OutboxSummary struct {
	OutboxID          int64   `json:"outbox_id"`
	EventKey          string  `json:"event_key"`
	TicketID          string  `json:"ticket_id"`
	TargetRepo        string  `json:"target_repo"`
	TargetIssueNumber *int    `json:"target_issue_number,omitempty"`
	ProjectionKind    string  `json:"projection_kind"`
	PayloadSHA256     string  `json:"payload_sha256"`
	State             string  `json:"state"`
	Attempts          int     `json:"attempts"`
	CreatedAt         string  `json:"created_at"`
	AckedAt           *string `json:"acked_at,omitempty"`
}

// PoolSnapshot aggregates pool, lease, port, and outbox state for status --pool.
type PoolSnapshot struct {
	ACPPoolSlots    []ACPSlotRecord        `json:"acp_pool_slots"`
	ACPWaitQueue    []ACPWaitQueueEntry    `json:"acp_wait_queue"`
	WorktreeLeases  []WorktreeLeaseRecord  `json:"worktree_leases"`
	PortAllocations []PortAllocationRecord `json:"port_allocations"`
	LedgerOutbox    []OutboxSummary        `json:"ledger_outbox"`
}

// ArtifactManifestInput defines fields for inserting an artifact_manifests record.
type ArtifactManifestInput struct {
	ArtifactID        string
	TicketID          string
	RunID             string
	Stage             string
	ArtifactKind      string
	SpecVersion       string
	CommitSHA         string
	CandidateSHA      string
	ProducerFamily    string
	RelPath           string
	SHA256            string
	ManifestJSON      string
	RedactionVerified bool
}

// Store wraps the single-writer SQLite WAL handle for 03 state transitions.
type Store struct {
	db          *sql.DB
	dbPath      string
	mu          sync.RWMutex
	portAvailFn func(int) bool
}

// LayoutForHome returns the expected directory paths beneath homeDir without creating them.
func LayoutForHome(homeDir string) (*HomeLayout, error) {
	trimmed := strings.TrimSpace(homeDir)
	if trimmed == "" {
		return nil, fmt.Errorf("home directory path cannot be empty")
	}
	absHome, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("resolve home directory: %w", err)
	}
	return &HomeLayout{
		Root:             absHome,
		ConfigDir:        filepath.Join(absHome, "config"),
		LocksDir:         filepath.Join(absHome, "locks"),
		RunCtlDir:        filepath.Join(absHome, "run-ctl"),
		ArtifactsDir:     filepath.Join(absHome, "artifacts"),
		WorktreesDir:     filepath.Join(absHome, "worktrees"),
		EvalCheckoutsDir: filepath.Join(absHome, "eval-checkouts"),
		TmpDir:           filepath.Join(absHome, "tmp"),
		OutboxDir:        filepath.Join(absHome, "outbox"),
		DBPath:           filepath.Join(absHome, "state.db"),
		PolicyPath:       filepath.Join(absHome, "config", "policy.r5.json"),
	}, nil
}

// InitHome creates the 0700 home layout, seeds policy.r5.json (0444), initializes state.db (0600),
// and applies the complete WAL DDL schema.
func InitHome(ctx context.Context, homeDir string) (*HomeLayout, *Store, error) {
	layout, err := LayoutForHome(homeDir)
	if err != nil {
		return nil, nil, err
	}

	dirs := []string{
		layout.Root,
		layout.ConfigDir,
		layout.LocksDir,
		layout.RunCtlDir,
		layout.ArtifactsDir,
		layout.WorktreesDir,
		layout.EvalCheckoutsDir,
		layout.TmpDir,
		layout.OutboxDir,
		filepath.Join(layout.OutboxDir, "failed-payloads"),
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, nil, fmt.Errorf("create directory %s: %w", dir, err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, nil, fmt.Errorf("chmod 0700 %s: %w", dir, err)
		}
	}

	if err := syncReadOnlyPolicy(layout.PolicyPath, schemas.PolicyR5JSON); err != nil {
		return nil, nil, err
	}

	store, err := OpenStore(ctx, layout.DBPath)
	if err != nil {
		return nil, nil, err
	}

	if _, err := store.db.ExecContext(ctx, schemaSQL); err != nil {
		_ = store.Close()
		return nil, nil, fmt.Errorf("apply state.db schema: %w", err)
	}

	if err := os.Chmod(layout.DBPath, 0o600); err != nil {
		_ = store.Close()
		return nil, nil, fmt.Errorf("chmod 0600 %s: %w", layout.DBPath, err)
	}

	pragmas, err := store.CheckPragmas(ctx)
	if err != nil {
		_ = store.Close()
		return nil, nil, err
	}
	if !strings.EqualFold(pragmas.JournalMode, "wal") || pragmas.Synchronous != 2 || pragmas.ForeignKeys != 1 || pragmas.BusyTimeout < 5000 {
		_ = store.Close()
		return nil, nil, fmt.Errorf("unexpected sqlite pragmas after init: %+v", pragmas)
	}

	return layout, store, nil
}

func syncReadOnlyPolicy(policyPath string, content []byte) error {
	existing, err := os.ReadFile(policyPath)
	if err == nil && bytes.Equal(existing, content) {
		if chmodErr := os.Chmod(policyPath, 0o444); chmodErr != nil {
			return fmt.Errorf("chmod 0444 %s: %w", policyPath, chmodErr)
		}
		return nil
	}
	if err == nil {
		if chmodErr := os.Chmod(policyPath, 0o600); chmodErr != nil {
			return fmt.Errorf("prepare overwrite %s: %w", policyPath, chmodErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", policyPath, err)
	}

	tmpPath := policyPath + ".tmp"
	if err := os.WriteFile(tmpPath, content, 0o444); err != nil {
		return fmt.Errorf("write %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, policyPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename %s: %w", policyPath, err)
	}
	if err := os.Chmod(policyPath, 0o444); err != nil {
		return fmt.Errorf("chmod 0444 %s: %w", policyPath, err)
	}
	return nil
}

// OpenStore opens a SQLite WAL database configured for single-writer BEGIN IMMEDIATE serialization.
func OpenStore(ctx context.Context, dbPath string) (*Store, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" {
		return nil, fmt.Errorf("db path cannot be empty")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("resolve db path: %w", err)
	}

	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(FULL)")
	q.Add("_pragma", "foreign_keys(ON)")
	q.Set("_txlock", "immediate")

	dsn := (&url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(absPath),
		RawQuery: q.Encode(),
	}).String()

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", absPath, err)
	}
	// Single-writer connection eliminates in-process SQLITE_BUSY contention while preserving
	// deterministic BEGIN IMMEDIATE behavior across concurrent goroutines.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite %s: %w", absPath, err)
	}

	return &Store{
		db:          db,
		dbPath:      absPath,
		portAvailFn: defaultPortAvailable,
	}, nil
}

// SetPortAvailabilityChecker injects a host OS port-probe helper (primarily for tests).
func (s *Store) SetPortAvailabilityChecker(fn func(int) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.portAvailFn = defaultPortAvailable
		return
	}
	s.portAvailFn = fn
}

func (s *Store) checkPortAvailable(port int) bool {
	s.mu.RLock()
	fn := s.portAvailFn
	s.mu.RUnlock()
	if fn == nil {
		return defaultPortAvailable(port)
	}
	return fn(port)
}

func defaultPortAvailable(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// DB exposes the underlying *sql.DB handle.
func (s *Store) DB() *sql.DB {
	return s.db
}

// DBPath returns the canonicalized database file path.
func (s *Store) DBPath() string {
	return s.dbPath
}

// Close closes the underlying database connection pool.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// BeginImmediate begins a SQLite BEGIN IMMEDIATE transaction (via _txlock=immediate on DSN).
func (s *Store) BeginImmediate(ctx context.Context) (*sql.Tx, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("store is closed")
	}
	return s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
}

// CheckPragmas verifies journal_mode, synchronous, foreign_keys, and busy_timeout on the live DB.
func (s *Store) CheckPragmas(ctx context.Context) (PragmaStatus, error) {
	var p PragmaStatus
	if err := s.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&p.JournalMode); err != nil {
		return p, fmt.Errorf("query journal_mode: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&p.Synchronous); err != nil {
		return p, fmt.Errorf("query synchronous: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&p.ForeignKeys); err != nil {
		return p, fmt.Errorf("query foreign_keys: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&p.BusyTimeout); err != nil {
		return p, fmt.Errorf("query busy_timeout: %w", err)
	}
	return p, nil
}

// ACPSlotCount returns the number of rows in acp_pool_slots (expected 4).
func (s *Store) ACPSlotCount(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM acp_pool_slots`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count acp_pool_slots: %w", err)
	}
	return count, nil
}

// ViewColumns returns the column names exposed by v_ticket_state_27 in declaration order.
func (s *Store) ViewColumns(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(v_ticket_state_27)`)
	if err != nil {
		return nil, fmt.Errorf("pragma table_info(v_ticket_state_27): %w", err)
	}
	defer rows.Close()

	var cols []string
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return nil, fmt.Errorf("scan table_info: %w", err)
		}
		cols = append(cols, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate table_info: %w", err)
	}
	return cols, nil
}

// GetTicketState27 reads all 27 logical fields for ticketID from v_ticket_state_27.
func (s *Store) GetTicketState27(ctx context.Context, ticketID string) (*TicketState27, error) {
	if strings.TrimSpace(ticketID) == "" {
		return nil, fmt.Errorf("ticket_id cannot be empty")
	}

	const q = `
		SELECT
			ticket_id, repo_path, worktree_path, worktree_port,
			stage, execution_role, run_id, worker_cli, model, session_ref,
			spec_version, commit_sha, candidate_sha, chunk_refs, evidence_paths,
			request_id, payload_hash, authorization_ref, status, liveness,
			process_ref, lease_ref, exit_proof_ref,
			infra_failure_count, fix_round_count, fault_ref, fix_round_ref
		FROM v_ticket_state_27
		WHERE ticket_id = ?`

	var out TicketState27
	var worktreePath, stage, executionRole, runID, workerCLI, model, sessionRef sql.NullString
	var worktreePort sql.NullInt64
	var candidateSHA, chunkRefsJSON, evidencePathsJSON sql.NullString
	var requestID, payloadHash, processRef, leaseRef, exitProofRef, faultRef, fixRoundRef sql.NullString

	err := s.db.QueryRowContext(ctx, q, ticketID).Scan(
		&out.TicketID, &out.RepoPath, &worktreePath, &worktreePort,
		&stage, &executionRole, &runID, &workerCLI, &model, &sessionRef,
		&out.SpecVersion, &out.CommitSHA, &candidateSHA, &chunkRefsJSON, &evidencePathsJSON,
		&requestID, &payloadHash, &out.AuthorizationRef, &out.Status, &out.Liveness,
		&processRef, &leaseRef, &exitProofRef,
		&out.InfraFailureCount, &out.FixRoundCount, &faultRef, &fixRoundRef,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTicketNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query v_ticket_state_27 for %s: %w", ticketID, err)
	}

	out.WorktreePath = nullStringPtr(worktreePath)
	out.WorktreePort = nullIntPtr(worktreePort)
	out.Stage = nullStringPtr(stage)
	out.ExecutionRole = nullStringPtr(executionRole)
	out.RunID = nullStringPtr(runID)
	out.WorkerCLI = nullStringPtr(workerCLI)
	out.Model = nullStringPtr(model)
	out.SessionRef = nullStringPtr(sessionRef)
	out.CandidateSHA = nullStringPtr(candidateSHA)
	out.RequestID = nullStringPtr(requestID)
	out.PayloadHash = nullStringPtr(payloadHash)
	out.ProcessRef = nullStringPtr(processRef)
	out.LeaseRef = nullStringPtr(leaseRef)
	out.ExitProofRef = nullStringPtr(exitProofRef)
	out.FaultRef = nullStringPtr(faultRef)
	out.FixRoundRef = nullStringPtr(fixRoundRef)

	out.ChunkRefs, err = decodeStringSliceJSON(chunkRefsJSON.String)
	if err != nil {
		return nil, fmt.Errorf("decode chunk_refs for %s: %w", ticketID, err)
	}
	out.EvidencePaths, err = decodeStringSliceJSON(evidencePathsJSON.String)
	if err != nil {
		return nil, fmt.Errorf("decode evidence_paths for %s: %w", ticketID, err)
	}

	return &out, nil
}

// GetRun returns the persisted RunRecord for runID.
func (s *Store) GetRun(ctx context.Context, runID string) (*RunRecord, error) {
	if strings.TrimSpace(runID) == "" {
		return nil, fmt.Errorf("run_id cannot be empty")
	}
	const q = `
		SELECT
			run_id, ticket_id, stage, execution_role, worker_cli, model, author_family,
			session_ref, repo_path, worktree_path, worktree_port, spec_version, commit_sha,
			candidate_sha, chunk_refs_json, evidence_paths_json, request_id, payload_hash,
			authorization_ref, prior_exit_proof_ref, liveness, spawn_intent_state, active_slot_held,
			process_ref, lease_ref, exit_proof_ref, fault_ref, fix_round_ref,
			semantic_failure_reason, exit_code, term_signal, last_valid_frame_at,
			created_at, started_at, ended_at
		FROM runs
		WHERE run_id = ?`
	rec, err := scanRunRow(s.db.QueryRowContext(ctx, q, runID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRunNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query run %s: %w", runID, err)
	}
	return rec, nil
}

// ListActiveRuns returns runs that hold an active slot or are still not_started/running.
func (s *Store) ListActiveRuns(ctx context.Context) ([]RunRecord, error) {
	const q = `
		SELECT
			run_id, ticket_id, stage, execution_role, worker_cli, model, author_family,
			session_ref, repo_path, worktree_path, worktree_port, spec_version, commit_sha,
			candidate_sha, chunk_refs_json, evidence_paths_json, request_id, payload_hash,
			authorization_ref, prior_exit_proof_ref, liveness, spawn_intent_state, active_slot_held,
			process_ref, lease_ref, exit_proof_ref, fault_ref, fix_round_ref,
			semantic_failure_reason, exit_code, term_signal, last_valid_frame_at,
			created_at, started_at, ended_at
		FROM runs
		WHERE active_slot_held = 1 OR liveness IN ('not_started', 'running')
		ORDER BY created_at ASC`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list active runs: %w", err)
	}
	defer rows.Close()

	var out []RunRecord
	for rows.Next() {
		rec, err := scanRunRow(rows)
		if err != nil {
			return nil, fmt.Errorf("scan active run: %w", err)
		}
		out = append(out, *rec)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRunRow(scanner rowScanner) (*RunRecord, error) {
	var rec RunRecord
	var workerCLI, model, authorFamily, sessionRef, worktreePath sql.NullString
	var candidateSHA, chunkRefsJSON, evidencePathsJSON, priorExitProofRef sql.NullString
	var processRef, leaseRef, exitProofRef, faultRef, fixRoundRef sql.NullString
	var semanticFailure, termSignal, lastFrame, startedAt, endedAt sql.NullString
	var worktreePort, exitCode sql.NullInt64
	var activeHeld int

	err := scanner.Scan(
		&rec.RunID, &rec.TicketID, &rec.Stage, &rec.ExecutionRole,
		&workerCLI, &model, &authorFamily, &sessionRef,
		&rec.RepoPath, &worktreePath, &worktreePort, &rec.SpecVersion, &rec.CommitSHA,
		&candidateSHA, &chunkRefsJSON, &evidencePathsJSON, &rec.RequestID, &rec.PayloadHash,
		&rec.AuthorizationRef, &priorExitProofRef, &rec.Liveness, &rec.SpawnIntentState, &activeHeld,
		&processRef, &leaseRef, &exitProofRef, &faultRef, &fixRoundRef,
		&semanticFailure, &exitCode, &termSignal, &lastFrame,
		&rec.CreatedAt, &startedAt, &endedAt,
	)
	if err != nil {
		return nil, err
	}
	rec.WorkerCLI = nullStringPtr(workerCLI)
	rec.Model = nullStringPtr(model)
	rec.AuthorFamily = nullStringPtr(authorFamily)
	rec.SessionRef = nullStringPtr(sessionRef)
	rec.WorktreePath = nullStringPtr(worktreePath)
	rec.WorktreePort = nullIntPtr(worktreePort)
	rec.CandidateSHA = nullStringPtr(candidateSHA)
	rec.PriorExitProofRef = nullStringPtr(priorExitProofRef)
	rec.ActiveSlotHeld = activeHeld == 1
	rec.ProcessRef = nullStringPtr(processRef)
	rec.LeaseRef = nullStringPtr(leaseRef)
	rec.ExitProofRef = nullStringPtr(exitProofRef)
	rec.FaultRef = nullStringPtr(faultRef)
	rec.FixRoundRef = nullStringPtr(fixRoundRef)
	rec.SemanticFailureReason = nullStringPtr(semanticFailure)
	rec.ExitCode = nullIntPtr(exitCode)
	rec.TermSignal = nullStringPtr(termSignal)
	rec.LastValidFrameAt = nullStringPtr(lastFrame)
	rec.StartedAt = nullStringPtr(startedAt)
	rec.EndedAt = nullStringPtr(endedAt)

	rec.ChunkRefs, err = decodeStringSliceJSON(chunkRefsJSON.String)
	if err != nil {
		return nil, err
	}
	rec.EvidencePaths, err = decodeStringSliceJSON(evidencePathsJSON.String)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// RecordRunEvent appends a structured audit event to run_events inside BEGIN IMMEDIATE.
func (s *Store) RecordRunEvent(
	ctx context.Context,
	ticketID string,
	runID *string,
	eventType string,
	fromStatus *string,
	toStatus *string,
	payload any,
) error {
	if strings.TrimSpace(ticketID) == "" {
		return fmt.Errorf("ticket_id is required")
	}
	if strings.TrimSpace(eventType) == "" {
		return fmt.Errorf("event_type is required")
	}
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate RecordRunEvent: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM tickets WHERE ticket_id = ?`, ticketID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s", ErrTicketNotFound, ticketID)
	}
	if err != nil {
		return fmt.Errorf("lookup ticket %s: %w", ticketID, err)
	}

	if err := insertRunEventTx(ctx, tx, "", ticketID, runID, eventType, fromStatus, toStatus, payload, nowRFC3339()); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateRunLastValidFrame updates last_valid_frame_at on a run when a valid attributable frame arrives.
func (s *Store) UpdateRunLastValidFrame(ctx context.Context, runID, ts string) error {
	if strings.TrimSpace(ts) == "" {
		ts = nowRFC3339()
	}
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate UpdateRunLastValidFrame: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `UPDATE runs SET last_valid_frame_at = ? WHERE run_id = ?`, ts, runID)
	if err != nil {
		return fmt.Errorf("update last_valid_frame_at: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}
	return tx.Commit()
}

// UpdateRunSessionRef sets the native session reference for a run and any held ACP slot.
func (s *Store) UpdateRunSessionRef(ctx context.Context, runID, sessionRef string) error {
	if strings.TrimSpace(sessionRef) == "" {
		return fmt.Errorf("session_ref is required")
	}
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate UpdateRunSessionRef: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `UPDATE runs SET session_ref = ? WHERE run_id = ?`, sessionRef, runID)
	if err != nil {
		return fmt.Errorf("update run session_ref: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE acp_pool_slots SET holder_session_ref = ?, updated_at = ? WHERE holder_run_id = ?`, sessionRef, nowRFC3339(), runID); err != nil {
		return fmt.Errorf("update acp slot holder_session_ref: %w", err)
	}
	return tx.Commit()
}

// SetRunSemanticFailure latches semantic_failure_reason on runs and emits a run_events audit entry.
func (s *Store) SetRunSemanticFailure(ctx context.Context, runID, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("semantic failure reason cannot be empty")
	}
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate SetRunSemanticFailure: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var ticketID string
	var existing sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT ticket_id, semantic_failure_reason FROM runs WHERE run_id = ?`, runID).Scan(&ticketID, &existing)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}
	if err != nil {
		return fmt.Errorf("lookup run %s: %w", runID, err)
	}
	if existing.Valid && strings.TrimSpace(existing.String) != "" {
		// Already latched; preserve first semantic failure reason idempotently.
		return nil
	}

	if _, err := tx.ExecContext(ctx, `UPDATE runs SET semantic_failure_reason = ? WHERE run_id = ?`, reason, runID); err != nil {
		return fmt.Errorf("set semantic_failure_reason: %w", err)
	}
	if err := insertRunEventTx(ctx, tx, "", ticketID, &runID, "SEMANTIC_FAILURE_LATCHED", nil, nil, map[string]any{
		"reason": reason,
	}, nowRFC3339()); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateRunEvidencePaths stores controlled evidence paths on a run.
func (s *Store) UpdateRunEvidencePaths(ctx context.Context, runID string, paths []string) error {
	if paths == nil {
		paths = []string{}
	}
	raw, err := json.Marshal(paths)
	if err != nil {
		return fmt.Errorf("marshal evidence_paths: %w", err)
	}
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate UpdateRunEvidencePaths: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `UPDATE runs SET evidence_paths_json = ? WHERE run_id = ?`, string(raw), runID)
	if err != nil {
		return fmt.Errorf("update evidence_paths_json: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}
	return tx.Commit()
}

// FindSessionOwner looks up the owning ticket, stage, execution_role, and run_id of sessionRef.
func (s *Store) FindSessionOwner(ctx context.Context, sessionRef string) (ticketID, stage, executionRole, runID string, found bool, err error) {
	if strings.TrimSpace(sessionRef) == "" {
		return "", "", "", "", false, nil
	}
	err = s.db.QueryRowContext(ctx, `
		SELECT ticket_id, stage, execution_role, run_id
		FROM runs
		WHERE session_ref = ?
		ORDER BY created_at DESC
		LIMIT 1`, sessionRef).Scan(&ticketID, &stage, &executionRole, &runID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", "", false, fmt.Errorf("lookup session owner: %w", err)
	}
	return ticketID, stage, executionRole, runID, true, nil
}

// CreateInteractionRequest atomically persists a redacted interaction_requests record and moves
// the ticket from running to awaiting_human while preserving active slot and lease ownership.
func (s *Store) CreateInteractionRequest(ctx context.Context, rec InteractionRecord) error {
	if strings.TrimSpace(rec.RunID) == "" || strings.TrimSpace(rec.TicketID) == "" || strings.TrimSpace(rec.ToolCallID) == "" {
		return fmt.Errorf("run_id, ticket_id, and tool_call_id are required")
	}
	if strings.TrimSpace(rec.InteractionID) == "" {
		rec.InteractionID = newRandomID("itr")
	}
	if strings.TrimSpace(rec.RedactedContextJSON) == "" {
		rec.RedactedContextJSON = "{}"
	}
	if strings.TrimSpace(rec.AllowedOptionsJSON) == "" {
		rec.AllowedOptionsJSON = "[]"
	}

	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate CreateInteractionRequest: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var currentStatus string
	err = tx.QueryRowContext(ctx, `SELECT status FROM tickets WHERE ticket_id = ?`, rec.TicketID).Scan(&currentStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s", ErrTicketNotFound, rec.TicketID)
	}
	if err != nil {
		return fmt.Errorf("read ticket status: %w", err)
	}
	if currentStatus != StatusAwaitingHuman {
		if err := ValidateTransition(currentStatus, StatusAwaitingHuman); err != nil {
			return err
		}
	}

	ts := nowRFC3339()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO interaction_requests (
			interaction_id, ticket_id, stage, execution_role, run_id, tool_call_id,
			request_kind, redacted_context_json, allowed_options_json, security_warning,
			state, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`,
		rec.InteractionID, rec.TicketID, rec.Stage, rec.ExecutionRole, rec.RunID, rec.ToolCallID,
		rec.RequestKind, rec.RedactedContextJSON, rec.AllowedOptionsJSON, nullableString(derefString(rec.SecurityWarning)),
		ts,
	); err != nil {
		return fmt.Errorf("insert interaction_request: %w", err)
	}

	if currentStatus != StatusAwaitingHuman {
		if _, err := tx.ExecContext(ctx, `UPDATE tickets SET status = ?, updated_at = ? WHERE ticket_id = ?`, StatusAwaitingHuman, ts, rec.TicketID); err != nil {
			return fmt.Errorf("transition ticket to awaiting_human: %w", err)
		}
	}

	awaiting := StatusAwaitingHuman
	if err := insertRunEventTx(ctx, tx, "", rec.TicketID, &rec.RunID, "INTERACTION_REQUESTED", &currentStatus, &awaiting, map[string]any{
		"interaction_id": rec.InteractionID,
		"tool_call_id":   rec.ToolCallID,
		"request_kind":   rec.RequestKind,
	}, ts); err != nil {
		return err
	}

	return tx.Commit()
}

// GetPendingInteraction finds a pending interaction request for runID matching originalRef
// (either tool_call_id or interaction_id).
func (s *Store) GetPendingInteraction(ctx context.Context, runID, originalRef string) (*InteractionRecord, error) {
	if strings.TrimSpace(runID) == "" || strings.TrimSpace(originalRef) == "" {
		return nil, fmt.Errorf("run_id and original_interaction_request are required")
	}
	var rec InteractionRecord
	var warning, selectedOpt, receiptJSON, authRef, resolvedAt sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT
			interaction_id, ticket_id, stage, execution_role, run_id, tool_call_id,
			request_kind, redacted_context_json, allowed_options_json, security_warning,
			state, selected_option_id, human_receipt_json, authorization_ref,
			created_at, resolved_at
		FROM interaction_requests
		WHERE run_id = ? AND state = 'pending' AND (tool_call_id = ? OR interaction_id = ?)
		LIMIT 1`, runID, originalRef, originalRef).Scan(
		&rec.InteractionID, &rec.TicketID, &rec.Stage, &rec.ExecutionRole, &rec.RunID, &rec.ToolCallID,
		&rec.RequestKind, &rec.RedactedContextJSON, &rec.AllowedOptionsJSON, &warning,
		&rec.State, &selectedOpt, &receiptJSON, &authRef,
		&rec.CreatedAt, &resolvedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInteractionNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query interaction_requests: %w", err)
	}
	rec.SecurityWarning = nullStringPtr(warning)
	rec.SelectedOptionID = nullStringPtr(selectedOpt)
	rec.HumanReceiptJSON = nullStringPtr(receiptJSON)
	rec.AuthorizationRef = nullStringPtr(authRef)
	rec.ResolvedAt = nullStringPtr(resolvedAt)
	return &rec, nil
}

// ResolveInteractionRequest marks a pending interaction answered and transitions the ticket back to running.
func (s *Store) ResolveInteractionRequest(ctx context.Context, interactionID, ticketID, runID, selectedOptionID, receiptJSON, authRef string) error {
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate ResolveInteractionRequest: %w", err)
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
	if currentStatus != StatusAwaitingHuman {
		return fmt.Errorf("%w: expected %s got %s", ErrIllegalStatusTransition, StatusAwaitingHuman, currentStatus)
	}
	if err := ValidateTransition(currentStatus, StatusRunning); err != nil {
		return err
	}

	ts := nowRFC3339()
	res, err := tx.ExecContext(ctx, `
		UPDATE interaction_requests
		SET state = 'answered',
			selected_option_id = ?,
			human_receipt_json = ?,
			authorization_ref = ?,
			resolved_at = ?
		WHERE interaction_id = ? AND run_id = ? AND state = 'pending'`,
		selectedOptionID, receiptJSON, authRef, ts, interactionID, runID,
	)
	if err != nil {
		return fmt.Errorf("resolve interaction_request: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrInteractionNotFound
	}

	if _, err := tx.ExecContext(ctx, `UPDATE tickets SET status = ?, latest_authorization_ref = ?, updated_at = ? WHERE ticket_id = ?`, StatusRunning, authRef, ts, ticketID); err != nil {
		return fmt.Errorf("transition ticket back to running: %w", err)
	}

	running := StatusRunning
	if err := insertRunEventTx(ctx, tx, "", ticketID, &runID, "INTERACTION_RECEIPT_ACCEPTED", &currentStatus, &running, map[string]any{
		"interaction_id":     interactionID,
		"selected_option_id": selectedOptionID,
		"authorization_ref":  authRef,
	}, ts); err != nil {
		return err
	}

	return tx.Commit()
}

// InvalidatePendingInteractions marks any pending interaction requests for runID as invalidated
// when the process exits or freezes before an answer arrives.
func (s *Store) InvalidatePendingInteractions(ctx context.Context, runID string) error {
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate InvalidatePendingInteractions: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE interaction_requests
		SET state = 'invalidated', resolved_at = ?
		WHERE run_id = ? AND state = 'pending'`, nowRFC3339(), runID); err != nil {
		return fmt.Errorf("invalidate pending interactions: %w", err)
	}
	return tx.Commit()
}

// GetPoolSnapshot returns a consistent snapshot of ACP pool slots, wait queue,
// worktree leases, port allocations, and ledger outbox items.
func (s *Store) GetPoolSnapshot(ctx context.Context) (*PoolSnapshot, error) {
	snap := &PoolSnapshot{
		ACPPoolSlots:    []ACPSlotRecord{},
		ACPWaitQueue:    []ACPWaitQueueEntry{},
		WorktreeLeases:  []WorktreeLeaseRecord{},
		PortAllocations: []PortAllocationRecord{},
		LedgerOutbox:    []OutboxSummary{},
	}

	// 1. ACP pool slots.
	slotRows, err := s.db.QueryContext(ctx, `
		SELECT slot_id, holder_ticket_id, holder_run_id, holder_stage, holder_session_ref,
			state, acquired_at, updated_at
		FROM acp_pool_slots
		ORDER BY slot_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("query acp_pool_slots: %w", err)
	}
	defer slotRows.Close()
	for slotRows.Next() {
		var r ACPSlotRecord
		var tID, rID, stg, sess, acq sql.NullString
		if err := slotRows.Scan(&r.SlotID, &tID, &rID, &stg, &sess, &r.State, &acq, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.HolderTicketID = nullStringPtr(tID)
		r.HolderRunID = nullStringPtr(rID)
		r.HolderStage = nullStringPtr(stg)
		r.HolderSessionRef = nullStringPtr(sess)
		r.AcquiredAt = nullStringPtr(acq)
		snap.ACPPoolSlots = append(snap.ACPPoolSlots, r)
	}
	if err := slotRows.Err(); err != nil {
		return nil, err
	}

	// 2. ACP wait queue.
	qRows, err := s.db.QueryContext(ctx, `
		SELECT queue_id, ticket_id, stage, request_id, payload_hash, status, enqueued_at, dequeued_at
		FROM acp_wait_queue
		ORDER BY queue_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("query acp_wait_queue: %w", err)
	}
	defer qRows.Close()
	for qRows.Next() {
		var q ACPWaitQueueEntry
		var deq sql.NullString
		if err := qRows.Scan(&q.QueueID, &q.TicketID, &q.Stage, &q.RequestID, &q.PayloadHash, &q.Status, &q.EnqueuedAt, &deq); err != nil {
			return nil, err
		}
		q.DequeuedAt = nullStringPtr(deq)
		snap.ACPWaitQueue = append(snap.ACPWaitQueue, q)
	}
	if err := qRows.Err(); err != nil {
		return nil, err
	}

	// 3. Worktree leases.
	lRows, err := s.db.QueryContext(ctx, `
		SELECT lease_ref, ticket_id, repo_path, worktree_path, branch_name, holder_run_id,
			state, env_cow_verified, trust_preseeded, dirty_retained, acquired_at, updated_at, released_at
		FROM worktree_leases
		ORDER BY acquired_at ASC`)
	if err != nil {
		return nil, fmt.Errorf("query worktree_leases: %w", err)
	}
	defer lRows.Close()
	for lRows.Next() {
		var l WorktreeLeaseRecord
		var hRun, rel sql.NullString
		var cow, trust, dirty int
		if err := lRows.Scan(&l.LeaseRef, &l.TicketID, &l.RepoPath, &l.WorktreePath, &l.BranchName, &hRun, &l.State, &cow, &trust, &dirty, &l.AcquiredAt, &l.UpdatedAt, &rel); err != nil {
			return nil, err
		}
		l.HolderRunID = nullStringPtr(hRun)
		l.EnvCowVerified = cow == 1
		l.TrustPreseeded = trust == 1
		l.DirtyRetained = dirty == 1
		l.ReleasedAt = nullStringPtr(rel)
		snap.WorktreeLeases = append(snap.WorktreeLeases, l)
	}
	if err := lRows.Err(); err != nil {
		return nil, err
	}

	// 4. Port allocations.
	pRows, err := s.db.QueryContext(ctx, `
		SELECT worktree_port, purpose, ticket_id, lease_ref, holder_run_id, state, allocated_at, released_at
		FROM port_allocations
		ORDER BY worktree_port ASC`)
	if err != nil {
		return nil, fmt.Errorf("query port_allocations: %w", err)
	}
	defer pRows.Close()
	for pRows.Next() {
		var p PortAllocationRecord
		var hRun, rel sql.NullString
		if err := pRows.Scan(&p.WorktreePort, &p.Purpose, &p.TicketID, &p.LeaseRef, &hRun, &p.State, &p.AllocatedAt, &rel); err != nil {
			return nil, err
		}
		p.HolderRunID = nullStringPtr(hRun)
		p.ReleasedAt = nullStringPtr(rel)
		snap.PortAllocations = append(snap.PortAllocations, p)
	}
	if err := pRows.Err(); err != nil {
		return nil, err
	}

	// 5. Ledger outbox summary.
	oRows, err := s.db.QueryContext(ctx, `
		SELECT outbox_id, event_key, ticket_id, target_repo, target_issue_number,
			projection_kind, payload_sha256, state, attempts, created_at, acked_at
		FROM ledger_outbox
		ORDER BY outbox_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("query ledger_outbox: %w", err)
	}
	defer oRows.Close()
	for oRows.Next() {
		var o OutboxSummary
		var issueNum sql.NullInt64
		var acked sql.NullString
		if err := oRows.Scan(&o.OutboxID, &o.EventKey, &o.TicketID, &o.TargetRepo, &issueNum, &o.ProjectionKind, &o.PayloadSHA256, &o.State, &o.Attempts, &o.CreatedAt, &acked); err != nil {
			return nil, err
		}
		o.TargetIssueNumber = nullIntPtr(issueNum)
		o.AckedAt = nullStringPtr(acked)
		snap.LedgerOutbox = append(snap.LedgerOutbox, o)
	}
	if err := oRows.Err(); err != nil {
		return nil, err
	}

	return snap, nil
}

// RegisterArtifactManifest persists an immutable redaction-verified 03 artifact manifest record.
func (s *Store) RegisterArtifactManifest(ctx context.Context, in ArtifactManifestInput) error {
	if !in.RedactionVerified {
		return fmt.Errorf("refusing to register artifact manifest without redaction verification")
	}
	if strings.TrimSpace(in.ArtifactID) == "" {
		in.ArtifactID = newRandomID("art")
	}
	if strings.TrimSpace(in.ManifestJSON) == "" {
		in.ManifestJSON = "{}"
	}
	tx, err := s.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate RegisterArtifactManifest: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO artifact_manifests (
			artifact_id, ticket_id, run_id, stage, artifact_kind,
			spec_version, commit_sha, candidate_sha, producer_family,
			rel_path, sha256, manifest_json, redaction_verified, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
		in.ArtifactID, in.TicketID, in.RunID, in.Stage, in.ArtifactKind,
		in.SpecVersion, in.CommitSHA, nullableString(in.CandidateSHA), in.ProducerFamily,
		in.RelPath, in.SHA256, in.ManifestJSON, nowRFC3339(),
	)
	if err != nil {
		return fmt.Errorf("insert artifact_manifest: %w", err)
	}
	return tx.Commit()
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func decodeStringSliceJSON(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []string{}, nil
	}
	var vals []string
	if err := json.Unmarshal([]byte(raw), &vals); err != nil {
		return nil, err
	}
	if vals == nil {
		return []string{}, nil
	}
	return vals, nil
}

func nullStringPtr(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	v := ns.String
	return &v
}

func nullIntPtr(ni sql.NullInt64) *int {
	if !ni.Valid {
		return nil
	}
	v := int(ni.Int64)
	return &v
}

func nullableString(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

func nullableInt(v *int) any {
	if v == nil {
		return nil
	}
	return *v
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func newRandomID(prefix string) string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("%s_%d", prefix, time.Now().UTC().UnixNano())
	}
	return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(buf[:]))
}

func insertRunEventTx(
	ctx context.Context,
	tx *sql.Tx,
	eventKey string,
	ticketID string,
	runID *string,
	eventType string,
	fromStatus *string,
	toStatus *string,
	payload any,
	ts string,
) error {
	if strings.TrimSpace(eventKey) == "" {
		eventKey = newRandomID("evt")
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal event payload: %w", err)
	}
	var runArg, fromArg, toArg any
	if runID != nil {
		runArg = *runID
	}
	if fromStatus != nil {
		fromArg = *fromStatus
	}
	if toStatus != nil {
		toArg = *toStatus
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO run_events (event_key, ticket_id, run_id, event_type, from_status, to_status, payload_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		eventKey, ticketID, runArg, eventType, fromArg, toArg, string(payloadBytes), ts,
	)
	if err != nil {
		return fmt.Errorf("insert run_event %s: %w", eventType, err)
	}
	return nil
}
