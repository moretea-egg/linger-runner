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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/moretea-egg/linger-runner/schemas"
)

//go:embed schema.sql
var schemaSQL string

// ErrTicketNotFound indicates a queried ticket does not exist in state.db.
var ErrTicketNotFound = errors.New("ticket not found")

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

// Store wraps the single-writer SQLite WAL handle for 03 state transitions.
type Store struct {
	db     *sql.DB
	dbPath string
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

	return &Store{db: db, dbPath: absPath}, nil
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
