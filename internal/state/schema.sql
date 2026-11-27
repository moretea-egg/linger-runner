-- LINGER_RUNNER_DDL_BEGIN
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

-- 1. Ticket master table: holds current ticket pointers, dual counters, and status
CREATE TABLE IF NOT EXISTS tickets (
    ticket_id                TEXT PRIMARY KEY,
    repo_path                TEXT NOT NULL,
    current_stage            TEXT CHECK (current_stage IN ('1', '2', '3', '4A', '4B', '5')),
    current_run_id           TEXT REFERENCES runs(run_id),
    spec_version             TEXT NOT NULL,
    base_commit_sha          TEXT NOT NULL,
    latest_candidate_sha     TEXT,
    latest_authorization_ref TEXT NOT NULL,
    pending_request_id       TEXT,
    pending_payload_hash     TEXT,
    status                   TEXT NOT NULL DEFAULT 'queued' CHECK (status IN (
        'queued', 'running', 'awaiting_human', 'frozen',
        'retry_pending', 'fix_pending', 'paused',
        'ready_for_close_review', 'closed'
    )),
    infra_failure_count      INTEGER NOT NULL DEFAULT 0 CHECK (infra_failure_count BETWEEN 0 AND 3),
    fix_round_count          INTEGER NOT NULL DEFAULT 0 CHECK (fix_round_count BETWEEN 0 AND 3),
    latest_fault_ref         TEXT,
    latest_fix_round_ref     TEXT,
    impl_author_family       TEXT,
    stage4a_author_family    TEXT,
    close_receipt_ref        TEXT,
    closed_at                TEXT,
    created_at               TEXT NOT NULL,
    updated_at               TEXT NOT NULL
);

-- 2. Run instances table: records each dispatched run; authorized inputs are immutable
CREATE TABLE IF NOT EXISTS runs (
    run_id                   TEXT PRIMARY KEY,
    ticket_id                TEXT NOT NULL REFERENCES tickets(ticket_id) ON DELETE RESTRICT,
    stage                    TEXT NOT NULL CHECK (stage IN ('1', '2', '3', '4A', '4B', '5')),
    execution_role           TEXT NOT NULL,
    worker_cli               TEXT CHECK (worker_cli IN ('codex', 'agy', 'pi', 'code_analysis') OR worker_cli IS NULL),
    model                    TEXT,
    author_family            TEXT,
    session_ref              TEXT,
    repo_path                TEXT NOT NULL,
    worktree_path            TEXT,
    worktree_port            INTEGER CHECK (worktree_port IS NULL OR (worktree_port BETWEEN 1024 AND 65535)),
    spec_version             TEXT NOT NULL,
    commit_sha               TEXT NOT NULL,
    candidate_sha            TEXT,
    chunk_refs_json          TEXT NOT NULL DEFAULT '[]',
    evidence_paths_json      TEXT NOT NULL DEFAULT '[]',
    request_id               TEXT NOT NULL UNIQUE,
    payload_hash             TEXT NOT NULL,
    authorization_ref        TEXT NOT NULL,
    prior_exit_proof_ref     TEXT,
    liveness                 TEXT NOT NULL DEFAULT 'not_started' CHECK (liveness IN (
        'not_started', 'running', 'exit_proven', 'unverifiable'
    )),
    spawn_intent_state       TEXT NOT NULL DEFAULT 'intent_recorded' CHECK (spawn_intent_state IN (
        'intent_recorded', 'spawning_in_flight', 'spawned', 'aborted_before_spawn'
    )),
    active_slot_held         INTEGER NOT NULL DEFAULT 1 CHECK (active_slot_held IN (0, 1)),
    process_ref              TEXT,
    lease_ref                TEXT,
    exit_proof_ref           TEXT,
    fault_ref                TEXT,
    fix_round_ref            TEXT,
    semantic_failure_reason  TEXT,
    exit_code                INTEGER,
    term_signal              TEXT,
    last_valid_frame_at      TEXT,
    created_at               TEXT NOT NULL,
    started_at               TEXT,
    ended_at                 TEXT
);

-- INV-02: At most 1 active run per ticket
CREATE UNIQUE INDEX IF NOT EXISTS uq_runs_one_active_per_ticket
    ON runs(ticket_id)
    WHERE active_slot_held = 1;

-- Session binding uniqueness (r5 section 5.2)
CREATE UNIQUE INDEX IF NOT EXISTS uq_runs_session_binding
    ON runs(ticket_id, stage, execution_role, run_id);

-- Immutability trigger for authorized run inputs
CREATE TRIGGER IF NOT EXISTS trg_runs_immutable_inputs
BEFORE UPDATE ON runs
FOR EACH ROW
WHEN
    NEW.ticket_id != OLD.ticket_id OR
    NEW.stage != OLD.stage OR
    NEW.execution_role != OLD.execution_role OR
    NEW.worker_cli IS NOT OLD.worker_cli OR
    NEW.model IS NOT OLD.model OR
    NEW.repo_path != OLD.repo_path OR
    NEW.worktree_path IS NOT OLD.worktree_path OR
    NEW.worktree_port IS NOT OLD.worktree_port OR
    NEW.spec_version != OLD.spec_version OR
    NEW.commit_sha != OLD.commit_sha OR
    NEW.chunk_refs_json != OLD.chunk_refs_json OR
    NEW.request_id != OLD.request_id OR
    NEW.payload_hash != OLD.payload_hash OR
    NEW.authorization_ref != OLD.authorization_ref
BEGIN
    SELECT RAISE(ABORT, 'INVARIANT_VIOLATION: immutable authorized run inputs cannot be overwritten');
END;

-- 3. Exclusive worktree leases
CREATE TABLE IF NOT EXISTS worktree_leases (
    lease_ref                TEXT PRIMARY KEY,
    ticket_id                TEXT NOT NULL UNIQUE REFERENCES tickets(ticket_id) ON DELETE RESTRICT,
    repo_path                TEXT NOT NULL,
    worktree_path            TEXT NOT NULL UNIQUE,
    branch_name              TEXT NOT NULL UNIQUE,
    holder_run_id            TEXT REFERENCES runs(run_id),
    state                    TEXT NOT NULL CHECK (state IN ('active', 'frozen', 'dirty_retained', 'released')),
    env_cow_verified         INTEGER NOT NULL DEFAULT 0 CHECK (env_cow_verified IN (0, 1)),
    trust_preseeded          INTEGER NOT NULL DEFAULT 0 CHECK (trust_preseeded IN (0, 1)),
    dirty_retained           INTEGER NOT NULL DEFAULT 0 CHECK (dirty_retained IN (0, 1)),
    acquired_at              TEXT NOT NULL,
    updated_at               TEXT NOT NULL,
    released_at              TEXT
);

-- 4. Port ownership allocations (app + playwright)
CREATE TABLE IF NOT EXISTS port_allocations (
    worktree_port            INTEGER PRIMARY KEY CHECK (worktree_port BETWEEN 1024 AND 65535),
    purpose                  TEXT NOT NULL CHECK (purpose IN ('app', 'playwright')),
    ticket_id                TEXT NOT NULL REFERENCES tickets(ticket_id) ON DELETE RESTRICT,
    lease_ref                TEXT NOT NULL REFERENCES worktree_leases(lease_ref) ON DELETE RESTRICT,
    holder_run_id            TEXT REFERENCES runs(run_id),
    state                    TEXT NOT NULL CHECK (state IN ('reserved', 'bound', 'frozen', 'released')),
    allocated_at             TEXT NOT NULL,
    released_at              TEXT,
    UNIQUE(ticket_id, purpose)
);

-- 5. Shared 4-slot ACP pool (hard cap 4 across Stage 2 and 4A)
CREATE TABLE IF NOT EXISTS acp_pool_slots (
    slot_id                  INTEGER PRIMARY KEY CHECK (slot_id BETWEEN 1 AND 4),
    holder_ticket_id         TEXT UNIQUE REFERENCES tickets(ticket_id),
    holder_run_id            TEXT UNIQUE REFERENCES runs(run_id),
    holder_stage             TEXT CHECK (holder_stage IN ('2', '4A') OR holder_stage IS NULL),
    holder_session_ref       TEXT,
    state                    TEXT NOT NULL DEFAULT 'free' CHECK (state IN (
        'free', 'holding_until_exit_proven', 'frozen'
    )),
    acquired_at              TEXT,
    updated_at               TEXT NOT NULL
);

INSERT OR IGNORE INTO acp_pool_slots (slot_id, state, updated_at) VALUES
    (1, 'free', '1970-01-01T00:00:00Z'),
    (2, 'free', '1970-01-01T00:00:00Z'),
    (3, 'free', '1970-01-01T00:00:00Z'),
    (4, 'free', '1970-01-01T00:00:00Z');

-- FIFO wait queue for 5th+ ACP requests
CREATE TABLE IF NOT EXISTS acp_wait_queue (
    queue_id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id                TEXT NOT NULL REFERENCES tickets(ticket_id),
    stage                    TEXT NOT NULL CHECK (stage IN ('2', '4A')),
    request_id               TEXT NOT NULL UNIQUE,
    payload_hash             TEXT NOT NULL,
    status                   TEXT NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'dispatched', 'cancelled')),
    enqueued_at              TEXT NOT NULL,
    dequeued_at              TEXT
);

-- 6. Request-level idempotency ledger
CREATE TABLE IF NOT EXISTS mutation_receipts (
    request_id               TEXT PRIMARY KEY,
    caller_fingerprint       TEXT NOT NULL,
    method                   TEXT NOT NULL,
    payload_hash             TEXT NOT NULL,
    state                    TEXT NOT NULL CHECK (state IN ('pending', 'completed', 'rejected')),
    ticket_id                TEXT NOT NULL,
    run_id                   TEXT,
    response_json            TEXT,
    created_at               TEXT NOT NULL,
    updated_at               TEXT NOT NULL
);

-- 7. Dual-counter deduplication table
CREATE TABLE IF NOT EXISTS ticket_counter_dedup (
    ticket_id                TEXT NOT NULL REFERENCES tickets(ticket_id) ON DELETE RESTRICT,
    counter_kind             TEXT NOT NULL CHECK (counter_kind IN ('infra_failure', 'fix_round')),
    dedup_ref                TEXT NOT NULL,
    run_id                   TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT,
    applied_at               TEXT NOT NULL,
    PRIMARY KEY (ticket_id, counter_kind, dedup_ref)
);

-- 8. Human interaction requests & 5-tuple receipt binding
CREATE TABLE IF NOT EXISTS interaction_requests (
    interaction_id           TEXT PRIMARY KEY,
    ticket_id                TEXT NOT NULL REFERENCES tickets(ticket_id),
    stage                    TEXT NOT NULL,
    execution_role           TEXT NOT NULL,
    run_id                   TEXT NOT NULL REFERENCES runs(run_id),
    tool_call_id             TEXT NOT NULL,
    request_kind             TEXT NOT NULL,
    redacted_context_json    TEXT NOT NULL,
    allowed_options_json     TEXT NOT NULL,
    security_warning         TEXT,
    state                    TEXT NOT NULL DEFAULT 'pending' CHECK (state IN (
        'pending', 'answered', 'expired', 'invalidated'
    )),
    selected_option_id       TEXT,
    human_receipt_json       TEXT,
    authorization_ref        TEXT,
    created_at               TEXT NOT NULL,
    resolved_at              TEXT,
    UNIQUE(run_id, tool_call_id)
);

-- 9. Process tree exit proofs
CREATE TABLE IF NOT EXISTS exit_proofs (
    exit_proof_ref           TEXT PRIMARY KEY,
    run_id                   TEXT NOT NULL UNIQUE REFERENCES runs(run_id) ON DELETE RESTRICT,
    ticket_id                TEXT NOT NULL REFERENCES tickets(ticket_id) ON DELETE RESTRICT,
    root_pid                 INTEGER,
    pgid                     INTEGER,
    start_time_us            INTEGER,
    proof_kind               TEXT NOT NULL CHECK (proof_kind IN (
        'exit_observed', 'process_tree_absent', 'not_started_confirmed', 'unverifiable'
    )),
    exit_code                INTEGER,
    term_signal              TEXT,
    census_json              TEXT NOT NULL,
    signals_sent_json        TEXT NOT NULL,
    verified_at              TEXT NOT NULL
);

-- 10. Immutable versioned artifact manifests
CREATE TABLE IF NOT EXISTS artifact_manifests (
    artifact_id              TEXT PRIMARY KEY,
    ticket_id                TEXT NOT NULL REFERENCES tickets(ticket_id),
    run_id                   TEXT NOT NULL REFERENCES runs(run_id),
    stage                    TEXT NOT NULL CHECK (stage IN ('1', '2', '3', '4A', '4B', '5')),
    artifact_kind            TEXT NOT NULL CHECK (artifact_kind IN (
        'spec', 'code_analysis_report', 'code_analysis_excerpt',
        'impl_candidate', 'test_patch', 'fix_patch',
        'stage4b_raw_log', 'stage4b_media', 'counterfactual_diff',
        'stage5_verdict', 'gha_final_check', 'exit_proof_raw'
    )),
    spec_version             TEXT NOT NULL,
    commit_sha               TEXT NOT NULL,
    candidate_sha            TEXT,
    producer_family          TEXT NOT NULL,
    rel_path                 TEXT NOT NULL,
    sha256                   TEXT NOT NULL,
    manifest_json            TEXT NOT NULL,
    redaction_verified       INTEGER NOT NULL DEFAULT 1 CHECK (redaction_verified = 1),
    created_at               TEXT NOT NULL
);

-- 11. Jev shadow routing comparison receipts
CREATE TABLE IF NOT EXISTS shadow_routing_receipts (
    routing_receipt_id          TEXT PRIMARY KEY,
    ticket_id                   TEXT NOT NULL REFERENCES tickets(ticket_id),
    stage                       TEXT NOT NULL,
    spec_version                TEXT NOT NULL,
    router_name                 TEXT NOT NULL DEFAULT 'LocalRuleRouter',
    router_mode                 TEXT NOT NULL CHECK (router_mode IN ('shadow', 'active')),
    rule_version                TEXT NOT NULL,
    catalog_version             TEXT NOT NULL,
    features_digest             TEXT NOT NULL,
    features_json               TEXT NOT NULL,
    outcome                     TEXT NOT NULL CHECK (outcome IN (
        'matched', 'conflict', 'no_match', 'unavailable', 'needs_clarification'
    )),
    matched_capability_id       TEXT,
    recommended_cli             TEXT,
    pruned_tools_json           TEXT NOT NULL,
    pruned_chunk_refs_json      TEXT NOT NULL,
    authoritative_decision_json TEXT NOT NULL,
    diff_detected               INTEGER NOT NULL CHECK (diff_detected IN (0, 1)),
    blocking_reason             TEXT,
    created_at                  TEXT NOT NULL
);

-- 12. Append-only state transition and audit events
CREATE TABLE IF NOT EXISTS run_events (
    event_id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    event_key                TEXT NOT NULL UNIQUE,
    ticket_id                TEXT NOT NULL REFERENCES tickets(ticket_id),
    run_id                   TEXT REFERENCES runs(run_id),
    event_type               TEXT NOT NULL,
    from_status              TEXT,
    to_status                TEXT,
    payload_json             TEXT NOT NULL,
    created_at               TEXT NOT NULL
);

-- 13. Ledger idempotent outbox projection table
CREATE TABLE IF NOT EXISTS ledger_outbox (
    outbox_id                INTEGER PRIMARY KEY AUTOINCREMENT,
    event_key                TEXT NOT NULL UNIQUE,
    ticket_id                TEXT NOT NULL REFERENCES tickets(ticket_id),
    target_repo              TEXT NOT NULL DEFAULT 'moretea-egg/linger-hq',
    target_issue_number      INTEGER,
    projection_kind          TEXT NOT NULL CHECK (projection_kind IN (
        'status_transition', 'stage_evidence_summary', 'escalation', 'close_ready', 'closed_receipt'
    )),
    sanitized_payload_json   TEXT NOT NULL,
    payload_sha256           TEXT NOT NULL,
    state                    TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'sent', 'acked', 'dead_letter')),
    remote_comment_id        TEXT,
    attempts                 INTEGER NOT NULL DEFAULT 0,
    last_error               TEXT,
    created_at               TEXT NOT NULL,
    acked_at                 TEXT
);

-- 14. Exact 27-field logical view aligned with r5 section 5.2 and policy.r5.json
CREATE VIEW IF NOT EXISTS v_ticket_state_27 AS
SELECT
    t.ticket_id                                           AS ticket_id,
    t.repo_path                                           AS repo_path,
    COALESCE(r.worktree_path, wl.worktree_path)           AS worktree_path,
    COALESCE(r.worktree_port, pa.worktree_port)           AS worktree_port,
    COALESCE(r.stage, t.current_stage)                    AS stage,
    r.execution_role                                      AS execution_role,
    r.run_id                                              AS run_id,
    r.worker_cli                                          AS worker_cli,
    r.model                                               AS model,
    r.session_ref                                         AS session_ref,
    COALESCE(r.spec_version, t.spec_version)              AS spec_version,
    COALESCE(r.commit_sha, t.base_commit_sha)             AS commit_sha,
    COALESCE(r.candidate_sha, t.latest_candidate_sha)     AS candidate_sha,
    COALESCE(r.chunk_refs_json, '[]')                     AS chunk_refs,
    COALESCE(r.evidence_paths_json, '[]')                 AS evidence_paths,
    COALESCE(r.request_id, t.pending_request_id)          AS request_id,
    COALESCE(r.payload_hash, t.pending_payload_hash)      AS payload_hash,
    COALESCE(r.authorization_ref, t.latest_authorization_ref) AS authorization_ref,
    t.status                                              AS status,
    COALESCE(r.liveness, 'not_started')                   AS liveness,
    r.process_ref                                         AS process_ref,
    COALESCE(r.lease_ref, wl.lease_ref)                   AS lease_ref,
    r.exit_proof_ref                                      AS exit_proof_ref,
    t.infra_failure_count                                 AS infra_failure_count,
    t.fix_round_count                                     AS fix_round_count,
    COALESCE(r.fault_ref, t.latest_fault_ref)             AS fault_ref,
    COALESCE(r.fix_round_ref, t.latest_fix_round_ref)     AS fix_round_ref
FROM tickets t
LEFT JOIN runs r
    ON r.run_id = t.current_run_id
LEFT JOIN worktree_leases wl
    ON wl.ticket_id = t.ticket_id AND wl.state != 'released'
LEFT JOIN port_allocations pa
    ON pa.ticket_id = t.ticket_id AND pa.purpose = 'app' AND pa.state != 'released';
-- LINGER_RUNNER_DDL_END
