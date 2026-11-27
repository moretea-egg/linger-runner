package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/pool"
	"github.com/moretea-egg/linger-runner/internal/sandbox"
)

// Codex isolation errors (R5-15).
var (
	ErrCrossStageCodexSession = errors.New("codex cross-stage session_ref or carry_over_dialogue is forbidden")
)

// CodexConfig describes a Stage 1 or Stage 5 read-only codex launch.
type CodexConfig struct {
	TicketID          string
	RunID             string
	Stage             string
	ExecutionRole     string
	BinaryPath        string
	SafeDir           string
	CodexHome         string
	LocksDir          string
	SessionRef        string
	CarryOverDialogue bool
	InitTimeout       time.Duration
	Allowlist         *sandbox.BinaryAllowlist
}

// CodexFrameResult summarizes one parsed JSON line emitted by `codex exec --json`.
type CodexFrameResult struct {
	ValidForWatchdog bool
	ThreadID         string
	EventType        string
	Done             bool
}

// BuildCodexCommand enforces read-only native command `codex exec --json -s read-only -C <safe_dir>`,
// rejects cross-stage session_ref / carry_over_dialogue, and validates through the 4-level allowlist.
func BuildCodexCommand(cfg CodexConfig) (sandbox.ValidatedCommand, error) {
	if cfg.CarryOverDialogue {
		return sandbox.ValidatedCommand{}, fmt.Errorf("%w: carry_over_dialogue=true", ErrCrossStageCodexSession)
	}
	if strings.TrimSpace(cfg.SessionRef) != "" {
		return sandbox.ValidatedCommand{}, fmt.Errorf("%w: cross-stage session_ref %q rejected", ErrCrossStageCodexSession, cfg.SessionRef)
	}
	if cfg.Stage != "1" && cfg.Stage != "5" {
		return sandbox.ValidatedCommand{}, fmt.Errorf("codex adapter only permits Stage 1 or Stage 5 (got %q)", cfg.Stage)
	}
	canonSafeDir, err := isolation.CanonicalPath(cfg.SafeDir)
	if err != nil {
		return sandbox.ValidatedCommand{}, fmt.Errorf("canonicalize codex -C dir: %w", err)
	}

	return sandbox.ValidateCommand(sandbox.CommandSpec{
		TicketID:      cfg.TicketID,
		RunID:         cfg.RunID,
		Stage:         cfg.Stage,
		ExecutionRole: cfg.ExecutionRole,
		WorkerCLI:     "codex",
		LogicalBinary: "codex",
		BinaryPath:    cfg.BinaryPath,
		Args:          []string{"exec", "--json", "-s", "read-only", "-C", canonSafeDir, "-"},
	}, cfg.Allowlist)
}

// AcquireCodexInitLock acquires the per-realpath(CODEX_HOME) SHA-256 flock(2) held across
// codex startup/initialization until the first valid frame or 30s init timeout (R5-15).
func AcquireCodexInitLock(ctx context.Context, cfg CodexConfig) (*pool.CodexHomeLock, error) {
	if strings.TrimSpace(cfg.CodexHome) == "" {
		return nil, fmt.Errorf("CODEX_HOME is required to acquire codex startup lock")
	}
	if strings.TrimSpace(cfg.LocksDir) == "" {
		return nil, fmt.Errorf("locksDir is required to acquire codex startup lock")
	}
	return pool.AcquireCodexHomeLock(ctx, cfg.LocksDir, cfg.CodexHome, cfg.InitTimeout)
}

// ParseCodexLine parses one `codex exec --json` stdout line, allowing ONLY valid
// attributable JSON frames for the active run_id/thread_id to feed the watchdog.
func ParseCodexLine(line []byte, expectedRunID, expectedThreadID string) CodexFrameResult {
	var res CodexFrameResult
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" {
		return res
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return res
	}

	evType, _ := obj["type"].(string)
	if strings.TrimSpace(evType) == "" {
		return res
	}
	res.EventType = evType

	frameRunID, _ := obj["run_id"].(string)
	if expectedRunID != "" && frameRunID != "" && frameRunID != expectedRunID {
		return res
	}

	threadID, _ := obj["thread_id"].(string)
	if expectedThreadID != "" && threadID != "" && threadID != expectedThreadID {
		return res
	}
	res.ThreadID = threadID
	res.ValidForWatchdog = true

	if evType == "turn.completed" || evType == "session.completed" || evType == "done" {
		res.Done = true
	}
	return res
}
