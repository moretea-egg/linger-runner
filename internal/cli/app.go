// Package cli implements the deterministic JSON-emitting command surface for linger-runner.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/pool"
	"github.com/moretea-egg/linger-runner/internal/sandbox"
	"github.com/moretea-egg/linger-runner/internal/state"
	"github.com/moretea-egg/linger-runner/schemas"
)

// Build metadata injected via -ldflags when packaged.
var (
	Version = "0.1.0-m0"
	Commit  = "dev"
)

type errorResponse struct {
	Status    string `json:"status"`
	Command   string `json:"command,omitempty"`
	Code      string `json:"code"`
	Milestone string `json:"milestone,omitempty"`
	Error     string `json:"error"`
}

type versionResponse struct {
	Status       string `json:"status"`
	Command      string `json:"command"`
	Version      string `json:"version"`
	Commit       string `json:"commit"`
	GoVersion    string `json:"go_version"`
	GOOS         string `json:"goos"`
	GOARCH       string `json:"goarch"`
	PolicyVer    string `json:"policy_version"`
	PolicySHA256 string `json:"policy_sha256"`
}

type initDBResponse struct {
	Status       string            `json:"status"`
	Command      string            `json:"command"`
	Home         string            `json:"home"`
	DBPath       string            `json:"db_path"`
	PolicyPath   string            `json:"policy_path"`
	PolicySHA256 string            `json:"policy_sha256"`
	ACPPoolSlots int               `json:"acp_pool_slots"`
	ViewColumns  int               `json:"view_columns"`
	Pragmas      state.PragmaStatus `json:"pragmas"`
	Directories  []string          `json:"directories"`
}

type statusResponse struct {
	Status  string               `json:"status"`
	Command string               `json:"command"`
	Ticket  *state.TicketState27 `json:"ticket"`
}

// CheckDetail captures the outcome of a single preflight verification probe.
type CheckDetail struct {
	Status  string `json:"status"`
	Detail  any    `json:"detail,omitempty"`
	Error   string `json:"error,omitempty"`
}

type preflightResponse struct {
	Status    string                 `json:"status"`
	Command   string                 `json:"command"`
	TempProbe bool                   `json:"temp_probe"`
	GoVersion string                 `json:"go_version"`
	GOOS      string                 `json:"goos"`
	GOARCH    string                 `json:"goarch"`
	Checks    map[string]CheckDetail `json:"checks"`
}

// Run executes the CLI command specified by args and writes deterministic JSON to stdout.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	_ = stderr
	if len(args) == 0 {
		writeJSON(stdout, errorResponse{
			Status: "error",
			Code:   "missing_subcommand",
			Error:  "subcommand required: version, init-db, preflight, status",
		})
		return 2
	}

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "version":
		return runVersion(rest, stdout)
	case "init-db":
		return runInitDB(ctx, rest, stdout)
	case "preflight":
		return runPreflight(ctx, rest, stdout)
	case "status":
		return runStatus(ctx, rest, stdout)
	case "route-shadow":
		return runStub("route-shadow", "M2", stdout)
	case "admit-and-run":
		return runStub("admit-and-run", "M1", stdout)
	case "submit-human-receipt":
		return runStub("submit-human-receipt", "M1", stdout)
	case "run-4b":
		return runStub("run-4b", "M2", stdout)
	case "close-gate":
		return runStub("close-gate", "M2", stdout)
	default:
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: cmd,
			Code:    "unknown_subcommand",
			Error:   fmt.Sprintf("unknown subcommand %q", cmd),
		})
		return 2
	}
}

func runVersion(args []string, stdout io.Writer) int {
	fs := newQuietFlagSet("version")
	_ = fs.Bool("json", true, "emit json")
	if err := fs.Parse(args); err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "version",
			Code:    "invalid_flags",
			Error:   err.Error(),
		})
		return 2
	}

	commit := Commit
	if commit == "dev" {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, s := range info.Settings {
				if s.Key == "vcs.revision" && s.Value != "" {
					commit = s.Value
					break
				}
			}
		}
	}

	policyVer := "r5"
	if p, err := schemas.LoadEmbeddedPolicy(); err == nil {
		policyVer = p.PolicyVersion
	}

	writeJSON(stdout, versionResponse{
		Status:       "ok",
		Command:      "version",
		Version:      Version,
		Commit:       commit,
		GoVersion:    runtime.Version(),
		GOOS:         runtime.GOOS,
		GOARCH:       runtime.GOARCH,
		PolicyVer:    policyVer,
		PolicySHA256: schemas.PolicyR5SHA256(),
	})
	return 0
}

func runInitDB(ctx context.Context, args []string, stdout io.Writer) int {
	fs := newQuietFlagSet("init-db")
	homeFlag := fs.String("home", "", "runner home directory")
	_ = fs.Bool("json", true, "emit json")
	if err := fs.Parse(args); err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "init-db",
			Code:    "invalid_flags",
			Error:   err.Error(),
		})
		return 2
	}

	homeDir := resolveHomeFlag(*homeFlag)
	if homeDir == "" {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "init-db",
			Code:    "missing_home",
			Error:   "--home <dir> (or LINGER_RUNNER_HOME) is required",
		})
		return 2
	}

	layout, store, err := state.InitHome(ctx, homeDir)
	if err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "init-db",
			Code:    "init_failed",
			Error:   err.Error(),
		})
		return 1
	}
	defer func() { _ = store.Close() }()

	pragmas, err := store.CheckPragmas(ctx)
	if err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "init-db",
			Code:    "pragma_check_failed",
			Error:   err.Error(),
		})
		return 1
	}

	slots, err := store.ACPSlotCount(ctx)
	if err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "init-db",
			Code:    "slot_check_failed",
			Error:   err.Error(),
		})
		return 1
	}

	cols, err := store.ViewColumns(ctx)
	if err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "init-db",
			Code:    "view_check_failed",
			Error:   err.Error(),
		})
		return 1
	}

	writeJSON(stdout, initDBResponse{
		Status:       "ok",
		Command:      "init-db",
		Home:         layout.Root,
		DBPath:       layout.DBPath,
		PolicyPath:   layout.PolicyPath,
		PolicySHA256: schemas.PolicyR5SHA256(),
		ACPPoolSlots: slots,
		ViewColumns:  len(cols),
		Pragmas:      pragmas,
		Directories: []string{
			layout.ConfigDir,
			layout.LocksDir,
			layout.RunCtlDir,
			layout.ArtifactsDir,
			layout.WorktreesDir,
			layout.EvalCheckoutsDir,
			layout.TmpDir,
			layout.OutboxDir,
		},
	})
	return 0
}

func runPreflight(ctx context.Context, args []string, stdout io.Writer) int {
	fs := newQuietFlagSet("preflight")
	homeFlag := fs.String("home", "", "optional runner home directory")
	_ = fs.Bool("json", true, "emit json")
	if err := fs.Parse(args); err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "preflight",
			Code:    "invalid_flags",
			Error:   err.Error(),
		})
		return 2
	}

	checks := make(map[string]CheckDetail)
	allOK := true

	recordCheck := func(name string, detail any, err error) {
		if err != nil {
			allOK = false
			checks[name] = CheckDetail{
				Status: "failed",
				Detail: detail,
				Error:  err.Error(),
			}
			return
		}
		checks[name] = CheckDetail{
			Status: "ok",
			Detail: detail,
		}
	}

	// Determine isolated probe directory (never modifies host configs or user home).
	usingTemp := strings.TrimSpace(*homeFlag) == ""
	var probeBase string
	var cleanupProbe func()
	if usingTemp {
		dir, err := os.MkdirTemp("", "linger-runner-preflight-*")
		if err != nil {
			writeJSON(stdout, errorResponse{
				Status:  "error",
				Command: "preflight",
				Code:    "temp_dir_failed",
				Error:   err.Error(),
			})
			return 1
		}
		probeBase = dir
		cleanupProbe = func() { _ = os.RemoveAll(dir) }
	} else {
		absHome, err := filepath.Abs(strings.TrimSpace(*homeFlag))
		if err != nil {
			writeJSON(stdout, errorResponse{
				Status:  "error",
				Command: "preflight",
				Code:    "invalid_home",
				Error:   err.Error(),
			})
			return 1
		}
		tmpParent := filepath.Join(absHome, "tmp")
		if err := os.MkdirAll(tmpParent, 0o700); err != nil {
			writeJSON(stdout, errorResponse{
				Status:  "error",
				Command: "preflight",
				Code:    "home_tmp_failed",
				Error:   err.Error(),
			})
			return 1
		}
		dir, err := os.MkdirTemp(tmpParent, "preflight-*")
		if err != nil {
			writeJSON(stdout, errorResponse{
				Status:  "error",
				Command: "preflight",
				Code:    "probe_dir_failed",
				Error:   err.Error(),
			})
			return 1
		}
		probeBase = dir
		cleanupProbe = func() { _ = os.RemoveAll(dir) }
	}
	defer cleanupProbe()

	// 1. Embedded policy schema check.
	policy, err := schemas.LoadEmbeddedPolicy()
	if err != nil {
		recordCheck("policy_schema", nil, err)
	} else {
		recordCheck("policy_schema", map[string]any{
			"policy_version": policy.PolicyVersion,
			"policy_sha256":  schemas.PolicyR5SHA256(),
			"record_fields":  len(policy.State.RecordFields),
		}, nil)
	}

	// 2. SQLite WAL + BEGIN IMMEDIATE check.
	dbProbeHome := filepath.Join(probeBase, "db-probe")
	dbDetail, dbErr := runSQLitePreflightCheck(ctx, dbProbeHome)
	recordCheck("sqlite_wal", dbDetail, dbErr)

	// 3. APFS CoW Clonefile check.
	cowDetail, cowErr := runAPFSCoWPreflightCheck(probeBase)
	recordCheck("apfs_cow", cowDetail, cowErr)

	// 4. Seatbelt /usr/bin/sandbox-exec canary probe.
	canaryReport, canaryErr := sandbox.RunSeatbeltCanaryInDir(ctx, probeBase)
	recordCheck("sandbox_exec_canary", canaryReport, canaryErr)

	// 5. unix.Flock(LOCK_EX | LOCK_NB) check.
	flockDetail, flockErr := runFlockPreflightCheck(probeBase)
	recordCheck("flock", flockDetail, flockErr)

	overall := "ok"
	exitCode := 0
	if !allOK {
		overall = "failed"
		exitCode = 1
	}

	writeJSON(stdout, preflightResponse{
		Status:    overall,
		Command:   "preflight",
		TempProbe: usingTemp,
		GoVersion: runtime.Version(),
		GOOS:      runtime.GOOS,
		GOARCH:    runtime.GOARCH,
		Checks:    checks,
	})
	return exitCode
}

func runSQLitePreflightCheck(ctx context.Context, probeHome string) (map[string]any, error) {
	_, store, err := state.InitHome(ctx, probeHome)
	if err != nil {
		return nil, err
	}
	defer func() { _ = store.Close() }()

	pragmas, err := store.CheckPragmas(ctx)
	if err != nil {
		return nil, err
	}
	slots, err := store.ACPSlotCount(ctx)
	if err != nil {
		return nil, err
	}
	if slots != 4 {
		return nil, fmt.Errorf("expected 4 seeded acp_pool_slots, got %d", slots)
	}
	cols, err := store.ViewColumns(ctx)
	if err != nil {
		return nil, err
	}
	if len(cols) != 27 {
		return nil, fmt.Errorf("expected 27 columns in v_ticket_state_27, got %d", len(cols))
	}

	tx, err := store.BeginImmediate(ctx)
	if err != nil {
		return nil, fmt.Errorf("BEGIN IMMEDIATE failed: %w", err)
	}
	_ = tx.Rollback()

	return map[string]any{
		"pragmas":          pragmas,
		"begin_immediate":  true,
		"acp_pool_slots":   slots,
		"view_27_columns":  len(cols),
	}, nil
}

func runAPFSCoWPreflightCheck(probeBase string) (any, error) {
	srcRoot := filepath.Join(probeBase, "cow-src")
	dstRoot := filepath.Join(probeBase, "cow-dst")
	if err := os.MkdirAll(srcRoot, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dstRoot, 0o700); err != nil {
		return nil, err
	}
	srcFile := filepath.Join(srcRoot, ".env.preflight")
	if err := os.WriteFile(srcFile, []byte("PREFLIGHT_PROBE=original\n"), 0o600); err != nil {
		return nil, err
	}

	res, err := isolation.CloneEnvFile(srcRoot, dstRoot, ".env.preflight")
	if err != nil {
		return nil, err
	}
	// Verify post-clone independence: mutating source must not alter clone.
	if err := os.WriteFile(srcFile, []byte("PREFLIGHT_PROBE=mutated\n"), 0o600); err != nil {
		return nil, err
	}
	clonedBytes, err := os.ReadFile(res.DstPath)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(clonedBytes, []byte("PREFLIGHT_PROBE=original\n")) {
		return nil, fmt.Errorf("clone content changed after source mutation")
	}
	return map[string]any{
		"src_inode":       res.SrcInode,
		"dst_inode":       res.DstInode,
		"distinct_inodes": res.SrcInode != res.DstInode,
		"nlink":           res.Nlink,
		"mode":            res.Mode,
		"cow_isolated":    true,
	}, nil
}

func runFlockPreflightCheck(probeBase string) (map[string]any, error) {
	lockPath := filepath.Join(probeBase, "locks", "preflight.lock")
	lock1, err := pool.TryLock(lockPath)
	if err != nil {
		return nil, fmt.Errorf("initial TryLock failed: %w", err)
	}
	defer func() { _ = lock1.Close() }()

	_, err2 := pool.TryLock(lockPath)
	if !errors.Is(err2, pool.ErrLockBusy) {
		return nil, fmt.Errorf("expected ErrLockBusy during contention, got %v", err2)
	}

	if err := lock1.Unlock(); err != nil {
		return nil, fmt.Errorf("unlock failed: %w", err)
	}

	lock3, err := pool.TryLock(lockPath)
	if err != nil {
		return nil, fmt.Errorf("re-acquire TryLock after unlock failed: %w", err)
	}
	if err := lock3.Close(); err != nil {
		return nil, err
	}

	return map[string]any{
		"non_blocking_mutual_exclusion": true,
		"reacquire_after_unlock":        true,
	}, nil
}

func runStatus(ctx context.Context, args []string, stdout io.Writer) int {
	fs := newQuietFlagSet("status")
	homeFlag := fs.String("home", "", "runner home directory")
	ticketIDFlag := fs.String("ticket-id", "", "ticket id to inspect")
	_ = fs.Bool("json", true, "emit json")
	if err := fs.Parse(args); err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "status",
			Code:    "invalid_flags",
			Error:   err.Error(),
		})
		return 2
	}

	homeDir := resolveHomeFlag(*homeFlag)
	if homeDir == "" {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "status",
			Code:    "missing_home",
			Error:   "--home <dir> (or LINGER_RUNNER_HOME) is required",
		})
		return 2
	}
	ticketID := strings.TrimSpace(*ticketIDFlag)
	if ticketID == "" {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "status",
			Code:    "missing_ticket_id",
			Error:   "--ticket-id <id> is required",
		})
		return 2
	}

	layout, err := state.LayoutForHome(homeDir)
	if err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "status",
			Code:    "invalid_home",
			Error:   err.Error(),
		})
		return 1
	}
	if _, err := os.Stat(layout.DBPath); errors.Is(err, os.ErrNotExist) {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "status",
			Code:    "state_db_not_found",
			Error:   fmt.Sprintf("state.db not found at %s (run init-db first)", layout.DBPath),
		})
		return 1
	}

	store, err := state.OpenStore(ctx, layout.DBPath)
	if err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "status",
			Code:    "open_db_failed",
			Error:   err.Error(),
		})
		return 1
	}
	defer func() { _ = store.Close() }()

	rec, err := store.GetTicketState27(ctx, ticketID)
	if errors.Is(err, state.ErrTicketNotFound) {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "status",
			Code:    "not_found",
			Error:   fmt.Sprintf("ticket %q not found", ticketID),
		})
		return 1
	}
	if err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "status",
			Code:    "query_failed",
			Error:   err.Error(),
		})
		return 1
	}

	writeJSON(stdout, statusResponse{
		Status:  "ok",
		Command: "status",
		Ticket:  rec,
	})
	return 0
}

func runStub(cmd, milestone string, stdout io.Writer) int {
	writeJSON(stdout, errorResponse{
		Status:    "error",
		Command:   cmd,
		Code:      "not_implemented",
		Milestone: milestone,
		Error:     fmt.Sprintf("subcommand %q is scheduled for %s and not implemented in M0", cmd, milestone),
	})
	return 2
}

func resolveHomeFlag(flagVal string) string {
	if trimmed := strings.TrimSpace(flagVal); trimmed != "" {
		return trimmed
	}
	return strings.TrimSpace(os.Getenv("LINGER_RUNNER_HOME"))
}

func newQuietFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
