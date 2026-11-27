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
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/pool"
	"github.com/moretea-egg/linger-runner/internal/proctree"
	"github.com/moretea-egg/linger-runner/internal/sandbox"
	"github.com/moretea-egg/linger-runner/internal/state"
	"github.com/moretea-egg/linger-runner/internal/supervisor"
	"github.com/moretea-egg/linger-runner/schemas"
)

// Build metadata injected via -ldflags when packaged.
var (
	Version = "0.1.0-m1"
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
	Status       string             `json:"status"`
	Command      string             `json:"command"`
	Home         string             `json:"home"`
	DBPath       string             `json:"db_path"`
	PolicyPath   string             `json:"policy_path"`
	PolicySHA256 string             `json:"policy_sha256"`
	ACPPoolSlots int                `json:"acp_pool_slots"`
	ViewColumns  int                `json:"view_columns"`
	Pragmas      state.PragmaStatus `json:"pragmas"`
	Directories  []string           `json:"directories"`
}

type statusResponse struct {
	Status  string               `json:"status"`
	Command string               `json:"command"`
	Ticket  *state.TicketState27 `json:"ticket,omitempty"`
	Pool    *state.PoolSnapshot  `json:"pool,omitempty"`
}

// CheckDetail captures the outcome of a single preflight verification probe.
type CheckDetail struct {
	Status string `json:"status"`
	Detail any    `json:"detail,omitempty"`
	Error  string `json:"error,omitempty"`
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

// DispatchInput extends state.DispatchRequest with optional supervisor runtime fields
// passed cleanly via --input-file JSON (never raw giant argv).
type DispatchInput struct {
	state.DispatchRequest
	PromptText              string  `json:"prompt_text,omitempty"`
	UseSeatbelt             bool    `json:"use_seatbelt,omitempty"`
	RestrictedPiMode        bool    `json:"restricted_pi_mode,omitempty"`
	WatchdogTimeoutSeconds  float64 `json:"watchdog_timeout_seconds,omitempty"`
	CodexInitTimeoutSeconds float64 `json:"codex_init_timeout_seconds,omitempty"`
}

// LaunchSpec stores the materialized launch specification for detached `supervise`.
type LaunchSpec struct {
	RunID                   string  `json:"run_id"`
	BinaryPath              string  `json:"binary_path"`
	PromptFile              string  `json:"prompt_file,omitempty"`
	PromptText              string  `json:"prompt_text,omitempty"`
	CodexHome               string  `json:"codex_home,omitempty"`
	KapitsaEndpoint         string  `json:"kapitsa_endpoint,omitempty"`
	RestrictedPiMode        bool    `json:"restricted_pi_mode,omitempty"`
	UseSeatbelt             bool    `json:"use_seatbelt,omitempty"`
	WatchdogTimeoutSeconds  float64 `json:"watchdog_timeout_seconds,omitempty"`
	CodexInitTimeoutSeconds float64 `json:"codex_init_timeout_seconds,omitempty"`
}

// Run executes the CLI command specified by args and writes deterministic JSON to stdout.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	_ = stderr
	if len(args) == 0 {
		writeJSON(stdout, errorResponse{
			Status: "error",
			Code:   "missing_subcommand",
			Error:  "subcommand required: version, init-db, preflight, admit-and-run, supervise, submit-human-receipt, verify-exit, recover, status",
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
	case "admit-and-run":
		return runAdmitAndRun(ctx, rest, stdout)
	case "supervise":
		return runSupervise(ctx, rest, stdout)
	case "submit-human-receipt":
		return runSubmitHumanReceipt(ctx, rest, stdout)
	case "verify-exit":
		return runVerifyExit(ctx, rest, stdout)
	case "recover":
		return runRecover(ctx, rest, stdout)
	case "status":
		return runStatus(ctx, rest, stdout)
	case "route-shadow", "run-4b", "sync-ledger", "close-gate":
		return runStub(cmd, "M2", stdout)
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
		"pragmas":         pragmas,
		"begin_immediate": true,
		"acp_pool_slots":  slots,
		"view_27_columns": len(cols),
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

func openExistingHome(ctx context.Context, cmd, homeDir string, stdout io.Writer) (*state.HomeLayout, *state.Store, bool) {
	if homeDir == "" {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: cmd,
			Code:    "missing_home",
			Error:   "--home <dir> (or LINGER_RUNNER_HOME) is required",
		})
		return nil, nil, false
	}
	layout, err := state.LayoutForHome(homeDir)
	if err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: cmd,
			Code:    "invalid_home",
			Error:   err.Error(),
		})
		return nil, nil, false
	}
	if _, err := os.Stat(layout.DBPath); errors.Is(err, os.ErrNotExist) {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: cmd,
			Code:    "state_db_not_found",
			Error:   fmt.Sprintf("state.db not found at %s (run init-db first)", layout.DBPath),
		})
		return nil, nil, false
	}
	store, err := state.OpenStore(ctx, layout.DBPath)
	if err != nil {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: cmd,
			Code:    "open_db_failed",
			Error:   err.Error(),
		})
		return nil, nil, false
	}
	return layout, store, true
}

func readInputFileBytes(inputPath string) ([]byte, error) {
	p := strings.TrimSpace(inputPath)
	if p == "" {
		return nil, fmt.Errorf("--input-file <path> is required")
	}
	if p == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(p)
}

func loadOptionalAllowlist(layout *state.HomeLayout) (*sandbox.BinaryAllowlist, error) {
	if layout == nil {
		return nil, nil
	}
	allowPath := filepath.Join(layout.ConfigDir, "binary-allowlist.json")
	if _, err := os.Stat(allowPath); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return sandbox.LoadBinaryAllowlist(allowPath)
}

func runAdmitAndRun(ctx context.Context, args []string, stdout io.Writer) int {
	fs := newQuietFlagSet("admit-and-run")
	homeFlag := fs.String("home", "", "runner home directory")
	inputFlag := fs.String("input-file", "", "dispatch JSON input file (or - for stdin)")
	fgFlag := fs.Bool("foreground", false, "run supervise synchronously in foreground")
	_ = fs.Bool("json", true, "emit json")
	if err := fs.Parse(args); err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "invalid_flags", Error: err.Error()})
		return 2
	}

	layout, store, ok := openExistingHome(ctx, "admit-and-run", resolveHomeFlag(*homeFlag), stdout)
	if !ok {
		return 2
	}
	defer func() { _ = store.Close() }()

	rawIn, err := readInputFileBytes(*inputFlag)
	if err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "invalid_input", Error: err.Error()})
		return 2
	}
	var in DispatchInput
	if err := json.Unmarshal(rawIn, &in); err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "invalid_json", Error: err.Error()})
		return 2
	}

	res, err := store.Admit(ctx, in.DispatchRequest)
	if err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "admission_rejected", Error: err.Error()})
		return 1
	}

	if res.Queued {
		writeJSON(stdout, map[string]any{
			"ok":               true,
			"status":           "queued_for_acp_pool",
			"command":          "admit-and-run",
			"queued":           true,
			"reason":           res.Reason,
			"queue_id":         res.QueueID,
			"idempotent_replay": res.IdempotentReplay,
			"ticket_id":        res.TicketID,
			"request_id":       res.RequestID,
			"payload_hash":     res.PayloadHash,
			"lease_ref":        res.LeaseRef,
			"worktree_port":    res.WorktreePort,
			"playwright_port":  res.PlaywrightPort,
		})
		return 0
	}

	if res.IdempotentReplay {
		writeJSON(stdout, map[string]any{
			"ok":                true,
			"status":            "ok",
			"command":           "admit-and-run",
			"idempotent_replay": true,
			"ticket_id":         res.TicketID,
			"run_id":            res.RunID,
			"ticket_status":     res.Status,
			"liveness":          res.Liveness,
			"worktree_port":     res.WorktreePort,
			"playwright_port":   res.PlaywrightPort,
			"lease_ref":         res.LeaseRef,
			"acp_slot_id":       res.ACPSlotID,
			"control_socket":    filepath.Join(layout.RunCtlDir, res.RunID+".sock"),
		})
		return 0
	}

	allowlist, alErr := loadOptionalAllowlist(layout)
	if alErr != nil {
		_ = store.AbortBeforeSpawn(ctx, res.RunID, "", alErr.Error())
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "allowlist_load_failed", Error: alErr.Error()})
		return 1
	}

	spec := LaunchSpec{
		RunID:                   res.RunID,
		BinaryPath:              in.BinaryPath,
		PromptFile:              in.PromptFile,
		PromptText:              in.PromptText,
		CodexHome:               in.CodexHome,
		KapitsaEndpoint:         in.KapitsaEndpoint,
		RestrictedPiMode:        in.RestrictedPiMode,
		UseSeatbelt:             in.UseSeatbelt,
		WatchdogTimeoutSeconds:  in.WatchdogTimeoutSeconds,
		CodexInitTimeoutSeconds: in.CodexInitTimeoutSeconds,
	}

	if *fgFlag {
		supRes, sErr := supervisor.SuperviseRun(ctx, launchSpecToSuperviseCfg(store, layout, spec, allowlist))
		if sErr != nil {
			writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "supervise_failed", Error: sErr.Error()})
			return 1
		}
		writeJSON(stdout, map[string]any{
			"ok":              true,
			"status":          "ok",
			"command":         "admit-and-run",
			"foreground":      true,
			"ticket_id":       res.TicketID,
			"run_id":          res.RunID,
			"worktree_port":   res.WorktreePort,
			"playwright_port": res.PlaywrightPort,
			"lease_ref":       res.LeaseRef,
			"acp_slot_id":     res.ACPSlotID,
			"result":          supRes,
		})
		return 0
	}

	runTmpDir := filepath.Join(layout.TmpDir, res.RunID)
	if err := os.MkdirAll(runTmpDir, 0o700); err != nil {
		_ = store.AbortBeforeSpawn(ctx, res.RunID, "", err.Error())
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "tmp_dir_failed", Error: err.Error()})
		return 1
	}
	specPath := filepath.Join(runTmpDir, "launch.json")
	specBytes, _ := json.MarshalIndent(spec, "", "  ")
	if err := os.WriteFile(specPath, specBytes, 0o600); err != nil {
		_ = store.AbortBeforeSpawn(ctx, res.RunID, "", err.Error())
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "write_launch_spec_failed", Error: err.Error()})
		return 1
	}

	exePath, err := os.Executable()
	if err != nil {
		_ = store.AbortBeforeSpawn(ctx, res.RunID, "", err.Error())
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "resolve_executable_failed", Error: err.Error()})
		return 1
	}

	supOut, err := os.OpenFile(filepath.Join(runTmpDir, "supervise.out"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = store.AbortBeforeSpawn(ctx, res.RunID, "", err.Error())
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "open_sup_out_failed", Error: err.Error()})
		return 1
	}
	defer func() { _ = supOut.Close() }()
	supErr, err := os.OpenFile(filepath.Join(runTmpDir, "supervise.err"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = store.AbortBeforeSpawn(ctx, res.RunID, "", err.Error())
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "open_sup_err_failed", Error: err.Error()})
		return 1
	}
	defer func() { _ = supErr.Close() }()

	if err := store.MarkSpawningInFlight(ctx, res.RunID); err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "mark_spawning_failed", Error: err.Error()})
		return 1
	}
	// Reset to intent_recorded before detached supervise starts? Actually let supervise own MarkSpawningInFlight,
	// OR spawn supervise directly from intent_recorded! Wait: if supervise starts from intent_recorded,
	// we revert? No: let's simply launch supervise BEFORE MarkSpawningInFlight in admit-and-run OR spawn
	// detached supervise while run is still intent_recorded (actually wait: if crash happens during Start of supervise,
	// marking spawning_in_flight is safer ONLY if supervise knows! Since supervise expects intent_recorded,
	// let's keep Phase A in intent_recorded until supervise calls MarkSpawningInFlight right before worker Start).
	_ = supOut
	_ = supErr

	cmd := exec.Command(exePath, "supervise", "--home", layout.Root, "--run-id", res.RunID)
	cmd.Stdout = supOut
	cmd.Stderr = supErr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		// Child process failed to start; run fail-closed recover/freeze since we marked spawning_in_flight.
		_, _ = supervisor.Recover(ctx, store, layout, supervisor.RecoverOptions{})
		writeJSON(stdout, errorResponse{Status: "error", Command: "admit-and-run", Code: "spawn_supervisor_failed", Error: err.Error()})
		return 1
	}

	writeJSON(stdout, map[string]any{
		"ok":                true,
		"status":            "ok",
		"command":           "admit-and-run",
		"idempotent_replay": false,
		"ticket_id":         res.TicketID,
		"run_id":            res.RunID,
		"ticket_status":     res.Status,
		"liveness":          res.Liveness,
		"worktree_port":     res.WorktreePort,
		"playwright_port":   res.PlaywrightPort,
		"lease_ref":         res.LeaseRef,
		"acp_slot_id":       res.ACPSlotID,
		"supervisor_pid":    cmd.Process.Pid,
		"control_socket":    filepath.Join(layout.RunCtlDir, res.RunID+".sock"),
	})
	return 0
}

func runSupervise(ctx context.Context, args []string, stdout io.Writer) int {
	fs := newQuietFlagSet("supervise")
	homeFlag := fs.String("home", "", "runner home directory")
	runIDFlag := fs.String("run-id", "", "run_id to supervise")
	_ = fs.Bool("json", true, "emit json")
	if err := fs.Parse(args); err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "supervise", Code: "invalid_flags", Error: err.Error()})
		return 2
	}

	layout, store, ok := openExistingHome(ctx, "supervise", resolveHomeFlag(*homeFlag), stdout)
	if !ok {
		return 2
	}
	defer func() { _ = store.Close() }()

	runID := strings.TrimSpace(*runIDFlag)
	if runID == "" {
		writeJSON(stdout, errorResponse{Status: "error", Command: "supervise", Code: "missing_run_id", Error: "--run-id <id> is required"})
		return 2
	}

	spec := LaunchSpec{RunID: runID}
	specPath := filepath.Join(layout.TmpDir, runID, "launch.json")
	if raw, err := os.ReadFile(specPath); err == nil {
		if uErr := json.Unmarshal(raw, &spec); uErr != nil {
			writeJSON(stdout, errorResponse{Status: "error", Command: "supervise", Code: "invalid_launch_spec", Error: uErr.Error()})
			return 1
		}
	}

	allowlist, err := loadOptionalAllowlist(layout)
	if err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "supervise", Code: "allowlist_load_failed", Error: err.Error()})
		return 1
	}

	supCfg := launchSpecToSuperviseCfg(store, layout, spec, allowlist)
	supCfg.AllowPreInFlight = true
	res, err := supervisor.SuperviseRun(ctx, supCfg)
	if err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "supervise", Code: "supervise_failed", Error: err.Error()})
		return 1
	}

	writeJSON(stdout, map[string]any{
		"ok":      true,
		"status":  "ok",
		"command": "supervise",
		"result":  res,
	})
	return 0
}

func launchSpecToSuperviseCfg(store *state.Store, layout *state.HomeLayout, spec LaunchSpec, allowlist *sandbox.BinaryAllowlist) supervisor.SuperviseConfig {
	var wdTimeout time.Duration
	if spec.WatchdogTimeoutSeconds > 0 {
		wdTimeout = time.Duration(spec.WatchdogTimeoutSeconds * float64(time.Second))
	}
	var codexTimeout time.Duration
	if spec.CodexInitTimeoutSeconds > 0 {
		codexTimeout = time.Duration(spec.CodexInitTimeoutSeconds * float64(time.Second))
	}
	return supervisor.SuperviseConfig{
		Store:            store,
		Layout:           layout,
		RunID:            spec.RunID,
		BinaryPath:       spec.BinaryPath,
		PromptText:       spec.PromptText,
		PromptFile:       spec.PromptFile,
		CodexHome:        spec.CodexHome,
		KapitsaEndpoint:  spec.KapitsaEndpoint,
		RestrictedPiMode: spec.RestrictedPiMode,
		Allowlist:        allowlist,
		UseSeatbelt:      spec.UseSeatbelt,
		WatchdogTimeout:  wdTimeout,
		CodexInitTimeout: codexTimeout,
	}
}

func runSubmitHumanReceipt(ctx context.Context, args []string, stdout io.Writer) int {
	fs := newQuietFlagSet("submit-human-receipt")
	homeFlag := fs.String("home", "", "runner home directory")
	inputFlag := fs.String("input-file", "", "human receipt JSON input file (or - for stdin)")
	_ = fs.Bool("json", true, "emit json")
	if err := fs.Parse(args); err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "submit-human-receipt", Code: "invalid_flags", Error: err.Error()})
		return 2
	}

	layout, store, ok := openExistingHome(ctx, "submit-human-receipt", resolveHomeFlag(*homeFlag), stdout)
	if !ok {
		return 2
	}
	defer func() { _ = store.Close() }()

	raw, err := readInputFileBytes(*inputFlag)
	if err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "submit-human-receipt", Code: "invalid_input", Error: err.Error()})
		return 2
	}
	var receipt supervisor.HumanReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "submit-human-receipt", Code: "invalid_json", Error: err.Error()})
		return 2
	}

	resp, err := supervisor.SubmitHumanReceipt(ctx, store, layout, receipt)
	if err != nil {
		code := resp.Code
		if code == "" {
			code = "receipt_rejected"
		}
		writeJSON(stdout, errorResponse{Status: "error", Command: "submit-human-receipt", Code: code, Error: err.Error()})
		return 1
	}

	writeJSON(stdout, map[string]any{
		"ok":         true,
		"status":     "ok",
		"command":    "submit-human-receipt",
		"code":       resp.Code,
		"run_status": resp.RunStatus,
	})
	return 0
}

func runVerifyExit(ctx context.Context, args []string, stdout io.Writer) int {
	fs := newQuietFlagSet("verify-exit")
	homeFlag := fs.String("home", "", "runner home directory")
	runIDFlag := fs.String("run-id", "", "run_id to verify")
	forceStopFlag := fs.Bool("force-stop", false, "signal running process tree before census")
	_ = fs.Bool("json", true, "emit json")
	if err := fs.Parse(args); err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "verify-exit", Code: "invalid_flags", Error: err.Error()})
		return 2
	}

	layout, store, ok := openExistingHome(ctx, "verify-exit", resolveHomeFlag(*homeFlag), stdout)
	if !ok {
		return 2
	}
	defer func() { _ = store.Close() }()

	runID := strings.TrimSpace(*runIDFlag)
	if runID == "" {
		writeJSON(stdout, errorResponse{Status: "error", Command: "verify-exit", Code: "missing_run_id", Error: "--run-id <id> is required"})
		return 2
	}

	run, err := store.GetRun(ctx, runID)
	if err != nil {
		code := "query_failed"
		if errors.Is(err, state.ErrRunNotFound) {
			code = "not_found"
		}
		writeJSON(stdout, errorResponse{Status: "error", Command: "verify-exit", Code: code, Error: err.Error()})
		return 1
	}

	if run.Liveness == state.LivenessExitProven && run.ExitProofRef != nil {
		writeJSON(stdout, map[string]any{
			"ok":             true,
			"status":         "ok",
			"command":        "verify-exit",
			"already_proven": true,
			"ticket_id":      run.TicketID,
			"run_id":         run.RunID,
			"liveness":       run.Liveness,
			"exit_proof_ref": *run.ExitProofRef,
		})
		return 0
	}

	if run.SpawnIntentState == state.SpawnIntentRecorded && run.ProcessRef == nil {
		epRef := fmt.Sprintf("ep_verify_not_started_%s", run.RunID)
		if err := store.AbortBeforeSpawn(ctx, run.RunID, epRef, "verify_exit_before_spawn"); err != nil {
			writeJSON(stdout, errorResponse{Status: "error", Command: "verify-exit", Code: "abort_failed", Error: err.Error()})
			return 1
		}
		writeJSON(stdout, map[string]any{
			"ok":             true,
			"status":         "ok",
			"command":        "verify-exit",
			"ticket_id":      run.TicketID,
			"run_id":         run.RunID,
			"liveness":       state.LivenessExitProven,
			"proof_kind":     state.ProofKindNotStartedConfirmed,
			"exit_proof_ref": epRef,
		})
		return 0
	}

	if run.ProcessRef == nil || strings.TrimSpace(*run.ProcessRef) == "" {
		proof := proctree.ExitProof{
			ExitProofRef: fmt.Sprintf("ep_unverifiable_%s", run.RunID),
			RunID:        run.RunID,
			TicketID:     run.TicketID,
			ProofKind:    state.ProofKindUnverifiable,
			SignalsSent:  []proctree.SignalEvent{},
		}
		_ = proctree.PersistExitProof(ctx, store, layout, proof)
		writeJSON(stdout, map[string]any{
			"ok":             false,
			"status":         "frozen",
			"command":        "verify-exit",
			"ticket_id":      run.TicketID,
			"run_id":         run.RunID,
			"liveness":       state.LivenessUnverifiable,
			"proof_kind":     state.ProofKindUnverifiable,
			"exit_proof_ref": proof.ExitProofRef,
		})
		return 1
	}

	pid, pgid, startUS, pErr := proctree.ParseProcessRef(*run.ProcessRef)
	if pErr != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "verify-exit", Code: "invalid_process_ref", Error: pErr.Error()})
		return 1
	}

	wtPath := ""
	if run.WorktreePath != nil {
		wtPath = *run.WorktreePath
	}
	var ports []int
	if run.WorktreePort != nil {
		ports = append(ports, *run.WorktreePort)
	}

	if *forceStopFlag {
		_, _ = supervisor.SendUDSCommand(ctx, layout.RunCtlDir, run.RunID, supervisor.UDSRequest{Command: "stop"})
	}

	proof, err := proctree.TerminateAndProve(ctx, proctree.TerminateConfig{
		RunID:        run.RunID,
		TicketID:     run.TicketID,
		RootPID:      pid,
		PGID:         pgid,
		StartTimeUS:  startUS,
		UID:          uint32(os.Getuid()),
		WorktreePath: wtPath,
		Ports:        ports,
		ForceStop:    *forceStopFlag,
	})
	if err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "verify-exit", Code: "verify_failed", Error: err.Error()})
		return 1
	}
	if err := proctree.PersistExitProof(ctx, store, layout, proof); err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "verify-exit", Code: "persist_failed", Error: err.Error()})
		return 1
	}

	if proof.ProofKind != state.ProofKindUnverifiable && run.WorkerCLI != nil && *run.WorkerCLI == "agy" {
		_, _, _ = pool.NewACPManager(store).ReleaseSlotWithExitProof(ctx, run.RunID)
	}

	view, _ := store.GetTicketState27(ctx, run.TicketID)
	tStatus := ""
	liveness := ""
	if view != nil {
		tStatus = view.Status
		liveness = view.Liveness
	}

	exitCode := 0
	if proof.ProofKind == state.ProofKindUnverifiable {
		exitCode = 1
	}
	writeJSON(stdout, map[string]any{
		"ok":             proof.ProofKind != state.ProofKindUnverifiable,
		"status":         "ok",
		"command":        "verify-exit",
		"ticket_id":      run.TicketID,
		"run_id":         run.RunID,
		"ticket_status":  tStatus,
		"liveness":       liveness,
		"proof_kind":     proof.ProofKind,
		"exit_proof_ref": proof.ExitProofRef,
		"proof":          proof,
	})
	return exitCode
}

func runRecover(ctx context.Context, args []string, stdout io.Writer) int {
	fs := newQuietFlagSet("recover")
	homeFlag := fs.String("home", "", "runner home directory")
	_ = fs.Bool("json", true, "emit json")
	if err := fs.Parse(args); err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "recover", Code: "invalid_flags", Error: err.Error()})
		return 2
	}

	layout, store, ok := openExistingHome(ctx, "recover", resolveHomeFlag(*homeFlag), stdout)
	if !ok {
		return 2
	}
	defer func() { _ = store.Close() }()

	actions, err := supervisor.Recover(ctx, store, layout, supervisor.RecoverOptions{})
	if err != nil {
		writeJSON(stdout, errorResponse{Status: "error", Command: "recover", Code: "recover_failed", Error: err.Error()})
		return 1
	}

	writeJSON(stdout, map[string]any{
		"ok":      true,
		"status":  "ok",
		"command": "recover",
		"actions": actions,
	})
	return 0
}

func runStatus(ctx context.Context, args []string, stdout io.Writer) int {
	fs := newQuietFlagSet("status")
	homeFlag := fs.String("home", "", "runner home directory")
	ticketIDFlag := fs.String("ticket-id", "", "ticket id to inspect")
	poolFlag := fs.Bool("pool", false, "include ACP pool, wait queue, leases, ports, and outbox")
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

	ticketID := strings.TrimSpace(*ticketIDFlag)
	if ticketID == "" && !*poolFlag {
		writeJSON(stdout, errorResponse{
			Status:  "error",
			Command: "status",
			Code:    "missing_ticket_id",
			Error:   "--ticket-id <id> or --pool is required",
		})
		return 2
	}

	_, store, ok := openExistingHome(ctx, "status", resolveHomeFlag(*homeFlag), stdout)
	if !ok {
		return 1
	}
	defer func() { _ = store.Close() }()

	resp := statusResponse{
		Status:  "ok",
		Command: "status",
	}

	if ticketID != "" {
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
		resp.Ticket = rec
	}

	if *poolFlag {
		snap, err := store.GetPoolSnapshot(ctx)
		if err != nil {
			writeJSON(stdout, errorResponse{
				Status:  "error",
				Command: "status",
				Code:    "pool_query_failed",
				Error:   err.Error(),
			})
			return 1
		}
		resp.Pool = snap
	}

	writeJSON(stdout, resp)
	return 0
}

func runStub(cmd, milestone string, stdout io.Writer) int {
	writeJSON(stdout, errorResponse{
		Status:    "error",
		Command:   cmd,
		Code:      "not_implemented",
		Milestone: milestone,
		Error:     fmt.Sprintf("subcommand %q is scheduled for %s and not yet implemented", cmd, milestone),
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
