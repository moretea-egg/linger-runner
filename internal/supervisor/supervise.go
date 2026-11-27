//go:build darwin

package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/moretea-egg/linger-runner/internal/adapters"
	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/pool"
	"github.com/moretea-egg/linger-runner/internal/proctree"
	"github.com/moretea-egg/linger-runner/internal/sandbox"
	"github.com/moretea-egg/linger-runner/internal/state"
)

// SuperviseConfig holds all inputs for supervising a single admitted run.
type SuperviseConfig struct {
	Store            *state.Store
	Layout           *state.HomeLayout
	RunID            string
	BinaryPath       string
	PromptText       string
	PromptFile       string
	CodexHome        string
	KapitsaEndpoint  string
	RestrictedPiMode bool
	Allowlist        *sandbox.BinaryAllowlist
	UseSeatbelt      bool
	AllowPreInFlight bool
	EnvSecrets       []string
	ExtraAllowedEnv  map[string]string
	WatchdogTimeout  time.Duration
	CodexInitTimeout time.Duration
	TrackInterval    time.Duration
	StopTimings      proctree.StopTimings
	SysOps           proctree.SysOps
}

// SuperviseResult summarizes the completed supervision lifecycle for run_id.
type SuperviseResult struct {
	TicketID              string                 `json:"ticket_id"`
	RunID                 string                 `json:"run_id"`
	TicketStatus          string                 `json:"ticket_status"`
	Liveness              string                 `json:"liveness"`
	ProofKind             string                 `json:"proof_kind"`
	ExitProofRef          string                 `json:"exit_proof_ref"`
	ExitCode              *int                   `json:"exit_code,omitempty"`
	TermSignal            string                 `json:"term_signal,omitempty"`
	WatchdogTimedOut      bool                   `json:"watchdog_timed_out"`
	SemanticFailureReason string                 `json:"semantic_failure_reason,omitempty"`
	PromotedWaiter        *state.AdmissionResult `json:"promoted_waiter,omitempty"`
}

type pendingRPC struct {
	rpcID      any
	toolCallID string
}

// SuperviseRun executes Pre-Spawn checks, Phase B Setsid launch, stdio streaming,
// 120s valid-frame watchdog, 0600 UDS 5-tuple human interaction handling, and
// Darwin ExitProof verification + post-exit state settlement.
func SuperviseRun(ctx context.Context, cfg SuperviseConfig) (*SuperviseResult, error) {
	if cfg.Store == nil || cfg.Layout == nil {
		return nil, fmt.Errorf("store and layout are required")
	}
	if strings.TrimSpace(cfg.RunID) == "" {
		return nil, fmt.Errorf("run_id is required")
	}
	ops := cfg.SysOps
	if ops == nil {
		ops = proctree.DefaultSysOps()
	}

	run, err := cfg.Store.GetRun(ctx, cfg.RunID)
	if err != nil {
		return nil, fmt.Errorf("load run %s: %w", cfg.RunID, err)
	}

	// Prepare per-run isolated tmp & raw artifact directories.
	runTmpDir := filepath.Join(cfg.Layout.TmpDir, run.RunID)
	if err := os.MkdirAll(runTmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir run_tmp: %w", err)
	}
	_ = os.Chmod(runTmpDir, 0o700)

	rawArtDir := filepath.Join(cfg.Layout.ArtifactsDir, run.TicketID, run.RunID, "raw")
	if err := os.MkdirAll(rawArtDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir raw artifacts: %w", err)
	}

	promptText := cfg.PromptText
	if promptText == "" && strings.TrimSpace(cfg.PromptFile) != "" {
		b, rErr := os.ReadFile(cfg.PromptFile)
		if rErr != nil {
			_ = cfg.Store.AbortBeforeSpawn(ctx, run.RunID, "", fmt.Sprintf("read prompt_file: %v", rErr))
			return nil, fmt.Errorf("read prompt_file: %w", rErr)
		}
		promptText = string(b)
	}

	safeDir := run.RepoPath
	if run.WorktreePath != nil && strings.TrimSpace(*run.WorktreePath) != "" {
		safeDir = *run.WorktreePath
	}

	workerCLI := ""
	if run.WorkerCLI != nil {
		workerCLI = *run.WorkerCLI
	}

	// Pre-Spawn Step 1: Validate command through 4-level allowlist & adapter constraints.
	var vc sandbox.ValidatedCommand
	var buildErr error
	switch workerCLI {
	case "agy":
		vc, buildErr = adapters.BuildACPCommand(adapters.ACPConfig{
			TicketID:      run.TicketID,
			RunID:         run.RunID,
			Stage:         run.Stage,
			ExecutionRole: run.ExecutionRole,
			BinaryPath:    cfg.BinaryPath,
			Allowlist:     cfg.Allowlist,
		})
	case "codex":
		sessRef := ""
		if run.SessionRef != nil {
			sessRef = *run.SessionRef
		}
		vc, buildErr = adapters.BuildCodexCommand(adapters.CodexConfig{
			TicketID:      run.TicketID,
			RunID:         run.RunID,
			Stage:         run.Stage,
			ExecutionRole: run.ExecutionRole,
			BinaryPath:    cfg.BinaryPath,
			SafeDir:       safeDir,
			CodexHome:     cfg.CodexHome,
			LocksDir:      cfg.Layout.LocksDir,
			SessionRef:    sessRef,
			InitTimeout:   cfg.CodexInitTimeout,
			Allowlist:     cfg.Allowlist,
		})
	case "pi":
		vc, _, buildErr = adapters.BuildPiCommand(adapters.PiConfig{
			TicketID:        run.TicketID,
			RunID:           run.RunID,
			Stage:           run.Stage,
			ExecutionRole:   run.ExecutionRole,
			BinaryPath:      cfg.BinaryPath,
			KapitsaEndpoint: cfg.KapitsaEndpoint,
			RunTmpDir:       runTmpDir,
			Instructions:    promptText,
			ChunkRefs:       run.ChunkRefs,
			RestrictedMode:  cfg.RestrictedPiMode,
			Allowlist:       cfg.Allowlist,
		})
	case "code_analysis":
		vc, buildErr = adapters.ValidateCodeAnalysisCommand(adapters.CodeAnalysisDescriptor{
			TicketID:   run.TicketID,
			RunID:      run.RunID,
			Stage:      run.Stage,
			RepoPath:   safeDir,
			BinaryPath: cfg.BinaryPath,
			Headless:   true,
			ReadOnly:   true,
		}, cfg.Allowlist)
	default:
		buildErr = fmt.Errorf("unsupported worker_cli %q for supervise", workerCLI)
	}

	if buildErr != nil {
		if run.SpawnIntentState == state.SpawnIntentRecorded {
			_ = cfg.Store.AbortBeforeSpawn(ctx, run.RunID, "", buildErr.Error())
		}
		return nil, buildErr
	}

	// Pre-Spawn Step 2: Build strictly sanitized allowlist environment.
	var pwPort *int
	snap, _ := cfg.Store.GetPoolSnapshot(ctx)
	if snap != nil {
		for _, pa := range snap.PortAllocations {
			if pa.TicketID == run.TicketID && pa.Purpose == "playwright" && pa.State != "released" {
				p := pa.WorktreePort
				pwPort = &p
				break
			}
		}
	}
	sanitizedEnv, err := adapters.BuildSanitizedEnv(adapters.EnvConfig{
		RunID:          run.RunID,
		TicketID:       run.TicketID,
		HomeDir:        filepath.Dir(runTmpDir),
		RunTmpDir:      runTmpDir,
		PATH:           adapters.DefaultMinimalPATH,
		CodexHome:      cfg.CodexHome,
		WorktreePort:   run.WorktreePort,
		PlaywrightPort: pwPort,
		ExtraAllowed:   cfg.ExtraAllowedEnv,
	})
	if err != nil {
		if run.SpawnIntentState == state.SpawnIntentRecorded {
			_ = cfg.Store.AbortBeforeSpawn(ctx, run.RunID, "", err.Error())
		}
		return nil, err
	}

	// Pre-Spawn Step 3: Optional live Seatbelt SBPL wrapping.
	execBin := vc.BinaryPath
	execArgs := vc.Args
	if cfg.UseSeatbelt {
		var profile string
		var sbErr error
		if vc.ReadOnly {
			cliStateDir := runTmpDir
			if strings.TrimSpace(cfg.CodexHome) != "" {
				cliStateDir = cfg.CodexHome
			}
			execDirs := []string{"/bin", "/usr/bin", "/opt/homebrew/bin", "/usr/local/bin", filepath.Dir(vc.BinaryPath)}
			profile, sbErr = sandbox.GenerateStrictReadOnlyProfile(run.RepoPath, safeDir, cfg.Layout.ArtifactsDir, runTmpDir, cliStateDir, execDirs)
		} else {
			profile, sbErr = sandbox.GenerateScopedWriteProfile(cfg.Layout.Root, run.RepoPath, cfg.Layout.WorktreesDir, safeDir, runTmpDir)
		}
		if sbErr != nil {
			if run.SpawnIntentState == state.SpawnIntentRecorded {
				_ = cfg.Store.AbortBeforeSpawn(ctx, run.RunID, "", sbErr.Error())
			}
			return nil, sbErr
		}
		execBin, execArgs = sandbox.WrapWithSeatbelt(profile, execBin, execArgs)
	}

	// Pre-Spawn Step 4: Acquire CODEX_HOME flock(2) if launching codex with CODEX_HOME.
	var codexLock *pool.CodexHomeLock
	if workerCLI == "codex" && strings.TrimSpace(cfg.CodexHome) != "" {
		codexLock, err = pool.AcquireCodexHomeLock(ctx, cfg.Layout.LocksDir, cfg.CodexHome, cfg.CodexInitTimeout)
		if err != nil {
			if run.SpawnIntentState == state.SpawnIntentRecorded {
				_ = cfg.Store.AbortBeforeSpawn(ctx, run.RunID, "", err.Error())
			}
			return nil, err
		}
		defer func() { _ = codexLock.Release() }()
	}

	canonSafeDir, err := isolation.CanonicalPathAllowMissingLeaf(safeDir)
	if err != nil {
		if run.SpawnIntentState == state.SpawnIntentRecorded {
			_ = cfg.Store.AbortBeforeSpawn(ctx, run.RunID, "", err.Error())
		}
		return nil, err
	}
	if st, statErr := os.Stat(canonSafeDir); statErr != nil || !st.IsDir() {
		reason := fmt.Sprintf("working directory %s is missing or not a directory", canonSafeDir)
		if statErr != nil {
			reason = fmt.Sprintf("working directory %s unavailable: %v", canonSafeDir, statErr)
		}
		if run.SpawnIntentState == state.SpawnIntentRecorded {
			_ = cfg.Store.AbortBeforeSpawn(ctx, run.RunID, "", reason)
		}
		return nil, errors.New(reason)
	}

	// Open raw stdout.jsonl and stderr.log files.
	stdoutLogPath := filepath.Join(rawArtDir, "stdout.jsonl")
	stderrLogPath := filepath.Join(rawArtDir, "stderr.log")
	stdoutLogFile, err := os.OpenFile(stdoutLogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open stdout.jsonl: %w", err)
	}
	defer func() { _ = stdoutLogFile.Close() }()
	stderrLogFile, err := os.OpenFile(stderrLogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open stderr.log: %w", err)
	}
	defer func() { _ = stderrLogFile.Close() }()

	// State guarded by mu for UDS interaction delivery and live status.
	var (
		stdinMu      sync.Mutex
		stdinClosed  bool
		stdinPipe    io.WriteCloser
		pendingMap   = make(map[string]pendingRPC)
		stopReqCh    = make(chan struct{})
		stopOnce     sync.Once
		wd           = NewWatchdog(cfg.WatchdogTimeout, run.RunID, "")
		semanticMu   sync.Mutex
		semanticFail string
	)
	defer wd.Stop()

	requestStop := func() {
		stopOnce.Do(func() {
			close(stopReqCh)
		})
	}

	deliverInteraction := func(_ context.Context, toolCallID, selectedOptionID string) error {
		stdinMu.Lock()
		defer stdinMu.Unlock()
		if stdinClosed || stdinPipe == nil {
			return fmt.Errorf("worker stdin pipe is closed")
		}
		prpc, ok := pendingMap[toolCallID]
		if !ok {
			return fmt.Errorf("no live pending RPC for tool_call_id %q", toolCallID)
		}
		respBytes, err := adapters.BuildPermissionResponse(prpc.rpcID, selectedOptionID)
		if err != nil {
			return err
		}
		if _, err := stdinPipe.Write(append(respBytes, '\n')); err != nil {
			return fmt.Errorf("write permission response to child stdin: %w", err)
		}
		delete(pendingMap, toolCallID)
		wd.Resume()
		return nil
	}

	udsSrv, err := StartControlServer(
		ctx,
		cfg.Store,
		cfg.Layout.RunCtlDir,
		run.RunID,
		deliverInteraction,
		requestStop,
		func() map[string]any {
			return map[string]any{
				"run_id":               run.RunID,
				"ticket_id":            run.TicketID,
				"watchdog_paused":      wd.IsPaused(),
				"last_valid_frame_at":  wd.LastValidFrameAt().Format(time.RFC3339Nano),
			}
		},
	)
	if err != nil {
		if run.SpawnIntentState == state.SpawnIntentRecorded {
			_ = cfg.Store.AbortBeforeSpawn(ctx, run.RunID, "", err.Error())
		}
		return nil, fmt.Errorf("start UDS control server: %w", err)
	}
	defer func() { _ = udsSrv.Close() }()

	// Phase B boundary: record spawning_in_flight, start child with Setsid: true, record process_ref.
	if !(cfg.AllowPreInFlight && run.SpawnIntentState == state.SpawnInFlight) {
		if err := cfg.Store.MarkSpawningInFlight(ctx, run.RunID); err != nil {
			return nil, err
		}
	}

	childCtx, cancelChild := context.WithCancel(ctx)
	defer cancelChild()

	cmd := exec.CommandContext(childCtx, execBin, execArgs...)
	cmd.Dir = canonSafeDir
	cmd.Env = sanitizedEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	stdinPipe, err = cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		// Entered spawning_in_flight before Start failed: run TerminateAndProve(RootPID:0) fail-closed.
		proof, _ := proctree.TerminateAndProve(context.Background(), proctree.TerminateConfig{
			RunID:        run.RunID,
			TicketID:     run.TicketID,
			WorktreePath: canonSafeDir,
			Timings:      cfg.StopTimings,
			Ops:          ops,
		})
		proof.ProofKind = state.ProofKindUnverifiable
		_ = proctree.PersistExitProof(context.Background(), cfg.Store, cfg.Layout, proof)
		return nil, fmt.Errorf("start child failed after spawning_in_flight: %w", err)
	}

	rootPID := cmd.Process.Pid
	rootPGID, pgErr := syscall.Getpgid(rootPID)
	if pgErr != nil || rootPGID <= 0 {
		rootPGID = rootPID
	}
	var startTimeUS int64
	if kp, found, lErr := proctree.LookupProcess(rootPID); lErr == nil && found {
		startTimeUS = kp.StartTimeUS
	}

	processRef := proctree.FormatProcessRef(rootPID, rootPGID, startTimeUS)
	if err := cfg.Store.MarkSpawned(ctx, run.RunID, processRef); err != nil {
		return nil, err
	}

	var ports []int
	if run.WorktreePort != nil {
		ports = append(ports, *run.WorktreePort)
	}
	if pwPort != nil {
		ports = append(ports, *pwPort)
	}
	rootProc := proctree.TrackedProc{
		PID:         rootPID,
		PGID:        rootPGID,
		UID:         uint32(os.Getuid()),
		StartTimeUS: startTimeUS,
	}
	tracker := proctree.NewTracker(run.RunID, rootProc, canonSafeDir, ports, ops)
	stopTracker := tracker.StartPeriodic(ctx, cfg.TrackInterval)

	// Send initial handshake / prompt according to worker CLI.
	writeStdinLine := func(b []byte) error {
		stdinMu.Lock()
		defer stdinMu.Unlock()
		if stdinClosed {
			return fmt.Errorf("stdin closed")
		}
		_, wErr := stdinPipe.Write(append(b, '\n'))
		return wErr
	}
	closeStdin := func() error {
		stdinMu.Lock()
		defer stdinMu.Unlock()
		if stdinClosed {
			return nil
		}
		stdinClosed = true
		return stdinPipe.Close()
	}

	switch workerCLI {
	case "agy":
		initFrame, _ := adapters.BuildACPInitializeRequest(1, run.RunID)
		_ = writeStdinLine(initFrame)
		sessFrame, _ := adapters.BuildACPSessionNewRequest(2, canonSafeDir)
		_ = writeStdinLine(sessFrame)
		promptFrame, _ := adapters.BuildACPPromptRequest(3, "", promptText)
		_ = writeStdinLine(promptFrame)
	case "codex":
		if promptText != "" {
			_ = writeStdinLine([]byte(promptText))
		}
		_ = closeStdin()
	default:
		_ = closeStdin()
	}

	// Single goroutine owning cmd.Wait(), avoiding any double-wait race.
	waitCh := make(chan proctree.WaitOutcome, 1)
	var ioWG sync.WaitGroup
	ioWG.Add(2)

	// Stdout reader goroutine.
	go func() {
		defer ioWG.Done()
		scanner := bufio.NewScanner(stdoutPipe)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		var currentSessionID string

		for scanner.Scan() {
			line := scanner.Bytes()
			redactedLine, _ := adapters.RedactSecrets(string(line), cfg.EnvSecrets)
			_, _ = fmt.Fprintln(stdoutLogFile, redactedLine)

			switch workerCLI {
			case "agy":
				fr := adapters.ParseACPLine(line, run.RunID, currentSessionID, cfg.EnvSecrets)
				if fr.SessionID != "" && fr.SessionID != currentSessionID {
					currentSessionID = fr.SessionID
					wd.SetExpectedSession(currentSessionID)
					_ = cfg.Store.UpdateRunSessionRef(ctx, run.RunID, currentSessionID)
				}
				if fr.SemanticFailureReason != "" {
					semanticMu.Lock()
					if semanticFail == "" {
						semanticFail = fr.SemanticFailureReason
					}
					semanticMu.Unlock()
					_ = cfg.Store.SetRunSemanticFailure(ctx, run.RunID, fr.SemanticFailureReason)
				}
				if fr.ValidForWatchdog {
					if wd.Feed(FrameAttribution{Valid: true, RunID: run.RunID, SessionID: currentSessionID}) {
						_ = cfg.Store.UpdateRunLastValidFrame(ctx, run.RunID, time.Now().UTC().Format(time.RFC3339Nano))
					}
				}
				if fr.PermissionRequest != nil {
					wd.Pause()
					optJSON, _ := json.Marshal(fr.PermissionRequest.Options)
					var warnPtr *string
					if fr.PermissionRequest.SecurityWarning != "" {
						w := fr.PermissionRequest.SecurityWarning
						warnPtr = &w
					}
					stdinMu.Lock()
					pendingMap[fr.PermissionRequest.ToolCallID] = pendingRPC{
						rpcID:      fr.PermissionRequest.RPCID,
						toolCallID: fr.PermissionRequest.ToolCallID,
					}
					stdinMu.Unlock()

					_ = cfg.Store.CreateInteractionRequest(ctx, state.InteractionRecord{
						TicketID:            run.TicketID,
						Stage:               run.Stage,
						ExecutionRole:       run.ExecutionRole,
						RunID:               run.RunID,
						ToolCallID:          fr.PermissionRequest.ToolCallID,
						RequestKind:         fr.PermissionRequest.RequestKind,
						RedactedContextJSON: fr.PermissionRequest.RedactedContext,
						AllowedOptionsJSON:  string(optJSON),
						SecurityWarning:     warnPtr,
					})
				}

			case "codex":
				fr := adapters.ParseCodexLine(line, run.RunID, currentSessionID)
				if fr.ThreadID != "" && fr.ThreadID != currentSessionID {
					currentSessionID = fr.ThreadID
					wd.SetExpectedSession(currentSessionID)
					_ = cfg.Store.UpdateRunSessionRef(ctx, run.RunID, currentSessionID)
				}
				if fr.ValidForWatchdog {
					if codexLock != nil {
						_ = codexLock.Release()
					}
					if wd.Feed(FrameAttribution{Valid: true, RunID: run.RunID, SessionID: currentSessionID}) {
						_ = cfg.Store.UpdateRunLastValidFrame(ctx, run.RunID, time.Now().UTC().Format(time.RFC3339Nano))
					}
				}

			default:
				// pi / code_analysis valid JSON object feeds watchdog.
				var obj map[string]any
				if json.Unmarshal(line, &obj) == nil {
					frameRun, _ := obj["run_id"].(string)
					if frameRun == "" || frameRun == run.RunID {
						if wd.Feed(FrameAttribution{Valid: true, RunID: run.RunID}) {
							_ = cfg.Store.UpdateRunLastValidFrame(ctx, run.RunID, time.Now().UTC().Format(time.RFC3339Nano))
						}
					}
				}
			}
		}
	}()

	// Stderr reader goroutine (NEVER feeds watchdog).
	go func() {
		defer ioWG.Done()
		scanner := bufio.NewScanner(stderrPipe)
		scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			redactedLine, _ := adapters.RedactSecrets(line, cfg.EnvSecrets)
			_, _ = fmt.Fprintln(stderrLogFile, redactedLine)
			if reason := adapters.DetectSemanticFailure(line); reason != "" {
				semanticMu.Lock()
				if semanticFail == "" {
					semanticFail = reason
				}
				semanticMu.Unlock()
				_ = cfg.Store.SetRunSemanticFailure(ctx, run.RunID, reason)
			}
		}
	}()

	// Wait goroutine drains stdout/stderr first so cmd.Wait never closes pipes early.
	childExitedCh := make(chan proctree.WaitOutcome, 1)
	go func() {
		ioWG.Wait()
		wErr := cmd.Wait()
		outcome := proctree.WaitOutcome{Observed: true, Err: wErr}
		if cmd.ProcessState != nil {
			outcome.ExitCode = cmd.ProcessState.ExitCode()
			if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				outcome.TermSignal = ws.Signal().String()
			}
		}
		waitCh <- outcome
		childExitedCh <- outcome
	}()

	var (
		watchdogTimedOut bool
		forceStop        bool
		observedExit     *proctree.WaitOutcome
	)

	select {
	case out := <-childExitedCh:
		observedExit = &out
	case <-wd.Expired():
		watchdogTimedOut = true
		forceStop = true
		_ = cfg.Store.RecordRunEvent(ctx, run.TicketID, &run.RunID, "WATCHDOG_TIMEOUT_TRIGGERED", nil, nil, map[string]any{
			"timeout_seconds": cfg.WatchdogTimeout.Seconds(),
		})
	case <-stopReqCh:
		forceStop = true
	case <-ctx.Done():
		forceStop = true
	}

	wd.Stop()
	stopTracker()

	// Re-feed observedExit back onto waitCh if we consumed it via childExitedCh.
	if observedExit != nil {
		select {
		case waitCh <- *observedExit:
		default:
		}
	}

	stopCtx := context.Background()
	proof, err := proctree.TerminateAndProve(stopCtx, proctree.TerminateConfig{
		RunID:        run.RunID,
		TicketID:     run.TicketID,
		RootPID:      rootPID,
		PGID:         rootPGID,
		StartTimeUS:  startTimeUS,
		UID:          uint32(os.Getuid()),
		WorktreePath: canonSafeDir,
		Ports:        ports,
		Tracker:      tracker,
		CloseStdin:   closeStdin,
		WaitOutcome:  waitCh,
		ForceStop:    forceStop,
		Timings:      cfg.StopTimings,
		Ops:          ops,
	})
	if err != nil {
		return nil, fmt.Errorf("TerminateAndProve: %w", err)
	}

	if err := proctree.PersistExitProof(stopCtx, cfg.Store, cfg.Layout, proof); err != nil {
		return nil, fmt.Errorf("PersistExitProof: %w", err)
	}

	_ = cfg.Store.UpdateRunEvidencePaths(stopCtx, run.RunID, []string{
		filepath.ToSlash(filepath.Join(run.TicketID, run.RunID, "raw", "stdout.jsonl")),
		filepath.ToSlash(filepath.Join(run.TicketID, run.RunID, "raw", "stderr.log")),
		filepath.ToSlash(filepath.Join(run.TicketID, run.RunID, "exit_proof.json")),
	})

	if codexLock != nil {
		_ = codexLock.Release()
	}

	semanticMu.Lock()
	latchedSemantic := semanticFail
	semanticMu.Unlock()

	var promotedWaiter *state.AdmissionResult
	if proof.ProofKind != state.ProofKindUnverifiable {
		// Exit is proven. Settle ticket state based on semantic failure latch, watchdog timeout, and exit code.
		isFailure := latchedSemantic != "" || watchdogTimedOut || forceStop || (proof.ExitCode != nil && *proof.ExitCode != 0)
		if isFailure {
			faultKind := "exec_failure"
			if latchedSemantic != "" {
				faultKind = "semantic_failure"
			} else if watchdogTimedOut {
				faultKind = "watchdog_timeout"
			}
			faultRef := fmt.Sprintf("fault:%s:%s", run.RunID, faultKind)
			cr, crErr := cfg.Store.RecordInfraFailure(stopCtx, run.TicketID, run.RunID, faultRef)
			if crErr == nil && !cr.Tripped && cr.Status != state.StatusPaused && cr.Status != state.StatusFrozen {
				_ = cfg.Store.TransitionTicket(stopCtx, run.TicketID, state.StatusRetryPending, "", "RUN_FAILED_RETRY_PENDING", &run.RunID, map[string]any{
					"fault_ref":               faultRef,
					"semantic_failure_reason": latchedSemantic,
					"watchdog_timed_out":      watchdogTimedOut,
					"exit_code":               proof.ExitCode,
				})
			}
		} else {
			_ = cfg.Store.TransitionTicket(stopCtx, run.TicketID, state.StatusQueued, "", "STAGE_RUN_COMPLETED", &run.RunID, map[string]any{
				"exit_proof_ref": proof.ExitProofRef,
				"exit_code":      proof.ExitCode,
			})
		}

		// Release ACP slot if applicable and promote next queued FIFO waiter.
		if workerCLI == "agy" {
			promoted, _, pErr := pool.NewACPManager(cfg.Store).ReleaseSlotWithExitProof(stopCtx, run.RunID)
			if pErr == nil {
				promotedWaiter = promoted
			}
		}
	}

	finalView, err := cfg.Store.GetTicketState27(stopCtx, run.TicketID)
	if err != nil {
		return nil, err
	}

	return &SuperviseResult{
		TicketID:              run.TicketID,
		RunID:                 run.RunID,
		TicketStatus:          finalView.Status,
		Liveness:              finalView.Liveness,
		ProofKind:             proof.ProofKind,
		ExitProofRef:          proof.ExitProofRef,
		ExitCode:              proof.ExitCode,
		TermSignal:            proof.TermSignal,
		WatchdogTimedOut:      watchdogTimedOut,
		SemanticFailureReason: latchedSemantic,
		PromotedWaiter:        promotedWaiter,
	}, nil
}
