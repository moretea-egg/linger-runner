//go:build darwin

package fakecli_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/moretea-egg/linger-runner/internal/adapters"
	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/pool"
	"github.com/moretea-egg/linger-runner/internal/proctree"
	"github.com/moretea-egg/linger-runner/internal/sandbox"
	"github.com/moretea-egg/linger-runner/internal/state"
	"github.com/moretea-egg/linger-runner/internal/supervisor"
	"github.com/moretea-egg/linger-runner/internal/testutil/fakecli"
)

type unverifiableSysOps struct {
	inner proctree.SysOps
}

func (u *unverifiableSysOps) ListProcs(ctx context.Context) ([]proctree.TrackedProc, error) {
	return u.inner.ListProcs(ctx)
}

func (u *unverifiableSysOps) HasEnvVar(pid int, key, value string) (bool, error) {
	return u.inner.HasEnvVar(pid, key, value)
}

func (u *unverifiableSysOps) ScanWorktreeFDs(ctx context.Context, wt string) ([]proctree.OpenFDRecord, error) {
	return nil, errors.New("simulated lsof EPERM failure")
}

func (u *unverifiableSysOps) ScanPortListeners(ctx context.Context, ports []int) ([]proctree.PortListener, error) {
	return u.inner.ScanPortListeners(ctx, ports)
}

func (u *unverifiableSysOps) Kill(target int, sig syscall.Signal) error {
	return u.inner.Kill(target, sig)
}

func setupGitWorktree(t *testing.T, base string, name string) (repoPath, wtPath string) {
	t.Helper()
	ctx := context.Background()
	repoPath = filepath.Join(base, "repo-"+name)
	wtPath = filepath.Join(base, "wt-"+name)

	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}

	if err := os.MkdirAll(repoPath, 0o700); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit(repoPath, "init", "-b", "main")
	runGit(repoPath, "config", "user.name", "Runner Test")
	runGit(repoPath, "config", "user.email", "runner-test.invalid")
	if err := os.WriteFile(filepath.Join(repoPath, "keepalive.txt"), []byte("ok\n"), 0o600); err != nil {
		t.Fatalf("write keepalive: %v", err)
	}
	runGit(repoPath, "add", "keepalive.txt")
	runGit(repoPath, "commit", "-m", "init")
	runGit(repoPath, "worktree", "add", "-b", "ticket/"+name, wtPath)
	return repoPath, wtPath
}

func TestR5_04_WatchdogFreezeEscalationAndRetryAfterProof(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	bins := fakecli.BuildBinaries(t)
	layout, store, err := state.InitHome(ctx, filepath.Join(tmp, "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	repoDir, wtDir := setupGitWorktree(t, tmp, "r504")
	port := 41404
	res1, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r504_1",
		CallerFingerprint: "test",
		TicketID:          "HQ-R504-1",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_r504_1",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          repoDir,
		WorktreePath:      wtDir,
		WorktreePort:      &port,
	})
	if err != nil {
		t.Fatalf("Admit 1: %v", err)
	}

	fakecli.WriteScenario(t, layout.TmpDir, res1.RunID, fakecli.Scenario{Mode: "noise_hang"})

	supRes, err := supervisor.SuperviseRun(ctx, supervisor.SuperviseConfig{
		Store:           store,
		Layout:          layout,
		RunID:           res1.RunID,
		BinaryPath:      bins.Agy,
		Allowlist:       bins.Allowlist,
		WatchdogTimeout: 120 * time.Millisecond,
		TrackInterval:   20 * time.Millisecond,
		StopTimings: proctree.StopTimings{
			StdinGrace:   10 * time.Millisecond,
			TermGrace:    20 * time.Millisecond,
			KillRounds:   3,
			KillInterval: 10 * time.Millisecond,
			PollInterval: 5 * time.Millisecond,
		},
		SysOps: &unverifiableSysOps{inner: proctree.DefaultSysOps()},
	})
	if err != nil {
		t.Fatalf("SuperviseRun: %v", err)
	}
	if !supRes.WatchdogTimedOut || supRes.Liveness != state.LivenessUnverifiable || supRes.TicketStatus != state.StatusFrozen {
		t.Fatalf("expected watchdog timeout -> unverifiable/frozen, got %+v", supRes)
	}

	// Verify worktree lease, port allocation, ACP slot are ALL frozen & held, and immediate escalation queued.
	snap, err := store.GetPoolSnapshot(ctx)
	if err != nil {
		t.Fatalf("GetPoolSnapshot: %v", err)
	}
	if snap.ACPPoolSlots[0].State != "frozen" || snap.WorktreeLeases[0].State != "frozen" {
		t.Fatalf("expected frozen slot and lease, got slot=%+v lease=%+v", snap.ACPPoolSlots[0], snap.WorktreeLeases[0])
	}
	if len(snap.LedgerOutbox) == 0 || snap.LedgerOutbox[0].ProjectionKind != "escalation" {
		t.Fatalf("expected immediate escalation outbox entry on freeze, got %+v", snap.LedgerOutbox)
	}

	// Reject redispatch on frozen ticket.
	if _, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r504_frozen_retry",
		CallerFingerprint: "test",
		TicketID:          "HQ-R504-1",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_r504_2",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          repoDir,
		WorktreePath:      wtDir,
	}); !errors.Is(err, state.ErrTicketFrozen) {
		t.Fatalf("expected ErrTicketFrozen on redispatch, got %v", err)
	}

	// Reject cleanup while exit is not proven.
	if _, err := isolation.SafeRemoveWorktree(ctx, repoDir, wtDir, false, true); !errors.Is(err, isolation.ErrCleanupExitNotProven) {
		t.Fatalf("expected ErrCleanupExitNotProven during frozen state, got %v", err)
	}

	// Reject port reuse by another ticket while frozen.
	if _, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r504_port_steal",
		CallerFingerprint: "test",
		TicketID:          "HQ-R504-OTHER",
		Stage:             "3",
		ExecutionRole:     "regular_implementation",
		WorkerCLI:         "pi",
		AuthorizationRef:  "auth_other",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          repoDir,
		WorktreePath:      filepath.Join(tmp, "wt-other"),
		WorktreePort:      &port,
	}); !errors.Is(err, state.ErrPortFrozen) {
		t.Fatalf("expected ErrPortFrozen when another ticket tries frozen port, got %v", err)
	}

	// Now prove exit via real Darwin sysctl + lsof, unfreeze with fresh authorization, and retry with NEW request_id.
	provenProof, err := proctree.TerminateAndProve(ctx, proctree.TerminateConfig{
		RunID:        res1.RunID,
		TicketID:     "HQ-R504-1",
		WorktreePath: wtDir,
		Ports:        []int{port},
		ForceStop:    true,
	})
	if err != nil {
		t.Fatalf("TerminateAndProve upgrade: %v", err)
	}
	if provenProof.ProofKind != state.ProofKindProcessTreeAbsent {
		t.Fatalf("expected process_tree_absent on clean real census, got %s", provenProof.ProofKind)
	}
	if err := proctree.PersistExitProof(ctx, store, layout, provenProof); err != nil {
		t.Fatalf("PersistExitProof upgrade: %v", err)
	}
	if err := store.UnfreezeTicket(ctx, "HQ-R504-1", state.StatusRetryPending, "auth_r504_unfreeze", "verified_exit"); err != nil {
		t.Fatalf("UnfreezeTicket: %v", err)
	}

	res2, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r504_retry_new_id",
		CallerFingerprint: "test",
		TicketID:          "HQ-R504-1",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_r504_unfreeze",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          repoDir,
		WorktreePath:      wtDir,
		WorktreePort:      &port,
		IsRetry:           true,
		PriorExitProofRef: provenProof.ExitProofRef,
	})
	if err != nil || !res2.Admitted {
		t.Fatalf("retry with fresh request_id after proven exit failed: err=%v res=%+v", err, res2)
	}
}

func TestR5_04_RealDarwinEscapedSetsidGrandchildKill(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	bins := fakecli.BuildBinaries(t)
	layout, store, err := state.InitHome(ctx, filepath.Join(tmp, "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	repoDir, wtDir := setupGitWorktree(t, tmp, "r504-setsid")
	res, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r504_setsid",
		CallerFingerprint: "test",
		TicketID:          "HQ-R504-SETSID",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_setsid",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          repoDir,
		WorktreePath:      wtDir,
	})
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	grandPIDFile := filepath.Join(layout.TmpDir, res.RunID, "grandchild.pid")
	fakecli.WriteScenario(t, layout.TmpDir, res.RunID, fakecli.Scenario{
		Mode:           "escaped_grandchild",
		WorktreePath:   wtDir,
		GrandchildPIDF: grandPIDFile,
	})

	supRes, err := supervisor.SuperviseRun(ctx, supervisor.SuperviseConfig{
		Store:           store,
		Layout:          layout,
		RunID:           res.RunID,
		BinaryPath:      bins.Agy,
		Allowlist:       bins.Allowlist,
		WatchdogTimeout: 350 * time.Millisecond,
		TrackInterval:   25 * time.Millisecond,
		StopTimings: proctree.StopTimings{
			StdinGrace:   20 * time.Millisecond,
			TermGrace:    120 * time.Millisecond,
			KillRounds:   3,
			KillInterval: 50 * time.Millisecond,
			PollInterval: 10 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("SuperviseRun escaped_grandchild: %v", err)
	}
	if !supRes.WatchdogTimedOut || supRes.ProofKind != state.ProofKindProcessTreeAbsent || supRes.Liveness != state.LivenessExitProven {
		t.Fatalf("expected watchdog timeout -> process_tree_absent, got %+v", supRes)
	}

	pidRaw, err := os.ReadFile(grandPIDFile)
	if err != nil {
		t.Fatalf("expected grandchild.pid written before watchdog killed tree: %v", err)
	}
	grandPID, err := strconv.Atoi(strings.TrimSpace(string(pidRaw)))
	if err != nil || grandPID <= 0 {
		t.Fatalf("invalid grandchild pid %q: %v", string(pidRaw), err)
	}

	// Confirm the escaped Setsid grandchild is genuinely dead on Darwin.
	if err := unix.Kill(grandPID, 0); !errors.Is(err, unix.ESRCH) {
		t.Fatalf("expected ESRCH for killed Setsid grandchild %d, got %v", grandPID, err)
	}
}

func TestR5_05_AllowlistRejectionsAndRealSeatbeltGrandchildWrite(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	bins := fakecli.BuildBinaries(t)
	layout, store, err := state.InitHome(ctx, filepath.Join(tmp, "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	repoDir, wtDir := setupGitWorktree(t, tmp, "r505")

	// Reject dangerous flags & read-only writes cleanly.
	rejectSpecs := []sandbox.CommandSpec{
		{TicketID: "HQ-R505", Stage: "1", ExecutionRole: "spec_review", LogicalBinary: "git", BinaryPath: "/usr/bin/git", Args: []string{"-c", "core.hookspath=/tmp", "status"}},
		{TicketID: "HQ-R505", Stage: "5", ExecutionRole: "acceptance_review", LogicalBinary: "gh", BinaryPath: "/bin/ls", Args: []string{"api", "-X", "POST"}},
		{TicketID: "HQ-R505", Stage: "3", ExecutionRole: "regular_implementation", WorkerCLI: "pi", BinaryPath: bins.Pi, Args: []string{"foo > bar"}},
		{TicketID: "HQ-R505", Stage: "3", ExecutionRole: "regular_implementation", WorkerCLI: "pi", BinaryPath: bins.Pi, Args: []string{"--yolo"}},
		{TicketID: "HQ-R505", Stage: "2", ExecutionRole: "frontend_implementation", WorkerCLI: "agy", BinaryPath: bins.Agy, Args: []string{"acp", "/logout"}},
		{TicketID: "HQ-R505", Stage: "1", ExecutionRole: "spec_review", BinaryPath: "/bin/sh", Args: []string{"-c", "echo hi"}},
	}
	for i, sp := range rejectSpecs {
		if _, err := sandbox.ValidateCommand(sp, nil); err == nil {
			t.Fatalf("reject spec %d unexpectedly succeeded: %+v", i, sp)
		}
	}

	// Real /usr/bin/sandbox-exec Profile A running read-only Fake codex attempting grandchild write into worktree.
	res, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r505_sb",
		CallerFingerprint: "test",
		TicketID:          "HQ-R505-SB",
		Stage:             "1",
		ExecutionRole:     "spec_review",
		WorkerCLI:         "codex",
		AuthorizationRef:  "auth_r505",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          repoDir,
		WorktreePath:      wtDir,
	})
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	fakecli.WriteScenario(t, layout.TmpDir, res.RunID, fakecli.Scenario{
		Mode:         "seatbelt_grandchild_write",
		WorktreePath: wtDir,
	})

	supRes, err := supervisor.SuperviseRun(ctx, supervisor.SuperviseConfig{
		Store:       store,
		Layout:      layout,
		RunID:       res.RunID,
		BinaryPath:  bins.Codex,
		PromptText:  "read-only review",
		Allowlist:   bins.Allowlist,
		UseSeatbelt: true,
	})
	if err != nil {
		t.Fatalf("SuperviseRun seatbelt: %v", err)
	}
	if supRes.ExitCode == nil || *supRes.ExitCode == 0 {
		t.Fatalf("expected non-zero exit when Seatbelt blocks grandchild write, got %+v", supRes)
	}

	stderrBytes, err := os.ReadFile(filepath.Join(layout.ArtifactsDir, "HQ-R505-SB", res.RunID, "raw", "stderr.log"))
	if err != nil {
		t.Fatalf("read stderr.log: %v", err)
	}
	if !strings.Contains(strings.ToLower(string(stderrBytes)), "operation not permitted") {
		t.Fatalf("expected Operation not permitted in stderr.log, got %q", string(stderrBytes))
	}

	cleanStatus, err := isolation.InspectWorktreeDirty(ctx, wtDir)
	if err != nil {
		t.Fatalf("InspectWorktreeDirty: %v", err)
	}
	if cleanStatus.Dirty || len(cleanStatus.Entries) != 0 {
		t.Fatalf("worktree unexpectedly dirty after Seatbelt write denial: %+v", cleanStatus)
	}
}

func TestR5_06_ConcurrentPortContentionAndSingleActiveRun(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	_, store, err := state.InitHome(ctx, filepath.Join(tmp, "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	// 1. Cross-ticket concurrent contention for the same port: strictly 1 wins.
	const workers = 8
	sharedPort := 41666
	start := make(chan struct{})
	var wg sync.WaitGroup
	wins := make(chan string, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			res, err := store.Admit(ctx, state.DispatchRequest{
				RequestID:         fmt.Sprintf("req_r506_port_%d", idx),
				CallerFingerprint: "test",
				TicketID:          fmt.Sprintf("HQ-R506-%d", idx),
				Stage:             "3",
				ExecutionRole:     "regular_implementation",
				WorkerCLI:         "pi",
				AuthorizationRef:  fmt.Sprintf("auth_r506_%d", idx),
				SpecVersion:       "v1",
				CommitSHA:         "1111111111111111111111111111111111111111",
				RepoPath:          "/tmp/repo",
				WorktreePath:      filepath.Join(tmp, fmt.Sprintf("wt-%d", idx)),
				WorktreePort:      &sharedPort,
			})
			if err == nil && res.Admitted {
				wins <- res.TicketID
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(wins)

	if len(wins) != 1 {
		t.Fatalf("expected exactly 1 ticket to win port %d, got %d", sharedPort, len(wins))
	}

	// 2. Concurrent dispatch onto an already running ticket must reject overlap.
	_, err = store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r506_same_1",
		CallerFingerprint: "test",
		TicketID:          "HQ-R506-SINGLE",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_single_1",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      filepath.Join(tmp, "wt-single"),
	})
	if err != nil {
		t.Fatalf("initial Admit HQ-R506-SINGLE: %v", err)
	}
	if _, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r506_same_2",
		CallerFingerprint: "test",
		TicketID:          "HQ-R506-SINGLE",
		Stage:             "4A",
		ExecutionRole:     "test_author_or_fixer",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_single_2",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      filepath.Join(tmp, "wt-single"),
	}); !errors.Is(err, state.ErrActiveRunExists) {
		t.Fatalf("expected ErrActiveRunExists on overlapping ticket dispatch, got %v", err)
	}
}

func TestR5_07_Shared4SlotACPPoolAndFIFOPromotion(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	bins := fakecli.BuildBinaries(t)
	layout, store, err := state.InitHome(ctx, filepath.Join(tmp, "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	admitACP := func(idx int, stage, role string) state.AdmissionResult {
		t.Helper()
		wtPath := filepath.Join(tmp, fmt.Sprintf("wt-%d", idx))
		if mkErr := os.MkdirAll(wtPath, 0o700); mkErr != nil {
			t.Fatalf("mkdir %s: %v", wtPath, mkErr)
		}
		res, aErr := store.Admit(ctx, state.DispatchRequest{
			RequestID:         fmt.Sprintf("req_r507_%d", idx),
			CallerFingerprint: "test",
			TicketID:          fmt.Sprintf("HQ-R507-%d", idx),
			Stage:             stage,
			ExecutionRole:     role,
			WorkerCLI:         "agy",
			AuthorizationRef:  fmt.Sprintf("auth_r507_%d", idx),
			SpecVersion:       "v1",
			CommitSHA:         "1111111111111111111111111111111111111111",
			RepoPath:          "/tmp/repo",
			WorktreePath:      wtPath,
		})
		if aErr != nil {
			t.Fatalf("Admit %d: %v", idx, aErr)
		}
		return res
	}

	// Fill 4 slots with mix of Stage 2 and Stage 4A.
	r1 := admitACP(1, "2", "frontend_implementation")
	r2 := admitACP(2, "4A", "test_author_or_fixer")
	r3 := admitACP(3, "2", "frontend_implementation")
	r4 := admitACP(4, "4A", "test_author_or_fixer")

	waitFile1 := filepath.Join(tmp, "finish_slot1.flag")
	waitFile4 := filepath.Join(tmp, "finish_slot4.flag")
	fakecli.WriteScenario(t, layout.TmpDir, r1.RunID, fakecli.Scenario{Mode: "agy_stay_running", WaitFile: waitFile1})
	fakecli.WriteScenario(t, layout.TmpDir, r2.RunID, fakecli.Scenario{Mode: "agy_interaction"})
	fakecli.WriteScenario(t, layout.TmpDir, r3.RunID, fakecli.Scenario{Mode: "noise_hang"})
	fakecli.WriteScenario(t, layout.TmpDir, r4.RunID, fakecli.Scenario{Mode: "agy_stay_running", WaitFile: waitFile4})

	supDone1 := make(chan *supervisor.SuperviseResult, 1)
	supDone2 := make(chan *supervisor.SuperviseResult, 1)
	supDone3 := make(chan *supervisor.SuperviseResult, 1)
	supDone4 := make(chan *supervisor.SuperviseResult, 1)

	runSup := func(runID string, ops proctree.SysOps, wdTimeout time.Duration, ch chan<- *supervisor.SuperviseResult) {
		res, sErr := supervisor.SuperviseRun(ctx, supervisor.SuperviseConfig{
			Store:           store,
			Layout:          layout,
			RunID:           runID,
			BinaryPath:      bins.Agy,
			Allowlist:       bins.Allowlist,
			WatchdogTimeout: wdTimeout,
			SysOps:          ops,
			StopTimings: proctree.StopTimings{
				StdinGrace:   10 * time.Millisecond,
				TermGrace:    20 * time.Millisecond,
				KillRounds:   2,
				KillInterval: 10 * time.Millisecond,
				PollInterval: 5 * time.Millisecond,
			},
		})
		if sErr != nil {
			t.Errorf("SuperviseRun %s: %v", runID, sErr)
		}
		ch <- res
	}

	go runSup(r1.RunID, nil, 10*time.Second, supDone1)
	go runSup(r2.RunID, nil, 10*time.Second, supDone2)
	go runSup(r3.RunID, &unverifiableSysOps{inner: proctree.DefaultSysOps()}, 120*time.Millisecond, supDone3)
	go runSup(r4.RunID, nil, 10*time.Second, supDone4)

	// Wait for slot 2 to enter awaiting_human and slot 3 to enter frozen.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		v2, _ := store.GetTicketState27(ctx, "HQ-R507-2")
		v3, _ := store.GetTicketState27(ctx, "HQ-R507-3")
		if v2 != nil && v3 != nil && v2.Status == state.StatusAwaitingHuman && v3.Status == state.StatusFrozen {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	<-supDone3

	v2, _ := store.GetTicketState27(ctx, "HQ-R507-2")
	v3, _ := store.GetTicketState27(ctx, "HQ-R507-3")
	if v2.Status != state.StatusAwaitingHuman || v3.Status != state.StatusFrozen {
		t.Fatalf("expected slot2=awaiting_human and slot3=frozen, got %s and %s", v2.Status, v3.Status)
	}

	// 5th request MUST queue FIFO while awaiting_human and frozen keep holding their slots.
	r5 := admitACP(5, "2", "frontend_implementation")
	if !r5.Queued || r5.Reason != "acp_pool_full_4_of_4" {
		t.Fatalf("expected 5th ACP request queued, got %+v", r5)
	}

	// Complete slot 1 cleanly -> must release slot 1 via ExitProof and promote HQ-R507-5 FIFO!
	if err := os.WriteFile(waitFile1, []byte("done"), 0o600); err != nil {
		t.Fatalf("write waitFile1: %v", err)
	}
	resSup1 := <-supDone1
	if resSup1 == nil || resSup1.PromotedWaiter == nil || resSup1.PromotedWaiter.TicketID != "HQ-R507-5" {
		t.Fatalf("expected HQ-R507-5 promoted FIFO on slot 1 exit, got %+v", resSup1)
	}

	// Cleanup remaining live runs 2 & 4 cleanly.
	_, _ = supervisor.SubmitHumanReceipt(ctx, store, layout, supervisor.HumanReceipt{
		TicketID:                   "HQ-R507-2",
		Stage:                      "4A",
		ExecutionRole:              "test_author_or_fixer",
		RunID:                      r2.RunID,
		OriginalInteractionRequest: "interaction_confirm_1",
		AuthorizationRef:           "auth_r507_2",
		SelectedOptionID:           "allow_once",
	})
	_ = os.WriteFile(waitFile4, []byte("done"), 0o600)
	<-supDone2
	<-supDone4
}

func TestR5_08_Interaction5TupleUDSInjectionAndRejection(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	bins := fakecli.BuildBinaries(t)
	layout, store, err := state.InitHome(ctx, filepath.Join(tmp, "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Part 1: interaction_* with _meta['agy.security.warning'] secret scrubbing + 5-tuple checks + UDS resume.
	wt1 := filepath.Join(tmp, "wt-1")
	wtUnk := filepath.Join(tmp, "wt-unk")
	for _, d := range []string{wt1, wtUnk} {
		if mkErr := os.MkdirAll(d, 0o700); mkErr != nil {
			t.Fatalf("mkdir %s: %v", d, mkErr)
		}
	}
	res, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r508_1",
		CallerFingerprint: "test",
		TicketID:          "HQ-R508-1",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_r508_1",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      wt1,
	})
	if err != nil {
		t.Fatalf("Admit 1: %v", err)
	}

	dynamicSecret := "gh" + "p_0123456789supersecret"
	fakecli.WriteScenario(t, layout.TmpDir, res.RunID, fakecli.Scenario{
		Mode:       "agy_interaction",
		SecretNote: dynamicSecret,
	})

	doneCh := make(chan *supervisor.SuperviseResult, 1)
	go func() {
		sr, sErr := supervisor.SuperviseRun(ctx, supervisor.SuperviseConfig{
			Store:           store,
			Layout:          layout,
			RunID:           res.RunID,
			BinaryPath:      bins.Agy,
			Allowlist:       bins.Allowlist,
			WatchdogTimeout: 180 * time.Millisecond,
		})
		if sErr != nil {
			t.Errorf("SuperviseRun: %v", sErr)
		}
		doneCh <- sr
	}()

	// Wait until interaction_requests row appears and ticket is awaiting_human.
	var pending *state.InteractionRecord
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p, pErr := store.GetPendingInteraction(ctx, res.RunID, "interaction_confirm_1")
		if pErr == nil {
			pending = p
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pending == nil {
		t.Fatalf("timed out waiting for pending interaction_requests row")
	}

	// Verify watchdog remains suspended while awaiting_human past 180ms timeout!
	time.Sleep(240 * time.Millisecond)
	view, _ := store.GetTicketState27(ctx, "HQ-R508-1")
	if view.Status != state.StatusAwaitingHuman {
		t.Fatalf("status = %q, want awaiting_human", view.Status)
	}

	// Confirm secret was scrubbed from security_warning and redacted_context_json.
	if pending.SecurityWarning == nil || strings.Contains(*pending.SecurityWarning, dynamicSecret) {
		t.Fatalf("security_warning leaked secret or was nil: %v", pending.SecurityWarning)
	}
	if strings.Contains(pending.RedactedContextJSON, dynamicSecret) {
		t.Fatalf("redacted_context_json leaked secret: %s", pending.RedactedContextJSON)
	}

	// Reject wrong ticket_id, wrong stage, wrong run_id, wrong request, wrong option.
	bad := []supervisor.HumanReceipt{
		{TicketID: "HQ-WRONG", Stage: "2", ExecutionRole: "frontend_implementation", RunID: res.RunID, OriginalInteractionRequest: "interaction_confirm_1", AuthorizationRef: "auth_r508_1", SelectedOptionID: "allow_once"},
		{TicketID: "HQ-R508-1", Stage: "4A", ExecutionRole: "frontend_implementation", RunID: res.RunID, OriginalInteractionRequest: "interaction_confirm_1", AuthorizationRef: "auth_r508_1", SelectedOptionID: "allow_once"},
		{TicketID: "HQ-R508-1", Stage: "2", ExecutionRole: "frontend_implementation", RunID: "run_WRONG", OriginalInteractionRequest: "interaction_confirm_1", AuthorizationRef: "auth_r508_1", SelectedOptionID: "allow_once"},
		{TicketID: "HQ-R508-1", Stage: "2", ExecutionRole: "frontend_implementation", RunID: res.RunID, OriginalInteractionRequest: "interaction_OTHER", AuthorizationRef: "auth_r508_1", SelectedOptionID: "allow_once"},
		{TicketID: "HQ-R508-1", Stage: "2", ExecutionRole: "frontend_implementation", RunID: res.RunID, OriginalInteractionRequest: "interaction_confirm_1", AuthorizationRef: "auth_r508_1", SelectedOptionID: "arbitrary_option"},
	}
	for i, br := range bad {
		if _, err := supervisor.SubmitHumanReceipt(ctx, store, layout, br); err == nil {
			t.Fatalf("invalid receipt %d unexpectedly accepted", i)
		}
	}

	// Valid exact 5-tuple receipt resumes run and finishes cleanly.
	resp, err := supervisor.SubmitHumanReceipt(ctx, store, layout, supervisor.HumanReceipt{
		TicketID:                   "HQ-R508-1",
		Stage:                      "2",
		ExecutionRole:              "frontend_implementation",
		RunID:                      res.RunID,
		OriginalInteractionRequest: "interaction_confirm_1",
		AuthorizationRef:           "auth_r508_1",
		SelectedOptionID:           "allow_once",
	})
	if err != nil || !resp.OK {
		t.Fatalf("valid SubmitHumanReceipt failed: err=%v resp=%+v", err, resp)
	}

	supRes := <-doneCh
	if supRes == nil || supRes.ExitCode == nil || *supRes.ExitCode != 0 || supRes.TicketStatus != state.StatusQueued {
		t.Fatalf("expected clean exit after UDS receipt resume, got %+v", supRes)
	}

	// Part 2: unknown permission type NEVER auto-allowed.
	res2, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r508_unk",
		CallerFingerprint: "test",
		TicketID:          "HQ-R508-UNK",
		Stage:             "4A",
		ExecutionRole:     "test_author_or_fixer",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_r508_unk",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      filepath.Join(tmp, "wt-unk"),
	})
	if err != nil {
		t.Fatalf("Admit unknown perm: %v", err)
	}
	fakecli.WriteScenario(t, layout.TmpDir, res2.RunID, fakecli.Scenario{
		Mode:            "agy_interaction",
		UnknownPermOnly: true,
	})
	done2 := make(chan *supervisor.SuperviseResult, 1)
	go func() {
		sr, _ := supervisor.SuperviseRun(ctx, supervisor.SuperviseConfig{
			Store:           store,
			Layout:          layout,
			RunID:           res2.RunID,
			BinaryPath:      bins.Agy,
			Allowlist:       bins.Allowlist,
			WatchdogTimeout: 2 * time.Second,
		})
		done2 <- sr
	}()

	deadline2 := time.Now().Add(5 * time.Second)
	var gotUnknown bool
	for time.Now().Before(deadline2) {
		if _, pErr := store.GetPendingInteraction(ctx, res2.RunID, "perm_custom_1"); pErr == nil {
			gotUnknown = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !gotUnknown {
		t.Fatalf("unknown permission type was auto-approved instead of waiting in interaction_requests")
	}
	_, _ = supervisor.SubmitHumanReceipt(ctx, store, layout, supervisor.HumanReceipt{
		TicketID:                   "HQ-R508-UNK",
		Stage:                      "4A",
		ExecutionRole:              "test_author_or_fixer",
		RunID:                      res2.RunID,
		OriginalInteractionRequest: "perm_custom_1",
		AuthorizationRef:           "auth_r508_unk",
		SelectedOptionID:           "deny",
	})
	<-done2
}

func TestR5_09_SemanticFailureLatchOverridesEndTurnAndExitZero(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	bins := fakecli.BuildBinaries(t)
	layout, store, err := state.InitHome(ctx, filepath.Join(tmp, "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	wtR509 := filepath.Join(tmp, "wt-r509")
	if mkErr := os.MkdirAll(wtR509, 0o700); mkErr != nil {
		t.Fatalf("mkdir %s: %v", wtR509, mkErr)
	}
	res, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r509_1",
		CallerFingerprint: "test",
		TicketID:          "HQ-R509-1",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_r509_1",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      wtR509,
	})
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	fakecli.WriteScenario(t, layout.TmpDir, res.RunID, fakecli.Scenario{Mode: "agy_semantic_failure"})

	supRes, err := supervisor.SuperviseRun(ctx, supervisor.SuperviseConfig{
		Store:           store,
		Layout:          layout,
		RunID:           res.RunID,
		BinaryPath:      bins.Agy,
		Allowlist:       bins.Allowlist,
		WatchdogTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("SuperviseRun: %v", err)
	}

	if supRes.SemanticFailureReason != "Failed to rebuild agent:" {
		t.Fatalf("SemanticFailureReason = %q, want Failed to rebuild agent:", supRes.SemanticFailureReason)
	}
	if supRes.TicketStatus != state.StatusRetryPending {
		t.Fatalf("TicketStatus = %q, want retry_pending (NOT queued)", supRes.TicketStatus)
	}
	if supRes.ProofKind != state.ProofKindExitObserved || supRes.ExitCode == nil || *supRes.ExitCode != 0 {
		t.Fatalf("expected exit_observed with exit_code=0, got %+v", supRes)
	}

	view, err := store.GetTicketState27(ctx, "HQ-R509-1")
	if err != nil {
		t.Fatalf("GetTicketState27: %v", err)
	}
	if view.InfraFailureCount != 1 {
		t.Fatalf("infra_failure_count = %d, want 1", view.InfraFailureCount)
	}
	runRec, err := store.GetRun(ctx, res.RunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if runRec.SemanticFailureReason == nil || *runRec.SemanticFailureReason != "Failed to rebuild agent:" {
		t.Fatalf("runs.semantic_failure_reason = %v", runRec.SemanticFailureReason)
	}
}

func TestR5_15_CodexHomeFlockSerializationAndIsolationGuards(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	bins := fakecli.BuildBinaries(t)
	layout, store, err := state.InitHome(ctx, filepath.Join(tmp, "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	codexHome := filepath.Join(tmp, "shared-codex-home")
	repo1 := filepath.Join(tmp, "repo1")
	repo2 := filepath.Join(tmp, "repo2")
	for _, d := range []string{codexHome, repo1, repo2} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	r1, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r515_1",
		CallerFingerprint: "test",
		TicketID:          "HQ-R515-1",
		Stage:             "1",
		ExecutionRole:     "spec_review",
		WorkerCLI:         "codex",
		AuthorizationRef:  "auth_r515_1",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          repo1,
		CodexHome:         codexHome,
	})
	if err != nil {
		t.Fatalf("Admit 1: %v", err)
	}
	r2, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r515_2",
		CallerFingerprint: "test",
		TicketID:          "HQ-R515-2",
		Stage:             "5",
		ExecutionRole:     "acceptance_review",
		WorkerCLI:         "codex",
		AuthorizationRef:  "auth_r515_2",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          repo2,
		CodexHome:         codexHome,
	})
	if err != nil {
		t.Fatalf("Admit 2: %v", err)
	}

	timingLog := filepath.Join(tmp, "codex_init_timings.csv")
	fakecli.WriteScenario(t, layout.TmpDir, r1.RunID, fakecli.Scenario{Mode: "codex_init_sleep", SleepMS: 280, TimingLogFile: timingLog})
	fakecli.WriteScenario(t, layout.TmpDir, r2.RunID, fakecli.Scenario{Mode: "codex_init_sleep", SleepMS: 280, TimingLogFile: timingLog})

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, runID := range []string{r1.RunID, r2.RunID} {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			_, sErr := supervisor.SuperviseRun(ctx, supervisor.SuperviseConfig{
				Store:            store,
				Layout:           layout,
				RunID:            id,
				BinaryPath:       bins.Codex,
				PromptText:       "review spec",
				CodexHome:        codexHome,
				Allowlist:        bins.Allowlist,
				WatchdogTimeout:  5 * time.Second,
				CodexInitTimeout: 5 * time.Second,
			})
			errs <- sErr
		}(runID)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatalf("concurrent codex launch failed: %v", e)
		}
	}

	rawTimings, err := os.ReadFile(timingLog)
	if err != nil {
		t.Fatalf("read timing log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawTimings)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 timing lines, got %d (%q)", len(lines), string(rawTimings))
	}
	type interval struct {
		start int64
		end   int64
	}
	var ivs [2]interval
	for i, l := range lines {
		parts := strings.Split(l, ",")
		if len(parts) != 3 {
			t.Fatalf("malformed timing line %q", l)
		}
		ivs[i].start, _ = strconv.ParseInt(parts[1], 10, 64)
		ivs[i].end, _ = strconv.ParseInt(parts[2], 10, 64)
	}
	if ivs[0].start > ivs[1].start {
		ivs[0], ivs[1] = ivs[1], ivs[0]
	}
	if ivs[1].start < ivs[0].end {
		t.Fatalf("CODEX_HOME init intervals overlapped! first=[%d,%d] second=[%d,%d]", ivs[0].start, ivs[0].end, ivs[1].start, ivs[1].end)
	}

	// Verify lock file exists under locks/codex-home-<sha256>.lock.
	canonCodexHome, _ := isolation.CanonicalPath(codexHome)
	expectedLock := pool.LockKeyPath(layout.LocksDir, "codex-home", canonCodexHome)
	if _, err := os.Stat(expectedLock); err != nil {
		t.Fatalf("expected codex lock file %s: %v", expectedLock, err)
	}

	// Cross-stage dialogue carryover and cross-stage session_ref must be rejected.
	if _, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r515_carry",
		CallerFingerprint: "test",
		TicketID:          "HQ-R515-CARRY",
		Stage:             "4A",
		ExecutionRole:     "test_author_or_fixer",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_carry",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          repo1,
		CarryOverDialogue: true,
	}); !errors.Is(err, state.ErrCrossStageDialogueForbidden) {
		t.Fatalf("expected ErrCrossStageDialogueForbidden, got %v", err)
	}

	// Stage 1 creates run with session_ref; Stage 4A reusing it must be rejected.
	if err := store.UpdateRunSessionRef(ctx, r1.RunID, "sess_stage1_shared"); err != nil {
		t.Fatalf("UpdateRunSessionRef: %v", err)
	}
	if _, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_r515_sess_cross",
		CallerFingerprint: "test",
		TicketID:          "HQ-R515-CROSS",
		Stage:             "4A",
		ExecutionRole:     "test_author_or_fixer",
		WorkerCLI:         "agy",
		SessionRef:        "sess_stage1_shared",
		AuthorizationRef:  "auth_cross",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          repo1,
	}); !errors.Is(err, state.ErrCrossStageSessionForbidden) {
		t.Fatalf("expected ErrCrossStageSessionForbidden, got %v", err)
	}

	// pi must reject code_analysis_* chunk_refs (INV-14).
	if _, _, err := adapters.BuildPiCommand(adapters.PiConfig{
		TicketID:      "HQ-R515-PI",
		RunID:         "run_pi_ca",
		Stage:         "3",
		ExecutionRole: "regular_implementation",
		BinaryPath:    bins.Pi,
		RunTmpDir:     filepath.Join(tmp, "pi-tmp"),
		Instructions:  "build",
		ChunkRefs:     []string{"code_analysis_report:ca-1"},
		Allowlist:     bins.Allowlist,
	}); !errors.Is(err, adapters.ErrCodeAnalysisForbiddenForPi) {
		t.Fatalf("expected ErrCodeAnalysisForbiddenForPi, got %v", err)
	}
	_ = json.Marshal
}
