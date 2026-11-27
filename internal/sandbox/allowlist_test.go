package sandbox_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/sandbox"
	"github.com/moretea-egg/linger-runner/internal/state"
)

func createExecutableProbe(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatalf("write probe %s: %v", name, err)
	}
	return p
}

func TestAllowlist4LevelsAndAudit(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}

	gitBin := createExecutableProbe(t, binDir, "git")
	ghBin := createExecutableProbe(t, binDir, "gh")
	agyBin := createExecutableProbe(t, binDir, "agy")
	codexBin := createExecutableProbe(t, binDir, "codex")
	piBin := createExecutableProbe(t, binDir, "pi")

	canonAgy, _ := isolation.CanonicalPath(agyBin)
	agySHA, err := sandbox.ComputeFileSHA256(canonAgy)
	if err != nil {
		t.Fatalf("ComputeFileSHA256: %v", err)
	}
	canonGit, _ := isolation.CanonicalPath(gitBin)
	canonGH, _ := isolation.CanonicalPath(ghBin)
	canonCodex, _ := isolation.CanonicalPath(codexBin)
	canonPi, _ := isolation.CanonicalPath(piBin)

	allowlist := &sandbox.BinaryAllowlist{
		SchemaVersion: "r5.allowlist.v1",
		Binaries: map[string]sandbox.AllowedBinaryEntry{
			"agy":   {LogicalName: "agy", RealPath: canonAgy, SHA256: agySHA},
			"codex": {LogicalName: "codex", RealPath: canonCodex},
			"pi":    {LogicalName: "pi", RealPath: canonPi},
			"git":   {LogicalName: "git", RealPath: canonGit},
			"gh":    {LogicalName: "gh", RealPath: canonGH},
		},
	}

	// Setup store to verify rejected invocations log to run_events without spawning.
	_, store, err := state.InitHome(ctx, filepath.Join(tmp, "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	admitRes, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_allow_audit",
		CallerFingerprint: "test",
		TicketID:          "HQ-ALLOW-1",
		Stage:             "1",
		ExecutionRole:     "spec_review",
		WorkerCLI:         "codex",
		AuthorizationRef:  "auth_allow",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          tmp,
	})
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	// Level 1: Proxy symlink & shell wrapper rejections.
	proxyDir := filepath.Join(tmp, "antigravity-proxy")
	if err := os.MkdirAll(proxyDir, 0o700); err != nil {
		t.Fatalf("mkdir proxyDir: %v", err)
	}
	proxySymlink := filepath.Join(proxyDir, "agy")
	if err := os.Symlink(agyBin, proxySymlink); err != nil {
		t.Fatalf("symlink proxy: %v", err)
	}
	if _, err := sandbox.ValidateAndAuditCommand(ctx, store, sandbox.CommandSpec{
		TicketID:      "HQ-ALLOW-1",
		RunID:         admitRes.RunID,
		Stage:         "2",
		ExecutionRole: "frontend_implementation",
		WorkerCLI:     "agy",
		BinaryPath:    proxySymlink,
		Args:          []string{"acp"},
	}, allowlist); !errors.Is(err, sandbox.ErrSymlinkNotAllowed) {
		t.Fatalf("expected ErrSymlinkNotAllowed for proxy symlink, got %v", err)
	}

	if _, err := sandbox.ValidateAndAuditCommand(ctx, store, sandbox.CommandSpec{
		TicketID:      "HQ-ALLOW-1",
		RunID:         admitRes.RunID,
		Stage:         "1",
		ExecutionRole: "spec_review",
		BinaryPath:    "/bin/sh",
		Args:          []string{"-c", "echo hi"},
	}, nil); !errors.Is(err, sandbox.ErrShellWrapperForbidden) {
		t.Fatalf("expected ErrShellWrapperForbidden for /bin/sh, got %v", err)
	}

	// SHA-256 mismatch rejection.
	badHashList := &sandbox.BinaryAllowlist{
		Binaries: map[string]sandbox.AllowedBinaryEntry{
			"agy": {LogicalName: "agy", RealPath: canonAgy, SHA256: strings.Repeat("0", 64)},
		},
	}
	if _, err := sandbox.ValidateCommand(sandbox.CommandSpec{
		Stage:         "2",
		ExecutionRole: "frontend_implementation",
		WorkerCLI:     "agy",
		BinaryPath:    agyBin,
		Args:          []string{"acp"},
	}, badHashList); !errors.Is(err, sandbox.ErrBinaryHashMismatch) {
		t.Fatalf("expected ErrBinaryHashMismatch, got %v", err)
	}

	// Level 2: agy -p and --conversation rejected; agy acp accepted.
	if _, err := sandbox.ValidateCommand(sandbox.CommandSpec{
		Stage:         "2",
		ExecutionRole: "frontend_implementation",
		WorkerCLI:     "agy",
		BinaryPath:    agyBin,
		Args:          []string{"-p", "do something"},
	}, allowlist); !errors.Is(err, sandbox.ErrStageCLIMismatch) {
		t.Fatalf("expected ErrStageCLIMismatch for agy -p, got %v", err)
	}
	if _, err := sandbox.ValidateCommand(sandbox.CommandSpec{
		Stage:         "2",
		ExecutionRole: "frontend_implementation",
		WorkerCLI:     "agy",
		BinaryPath:    agyBin,
		Args:          []string{"acp", "--conversation", "abc"},
	}, allowlist); !errors.Is(err, sandbox.ErrDangerousFlagForbidden) {
		t.Fatalf("expected ErrDangerousFlagForbidden for --conversation, got %v", err)
	}
	if _, err := sandbox.ValidateCommand(sandbox.CommandSpec{
		Stage:         "2",
		ExecutionRole: "frontend_implementation",
		WorkerCLI:     "agy",
		BinaryPath:    agyBin,
		Args:          []string{"acp"},
	}, allowlist); err != nil {
		t.Fatalf("valid agy acp rejected: %v", err)
	}

	// Level 3: shell metacharacters, global dangerous flags, restricted pi flags.
	for _, badArg := range []string{"foo > bar", "a | b", "x; rm -rf /", "$(whoami)", "`id`", "a && b"} {
		if _, err := sandbox.ValidateCommand(sandbox.CommandSpec{
			Stage:         "3",
			ExecutionRole: "regular_implementation",
			WorkerCLI:     "pi",
			BinaryPath:    piBin,
			Args:          []string{badArg},
		}, allowlist); !errors.Is(err, sandbox.ErrMetacharacterForbidden) {
			t.Fatalf("expected ErrMetacharacterForbidden for %q, got %v", badArg, err)
		}
	}
	for _, banned := range []string{"--yolo", "--dangerously-bypass-approvals-and-sandbox", "/logout", "--no-sandbox"} {
		if _, err := sandbox.ValidateCommand(sandbox.CommandSpec{
			Stage:         "3",
			ExecutionRole: "regular_implementation",
			WorkerCLI:     "pi",
			BinaryPath:    piBin,
			Args:          []string{banned},
		}, allowlist); !errors.Is(err, sandbox.ErrDangerousFlagForbidden) {
			t.Fatalf("expected ErrDangerousFlagForbidden for %q, got %v", banned, err)
		}
	}
	for _, piFlag := range []string{"--tools", "-t", "--no-tools", "--no-mcp"} {
		if _, err := sandbox.ValidateCommand(sandbox.CommandSpec{
			Stage:          "3",
			ExecutionRole:  "regular_implementation",
			WorkerCLI:      "pi",
			BinaryPath:     piBin,
			RestrictedMode: true,
			Args:           []string{piFlag},
		}, allowlist); !errors.Is(err, sandbox.ErrRestrictedPiFlagForbidden) {
			t.Fatalf("expected ErrRestrictedPiFlagForbidden for %q, got %v", piFlag, err)
		}
	}

	// Level 4: Read-only git and gh write/hook rejections.
	for _, gitArgs := range [][]string{
		{"-c", "core.editor=evil", "status"},
		{"--git-dir=/tmp/evil", "status"},
		{"commit", "-m", "nope"},
		{"push"},
	} {
		if _, err := sandbox.ValidateAndAuditCommand(ctx, store, sandbox.CommandSpec{
			TicketID:      "HQ-ALLOW-1",
			RunID:         admitRes.RunID,
			Stage:         "1",
			ExecutionRole: "spec_review",
			LogicalBinary: "git",
			BinaryPath:    gitBin,
			Args:          gitArgs,
		}, allowlist); !errors.Is(err, sandbox.ErrReadOnlyWriteForbidden) {
			t.Fatalf("expected ErrReadOnlyWriteForbidden for git %v, got %v", gitArgs, err)
		}
	}
	for _, ghArgs := range [][]string{
		{"api", "-X", "POST", "/repos/x/y"},
		{"issue", "comment", "1", "-F", "body.txt"},
		{"pr", "merge", "1"},
	} {
		if _, err := sandbox.ValidateAndAuditCommand(ctx, store, sandbox.CommandSpec{
			TicketID:      "HQ-ALLOW-1",
			RunID:         admitRes.RunID,
			Stage:         "5",
			ExecutionRole: "acceptance_review",
			LogicalBinary: "gh",
			BinaryPath:    ghBin,
			Args:          ghArgs,
		}, allowlist); !errors.Is(err, sandbox.ErrReadOnlyWriteForbidden) {
			t.Fatalf("expected ErrReadOnlyWriteForbidden for gh %v, got %v", ghArgs, err)
		}
	}

	// Valid read-only codex succeeds.
	if _, err := sandbox.ValidateCommand(sandbox.CommandSpec{
		Stage:         "1",
		ExecutionRole: "spec_review",
		WorkerCLI:     "codex",
		BinaryPath:    codexBin,
		Args:          []string{"exec", "--json", "-s", "read-only", "-C", tmp},
	}, allowlist); err != nil {
		t.Fatalf("valid read-only codex failed: %v", err)
	}

	// Confirm rejection audit events persisted cleanly to run_events.
	var rejCount int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM run_events WHERE ticket_id = 'HQ-ALLOW-1' AND event_type = 'COMMAND_ALLOWLIST_REJECTED'`).Scan(&rejCount); err != nil {
		t.Fatalf("count COMMAND_ALLOWLIST_REJECTED: %v", err)
	}
	if rejCount < 7 {
		t.Fatalf("expected >= 7 rejection events in run_events, got %d", rejCount)
	}
}

func TestGenerateScopedWriteProfileLiveSeatbelt(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Seatbelt requires darwin")
	}
	tmp := t.TempDir()
	runnerHome := filepath.Join(tmp, "runner-home")
	bizRepo := filepath.Join(tmp, "biz-repo")
	allWT := filepath.Join(runnerHome, "worktrees")
	ticketWT := filepath.Join(allWT, "HQ-SB-1")
	runTmp := filepath.Join(runnerHome, "tmp", "run_1")
	gitHooks := filepath.Join(ticketWT, ".git", "hooks")

	for _, d := range []string{runnerHome, bizRepo, ticketWT, runTmp, gitHooks} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	profile, err := sandbox.GenerateScopedWriteProfile(runnerHome, bizRepo, allWT, ticketWT, runTmp)
	if err != nil {
		t.Fatalf("GenerateScopedWriteProfile: %v", err)
	}

	// Write inside ticketWT should succeed.
	okFile := filepath.Join(ticketWT, "allowed.txt")
	sbBin, sbArgs := sandbox.WrapWithSeatbelt(profile, "/bin/sh", []string{"-c", `echo ok > "$1"`, "_", okFile})
	if out, err := exec.Command(sbBin, sbArgs...).CombinedOutput(); err != nil {
		t.Fatalf("expected write inside ticketWT to succeed: %v (%s)", err, string(out))
	}

	// Write inside bizRepo must fail with Operation not permitted.
	badRepoFile := filepath.Join(bizRepo, "forbidden.txt")
	sbBin, sbArgs = sandbox.WrapWithSeatbelt(profile, "/bin/sh", []string{"-c", `echo nope > "$1"`, "_", badRepoFile})
	out, err := exec.Command(sbBin, sbArgs...).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "Operation not permitted") {
		t.Fatalf("expected Operation not permitted writing to bizRepo, got err=%v out=%q", err, string(out))
	}

	// Write inside .git/hooks must fail with Operation not permitted.
	badHookFile := filepath.Join(gitHooks, "pre-commit")
	sbBin, sbArgs = sandbox.WrapWithSeatbelt(profile, "/bin/sh", []string{"-c", `echo nope > "$1"`, "_", badHookFile})
	out, err = exec.Command(sbBin, sbArgs...).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "Operation not permitted") {
		t.Fatalf("expected Operation not permitted writing to .git/hooks, got err=%v out=%q", err, string(out))
	}
}
