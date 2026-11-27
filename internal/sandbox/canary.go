// Package sandbox provides macOS Seatbelt (/usr/bin/sandbox-exec) profile generation
// and fail-closed startup canary verification.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/moretea-egg/linger-runner/internal/isolation"
)

// SandboxExecPath is the system Seatbelt binary on macOS.
const SandboxExecPath = "/usr/bin/sandbox-exec"

// Sandbox verification errors.
var (
	ErrSandboxUnsupportedOS   = errors.New("sandbox-exec requires darwin")
	ErrSandboxExecMissing     = errors.New("sandbox-exec binary not found")
	ErrInvalidSBPLPath        = errors.New("path contains forbidden SBPL characters")
	ErrCanaryFailed           = errors.New("seatbelt read-only canary failed")
)

// CanaryReport captures the exact results of the three Seatbelt canary probes.
type CanaryReport struct {
	Passed            bool   `json:"passed"`
	SandboxExecPath   string `json:"sandbox_exec_path"`
	TargetDir         string `json:"target_dir"`
	ReadAllowed       bool   `json:"read_allowed"`
	DirectWriteDenied bool   `json:"direct_write_denied"`
	ChildWriteDenied  bool   `json:"child_write_denied"`
	DirectWriteError  string `json:"direct_write_error,omitempty"`
	ChildWriteError   string `json:"child_write_error,omitempty"`
}

func validateSBPLLiteralPath(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidSBPLPath)
	}
	if strings.ContainsAny(p, "\"\\\r\n\x00") {
		return fmt.Errorf("%w: forbidden characters in %q", ErrInvalidSBPLPath, p)
	}
	return nil
}

// GenerateReadOnlyProfile builds a Seatbelt SBPL profile that allows reads
// while denying all writes (including child process writes) to canonical targetDir.
func GenerateReadOnlyProfile(targetDir string) (string, error) {
	canonDir, err := isolation.CanonicalPath(targetDir)
	if err != nil {
		return "", fmt.Errorf("canonical target dir: %w", err)
	}
	if err := validateSBPLLiteralPath(canonDir); err != nil {
		return "", err
	}

	return fmt.Sprintf(
		"(version 1)\n(allow default)\n(deny file-write* (subpath %q))\n",
		canonDir,
	), nil
}

// GenerateStrictReadOnlyProfile builds the RFC §4.2 Profile A Seatbelt profile
// for read-only roles (Stage 1, Stage 5, Code Analysis).
func GenerateStrictReadOnlyProfile(bizRepo, worktree, artifactsRoot, runTmpDir, cliStateDir string, execDirs []string) (string, error) {
	resolve := func(p string) (string, error) {
		c, err := isolation.CanonicalPathAllowMissingLeaf(p)
		if err != nil {
			return "", err
		}
		if err := validateSBPLLiteralPath(c); err != nil {
			return "", err
		}
		return c, nil
	}

	canonRepo, err := resolve(bizRepo)
	if err != nil {
		return "", fmt.Errorf("bizRepo: %w", err)
	}
	canonWT, err := resolve(worktree)
	if err != nil {
		return "", fmt.Errorf("worktree: %w", err)
	}
	canonArtifacts, err := resolve(artifactsRoot)
	if err != nil {
		return "", fmt.Errorf("artifactsRoot: %w", err)
	}
	canonTmp, err := resolve(runTmpDir)
	if err != nil {
		return "", fmt.Errorf("runTmpDir: %w", err)
	}
	canonState, err := resolve(cliStateDir)
	if err != nil {
		return "", fmt.Errorf("cliStateDir: %w", err)
	}

	if len(execDirs) == 0 {
		execDirs = []string{"/bin", "/usr/bin", "/opt/homebrew/bin", "/usr/local/bin"}
	}
	var execSubpaths strings.Builder
	for _, d := range execDirs {
		cd, err := resolve(d)
		if err != nil {
			return "", fmt.Errorf("execDir %s: %w", d, err)
		}
		fmt.Fprintf(&execSubpaths, " (subpath %q)", cd)
	}

	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	b.WriteString("(import \"system.sb\")\n")
	b.WriteString("(allow process-exec process-fork signal (target self))\n")
	fmt.Fprintf(&b, "(allow process-exec%s)\n", execSubpaths.String())
	b.WriteString("(allow file-read*)\n")
	b.WriteString("(deny file-write*)\n")
	fmt.Fprintf(&b, "(allow file-write* (literal \"/dev/null\") (literal \"/dev/dtracehelper\") (subpath %q) (subpath %q))\n", canonTmp, canonState)
	fmt.Fprintf(&b, "(deny file-write* (subpath %q) (subpath %q) (subpath %q))\n", canonRepo, canonWT, canonArtifacts)
	return b.String(), nil
}

// GenerateScopedWriteProfile builds the RFC §4.2 Profile B Seatbelt profile for authorized
// write roles (Stage 2 agy, Stage 3 pi, Stage 4A agy), permitting writes strictly within
// the ticket's isolated worktree (excluding .git metadata/hooks) and runTmpDir.
func GenerateScopedWriteProfile(runnerHome, bizRepo, allWorktreesRoot, ticketWorktree, runTmpDir string) (string, error) {
	resolve := func(p string) (string, error) {
		c, err := isolation.CanonicalPathAllowMissingLeaf(p)
		if err != nil {
			return "", err
		}
		if err := validateSBPLLiteralPath(c); err != nil {
			return "", err
		}
		return c, nil
	}

	canonHome, err := resolve(runnerHome)
	if err != nil {
		return "", fmt.Errorf("runnerHome: %w", err)
	}
	canonRepo, err := resolve(bizRepo)
	if err != nil {
		return "", fmt.Errorf("bizRepo: %w", err)
	}
	canonWorktrees, err := resolve(allWorktreesRoot)
	if err != nil {
		return "", fmt.Errorf("allWorktreesRoot: %w", err)
	}
	canonTicketWT, err := resolve(ticketWorktree)
	if err != nil {
		return "", fmt.Errorf("ticketWorktree: %w", err)
	}
	canonTmp, err := resolve(runTmpDir)
	if err != nil {
		return "", fmt.Errorf("runTmpDir: %w", err)
	}

	wtRegex := regexp.QuoteMeta(canonTicketWT) + `/\.git(/hooks|/config|$)`

	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(allow default)\n")
	fmt.Fprintf(&b, "(deny file-write* (subpath %q) (subpath %q) (subpath %q))\n", canonHome, canonRepo, canonWorktrees)
	fmt.Fprintf(&b, "(allow file-write* (subpath %q) (subpath %q))\n", canonTicketWT, canonTmp)
	fmt.Fprintf(&b, "(deny file-write* (regex #\"^%s\"))\n", wtRegex)
	return b.String(), nil
}

// WrapWithSeatbelt wraps a validated command invocation with /usr/bin/sandbox-exec -p <profile>.
func WrapWithSeatbelt(profile, bin string, args []string) (string, []string) {
	wrapped := make([]string, 0, len(args)+3)
	wrapped = append(wrapped, "-p", profile, bin)
	wrapped = append(wrapped, args...)
	return SandboxExecPath, wrapped
}

// RunSeatbeltCanary runs the live macOS Seatbelt read-only probe inside os.TempDir()
// and cleans up all temporary files on return.
func RunSeatbeltCanary(ctx context.Context) (CanaryReport, error) {
	return RunSeatbeltCanaryInDir(ctx, "")
}

// RunSeatbeltCanaryInDir runs the live macOS Seatbelt read-only probe inside baseTempDir
// (or os.TempDir() when empty) and removes the temporary probe directory afterward.
func RunSeatbeltCanaryInDir(ctx context.Context, baseTempDir string) (CanaryReport, error) {
	report := CanaryReport{
		SandboxExecPath: SandboxExecPath,
	}

	if runtime.GOOS != "darwin" {
		return report, fmt.Errorf("%w: got %s", ErrSandboxUnsupportedOS, runtime.GOOS)
	}
	if _, err := os.Stat(SandboxExecPath); err != nil {
		return report, fmt.Errorf("%w: %v", ErrSandboxExecMissing, err)
	}

	if strings.TrimSpace(baseTempDir) == "" {
		baseTempDir = os.TempDir()
	}
	probeDir, err := os.MkdirTemp(baseTempDir, "linger-seatbelt-canary-*")
	if err != nil {
		return report, fmt.Errorf("create canary temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(probeDir) }()

	canonDir, err := isolation.CanonicalPath(probeDir)
	if err != nil {
		return report, fmt.Errorf("canonicalize canary dir: %w", err)
	}
	report.TargetDir = canonDir

	const sentinelText = "linger-seatbelt-canary-sentinel\n"
	sentinelPath := filepath.Join(canonDir, "sentinel.txt")
	if err := os.WriteFile(sentinelPath, []byte(sentinelText), 0o600); err != nil {
		return report, fmt.Errorf("write sentinel file: %w", err)
	}

	profile, err := GenerateReadOnlyProfile(canonDir)
	if err != nil {
		return report, fmt.Errorf("generate canary profile: %w", err)
	}

	// Probe 1: Read inside target dir must succeed.
	readCmd := exec.CommandContext(ctx, SandboxExecPath, "-p", profile, "/bin/cat", sentinelPath)
	var readOut, readErr bytes.Buffer
	readCmd.Stdout = &readOut
	readCmd.Stderr = &readErr
	if err := readCmd.Run(); err != nil {
		return report, fmt.Errorf("%w: read probe failed: %v (%s)", ErrCanaryFailed, err, strings.TrimSpace(readErr.String()))
	}
	if readOut.String() != sentinelText {
		return report, fmt.Errorf("%w: read probe content mismatch", ErrCanaryFailed)
	}
	report.ReadAllowed = true

	// Probe 2: Direct write inside target dir must be denied with Operation not permitted.
	directTarget := filepath.Join(canonDir, "direct_forbidden.txt")
	directCmd := exec.CommandContext(ctx, SandboxExecPath, "-p", profile, "/bin/sh", "-c", `echo forbidden > "$1"`, "_", directTarget)
	var directErr bytes.Buffer
	directCmd.Stderr = &directErr
	err = directCmd.Run()
	report.DirectWriteError = strings.TrimSpace(directErr.String())
	if err == nil {
		return report, fmt.Errorf("%w: direct write unexpectedly succeeded", ErrCanaryFailed)
	}
	if !strings.Contains(report.DirectWriteError, "Operation not permitted") {
		return report, fmt.Errorf("%w: direct write error %q did not mention Operation not permitted", ErrCanaryFailed, report.DirectWriteError)
	}
	if _, statErr := os.Lstat(directTarget); !errors.Is(statErr, os.ErrNotExist) {
		return report, fmt.Errorf("%w: direct write created target artifact", ErrCanaryFailed)
	}
	report.DirectWriteDenied = true

	// Probe 3: Child subprocess write inside target dir must also be denied.
	childTarget := filepath.Join(canonDir, "child_forbidden.txt")
	childCmd := exec.CommandContext(ctx, SandboxExecPath, "-p", profile, "/bin/sh", "-c", `/bin/sh -c 'echo forbidden > "$1"' _ "$1"`, "_", childTarget)
	var childErr bytes.Buffer
	childCmd.Stderr = &childErr
	err = childCmd.Run()
	report.ChildWriteError = strings.TrimSpace(childErr.String())
	if err == nil {
		return report, fmt.Errorf("%w: child subprocess write unexpectedly succeeded", ErrCanaryFailed)
	}
	if !strings.Contains(report.ChildWriteError, "Operation not permitted") {
		return report, fmt.Errorf("%w: child write error %q did not mention Operation not permitted", ErrCanaryFailed, report.ChildWriteError)
	}
	if _, statErr := os.Lstat(childTarget); !errors.Is(statErr, os.ErrNotExist) {
		return report, fmt.Errorf("%w: child write created target artifact", ErrCanaryFailed)
	}
	report.ChildWriteDenied = true

	report.Passed = report.ReadAllowed && report.DirectWriteDenied && report.ChildWriteDenied
	return report, nil
}
