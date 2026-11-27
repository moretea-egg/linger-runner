package sandbox_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/moretea-egg/linger-runner/internal/sandbox"
)

func TestRunSeatbeltCanary(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Seatbelt canary requires darwin")
	}

	report, err := sandbox.RunSeatbeltCanary(context.Background())
	if err != nil {
		t.Fatalf("RunSeatbeltCanary: %v (report=%+v)", err, report)
	}
	if !report.Passed || !report.ReadAllowed || !report.DirectWriteDenied || !report.ChildWriteDenied {
		t.Fatalf("incomplete canary report: %+v", report)
	}
	if !strings.Contains(report.DirectWriteError, "Operation not permitted") {
		t.Fatalf("unexpected direct write stderr: %q", report.DirectWriteError)
	}
	if !strings.Contains(report.ChildWriteError, "Operation not permitted") {
		t.Fatalf("unexpected child write stderr: %q", report.ChildWriteError)
	}
}

func TestGenerateReadOnlyProfileCanonicalizationAndSafety(t *testing.T) {
	tmp := t.TempDir()
	symlinkAlias := filepath.Join(tmp, "alias-dir")
	realDir := filepath.Join(tmp, "real-dir")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("mkdir realDir: %v", err)
	}
	if err := os.Symlink(realDir, symlinkAlias); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	profile, err := sandbox.GenerateReadOnlyProfile(symlinkAlias)
	if err != nil {
		t.Fatalf("GenerateReadOnlyProfile: %v", err)
	}
	if strings.Contains(profile, "alias-dir") {
		t.Fatalf("profile used symlink instead of canonical path: %s", profile)
	}
	if !strings.Contains(profile, "real-dir") {
		t.Fatalf("profile missing resolved real-dir: %s", profile)
	}

	evilDir := filepath.Join(tmp, `evil"dir`)
	if err := os.MkdirAll(evilDir, 0o700); err != nil {
		t.Fatalf("mkdir evilDir: %v", err)
	}
	if _, err := sandbox.GenerateReadOnlyProfile(evilDir); !errors.Is(err, sandbox.ErrInvalidSBPLPath) {
		t.Fatalf("expected ErrInvalidSBPLPath for quote in path, got %v", err)
	}
}
