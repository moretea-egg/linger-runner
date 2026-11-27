package isolation

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestR5_14_APFSCoWCloneIsolation(t *testing.T) {
	root := t.TempDir()
	srcRoot := filepath.Join(root, "repo")
	dstRoot := filepath.Join(root, "worktree")
	if err := os.MkdirAll(srcRoot, 0o700); err != nil {
		t.Fatalf("mkdir srcRoot: %v", err)
	}
	if err := os.MkdirAll(dstRoot, 0o700); err != nil {
		t.Fatalf("mkdir dstRoot: %v", err)
	}

	srcFile := filepath.Join(srcRoot, ".env.local")
	if err := os.WriteFile(srcFile, []byte("API_TOKEN=alpha_secret_123\n"), 0o644); err != nil {
		t.Fatalf("write .env.local: %v", err)
	}

	res, err := CloneEnvFile(srcRoot, dstRoot, ".env.local")
	if err != nil {
		t.Fatalf("CloneEnvFile: %v", err)
	}
	if res.SrcInode == res.DstInode {
		t.Fatalf("expected distinct inodes, both were %d", res.SrcInode)
	}
	if res.Nlink != 1 {
		t.Fatalf("nlink = %d, want 1", res.Nlink)
	}
	if res.Mode != "0600" {
		t.Fatalf("mode = %s, want 0600", res.Mode)
	}

	// Mutate source -> clone must remain unchanged.
	if err := os.WriteFile(srcFile, []byte("API_TOKEN=changed_in_src\n"), 0o644); err != nil {
		t.Fatalf("mutate src: %v", err)
	}
	gotDst, err := os.ReadFile(res.DstPath)
	if err != nil {
		t.Fatalf("read clone: %v", err)
	}
	if !bytes.Equal(gotDst, []byte("API_TOKEN=alpha_secret_123\n")) {
		t.Fatalf("clone mutated after source change: %q", string(gotDst))
	}

	// Mutate clone -> source must remain at its new value.
	if err := os.WriteFile(res.DstPath, []byte("API_TOKEN=changed_in_dst\n"), 0o600); err != nil {
		t.Fatalf("mutate clone: %v", err)
	}
	gotSrc, err := os.ReadFile(srcFile)
	if err != nil {
		t.Fatalf("read src: %v", err)
	}
	if !bytes.Equal(gotSrc, []byte("API_TOKEN=changed_in_src\n")) {
		t.Fatalf("source mutated after clone change: %q", string(gotSrc))
	}
}

func TestR5_14_FailClosedSymlinkAndCloneError(t *testing.T) {
	root := t.TempDir()
	srcRoot := filepath.Join(root, "repo")
	dstRoot := filepath.Join(root, "worktree")
	if err := os.MkdirAll(srcRoot, 0o700); err != nil {
		t.Fatalf("mkdir srcRoot: %v", err)
	}
	if err := os.MkdirAll(dstRoot, 0o700); err != nil {
		t.Fatalf("mkdir dstRoot: %v", err)
	}

	realSecret := filepath.Join(root, "outside_secret")
	if err := os.WriteFile(realSecret, []byte("SECRET_KEY=do_not_expose_value\n"), 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}
	symlinkEnv := filepath.Join(srcRoot, ".env.symlink")
	if err := os.Symlink(realSecret, symlinkEnv); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if _, err := CloneEnvFile(srcRoot, dstRoot, ".env.symlink"); !errors.Is(err, ErrEnvSymlinkForbidden) {
		t.Fatalf("expected ErrEnvSymlinkForbidden, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dstRoot, ".env.symlink")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed symlink clone must not leave target file")
	}

	// Internal symlink within srcRoot must also fail with ErrEnvSymlinkForbidden.
	insideEnv := filepath.Join(srcRoot, ".env.real")
	if err := os.WriteFile(insideEnv, []byte("INNER=1\n"), 0o600); err != nil {
		t.Fatalf("write insideEnv: %v", err)
	}
	internalLink := filepath.Join(srcRoot, ".env.internal_link")
	if err := os.Symlink(insideEnv, internalLink); err != nil {
		t.Fatalf("symlink internal: %v", err)
	}
	if _, err := CloneEnvFile(srcRoot, dstRoot, ".env.internal_link"); !errors.Is(err, ErrEnvSymlinkForbidden) {
		t.Fatalf("expected ErrEnvSymlinkForbidden for internal symlink, got %v", err)
	}

	// Simulated clonefile failure must fail closed without creating any symlink or file,
	// and error message must not echo file contents.
	regularEnv := filepath.Join(srcRoot, ".env.prod")
	const secretPayload = "PROD_SECRET=ultra_sensitive_999\n"
	if err := os.WriteFile(regularEnv, []byte(secretPayload), 0o600); err != nil {
		t.Fatalf("write regular env: %v", err)
	}

	origClone := clonefileFn
	clonefileFn = func(src, dst string) error {
		return errors.New("simulated EOPNOTSUPP")
	}
	defer func() { clonefileFn = origClone }()

	_, err := CloneEnvFile(srcRoot, dstRoot, ".env.prod")
	if !errors.Is(err, ErrEnvCloneFailed) {
		t.Fatalf("expected ErrEnvCloneFailed, got %v", err)
	}
	if strings.Contains(err.Error(), "ultra_sensitive_999") {
		t.Fatalf("error leaked secret contents: %v", err)
	}
	if _, lerr := os.Lstat(filepath.Join(dstRoot, ".env.prod")); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("clone failure must not fall back to symlink or file")
	}
}

func TestR5_14_PathGuardRejectsEscapes(t *testing.T) {
	base := t.TempDir()
	allowedRoot := filepath.Join(base, "allowed")
	outsideDir := filepath.Join(base, "outside")
	if err := os.MkdirAll(allowedRoot, 0o700); err != nil {
		t.Fatalf("mkdir allowed: %v", err)
	}
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "secret"), []byte("nope"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	// Relative traversal "../secret"
	if _, err := EnsureWithinRoot(allowedRoot, filepath.Join(allowedRoot, "..", "outside", "secret")); !errors.Is(err, ErrPathEscapesRoot) {
		t.Fatalf("expected ErrPathEscapesRoot for .. escape, got %v", err)
	}
	if err := ValidateRelativeLiteral("../secret"); !errors.Is(err, ErrInvalidRelativePath) {
		t.Fatalf("expected ErrInvalidRelativePath for ../secret, got %v", err)
	}
	if err := ValidateRelativeLiteral(".git/config"); !errors.Is(err, ErrInvalidRelativePath) {
		t.Fatalf("expected ErrInvalidRelativePath for .git/config, got %v", err)
	}
	if err := ValidateRelativeLiteral(".env*"); !errors.Is(err, ErrInvalidRelativePath) {
		t.Fatalf("expected ErrInvalidRelativePath for wildcard, got %v", err)
	}

	// Symlink inside allowedRoot pointing outside.
	escapeLink := filepath.Join(allowedRoot, "escape-link")
	if err := os.Symlink(filepath.Join(outsideDir, "secret"), escapeLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := EnsureWithinRoot(allowedRoot, escapeLink); !errors.Is(err, ErrPathEscapesRoot) {
		t.Fatalf("expected ErrPathEscapesRoot for symlink escape, got %v", err)
	}

	// Broken symlink rejected.
	brokenLink := filepath.Join(allowedRoot, "broken-link")
	if err := os.Symlink(filepath.Join(outsideDir, "missing"), brokenLink); err != nil {
		t.Fatalf("symlink broken: %v", err)
	}
	if _, err := EnsureWithinRoot(allowedRoot, brokenLink); !errors.Is(err, ErrBrokenSymlink) {
		t.Fatalf("expected ErrBrokenSymlink, got %v", err)
	}

	// Valid path inside allowedRoot succeeds.
	validTarget := filepath.Join(allowedRoot, "nested", ".env.local")
	resolved, err := EnsureWithinRoot(allowedRoot, validTarget)
	if err != nil {
		t.Fatalf("valid EnsureWithinRoot failed: %v", err)
	}
	if !strings.HasSuffix(resolved, filepath.Join("allowed", "nested", ".env.local")) {
		t.Fatalf("unexpected resolved path: %s", resolved)
	}
}

func TestR5_14_DirtyWorktreeGuard(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "biz-repo")
	wt := filepath.Join(tmp, "wt-ticket-1")

	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit(repo, "init", "-b", "main")
	runGit(repo, "config", "user.name", "Runner Test")
	runGit(repo, "config", "user.email", "runner-test.invalid")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGit(repo, "add", "README.md")
	runGit(repo, "commit", "-m", "init")
	runGit(repo, "worktree", "add", "-b", "ticket/hq-1", wt)

	dirtyFile := filepath.Join(wt, "uncommitted.txt")
	if err := os.WriteFile(dirtyFile, []byte("keep me safe\n"), 0o600); err != nil {
		t.Fatalf("write dirty file: %v", err)
	}

	// Must fail when exit not proven or cleanup not authorized.
	if _, err := SafeRemoveWorktree(ctx, repo, wt, false, true); !errors.Is(err, ErrCleanupExitNotProven) {
		t.Fatalf("expected ErrCleanupExitNotProven, got %v", err)
	}
	if _, err := SafeRemoveWorktree(ctx, repo, wt, true, false); !errors.Is(err, ErrCleanupNotAuthorized) {
		t.Fatalf("expected ErrCleanupNotAuthorized, got %v", err)
	}

	// Dirty worktree returns dirty_retained and preserves uncommitted file.
	status, err := SafeRemoveWorktree(ctx, repo, wt, true, true)
	if !errors.Is(err, ErrWorktreeDirtyRetained) {
		t.Fatalf("expected ErrWorktreeDirtyRetained, got %v", err)
	}
	if status.Disposition != "dirty_retained" || !status.Dirty {
		t.Fatalf("unexpected dirty status: %+v", status)
	}
	if _, statErr := os.Stat(dirtyFile); statErr != nil {
		t.Fatalf("dirty file must be preserved, got %v", statErr)
	}

	// Once cleaned by human, SafeRemoveWorktree removes without --force.
	if err := os.Remove(dirtyFile); err != nil {
		t.Fatalf("remove dirty file: %v", err)
	}
	cleanStatus, err := SafeRemoveWorktree(ctx, repo, wt, true, true)
	if err != nil {
		t.Fatalf("clean SafeRemoveWorktree failed: %v", err)
	}
	if cleanStatus.Disposition != "removed" || cleanStatus.Dirty {
		t.Fatalf("unexpected clean status: %+v", cleanStatus)
	}
	if _, statErr := os.Stat(wt); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected worktree to be removed, stat=%v", statErr)
	}
}

func TestR5_14_ScanForSecrets(t *testing.T) {
	envBytes := []byte("# comment\nDB_PASS=\"super_secret_db_value\"\nSHORT=abc\n")
	envVals := ParseEnvValues(envBytes)
	if len(envVals) != 1 || envVals[0] != "super_secret_db_value" {
		t.Fatalf("ParseEnvValues = %v", envVals)
	}

	// Assemble test token samples dynamically to avoid static literal prefixes in source.
	samples := []struct {
		name    string
		payload string
		want    string
	}{
		{"env_val", "log contained super_secret_db_value here", "env_value_leak"},
		{"gh_classic", "token=" + "gh" + "p_1234567890abcdef", "github_classic_token"},
		{"gh_oauth", "token=" + "gh" + "o_1234567890abcdef", "github_classic_token"},
		{"gh_pat", "token=" + "github_" + "pat_1234567890abcdef", "github_fine_grained_token"},
		{"api_key", "key=" + "s" + "k-abcdefgh12345678", "api_secret_key_prefix"},
		{"bearer", "Authorization: Bearer my-secret-jwt-token", "bearer_authorization_header"},
		{"aws_secret", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG", "aws_secret_assignment"},
	}

	for _, tc := range samples {
		findings := ScanForSecrets(tc.payload, envVals)
		if len(findings) == 0 {
			t.Fatalf("%s: expected secret finding, got 0", tc.name)
		}
		matched := false
		for _, f := range findings {
			if f.Kind == tc.want {
				matched = true
			}
			if strings.Contains(f.Redacted, "super_secret_db_value") || strings.Contains(f.Redacted, "1234567890") {
				t.Fatalf("%s: redacted output leaked secret: %q", tc.name, f.Redacted)
			}
		}
		if !matched {
			t.Fatalf("%s: expected finding kind %q, got %+v", tc.name, tc.want, findings)
		}
	}

	if findings := ScanForSecrets("clean build log commit=9a1c4d2e status=ok", envVals); len(findings) != 0 {
		t.Fatalf("clean text triggered false positives: %+v", findings)
	}
}
