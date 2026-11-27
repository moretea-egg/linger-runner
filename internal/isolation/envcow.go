package isolation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Env isolation and verification errors.
var (
	ErrEnvNotEnvFile         = errors.New("relative path basename must start with .env")
	ErrEnvSymlinkForbidden   = errors.New("symlink .env source or target is forbidden")
	ErrEnvSourceNotRegular   = errors.New(".env source must be a regular file")
	ErrEnvTargetExists       = errors.New(".env target already exists")
	ErrEnvCloneFailed        = errors.New("APFS clonefile failed (fail-closed; no symlink fallback)")
	ErrEnvVerificationFailed = errors.New("post-clone verification failed")
)

// Indirection enables deterministic fault-injection testing of CoW failure paths.
var clonefileFn = platformClonefile

// CloneResult records non-secret inode and permission evidence of an APFS CoW clone.
type CloneResult struct {
	RelPath   string `json:"rel_path"`
	SrcPath   string `json:"src_path"`
	DstPath   string `json:"dst_path"`
	SrcDevice uint64 `json:"src_device"`
	DstDevice uint64 `json:"dst_device"`
	SrcInode  uint64 `json:"src_inode"`
	DstInode  uint64 `json:"dst_inode"`
	Nlink     uint64 `json:"nlink"`
	Mode      string `json:"mode"`
}

// SecretFinding describes a detected credential or .env leak without echoing the secret itself.
type SecretFinding struct {
	Kind    string `json:"kind"`
	Redacted string `json:"redacted"`
}

// CloneEnvFile creates a private APFS CoW copy of relName from srcRoot into dstRoot.
// It fails closed on symlinks, non-regular files, path escapes, or clone errors and
// never falls back to symlinks or includes secret file contents in errors.
func CloneEnvFile(srcRoot, dstRoot, relName string) (CloneResult, error) {
	if err := ValidateRelativeLiteral(relName); err != nil {
		return CloneResult{}, err
	}
	base := filepath.Base(relName)
	if !strings.HasPrefix(base, ".env") {
		return CloneResult{}, fmt.Errorf("%w: %s", ErrEnvNotEnvFile, base)
	}

	srcJoined := filepath.Join(srcRoot, filepath.FromSlash(relName))
	// Verify parent containment first so we can Lstat the exact leaf entry before EvalSymlinks follows any symlink.
	srcParentCanon, err := EnsureWithinRoot(srcRoot, filepath.Dir(srcJoined))
	if err != nil {
		return CloneResult{}, err
	}
	srcLeafPath := filepath.Join(srcParentCanon, base)
	srcInfo, err := os.Lstat(srcLeafPath)
	if err != nil {
		return CloneResult{}, fmt.Errorf("stat env source %s: %w", relName, err)
	}
	if srcInfo.Mode()&os.ModeSymlink != 0 {
		return CloneResult{}, fmt.Errorf("%w: %s", ErrEnvSymlinkForbidden, relName)
	}
	if !srcInfo.Mode().IsRegular() {
		return CloneResult{}, fmt.Errorf("%w: %s", ErrEnvSourceNotRegular, relName)
	}
	srcCanon, err := EnsureWithinRoot(srcRoot, srcLeafPath)
	if err != nil {
		return CloneResult{}, err
	}
	srcIDs, err := platformStatIDs(srcCanon)
	if err != nil {
		return CloneResult{}, fmt.Errorf("stat ids for env source %s: %w", relName, err)
	}

	dstJoined := filepath.Join(dstRoot, filepath.FromSlash(relName))
	dstCanon, err := EnsureWithinRoot(dstRoot, dstJoined)
	if err != nil {
		return CloneResult{}, err
	}

	if _, err := os.Lstat(dstCanon); err == nil {
		return CloneResult{}, fmt.Errorf("%w: %s", ErrEnvTargetExists, relName)
	} else if !errors.Is(err, os.ErrNotExist) {
		return CloneResult{}, fmt.Errorf("stat env target %s: %w", relName, err)
	}

	dstParent := filepath.Dir(dstCanon)
	if err := os.MkdirAll(dstParent, 0o700); err != nil {
		return CloneResult{}, fmt.Errorf("prepare env parent dir: %w", err)
	}
	// Re-verify parent containment after MkdirAll.
	if _, err := EnsureWithinRoot(dstRoot, dstCanon); err != nil {
		return CloneResult{}, err
	}

	if err := clonefileFn(srcCanon, dstCanon); err != nil {
		return CloneResult{}, fmt.Errorf("%w: %v", ErrEnvCloneFailed, err)
	}

	cleanupAndFail := func(err error) (CloneResult, error) {
		_ = os.Remove(dstCanon)
		return CloneResult{}, err
	}

	if err := os.Chmod(dstCanon, 0o600); err != nil {
		return cleanupAndFail(fmt.Errorf("%w: chmod 0600 failed: %v", ErrEnvVerificationFailed, err))
	}

	dstInfo, err := os.Lstat(dstCanon)
	if err != nil {
		return cleanupAndFail(fmt.Errorf("%w: lstat cloned file failed: %v", ErrEnvVerificationFailed, err))
	}
	if dstInfo.Mode()&os.ModeSymlink != 0 {
		return cleanupAndFail(fmt.Errorf("%w: clone produced symlink", ErrEnvSymlinkForbidden))
	}
	if !dstInfo.Mode().IsRegular() {
		return cleanupAndFail(fmt.Errorf("%w: clone is not regular file", ErrEnvVerificationFailed))
	}
	if dstInfo.Mode().Perm() != 0o600 {
		return cleanupAndFail(fmt.Errorf("%w: expected mode 0600 got %04o", ErrEnvVerificationFailed, dstInfo.Mode().Perm()))
	}

	dstIDs, err := platformStatIDs(dstCanon)
	if err != nil {
		return cleanupAndFail(fmt.Errorf("%w: stat cloned ids: %v", ErrEnvVerificationFailed, err))
	}
	if dstIDs.Nlink != 1 {
		return cleanupAndFail(fmt.Errorf("%w: expected nlink=1 got %d", ErrEnvVerificationFailed, dstIDs.Nlink))
	}
	if dstIDs.Dev != srcIDs.Dev {
		return cleanupAndFail(fmt.Errorf("%w: device mismatch %d != %d", ErrEnvVerificationFailed, dstIDs.Dev, srcIDs.Dev))
	}
	if dstIDs.Ino == srcIDs.Ino {
		return cleanupAndFail(fmt.Errorf("%w: expected distinct inode, got identical %d", ErrEnvVerificationFailed, dstIDs.Ino))
	}

	return CloneResult{
		RelPath:   relName,
		SrcPath:   srcCanon,
		DstPath:   dstCanon,
		SrcDevice: srcIDs.Dev,
		DstDevice: dstIDs.Dev,
		SrcInode:  srcIDs.Ino,
		DstInode:  dstIDs.Ino,
		Nlink:     dstIDs.Nlink,
		Mode:      fmt.Sprintf("%04o", dstInfo.Mode().Perm()),
	}, nil
}

// ParseEnvValues extracts non-trivial secret values from a .env* file for leak scanning.
func ParseEnvValues(content []byte) []string {
	var values []string
	seen := make(map[string]struct{})
	for _, rawLine := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		val := strings.TrimSpace(line[idx+1:])
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}
		if len(val) < 6 {
			continue
		}
		if _, ok := seen[val]; !ok {
			seen[val] = struct{}{}
			values = append(values, val)
		}
	}
	return values
}

type secretRule struct {
	kind string
	re   *regexp.Regexp
}

// Patterns assemble known prefixes dynamically so the source tree contains zero raw token literals.
var secretRules = []secretRule{
	{
		kind: "github_classic_token",
		re:   regexp.MustCompile(`\b` + `gh` + `[pousr]_[A-Za-z0-9_]{8,}`),
	},
	{
		kind: "github_fine_grained_token",
		re:   regexp.MustCompile(`\b` + `github_` + `pat_[A-Za-z0-9_]{8,}`),
	},
	{
		kind: "api_secret_key_prefix",
		re:   regexp.MustCompile(`\b` + `s` + `k-[A-Za-z0-9_-]{8,}`),
	},
	{
		kind: "bearer_authorization_header",
		re:   regexp.MustCompile(`(?i)authorization\s*:\s*bearer\s+\S+`),
	},
	{
		kind: "aws_access_key_id",
		re:   regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	},
	{
		kind: "aws_secret_assignment",
		re:   regexp.MustCompile(`(?i)aws_secret(?:_access_key)?\s*[:=]\s*\S+`),
	},
	{
		kind: "private_key_pem",
		re:   regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	},
}

// ScanForSecrets scans text (logs, manifests, outbox payloads) for token patterns
// and any explicit .env* secret values passed in envValues.
func ScanForSecrets(text string, envValues []string) []SecretFinding {
	var findings []SecretFinding
	for _, rule := range secretRules {
		if rule.re.MatchString(text) {
			findings = append(findings, SecretFinding{
				Kind:     rule.kind,
				Redacted: "[REDACTED:" + rule.kind + "]",
			})
		}
	}
	for _, val := range envValues {
		if len(val) < 6 {
			continue
		}
		if strings.Contains(text, val) {
			findings = append(findings, SecretFinding{
				Kind:     "env_value_leak",
				Redacted: "[REDACTED:env_value_leak]",
			})
		}
	}
	return findings
}
