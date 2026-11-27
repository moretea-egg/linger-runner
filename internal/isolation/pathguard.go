// Package isolation enforces canonical path containment, APFS CoW .env* cloning,
// secret leak scanning, and conservative non-forced worktree cleanup guards.
package isolation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Path containment and validation errors.
var (
	ErrPathEmpty           = errors.New("path cannot be empty")
	ErrPathEscapesRoot     = errors.New("path escapes allowed root")
	ErrBrokenSymlink       = errors.New("broken symlink rejected")
	ErrInvalidRelativePath = errors.New("invalid relative literal path")
)

// CanonicalPath resolves p to an absolute symlink-free physical path.
func CanonicalPath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", ErrPathEmpty
	}
	if strings.ContainsRune(p, '\x00') {
		return "", fmt.Errorf("%w: NUL byte not permitted", ErrInvalidRelativePath)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("abs path %s: %w", p, err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("eval symlinks %s: %w", abs, err)
	}
	return resolved, nil
}

// CanonicalPathAllowMissingLeaf resolves p by resolving its deepest existing ancestor
// via EvalSymlinks, while strictly rejecting broken symlinks along the path.
func CanonicalPathAllowMissingLeaf(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", ErrPathEmpty
	}
	if strings.ContainsRune(p, '\x00') {
		return "", fmt.Errorf("%w: NUL byte not permitted", ErrInvalidRelativePath)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("abs path %s: %w", p, err)
	}

	if _, lerr := os.Lstat(abs); lerr == nil {
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrBrokenSymlink, err)
		}
		return resolved, nil
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", fmt.Errorf("lstat %s: %w", abs, lerr)
	}

	var missing []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if base == "." || base == ".." || base == string(filepath.Separator) {
			return "", fmt.Errorf("cannot resolve ancestor for %s", abs)
		}
		missing = append(missing, base)

		info, lerr := os.Lstat(parent)
		if lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				if _, eerr := filepath.EvalSymlinks(parent); eerr != nil {
					return "", fmt.Errorf("%w: %v", ErrBrokenSymlink, eerr)
				}
			}
			resolvedParent, err := filepath.EvalSymlinks(parent)
			if err != nil {
				return "", fmt.Errorf("%w: %v", ErrBrokenSymlink, err)
			}
			for i := len(missing) - 1; i >= 0; i-- {
				resolvedParent = filepath.Join(resolvedParent, missing[i])
			}
			return resolvedParent, nil
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return "", fmt.Errorf("lstat ancestor %s: %w", parent, lerr)
		}
		if parent == cur {
			return "", fmt.Errorf("reached filesystem root resolving %s", abs)
		}
		cur = parent
	}
}

// EnsureWithinRoot verifies that target (canonicalized via EvalSymlinks) lies strictly
// within canonical root, rejecting relative escapes ("..") and symlink escapes.
func EnsureWithinRoot(root, target string) (string, error) {
	canonRoot, err := CanonicalPath(root)
	if err != nil {
		return "", fmt.Errorf("canonical root: %w", err)
	}
	canonTarget, err := CanonicalPathAllowMissingLeaf(target)
	if err != nil {
		return "", fmt.Errorf("canonical target: %w", err)
	}

	rel, err := filepath.Rel(canonRoot, canonTarget)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPathEscapesRoot, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("%w: target outside root", ErrPathEscapesRoot)
	}
	return canonTarget, nil
}

// ValidateRelativeLiteral validates a relative file path from an approved manifest:
// rejects empty paths, absolute paths, "..", wildcards, backslashes, NUL bytes, and ".git" segments.
func ValidateRelativeLiteral(rel string) error {
	if strings.TrimSpace(rel) == "" {
		return fmt.Errorf("%w: empty relative path", ErrInvalidRelativePath)
	}
	if strings.ContainsRune(rel, '\x00') {
		return fmt.Errorf("%w: NUL byte not permitted", ErrInvalidRelativePath)
	}
	if strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, '\\') || filepath.IsAbs(rel) {
		return fmt.Errorf("%w: must be a relative POSIX path", ErrInvalidRelativePath)
	}
	if strings.ContainsAny(rel, "*?[]") {
		return fmt.Errorf("%w: wildcards are forbidden", ErrInvalidRelativePath)
	}

	segments := strings.Split(rel, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: illegal path segment %q", ErrInvalidRelativePath, seg)
		}
		if strings.EqualFold(seg, ".git") {
			return fmt.Errorf("%w: .git path segment is forbidden", ErrInvalidRelativePath)
		}
	}
	return nil
}
