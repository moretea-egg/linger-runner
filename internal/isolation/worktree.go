package isolation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Worktree cleanup guard errors.
var (
	ErrCleanupExitNotProven = errors.New("cannot clean worktree before run exit is proven")
	ErrCleanupNotAuthorized = errors.New("cannot clean worktree without explicit cleanup authorization")
	ErrWorktreeDirtyRetained = errors.New("worktree has uncommitted changes; retained for human inspection")
)

// WorktreeCleanStatus reports the inspection or cleanup disposition of a ticket worktree.
type WorktreeCleanStatus struct {
	WorktreePath string   `json:"worktree_path"`
	Dirty        bool     `json:"dirty"`
	Disposition  string   `json:"disposition"`
	Entries      []string `json:"entries,omitempty"`
}

// InspectWorktreeDirty runs `git status --porcelain` against the canonicalized worktree path.
func InspectWorktreeDirty(ctx context.Context, worktreePath string) (WorktreeCleanStatus, error) {
	canonWT, err := CanonicalPath(worktreePath)
	if err != nil {
		return WorktreeCleanStatus{}, fmt.Errorf("canonical worktree path: %w", err)
	}

	cmd := exec.CommandContext(ctx, "git", "-C", canonWT, "status", "--porcelain")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return WorktreeCleanStatus{}, fmt.Errorf("git status --porcelain failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}

	raw := strings.TrimRight(stdout.String(), "\r\n")
	if raw == "" {
		return WorktreeCleanStatus{
			WorktreePath: canonWT,
			Dirty:        false,
			Disposition:  "clean",
		}, nil
	}

	lines := strings.Split(raw, "\n")
	entries := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimRight(line, "\r")
		if trimmed != "" {
			entries = append(entries, trimmed)
		}
	}

	return WorktreeCleanStatus{
		WorktreePath: canonWT,
		Dirty:        len(entries) > 0,
		Disposition:  "dirty_retained",
		Entries:      entries,
	}, nil
}

// SafeRemoveWorktree enforces r5 §5.1 conservative cleanup rules:
// requires proven process exit and explicit authorization, retains dirty worktrees
// as dirty_retained, and never invokes `git worktree remove --force`.
func SafeRemoveWorktree(
	ctx context.Context,
	repoPath string,
	worktreePath string,
	exitProven bool,
	cleanupAuthorized bool,
) (WorktreeCleanStatus, error) {
	if !exitProven {
		return WorktreeCleanStatus{}, ErrCleanupExitNotProven
	}
	if !cleanupAuthorized {
		return WorktreeCleanStatus{}, ErrCleanupNotAuthorized
	}

	canonRepo, err := CanonicalPath(repoPath)
	if err != nil {
		return WorktreeCleanStatus{}, fmt.Errorf("canonical repo path: %w", err)
	}

	status, err := InspectWorktreeDirty(ctx, worktreePath)
	if err != nil {
		return WorktreeCleanStatus{}, err
	}
	if status.Dirty {
		status.Disposition = "dirty_retained"
		return status, ErrWorktreeDirtyRetained
	}

	// Hard invariant: never pass --force / -f to git worktree remove.
	cmd := exec.CommandContext(ctx, "git", "-C", canonRepo, "worktree", "remove", status.WorktreePath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return status, fmt.Errorf("git worktree remove failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}

	status.Disposition = "removed"
	return status, nil
}
