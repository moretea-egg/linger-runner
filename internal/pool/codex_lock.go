package pool

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/moretea-egg/linger-runner/internal/isolation"
)

// DefaultCodexInitTimeout bounds how long CODEX_HOME flock is held during codex
// initialization waiting for the first valid protocol frame (r5 section 4.3 / R5-15).
const DefaultCodexInitTimeout = 30 * time.Second

// CodexHomeLock wraps a per-realpath(CODEX_HOME) SHA-256 kernel flock(2) handle
// held across codex startup until the first valid protocol frame or init timeout.
type CodexHomeLock struct {
	CanonicalHome string
	LockPath      string
	AcquiredAt    time.Time

	mu       sync.Mutex
	lock     *AdvisoryLock
	timer    *time.Timer
	released bool
	relAt    time.Time
}

// AcquireCodexHomeLock canonicalizes codexHome (never swapping CODEX_HOME), derives
// locks/codex-home-<sha256>.lock, acquires unix.Flock(LOCK_EX), and arms an initTimeout
// safety release guard (defaults to DefaultCodexInitTimeout when <= 0).
func AcquireCodexHomeLock(ctx context.Context, locksDir, codexHome string, initTimeout time.Duration) (*CodexHomeLock, error) {
	if strings.TrimSpace(locksDir) == "" {
		return nil, fmt.Errorf("locksDir is required")
	}
	if strings.TrimSpace(codexHome) == "" {
		return nil, fmt.Errorf("codexHome is required")
	}
	canonHome, err := isolation.CanonicalPathAllowMissingLeaf(codexHome)
	if err != nil {
		return nil, fmt.Errorf("canonicalize CODEX_HOME: %w", err)
	}
	if initTimeout <= 0 {
		initTimeout = DefaultCodexInitTimeout
	}

	lockPath := LockKeyPath(locksDir, "codex-home", canonHome)
	advLock, err := LockBlockingContext(ctx, lockPath)
	if err != nil {
		return nil, fmt.Errorf("acquire CODEX_HOME lock %s: %w", lockPath, err)
	}

	chl := &CodexHomeLock{
		CanonicalHome: canonHome,
		LockPath:      lockPath,
		AcquiredAt:    time.Now().UTC(),
		lock:          advLock,
	}
	chl.timer = time.AfterFunc(initTimeout, func() {
		_ = chl.Release()
	})
	return chl, nil
}

// Released reports whether the lock has already been released.
func (c *CodexHomeLock) Released() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.released
}

// ReleasedAt returns the UTC timestamp when the lock was released (zero if still held).
func (c *CodexHomeLock) ReleasedAt() time.Time {
	if c == nil {
		return time.Time{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.relAt
}

// Release stops the init timeout timer and unlocks the advisory flock. Safe to call repeatedly.
func (c *CodexHomeLock) Release() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.released {
		c.mu.Unlock()
		return nil
	}
	c.released = true
	c.relAt = time.Now().UTC()
	if c.timer != nil {
		c.timer.Stop()
	}
	lk := c.lock
	c.lock = nil
	c.mu.Unlock()

	if lk != nil {
		return lk.Unlock()
	}
	return nil
}
