// Package pool provides kernel advisory flock(2) locking helpers for CODEX_HOME
// serialization and repository-level worktree mutual exclusion.
package pool

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// ErrLockBusy indicates a non-blocking LOCK_EX|LOCK_NB flock could not be acquired immediately.
var ErrLockBusy = errors.New("advisory lock is currently held")

// AdvisoryLock represents an acquired exclusive flock(2) lock on a file descriptor.
type AdvisoryLock struct {
	mu     sync.Mutex
	path   string
	file   *os.File
	closed bool
}

// LockKeyPath derives a deterministic lock file path inside locksDir using SHA-256 of canonicalTarget.
func LockKeyPath(locksDir, prefix, canonicalTarget string) string {
	sum := sha256.Sum256([]byte(canonicalTarget))
	return filepath.Join(locksDir, fmt.Sprintf("%s-%s.lock", prefix, hex.EncodeToString(sum[:])))
}

// TryLock acquires a non-blocking exclusive flock(2) (LOCK_EX | LOCK_NB).
// Returns ErrLockBusy if held by another open file description / process.
func TryLock(lockPath string) (*AdvisoryLock, error) {
	f, err := openLockFile(lockPath)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, fmt.Errorf("%w: %s", ErrLockBusy, lockPath)
		}
		return nil, fmt.Errorf("flock LOCK_EX|LOCK_NB %s: %w", lockPath, err)
	}
	return &AdvisoryLock{path: lockPath, file: f}, nil
}

// LockBlocking acquires a blocking exclusive flock(2) (LOCK_EX), retrying EINTR.
func LockBlocking(lockPath string) (*AdvisoryLock, error) {
	f, err := openLockFile(lockPath)
	if err != nil {
		return nil, err
	}
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if err == nil {
			return &AdvisoryLock{path: lockPath, file: f}, nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		_ = f.Close()
		return nil, fmt.Errorf("flock LOCK_EX %s: %w", lockPath, err)
	}
}

// LockBlockingContext attempts to acquire LOCK_EX until acquired or ctx is canceled.
func LockBlockingContext(ctx context.Context, lockPath string) (*AdvisoryLock, error) {
	for {
		lock, err := TryLock(lockPath)
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, ErrLockBusy) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func openLockFile(lockPath string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("create locks parent dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	return f, nil
}

// Path returns the path of the underlying lock file.
func (l *AdvisoryLock) Path() string {
	return l.path
}

// Unlock releases the flock(2) lock and closes the file descriptor. Safe to call multiple times.
func (l *AdvisoryLock) Unlock() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.file == nil {
		return nil
	}
	l.closed = true

	var errs []error
	if err := unix.Flock(int(l.file.Fd()), unix.LOCK_UN); err != nil {
		errs = append(errs, fmt.Errorf("flock LOCK_UN %s: %w", l.path, err))
	}
	if err := l.file.Close(); err != nil {
		errs = append(errs, fmt.Errorf("close lock file %s: %w", l.path, err))
	}
	l.file = nil
	return errors.Join(errs...)
}

// Close aliases Unlock for defer cleanup ergonomics.
func (l *AdvisoryLock) Close() error {
	return l.Unlock()
}
