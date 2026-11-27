package pool_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moretea-egg/linger-runner/internal/pool"
)

func TestFlockTryLockContentionAndReacquire(t *testing.T) {
	locksDir := filepath.Join(t.TempDir(), "locks")
	lockPath := pool.LockKeyPath(locksDir, "codex-home", "/tmp/codex-home-1")

	lock1, err := pool.TryLock(lockPath)
	if err != nil {
		t.Fatalf("TryLock 1: %v", err)
	}
	defer func() { _ = lock1.Close() }()

	if _, err := pool.TryLock(lockPath); !errors.Is(err, pool.ErrLockBusy) {
		t.Fatalf("expected ErrLockBusy while lock held, got %v", err)
	}

	if err := lock1.Unlock(); err != nil {
		t.Fatalf("Unlock 1: %v", err)
	}
	// Idempotent second Unlock/Close must be safe.
	if err := lock1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	lock2, err := pool.TryLock(lockPath)
	if err != nil {
		t.Fatalf("TryLock after unlock: %v", err)
	}
	_ = lock2.Close()
}

func TestFlockConcurrentGoroutinesMutualExclusion(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "locks", "concurrent.lock")
	const workers = 8

	var active atomic.Int32
	var maxActive atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			lk, err := pool.LockBlockingContext(ctx, lockPath)
			if err != nil {
				t.Errorf("LockBlockingContext: %v", err)
				return
			}
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			active.Add(-1)
			if err := lk.Unlock(); err != nil {
				t.Errorf("Unlock: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if maxActive.Load() != 1 {
		t.Fatalf("max concurrent lock holders = %d, want 1", maxActive.Load())
	}
}

// TestHelperProcessFlock acts as an external process holding an advisory flock(2).
func TestHelperProcessFlock(t *testing.T) {
	if os.Getenv("GO_WANT_FLOCK_HELPER") != "1" {
		return
	}
	lockPath := os.Getenv("GO_FLOCK_PATH")
	lk, err := pool.LockBlocking(lockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper LockBlocking failed: %v\n", err)
		os.Exit(2)
	}
	defer func() { _ = lk.Close() }()

	fmt.Println("LOCKED")
	// Hold lock until parent closes stdin.
	_, _ = io.ReadAll(os.Stdin)
	os.Exit(0)
}

func TestFlockCrossProcessMutualExclusion(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "locks", "cross-proc.lock")

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcessFlock$")
	cmd.Env = append(os.Environ(),
		"GO_WANT_FLOCK_HELPER=1",
		"GO_FLOCK_PATH="+lockPath,
	)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start helper: %v", err)
	}
	defer func() {
		_ = stdinPipe.Close()
		_ = cmd.Wait()
	}()

	reader := bufio.NewReader(stdoutPipe)
	line, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "LOCKED" {
		t.Fatalf("helper failed to signal LOCKED: line=%q err=%v", line, err)
	}

	// While child holds flock, parent TryLock must return ErrLockBusy.
	if _, err := pool.TryLock(lockPath); !errors.Is(err, pool.ErrLockBusy) {
		t.Fatalf("expected ErrLockBusy while helper process holds lock, got %v", err)
	}

	// Release child via stdin close and wait for exit.
	if err := stdinPipe.Close(); err != nil {
		t.Fatalf("close child stdin: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child exited with error: %v", err)
	}

	lk, err := pool.TryLock(lockPath)
	if err != nil {
		t.Fatalf("parent TryLock after child exit failed: %v", err)
	}
	_ = lk.Close()
}
