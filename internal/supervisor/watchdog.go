// Package supervisor implements the 120s valid-frame watchdog, 0600 UDS 5-tuple
// human-receipt control channel, detached run supervision, and crash recovery.
package supervisor

import (
	"sync"
	"time"
)

// DefaultWatchdogTimeout is the production r5 120-second no-valid-frame timeout.
const DefaultWatchdogTimeout = 120 * time.Second

// FrameAttribution identifies whether a received stdout line is a valid attributable
// protocol frame for the active supervised run/session.
type FrameAttribution struct {
	Valid     bool
	RunID     string
	SessionID string
}

// Watchdog enforces the no-valid-frame timeout. Only valid attributable frames
// reset the timer; plain log noise or mismatched frames never reset it.
// Calling Pause during awaiting_human suspends expiration until Resume.
type Watchdog struct {
	timeout           time.Duration
	expectedRunID     string
	expectedSessionID string

	mu            sync.Mutex
	paused        bool
	stopped       bool
	expired       bool
	lastValidAt   time.Time
	expectedSetAt time.Time

	feedCh   chan struct{}
	pauseCh  chan struct{}
	resumeCh chan struct{}
	stopCh   chan struct{}
	expiredC chan struct{}
	doneC    chan struct{}
	onceStop sync.Once
}

// NewWatchdog creates and starts a Watchdog with the given timeout (defaults to 120s when <= 0).
func NewWatchdog(timeout time.Duration, expectedRunID, expectedSessionID string) *Watchdog {
	if timeout <= 0 {
		timeout = DefaultWatchdogTimeout
	}
	now := time.Now().UTC()
	w := &Watchdog{
		timeout:           timeout,
		expectedRunID:     expectedRunID,
		expectedSessionID: expectedSessionID,
		lastValidAt:       now,
		expectedSetAt:     now,
		feedCh:            make(chan struct{}, 1),
		pauseCh:           make(chan struct{}, 1),
		resumeCh:          make(chan struct{}, 1),
		stopCh:            make(chan struct{}),
		expiredC:          make(chan struct{}),
		doneC:             make(chan struct{}),
	}
	go w.loop()
	return w
}

func (w *Watchdog) loop() {
	defer close(w.doneC)
	timer := time.NewTimer(w.timeout)
	defer timer.Stop()

	paused := false
	for {
		var timerCh <-chan time.Time
		if !paused {
			timerCh = timer.C
		}
		select {
		case <-w.stopCh:
			return
		case <-timerCh:
			w.mu.Lock()
			if !w.paused && !w.stopped && !w.expired {
				w.expired = true
				close(w.expiredC)
			}
			w.mu.Unlock()
			return
		case <-w.feedCh:
			if !paused {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(w.timeout)
			}
		case <-w.pauseCh:
			if !paused {
				paused = true
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			}
		case <-w.resumeCh:
			if paused {
				paused = false
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(w.timeout)
			}
		}
	}
}

// Feed resets the watchdog timer ONLY if attr is valid and attributable to this run/session.
func (w *Watchdog) Feed(attr FrameAttribution) bool {
	if w == nil || !attr.Valid {
		return false
	}
	w.mu.Lock()
	if w.stopped || w.expired {
		w.mu.Unlock()
		return false
	}
	if w.expectedRunID != "" && attr.RunID != "" && attr.RunID != w.expectedRunID {
		w.mu.Unlock()
		return false
	}
	if w.expectedSessionID != "" && attr.SessionID != "" && attr.SessionID != w.expectedSessionID {
		w.mu.Unlock()
		return false
	}
	w.lastValidAt = time.Now().UTC()
	w.mu.Unlock()

	select {
	case w.feedCh <- struct{}{}:
	default:
	}
	return true
}

// SetExpectedSession updates expectedSessionID after ACP session/new completes.
func (w *Watchdog) SetExpectedSession(sessionID string) {
	if w == nil || sessionID == "" {
		return
	}
	w.mu.Lock()
	w.expectedSessionID = sessionID
	w.mu.Unlock()
}

// Pause suspends watchdog expiration while awaiting_human.
func (w *Watchdog) Pause() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.stopped || w.expired || w.paused {
		w.mu.Unlock()
		return
	}
	w.paused = true
	w.mu.Unlock()

	select {
	case w.pauseCh <- struct{}{}:
	default:
	}
}

// Resume resumes watchdog countdown after a human receipt resolves awaiting_human.
func (w *Watchdog) Resume() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.stopped || w.expired || !w.paused {
		w.mu.Unlock()
		return
	}
	w.paused = false
	w.lastValidAt = time.Now().UTC()
	w.mu.Unlock()

	select {
	case w.resumeCh <- struct{}{}:
	default:
	}
}

// Expired returns a channel closed when the watchdog expires without a valid frame.
func (w *Watchdog) Expired() <-chan struct{} {
	return w.expiredC
}

// IsPaused reports whether the watchdog is currently suspended for awaiting_human.
func (w *Watchdog) IsPaused() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.paused
}

// LastValidFrameAt returns the UTC timestamp of the most recent valid attributable frame.
func (w *Watchdog) LastValidFrameAt() time.Time {
	if w == nil {
		return time.Time{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastValidAt
}

// Stop terminates the watchdog goroutine cleanly.
func (w *Watchdog) Stop() {
	if w == nil {
		return
	}
	w.onceStop.Do(func() {
		w.mu.Lock()
		w.stopped = true
		w.mu.Unlock()
		close(w.stopCh)
	})
	<-w.doneC
}
