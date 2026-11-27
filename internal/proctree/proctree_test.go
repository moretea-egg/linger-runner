//go:build darwin

package proctree_test

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/moretea-egg/linger-runner/internal/proctree"
	"github.com/moretea-egg/linger-runner/internal/state"
)

type stubSysOps struct {
	procs      []proctree.TrackedProc
	listErr    error
	fdRecords  []proctree.OpenFDRecord
	fdErr      error
	ports      []proctree.PortListener
	portErr    error
	envMatches map[int]bool
	killed     []int
}

func (s *stubSysOps) ListProcs(context.Context) ([]proctree.TrackedProc, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return append([]proctree.TrackedProc(nil), s.procs...), nil
}

func (s *stubSysOps) HasEnvVar(pid int, key, value string) (bool, error) {
	return s.envMatches[pid], nil
}

func (s *stubSysOps) ScanWorktreeFDs(context.Context, string) ([]proctree.OpenFDRecord, error) {
	if s.fdErr != nil {
		return nil, s.fdErr
	}
	return append([]proctree.OpenFDRecord(nil), s.fdRecords...), nil
}

func (s *stubSysOps) ScanPortListeners(context.Context, []int) ([]proctree.PortListener, error) {
	if s.portErr != nil {
		return nil, s.portErr
	}
	return append([]proctree.PortListener(nil), s.ports...), nil
}

func (s *stubSysOps) Kill(target int, sig syscall.Signal) error {
	s.killed = append(s.killed, target)
	return nil
}

func TestParseProcessRefAndPIDReuseGuard(t *testing.T) {
	ref := proctree.FormatProcessRef(1234, 1234, 1732700000123456)
	pid, pgid, start, err := proctree.ParseProcessRef(ref)
	if err != nil {
		t.Fatalf("ParseProcessRef: %v", err)
	}
	if pid != 1234 || pgid != 1234 || start != 1732700000123456 {
		t.Fatalf("unexpected parsed values: %d %d %d", pid, pgid, start)
	}

	a := proctree.TrackedProc{PID: 500, StartTimeUS: 1000000}
	bSame := proctree.TrackedProc{PID: 500, StartTimeUS: 1000500}
	bReused := proctree.TrackedProc{PID: 500, StartTimeUS: 2005000}
	if !proctree.SameProcess(a, bSame) {
		t.Fatalf("expected SameProcess within 1000us tolerance")
	}
	if proctree.SameProcess(a, bReused) {
		t.Fatalf("expected PID-reused process with differing start_time_us to return false")
	}
}

func TestParseProcArgs2AndLsofParsers(t *testing.T) {
	// Build a synthetic KERN_PROCARGS2 buffer: argc=2, exec_path, padding, arg0, arg1, envs.
	var buf []byte
	var argcBytes [4]byte
	binary.LittleEndian.PutUint32(argcBytes[:], 2)
	buf = append(buf, argcBytes[:]...)
	buf = append(buf, []byte("/usr/bin/fake\x00\x00\x00")...)
	buf = append(buf, []byte("fake\x00--flag\x00PATH=/usr/bin\x00LINGER_RUN_ID=run_abc123\x00\x00")...)

	envs := proctree.ParseProcArgs2Env(buf)
	if envs["LINGER_RUN_ID"] != "run_abc123" || envs["PATH"] != "/usr/bin" {
		t.Fatalf("unexpected parsed KERN_PROCARGS2 env: %+v", envs)
	}

	fds := proctree.ParseLsofFDs([]byte("p42\ncworker\nf3r\nn/tmp/wt/file.txt\n"))
	if len(fds) != 1 || fds[0].PID != 42 || fds[0].FD != "3r" || fds[0].Path != "/tmp/wt/file.txt" {
		t.Fatalf("unexpected ParseLsofFDs: %+v", fds)
	}

	pls := proctree.ParseLsofPortListeners([]byte("p99\ncnode\nn127.0.0.1:41005\n"))
	if len(pls) != 1 || pls[0].PID != 99 || pls[0].Port != 41005 {
		t.Fatalf("unexpected ParseLsofPortListeners: %+v", pls)
	}
}

func TestTerminateAndProveFailClosedBoundaries(t *testing.T) {
	ctx := context.Background()
	fastTimings := proctree.StopTimings{
		StdinGrace:   10 * time.Millisecond,
		TermGrace:    15 * time.Millisecond,
		KillRounds:   3,
		KillInterval: 10 * time.Millisecond,
		PollInterval: 5 * time.Millisecond,
	}

	// 1. Sysctl failure -> unverifiable.
	p1, err := proctree.TerminateAndProve(ctx, proctree.TerminateConfig{
		RunID:    "run_sys_err",
		TicketID: "HQ-PT-1",
		RootPID:  77777,
		PGID:     77777,
		Timings:  fastTimings,
		Ops:      &stubSysOps{listErr: errors.New("sysctl EPERM")},
	})
	if err != nil {
		t.Fatalf("TerminateAndProve sysctl err: %v", err)
	}
	if p1.ProofKind != state.ProofKindUnverifiable || p1.Census.SysctlSucceeded {
		t.Fatalf("expected unverifiable on sysctl failure, got %+v", p1)
	}

	// 2. Lsof failure -> unverifiable.
	p2, err := proctree.TerminateAndProve(ctx, proctree.TerminateConfig{
		RunID:        "run_lsof_err",
		TicketID:     "HQ-PT-2",
		RootPID:      77778,
		PGID:         77778,
		WorktreePath: "/tmp/wt",
		Timings:      fastTimings,
		Ops:          &stubSysOps{fdErr: errors.New("lsof failed")},
	})
	if err != nil {
		t.Fatalf("TerminateAndProve lsof err: %v", err)
	}
	if p2.ProofKind != state.ProofKindUnverifiable || p2.Census.LsofSucceeded {
		t.Fatalf("expected unverifiable on lsof failure, got %+v", p2)
	}

	// 3. Surviving escaped grandchild after 3x SIGKILL -> unverifiable + PersistExitProof freezes ticket + escalation outbox.
	layout, store, err := state.InitHome(ctx, filepath.Join(t.TempDir(), "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	res, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_pt_freeze",
		CallerFingerprint: "test",
		TicketID:          "HQ-PT-FREEZE",
		Stage:             "2",
		ExecutionRole:     "frontend_implementation",
		WorkerCLI:         "agy",
		AuthorizationRef:  "auth_pt",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/repo",
		WorktreePath:      "/tmp/wt-pt",
	})
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	opsSurvivor := &stubSysOps{
		procs: []proctree.TrackedProc{
			{PID: 88881, PPID: 1, PGID: 88889, StartTimeUS: 5000000, Comm: "orphan"},
		},
		envMatches: map[int]bool{88881: true},
	}
	p3, err := proctree.TerminateAndProve(ctx, proctree.TerminateConfig{
		RunID:    res.RunID,
		TicketID: "HQ-PT-FREEZE",
		RootPID:  88880,
		PGID:     88880,
		Timings:  fastTimings,
		Ops:      opsSurvivor,
	})
	if err != nil {
		t.Fatalf("TerminateAndProve survivor: %v", err)
	}
	if p3.ProofKind != state.ProofKindUnverifiable || len(p3.Census.RemainingTracked) != 1 {
		t.Fatalf("expected unverifiable with 1 surviving tracked proc, got %+v", p3)
	}
	if err := proctree.PersistExitProof(ctx, store, layout, p3); err != nil {
		t.Fatalf("PersistExitProof: %v", err)
	}

	view, err := store.GetTicketState27(ctx, "HQ-PT-FREEZE")
	if err != nil {
		t.Fatalf("GetTicketState27: %v", err)
	}
	if view.Status != state.StatusFrozen || view.Liveness != state.LivenessUnverifiable {
		t.Fatalf("expected frozen/unverifiable, got %s/%s", view.Status, view.Liveness)
	}
	snap, err := store.GetPoolSnapshot(ctx)
	if err != nil {
		t.Fatalf("GetPoolSnapshot: %v", err)
	}
	if len(snap.LedgerOutbox) != 1 || snap.LedgerOutbox[0].ProjectionKind != "escalation" {
		t.Fatalf("expected immediate freeze escalation outbox entry, got %+v", snap.LedgerOutbox)
	}
	if _, err := os.Stat(filepath.Join(layout.ArtifactsDir, "HQ-PT-FREEZE", res.RunID, "exit_proof.json")); err != nil {
		t.Fatalf("expected exit_proof.json artifact: %v", err)
	}
}
