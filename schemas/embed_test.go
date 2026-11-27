package schemas_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/moretea-egg/linger-runner/schemas"
)

func TestEmbeddedPolicyIntegrity(t *testing.T) {
	diskPath := filepath.Join(".", "policy.r5.json")
	raw, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatalf("read policy.r5.json: %v", err)
	}
	if !bytes.Equal(raw, schemas.PolicyR5JSON) {
		t.Fatalf("embedded policy bytes differ from on-disk policy.r5.json")
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != schemas.ExpectedPolicyR5SHA256 {
		t.Fatalf("policy.r5.json sha256 = %s, want %s", got, schemas.ExpectedPolicyR5SHA256)
	}

	p, err := schemas.LoadEmbeddedPolicy()
	if err != nil {
		t.Fatalf("LoadEmbeddedPolicy: %v", err)
	}
	if p.PolicyVersion != "r5" {
		t.Fatalf("policy_version = %q, want %q", p.PolicyVersion, "r5")
	}
	if len(p.State.RecordFields) != 27 {
		t.Fatalf("len(state.record_fields) = %d, want 27", len(p.State.RecordFields))
	}
	if p.Pools.Agy.MaxActiveTotal != 4 {
		t.Fatalf("pools.agy.max_active_total = %d, want 4", p.Pools.Agy.MaxActiveTotal)
	}
	if p.Runner.CLIWatchdogNoValidFrameSeconds != 120 {
		t.Fatalf("runner.cli_watchdog_no_valid_frame_seconds = %d, want 120", p.Runner.CLIWatchdogNoValidFrameSeconds)
	}
	if p.Runner.MaxActiveRunsPerTicket != 1 {
		t.Fatalf("runner.max_active_runs_per_ticket = %d, want 1", p.Runner.MaxActiveRunsPerTicket)
	}
	if p.State.Counters.InfraFailureCount.TripAt != 3 {
		t.Fatalf("infra_failure_count.trip_at = %d, want 3", p.State.Counters.InfraFailureCount.TripAt)
	}
	if p.State.Counters.FixRoundCount.MaxRounds != 3 {
		t.Fatalf("fix_round_count.max_rounds = %d, want 3", p.State.Counters.FixRoundCount.MaxRounds)
	}
	if p.State.Counters.FixRoundCount.InitialRedIsRound {
		t.Fatalf("fix_round_count.initial_red_is_round must be false")
	}
	if p.State.Counters.FixRoundCount.InfraFailureIsRound {
		t.Fatalf("fix_round_count.infra_failure_is_round must be false")
	}
	if p.Isolation.AllowForcedWorktreeRemoval {
		t.Fatalf("isolation.allow_forced_worktree_removal must be false")
	}
	if p.Isolation.EnvFiles.Fallback != nil {
		t.Fatalf("isolation.env_files.fallback must be nil")
	}
}
