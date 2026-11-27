// Package schemas embeds and validates the authoritative DevScheduler r5 policy JSON.
package schemas

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// ExpectedPolicyR5SHA256 is the exact SHA-256 digest of the locked r5 policy JSON.
const ExpectedPolicyR5SHA256 = "bd545abdce5a15c323638da4e4e19268353b646d4e0d03b6d68d1a4b2e96bc71"

// PolicyR5JSON holds the byte-for-byte embedded copy of schemas/policy.r5.json.
//
//go:embed policy.r5.json
var PolicyR5JSON []byte

// Policy represents the subset of target_policy fields enforced by the runner at runtime.
type Policy struct {
	PolicyVersion string   `json:"policy_version"`
	Domains       []string `json:"domains"`
	Repositories   struct {
		Ledger        string   `json:"ledger"`
		LedgerContent []string `json:"ledger_content"`
	} `json:"repositories"`
	Pools struct {
		Agy struct {
			MaxActiveTotal       int  `json:"max_active_total"`
			HoldSlotUntilExit    bool `json:"hold_slot_until_exit_proven"`
			AutoAllowUnknown     bool `json:"auto_allow_unknown_interaction"`
			ExplicitFailureText  string `json:"explicit_failure_notice"`
			InteractionPrefix    string `json:"interaction_prefix"`
		} `json:"agy"`
	} `json:"pools"`
	Runner struct {
		CLIWatchdogNoValidFrameSeconds int `json:"cli_watchdog_no_valid_frame_seconds"`
		MaxActiveRunsPerTicket         int `json:"max_active_runs_per_ticket"`
	} `json:"runner"`
	Isolation struct {
		AllowForcedWorktreeRemoval bool   `json:"allow_forced_worktree_removal"`
		DirtyWorktree              string `json:"dirty_worktree"`
		EnvFiles                   struct {
			Pattern                string  `json:"pattern"`
			Mode                   string  `json:"mode"`
			Fallback               *string `json:"fallback"`
			AllowInEvidenceOrLedger bool   `json:"allow_in_evidence_or_ledger"`
		} `json:"env_files"`
	} `json:"isolation"`
	State struct {
		RecordFields             []string            `json:"record_fields"`
		LivenessValues           []string            `json:"liveness_values"`
		InitialStatus            string              `json:"initial_status"`
		AllowedStatusTransitions map[string][]string `json:"allowed_status_transitions"`
		SessionBinding           []string            `json:"session_binding"`
		Counters                 struct {
			InfraFailureCount struct {
				Scope                 string `json:"scope"`
				DedupRef              string `json:"dedup_ref"`
				TripAt                int    `json:"trip_at"`
				StatusWithProvenExit  string `json:"status_with_proven_exit"`
			} `json:"infra_failure_count"`
			FixRoundCount struct {
				Scope               string `json:"scope"`
				DedupRef            string `json:"dedup_ref"`
				MaxRounds           int    `json:"max_rounds"`
				InitialRedIsRound   bool   `json:"initial_red_is_round"`
				InfraFailureIsRound bool   `json:"infra_failure_is_round"`
				LimitWithRed        string `json:"limit_with_red"`
			} `json:"fix_round_count"`
		} `json:"counters"`
	} `json:"state"`
}

// PolicyR5SHA256 returns the lowercase hex SHA-256 digest of the embedded policy JSON.
func PolicyR5SHA256() string {
	sum := sha256.Sum256(PolicyR5JSON)
	return hex.EncodeToString(sum[:])
}

// LoadEmbeddedPolicy parses and validates the embedded policy.r5.json payload.
func LoadEmbeddedPolicy() (*Policy, error) {
	if len(PolicyR5JSON) == 0 {
		return nil, fmt.Errorf("embedded policy.r5.json is empty")
	}
	if actual := PolicyR5SHA256(); actual != ExpectedPolicyR5SHA256 {
		return nil, fmt.Errorf("embedded policy.r5.json sha256 mismatch: got %s want %s", actual, ExpectedPolicyR5SHA256)
	}
	var p Policy
	if err := json.Unmarshal(PolicyR5JSON, &p); err != nil {
		return nil, fmt.Errorf("unmarshal embedded policy.r5.json: %w", err)
	}
	return &p, nil
}
