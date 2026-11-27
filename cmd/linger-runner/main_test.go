package main_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/moretea-egg/linger-runner/internal/cli"
	"github.com/moretea-egg/linger-runner/internal/state"
	"github.com/moretea-egg/linger-runner/schemas"
)

func TestCLIVersionInitDBPreflightStatusAndStubs(t *testing.T) {
	ctx := context.Background()

	// 1. version
	var out, errBuf bytes.Buffer
	if code := cli.Run(ctx, []string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("version exited %d: %s", code, out.String())
	}
	var ver map[string]any
	if err := json.Unmarshal(out.Bytes(), &ver); err != nil {
		t.Fatalf("invalid version JSON: %v", err)
	}
	if ver["status"] != "ok" || ver["policy_sha256"] != schemas.ExpectedPolicyR5SHA256 {
		t.Fatalf("unexpected version payload: %v", ver)
	}

	// 2. init-db
	homeDir := filepath.Join(t.TempDir(), "runner-home")
	out.Reset()
	if code := cli.Run(ctx, []string{"init-db", "--home", homeDir}, &out, &errBuf); code != 0 {
		t.Fatalf("init-db exited %d: %s", code, out.String())
	}
	var initResp map[string]any
	if err := json.Unmarshal(out.Bytes(), &initResp); err != nil {
		t.Fatalf("invalid init-db JSON: %v", err)
	}
	if initResp["status"] != "ok" || initResp["acp_pool_slots"] != float64(4) || initResp["view_columns"] != float64(27) {
		t.Fatalf("unexpected init-db response: %v", initResp)
	}

	// 3. preflight (omitted --home uses clean temp dir and cleans up)
	out.Reset()
	if code := cli.Run(ctx, []string{"preflight"}, &out, &errBuf); code != 0 {
		t.Fatalf("preflight exited %d: %s", code, out.String())
	}
	var pfResp map[string]any
	if err := json.Unmarshal(out.Bytes(), &pfResp); err != nil {
		t.Fatalf("invalid preflight JSON: %v", err)
	}
	if pfResp["status"] != "ok" || pfResp["temp_probe"] != true {
		t.Fatalf("unexpected preflight response: %v", pfResp)
	}

	// 4. status missing ticket -> not_found + non-zero exit
	out.Reset()
	if code := cli.Run(ctx, []string{"status", "--home", homeDir, "--ticket-id", "HQ-MISSING"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected non-zero exit for missing ticket")
	}
	var missResp map[string]any
	if err := json.Unmarshal(out.Bytes(), &missResp); err != nil {
		t.Fatalf("invalid status missing JSON: %v", err)
	}
	if missResp["code"] != "not_found" {
		t.Fatalf("expected code=not_found, got %v", missResp)
	}

	// 5. Admit a ticket and query status -> all 27 fields present in JSON
	store, err := state.OpenStore(ctx, filepath.Join(homeDir, "state.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	_, err = store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_cli_1",
		CallerFingerprint: "devscheduler:test",
		TicketID:          "HQ-CLI-1",
		Stage:             "1",
		ExecutionRole:     "spec_review",
		WorkerCLI:         "codex",
		AuthorizationRef:  "auth_cli_1",
		SpecVersion:       "spec-v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          "/tmp/cli-repo",
	})
	_ = store.Close()
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	out.Reset()
	if code := cli.Run(ctx, []string{"status", "--home", homeDir, "--ticket-id", "HQ-CLI-1"}, &out, &errBuf); code != 0 {
		t.Fatalf("status exited %d: %s", code, out.String())
	}
	var stResp struct {
		Status string         `json:"status"`
		Ticket map[string]any `json:"ticket"`
	}
	if err := json.Unmarshal(out.Bytes(), &stResp); err != nil {
		t.Fatalf("invalid status JSON: %v", err)
	}
	policy, err := schemas.LoadEmbeddedPolicy()
	if err != nil {
		t.Fatalf("LoadEmbeddedPolicy: %v", err)
	}
	for _, field := range policy.State.RecordFields {
		if _, ok := stResp.Ticket[field]; !ok {
			t.Fatalf("status JSON missing 27-view field %q", field)
		}
	}

	// 6. status --pool returns pool snapshot
	out.Reset()
	if code := cli.Run(ctx, []string{"status", "--home", homeDir, "--pool"}, &out, &errBuf); code != 0 {
		t.Fatalf("status --pool exited %d: %s", code, out.String())
	}
	var poolResp struct {
		Status string `json:"status"`
		Pool   struct {
			ACPPoolSlots []any `json:"acp_pool_slots"`
		} `json:"pool"`
	}
	if err := json.Unmarshal(out.Bytes(), &poolResp); err != nil {
		t.Fatalf("invalid status --pool JSON: %v", err)
	}
	if poolResp.Status != "ok" || len(poolResp.Pool.ACPPoolSlots) != 4 {
		t.Fatalf("unexpected status --pool payload: %s", out.String())
	}

	// 7. recover resolves intent_recorded run from step 5 cleanly to not_started_confirmed
	out.Reset()
	if code := cli.Run(ctx, []string{"recover", "--home", homeDir}, &out, &errBuf); code != 0 {
		t.Fatalf("recover exited %d: %s", code, out.String())
	}
	var recResp struct {
		OK      bool             `json:"ok"`
		Actions []map[string]any `json:"actions"`
	}
	if err := json.Unmarshal(out.Bytes(), &recResp); err != nil {
		t.Fatalf("invalid recover JSON: %v", err)
	}
	if !recResp.OK || len(recResp.Actions) != 1 || recResp.Actions[0]["proof_kind"] != "not_started_confirmed" {
		t.Fatalf("unexpected recover payload: %s", out.String())
	}

	// 8. M2 not_implemented stubs
	for _, cmd := range []string{"route-shadow", "run-4b", "sync-ledger", "close-gate"} {
		out.Reset()
		code := cli.Run(ctx, []string{cmd, "--input-file", "/tmp/unused.json"}, &out, &errBuf)
		if code == 0 {
			t.Fatalf("stub %s unexpectedly exited 0", cmd)
		}
		var stubResp map[string]any
		if err := json.Unmarshal(out.Bytes(), &stubResp); err != nil {
			t.Fatalf("stub %s invalid JSON: %v", cmd, err)
		}
		if stubResp["code"] != "not_implemented" || stubResp["milestone"] != "M2" {
			t.Fatalf("stub %s resp=%v, want not_implemented M2", cmd, stubResp)
		}
	}
}

func TestCLIAdmitAndRunQueuedAndVerifyExit(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "runner-home")

	var out, errBuf bytes.Buffer
	if code := cli.Run(ctx, []string{"init-db", "--home", homeDir}, &out, &errBuf); code != 0 {
		t.Fatalf("init-db failed: %s", out.String())
	}

	// Occupy all 4 ACP pool slots via store so the 5th admit-and-run returns queued_for_acp_pool.
	store, err := state.OpenStore(ctx, filepath.Join(homeDir, "state.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	var firstRunID string
	for i := 1; i <= 4; i++ {
		res, aErr := store.Admit(ctx, state.DispatchRequest{
			RequestID:         fmt.Sprintf("req_cli_slot_%d", i),
			CallerFingerprint: "test",
			TicketID:          fmt.Sprintf("HQ-CLI-SLOT-%d", i),
			Stage:             "2",
			ExecutionRole:     "frontend_implementation",
			WorkerCLI:         "agy",
			AuthorizationRef:  fmt.Sprintf("auth_cli_slot_%d", i),
			SpecVersion:       "v1",
			CommitSHA:         "1111111111111111111111111111111111111111",
			RepoPath:          "/tmp/repo",
			WorktreePath:      filepath.Join(tmp, fmt.Sprintf("wt-%d", i)),
		})
		if aErr != nil {
			_ = store.Close()
			t.Fatalf("Admit slot %d: %v", i, aErr)
		}
		if i == 1 {
			firstRunID = res.RunID
		}
	}
	_ = store.Close()

	dispatchFile := filepath.Join(tmp, "dispatch5.json")
	payload, _ := json.Marshal(map[string]any{
		"request_id":         "req_cli_slot_5",
		"caller_fingerprint": "test",
		"ticket_id":          "HQ-CLI-SLOT-5",
		"stage":              "4A",
		"execution_role":     "test_author_or_fixer",
		"worker_cli":         "agy",
		"authorization_ref":  "auth_cli_slot_5",
		"spec_version":       "v1",
		"commit_sha":         "1111111111111111111111111111111111111111",
		"repo_path":          "/tmp/repo",
		"worktree_path":      filepath.Join(tmp, "wt-5"),
	})
	if err := os.WriteFile(dispatchFile, payload, 0o600); err != nil {
		t.Fatalf("write dispatch5.json: %v", err)
	}

	out.Reset()
	if code := cli.Run(ctx, []string{"admit-and-run", "--home", homeDir, "--input-file", dispatchFile}, &out, &errBuf); code != 0 {
		t.Fatalf("admit-and-run exited %d: %s", code, out.String())
	}
	var qResp map[string]any
	if err := json.Unmarshal(out.Bytes(), &qResp); err != nil {
		t.Fatalf("decode queued JSON: %v", err)
	}
	if qResp["status"] != "queued_for_acp_pool" || qResp["queued"] != true {
		t.Fatalf("expected queued_for_acp_pool, got %v", qResp)
	}

	// verify-exit on firstRunID (intent_recorded) proves not_started_confirmed cleanly.
	out.Reset()
	if code := cli.Run(ctx, []string{"verify-exit", "--home", homeDir, "--run-id", firstRunID}, &out, &errBuf); code != 0 {
		t.Fatalf("verify-exit exited %d: %s", code, out.String())
	}
	var veResp map[string]any
	if err := json.Unmarshal(out.Bytes(), &veResp); err != nil {
		t.Fatalf("decode verify-exit JSON: %v", err)
	}
	if veResp["proof_kind"] != "not_started_confirmed" || veResp["liveness"] != "exit_proven" {
		t.Fatalf("unexpected verify-exit payload: %v", veResp)
	}
}
