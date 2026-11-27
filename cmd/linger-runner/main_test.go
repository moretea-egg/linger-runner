package main_test

import (
	"bytes"
	"context"
	"encoding/json"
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

	// 6. M1/M2 not_implemented stubs
	for _, cmd := range []string{"route-shadow", "admit-and-run", "submit-human-receipt", "run-4b", "close-gate"} {
		out.Reset()
		code := cli.Run(ctx, []string{cmd, "--input-file", "/tmp/unused.json"}, &out, &errBuf)
		if code == 0 {
			t.Fatalf("stub %s unexpectedly exited 0", cmd)
		}
		var stubResp map[string]any
		if err := json.Unmarshal(out.Bytes(), &stubResp); err != nil {
			t.Fatalf("stub %s invalid JSON: %v", cmd, err)
		}
		if stubResp["code"] != "not_implemented" {
			t.Fatalf("stub %s code=%v, want not_implemented", cmd, stubResp["code"])
		}
	}
}
