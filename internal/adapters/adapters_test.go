package adapters_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moretea-egg/linger-runner/internal/adapters"
	"github.com/moretea-egg/linger-runner/internal/state"
)

func makeProbeBinary(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatalf("write binary %s: %v", name, err)
	}
	return p
}

func TestBuildSanitizedEnvAllowlistAndForcedControls(t *testing.T) {
	tmp := t.TempDir()
	runTmp := filepath.Join(tmp, "tmp", "run_env_1")

	t.Setenv("GEMINI_API_KEY", "should-never-inherit")
	t.Setenv("GOOGLE_API_KEY", "should-never-inherit-google")
	t.Setenv("AGY_ACP_TOKEN", "should-never-inherit-acp")

	port := 41001
	pwPort := 42001
	envList, err := adapters.BuildSanitizedEnv(adapters.EnvConfig{
		RunID:          "run_env_1",
		TicketID:       "HQ-ENV-1",
		HomeDir:        tmp,
		RunTmpDir:      runTmp,
		WorktreePort:   &port,
		PlaywrightPort: &pwPort,
		ExtraAllowed: map[string]string{
			"GEMINI_API_KEY":              "blocked",
			"GOOGLE_APPLICATION_CREDENTIALS": "blocked",
			"GCLOUD_PROJECT":              "blocked",
			"CLOUDSDK_CORE_PROJECT":       "blocked",
			"AGY_ACP_SOCK":                "blocked",
			"CRASHPAD_PIPE_NAME":          "blocked",
			"CHROME_CRASHPAD_PIPE_NAME":   "blocked",
			"AGY_CLI_DISABLE_AUTO_UPDATE": "false", // cannot override forced true
			"SAFE_CUSTOM_VAR":             "hello",
		},
	})
	if err != nil {
		t.Fatalf("BuildSanitizedEnv: %v", err)
	}

	envMap := make(map[string]string)
	for _, entry := range envList {
		k, v, _ := strings.Cut(entry, "=")
		envMap[k] = v
	}

	if envMap["AGY_CLI_DISABLE_AUTO_UPDATE"] != "true" {
		t.Fatalf("AGY_CLI_DISABLE_AUTO_UPDATE = %q, want true", envMap["AGY_CLI_DISABLE_AUTO_UPDATE"])
	}
	if envMap["LINGER_RUN_ID"] != "run_env_1" || envMap["SAFE_CUSTOM_VAR"] != "hello" {
		t.Fatalf("missing expected env vars: %+v", envMap)
	}
	for _, bad := range []string{
		"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS",
		"GCLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT", "AGY_ACP_TOKEN", "AGY_ACP_SOCK",
		"CRASHPAD_PIPE_NAME", "CHROME_CRASHPAD_PIPE_NAME",
	} {
		if _, exists := envMap[bad]; exists {
			t.Fatalf("forbidden env key %s leaked into sanitized env", bad)
		}
	}
}

func TestAGYACPHandshakeFieldDriftSemanticFailureAndPermissions(t *testing.T) {
	initFrame, err := adapters.BuildACPInitializeRequest(1, "run_acp_1")
	if err != nil {
		t.Fatalf("BuildACPInitializeRequest: %v", err)
	}
	if !strings.Contains(string(initFrame), `"withheldCommands":["logout"]`) {
		t.Fatalf("initialize frame missing withheldCommands logout: %s", string(initFrame))
	}

	// Field drift normalization + semantic failure latch.
	driftLine := []byte(`{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess_1","CommandLine":"npm test","Cwd":"/tmp/wt","exitCode":0,"text":"Failed to rebuild agent: stale binary"}}`)
	res := adapters.ParseACPLine(driftLine, "run_acp_1", "sess_1", nil)
	if !res.ValidForWatchdog {
		t.Fatalf("expected valid attributable frame to feed watchdog")
	}
	if res.SemanticFailureReason != "Failed to rebuild agent:" {
		t.Fatalf("SemanticFailureReason = %q, want Failed to rebuild agent:", res.SemanticFailureReason)
	}
	params := res.Normalized["params"].(map[string]any)
	if _, ok := params["command_line"]; !ok {
		t.Fatalf("expected CommandLine normalized to command_line: %+v", params)
	}
	if _, ok := params["working_dir"]; !ok {
		t.Fatalf("expected Cwd normalized to working_dir: %+v", params)
	}
	if _, ok := params["exit_code"]; !ok {
		t.Fatalf("expected exitCode normalized to exit_code: %+v", params)
	}

	// Non-attributable frame (mismatched run_id) must NOT feed watchdog.
	wrongRun := []byte(`{"jsonrpc":"2.0","method":"session/update","params":{"run_id":"run_OTHER","text":"hi"}}`)
	if adapters.ParseACPLine(wrongRun, "run_acp_1", "", nil).ValidForWatchdog {
		t.Fatalf("frame for another run_id must not feed watchdog")
	}

	// Non-JSON log noise must NOT feed watchdog.
	if adapters.ParseACPLine([]byte("plain stdout noise"), "run_acp_1", "", nil).ValidForWatchdog {
		t.Fatalf("plain text noise must not feed watchdog")
	}

	// interaction_* with _meta['agy.security.warning'] and secret scrubbing.
	fakeSecret := "gh" + "p_9876543210secret"
	permLine, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      42,
		"method":  "session/request_permission",
		"params": map[string]any{
			"sessionId":  "sess_1",
			"toolCallId": "interaction_confirm_1",
			"kind":       "execute",
			"_meta": map[string]any{
				"agy.security.warning": "contains token " + fakeSecret,
			},
			"options": []map[string]any{
				{"optionId": "allow_once", "name": "Allow once", "kind": "allow"},
				{"optionId": "deny", "name": "Deny", "kind": "reject"},
			},
		},
	})
	permRes := adapters.ParseACPLine(permLine, "run_acp_1", "sess_1", nil)
	if permRes.PermissionRequest == nil {
		t.Fatalf("expected PermissionRequest to be extracted")
	}
	if strings.Contains(permRes.PermissionRequest.SecurityWarning, fakeSecret) || strings.Contains(permRes.PermissionRequest.RedactedContext, fakeSecret) {
		t.Fatalf("permission record leaked raw token: %+v", permRes.PermissionRequest)
	}
	if len(permRes.PermissionRequest.Options) != 2 {
		t.Fatalf("expected 2 options, got %+v", permRes.PermissionRequest.Options)
	}
}

func TestCodexPiAndCodeAnalysisAdapters(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}

	codexBin := makeProbeBinary(t, binDir, "codex")
	piBin := makeProbeBinary(t, binDir, "pi")
	caBin := makeProbeBinary(t, binDir, "code_analysis")

	// Codex cross-stage session_ref rejected.
	if _, err := adapters.BuildCodexCommand(adapters.CodexConfig{
		TicketID:      "HQ-AD-1",
		RunID:         "run_1",
		Stage:         "5",
		ExecutionRole: "acceptance_review",
		BinaryPath:    codexBin,
		SafeDir:       repoDir,
		SessionRef:    "sess_stage_1",
	}); !errors.Is(err, adapters.ErrCrossStageCodexSession) {
		t.Fatalf("expected ErrCrossStageCodexSession, got %v", err)
	}

	vcCodex, err := adapters.BuildCodexCommand(adapters.CodexConfig{
		TicketID:      "HQ-AD-1",
		RunID:         "run_1",
		Stage:         "1",
		ExecutionRole: "spec_review",
		BinaryPath:    codexBin,
		SafeDir:       repoDir,
	})
	if err != nil {
		t.Fatalf("BuildCodexCommand: %v", err)
	}
	if len(vcCodex.Args) < 5 || vcCodex.Args[0] != "exec" || vcCodex.Args[2] != "-s" || vcCodex.Args[3] != "read-only" {
		t.Fatalf("unexpected codex args: %v", vcCodex.Args)
	}

	// Pi loopback check and Code Analysis hard-block (INV-14).
	if _, err := adapters.ValidateKapitsaEndpoint("https://example.com/v1"); !errors.Is(err, adapters.ErrNonLoopbackKapitsaEndpoint) {
		t.Fatalf("expected ErrNonLoopbackKapitsaEndpoint, got %v", err)
	}
	if _, _, err := adapters.BuildPiCommand(adapters.PiConfig{
		TicketID:      "HQ-AD-2",
		RunID:         "run_2",
		Stage:         "3",
		ExecutionRole: "regular_implementation",
		BinaryPath:    piBin,
		RunTmpDir:     filepath.Join(tmp, "run2-tmp"),
		Instructions:  "implement feature",
		ChunkRefs:     []string{"code_analysis_excerpt:sec-1"},
	}); !errors.Is(err, adapters.ErrCodeAnalysisForbiddenForPi) {
		t.Fatalf("expected ErrCodeAnalysisForbiddenForPi, got %v", err)
	}
	vcPi, endpoint, err := adapters.BuildPiCommand(adapters.PiConfig{
		TicketID:       "HQ-AD-2",
		RunID:          "run_2",
		Stage:          "3",
		ExecutionRole:  "regular_implementation",
		BinaryPath:     piBin,
		RunTmpDir:      filepath.Join(tmp, "run2-tmp"),
		Instructions:   "implement feature cleanly",
		ChunkRefs:      []string{"spec:v1#sec-2"},
		RestrictedMode: true,
	})
	if err != nil {
		t.Fatalf("BuildPiCommand: %v", err)
	}
	if endpoint != adapters.DefaultKapitsaEndpoint {
		t.Fatalf("endpoint = %q, want %s", endpoint, adapters.DefaultKapitsaEndpoint)
	}
	_ = vcPi

	// Code Analysis descriptor + 03 artifact storage.
	layout, store, err := state.InitHome(ctx, filepath.Join(tmp, "home"))
	if err != nil {
		t.Fatalf("InitHome: %v", err)
	}
	defer func() { _ = store.Close() }()

	resCA, err := store.Admit(ctx, state.DispatchRequest{
		RequestID:         "req_ca_1",
		CallerFingerprint: "test",
		TicketID:          "HQ-CA-1",
		Stage:             "1",
		ExecutionRole:     "code_analysis",
		WorkerCLI:         "code_analysis",
		AuthorizationRef:  "auth_ca_1",
		SpecVersion:       "v1",
		CommitSHA:         "1111111111111111111111111111111111111111",
		RepoPath:          repoDir,
	})
	if err != nil {
		t.Fatalf("Admit CA: %v", err)
	}

	desc := adapters.CodeAnalysisDescriptor{
		TicketID:    "HQ-CA-1",
		RunID:       resCA.RunID,
		Stage:       "1",
		SpecVersion: "v1",
		CommitSHA:   "1111111111111111111111111111111111111111",
		RepoPath:    repoDir,
		BinaryPath:  caBin,
		Headless:    true,
		ReadOnly:    true,
	}
	if _, err := adapters.ValidateCodeAnalysisCommand(desc, nil); err != nil {
		t.Fatalf("ValidateCodeAnalysisCommand: %v", err)
	}
	artPath, err := adapters.StoreCodeAnalysisArtifact(ctx, store, layout, desc, []byte(`{"summary":"ok"}`), nil)
	if err != nil {
		t.Fatalf("StoreCodeAnalysisArtifact: %v", err)
	}
	if _, err := os.Stat(artPath); err != nil {
		t.Fatalf("stat ca-report.json: %v", err)
	}
}
