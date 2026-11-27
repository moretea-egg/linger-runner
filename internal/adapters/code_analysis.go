package adapters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/sandbox"
	"github.com/moretea-egg/linger-runner/internal/state"
)

// CodeAnalysisDescriptor defines the headless, read-only runner descriptor and 03 artifact target
// for Code Analysis (r5 section 3.2).
type CodeAnalysisDescriptor struct {
	TicketID       string `json:"ticket_id"`
	RunID          string `json:"run_id"`
	Stage          string `json:"stage"`
	SpecVersion    string `json:"spec_version"`
	CommitSHA      string `json:"commit_sha"`
	RepoPath       string `json:"repo_path"`
	BinaryPath     string `json:"binary_path"`
	Headless       bool   `json:"headless"`
	ReadOnly       bool   `json:"read_only"`
	ProducerFamily string `json:"producer_family"`
}

// ValidateCodeAnalysisCommand validates a headless read-only Code Analysis execution descriptor.
func ValidateCodeAnalysisCommand(desc CodeAnalysisDescriptor, allowlist *sandbox.BinaryAllowlist) (sandbox.ValidatedCommand, error) {
	if !desc.Headless || !desc.ReadOnly {
		return sandbox.ValidatedCommand{}, fmt.Errorf("code analysis must be strictly headless and read-only")
	}
	canonRepo, err := isolation.CanonicalPath(desc.RepoPath)
	if err != nil {
		return sandbox.ValidatedCommand{}, fmt.Errorf("canonicalize repo_path: %w", err)
	}
	return sandbox.ValidateCommand(sandbox.CommandSpec{
		TicketID:      desc.TicketID,
		RunID:         desc.RunID,
		Stage:         desc.Stage,
		ExecutionRole: "code_analysis",
		WorkerCLI:     "code_analysis",
		LogicalBinary: "code_analysis",
		BinaryPath:    desc.BinaryPath,
		Args:          []string{"--headless", "--read-only", "--repo", canonRepo, "--format", "json"},
	}, allowlist)
}

// StoreCodeAnalysisArtifact writes a redacted ca-report.json under artifacts/<ticket>/<run>/raw/
// and registers the immutable 03 code_analysis_report manifest row.
func StoreCodeAnalysisArtifact(
	ctx context.Context,
	store *state.Store,
	layout *state.HomeLayout,
	desc CodeAnalysisDescriptor,
	reportBytes []byte,
	envSecrets []string,
) (string, error) {
	if layout == nil {
		return "", fmt.Errorf("layout is required")
	}
	if len(isolation.ScanForSecrets(string(reportBytes), envSecrets)) > 0 {
		redacted, _ := RedactSecrets(string(reportBytes), envSecrets)
		reportBytes = []byte(redacted)
	}
	relPath := filepath.ToSlash(filepath.Join("raw", "ca-report.json"))
	runDir := filepath.Join(layout.ArtifactsDir, desc.TicketID, desc.RunID)
	rawDir := filepath.Join(runDir, "raw")
	if err := os.MkdirAll(rawDir, 0o700); err != nil {
		return "", fmt.Errorf("mkdir ca-report dir: %w", err)
	}
	absOut := filepath.Join(runDir, relPath)
	if err := os.WriteFile(absOut, reportBytes, 0o444); err != nil {
		return "", fmt.Errorf("write ca-report.json: %w", err)
	}

	sum := sha256.Sum256(reportBytes)
	shaHex := hex.EncodeToString(sum[:])
	producer := strings.TrimSpace(desc.ProducerFamily)
	if producer == "" {
		producer = "code_analysis_headless"
	}

	if store != nil {
		if err := store.RegisterArtifactManifest(ctx, state.ArtifactManifestInput{
			TicketID:          desc.TicketID,
			RunID:             desc.RunID,
			Stage:             desc.Stage,
			ArtifactKind:      "code_analysis_report",
			SpecVersion:       desc.SpecVersion,
			CommitSHA:         desc.CommitSHA,
			ProducerFamily:    producer,
			RelPath:           relPath,
			SHA256:            shaHex,
			ManifestJSON:      fmt.Sprintf(`{"rel_path":%q,"sha256":%q,"read_only":true,"headless":true}`, relPath, shaHex),
			RedactionVerified: true,
		}); err != nil {
			return "", err
		}
	}
	return absOut, nil
}
