package adapters

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/sandbox"
)

// DefaultKapitsaEndpoint is the loopback-only local Kapitsa endpoint for Stage 3 pi.
const DefaultKapitsaEndpoint = "http://127.0.0.1:8000/v1"

// Pi adapter sentinel errors (INV-14 / R5-01 / R5-15).
var (
	ErrNonLoopbackKapitsaEndpoint = errors.New("pi kapitsa endpoint must use loopback host (127.0.0.1/::1/localhost)")
	ErrCodeAnalysisForbiddenForPi = errors.New("code_analysis_report or code_analysis_excerpt injection into pi is forbidden (INV-14)")
)

// PiConfig describes a Stage 3 pi launch against local Kapitsa.
type PiConfig struct {
	TicketID        string
	RunID           string
	Stage           string
	ExecutionRole   string
	BinaryPath      string
	KapitsaEndpoint string
	RunTmpDir       string
	Instructions    string
	ChunkRefs       []string
	InputPaths      []string
	RestrictedMode  bool
	ExtraArgs       []string
	Allowlist       *sandbox.BinaryAllowlist
}

// ValidateKapitsaEndpoint enforces loopback-only Kapitsa endpoint URLs.
func ValidateKapitsaEndpoint(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = DefaultKapitsaEndpoint
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse kapitsa endpoint %q: %w", trimmed, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%w: invalid scheme %q", ErrNonLoopbackKapitsaEndpoint, u.Scheme)
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return trimmed, nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("%w: host %q is not loopback", ErrNonLoopbackKapitsaEndpoint, host)
	}
	return trimmed, nil
}

// ValidatePiInputs hard-blocks any code_analysis_report or code_analysis_excerpt
// reference in chunk_refs or inputPaths (INV-14).
func ValidatePiInputs(chunkRefs, inputPaths []string) error {
	check := func(kind, item string) error {
		lower := strings.ToLower(strings.TrimSpace(item))
		if lower == "" {
			return nil
		}
		if strings.Contains(lower, "code_analysis_report") ||
			strings.Contains(lower, "code_analysis_excerpt") ||
			strings.Contains(lower, "code_analysis") ||
			strings.Contains(lower, "ca-report") ||
			strings.HasPrefix(lower, "ca:") {
			return fmt.Errorf("%w: %s %q", ErrCodeAnalysisForbiddenForPi, kind, item)
		}
		return nil
	}
	for _, c := range chunkRefs {
		if err := check("chunk_ref", c); err != nil {
			return err
		}
	}
	for _, p := range inputPaths {
		if err := check("input_path", p); err != nil {
			return err
		}
	}
	return nil
}

// PreparePiInstructions writes instructions to <run_tmp>/instructions.md (0600) to avoid ARG_MAX.
func PreparePiInstructions(runTmpDir, instructions string) (string, error) {
	canonTmp, err := isolation.CanonicalPathAllowMissingLeaf(runTmpDir)
	if err != nil {
		return "", fmt.Errorf("canonicalize runTmpDir: %w", err)
	}
	if err := os.MkdirAll(canonTmp, 0o700); err != nil {
		return "", fmt.Errorf("mkdir runTmpDir: %w", err)
	}
	instPath := filepath.Join(canonTmp, "instructions.md")
	if err := os.WriteFile(instPath, []byte(instructions), 0o600); err != nil {
		return "", fmt.Errorf("write instructions.md: %w", err)
	}
	return instPath, nil
}

// BuildPiCommand validates Kapitsa loopback URL, blocks Code Analysis references,
// writes <run_tmp>/instructions.md, and validates the final command through the allowlist.
func BuildPiCommand(cfg PiConfig) (sandbox.ValidatedCommand, string, error) {
	if cfg.Stage != "3" {
		return sandbox.ValidatedCommand{}, "", fmt.Errorf("pi adapter only permits Stage 3 (got %q)", cfg.Stage)
	}
	if err := ValidatePiInputs(cfg.ChunkRefs, cfg.InputPaths); err != nil {
		return sandbox.ValidatedCommand{}, "", err
	}
	endpoint, err := ValidateKapitsaEndpoint(cfg.KapitsaEndpoint)
	if err != nil {
		return sandbox.ValidatedCommand{}, "", err
	}
	instPath, err := PreparePiInstructions(cfg.RunTmpDir, cfg.Instructions)
	if err != nil {
		return sandbox.ValidatedCommand{}, "", err
	}

	args := []string{"--endpoint", endpoint, "--instructions-file", instPath}
	args = append(args, cfg.ExtraArgs...)

	vc, err := sandbox.ValidateCommand(sandbox.CommandSpec{
		TicketID:       cfg.TicketID,
		RunID:          cfg.RunID,
		Stage:          cfg.Stage,
		ExecutionRole:  cfg.ExecutionRole,
		WorkerCLI:      "pi",
		LogicalBinary:  "pi",
		BinaryPath:     cfg.BinaryPath,
		Args:           args,
		RestrictedMode: cfg.RestrictedMode,
	}, cfg.Allowlist)
	if err != nil {
		return sandbox.ValidatedCommand{}, "", err
	}
	return vc, endpoint, nil
}
