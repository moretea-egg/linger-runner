// Package adapters provides allowlist environment construction and protocol adapters
// for agy acp (Stage 2/4A), codex (Stage 1/5), pi (Stage 3), and Code Analysis.
package adapters

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/moretea-egg/linger-runner/internal/isolation"
)

// DefaultMinimalPATH is the clean PATH injected into isolated worker environments.
const DefaultMinimalPATH = "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin"

// EnvConfig describes the allowlisted environment inputs for a worker subprocess.
type EnvConfig struct {
	RunID          string
	TicketID       string
	HomeDir        string
	RunTmpDir      string
	PATH           string
	CodexHome      string
	WorktreePort *int
	PlaywrightPort *int
	ExtraAllowed   map[string]string
}

var forbiddenExactEnvKeys = map[string]struct{}{
	"GEMINI_API_KEY":        {},
	"GCLOUD_PROJECT":        {},
	"CLOUDSDK_CORE_PROJECT": {},
	"GITHUB_TOKEN":          {},
	"GH_TOKEN":              {},
	"OPENAI_API_KEY":        {},
	"ANTHROPIC_API_KEY":     {},
}

var forbiddenEnvPrefixes = []string{
	"GOOGLE_",
	"CLOUDSDK_",
	"AGY_ACP_",
	"CRASHPAD_",
	"CHROME_CRASHPAD_",
	"ELECTRON_CRASHPAD_",
	"TEAMHUB_",
	"LINGER_SECRET_",
	"AWS_SECRET",
	"AWS_ACCESS_KEY",
	"AWS_SESSION_TOKEN",
}

// IsForbiddenEnvKey reports whether an environment key must be stripped from worker processes.
func IsForbiddenEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return true
	}
	if _, exact := forbiddenExactEnvKeys[upper]; exact {
		return true
	}
	for _, prefix := range forbiddenEnvPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

// BuildSanitizedEnv constructs an allowlist-only process environment starting from an
// empty map (never inheriting os.Environ), forcing AGY_CLI_DISABLE_AUTO_UPDATE=true,
// isolating TMPDIR to runTmpDir, and stripping all credential/cloud/crashpad variables.
func BuildSanitizedEnv(cfg EnvConfig) ([]string, error) {
	if strings.TrimSpace(cfg.RunID) == "" {
		return nil, fmt.Errorf("run_id is required for sanitized env")
	}
	if strings.TrimSpace(cfg.RunTmpDir) == "" {
		return nil, fmt.Errorf("run_tmp_dir is required for sanitized env")
	}
	canonTmp, err := isolation.CanonicalPathAllowMissingLeaf(cfg.RunTmpDir)
	if err != nil {
		return nil, fmt.Errorf("canonicalize run_tmp_dir: %w", err)
	}

	envMap := make(map[string]string)

	p := strings.TrimSpace(cfg.PATH)
	if p == "" {
		p = DefaultMinimalPATH
	}
	envMap["PATH"] = p

	if h := strings.TrimSpace(cfg.HomeDir); h != "" {
		canonHome, err := isolation.CanonicalPathAllowMissingLeaf(h)
		if err != nil {
			return nil, fmt.Errorf("canonicalize HOME: %w", err)
		}
		envMap["HOME"] = canonHome
	} else {
		envMap["HOME"] = filepath.Dir(canonTmp)
	}

	envMap["TMPDIR"] = canonTmp
	envMap["LINGER_RUN_ID"] = strings.TrimSpace(cfg.RunID)
	if tid := strings.TrimSpace(cfg.TicketID); tid != "" {
		envMap["LINGER_TICKET_ID"] = tid
	}
	envMap["AGY_CLI_DISABLE_AUTO_UPDATE"] = "true"
	envMap["LANG"] = "en_US.UTF-8"
	envMap["LC_ALL"] = "en_US.UTF-8"
	envMap["TERM"] = "xterm-256color"

	if ch := strings.TrimSpace(cfg.CodexHome); ch != "" {
		canonCodex, err := isolation.CanonicalPathAllowMissingLeaf(ch)
		if err != nil {
			return nil, fmt.Errorf("canonicalize CODEX_HOME: %w", err)
		}
		envMap["CODEX_HOME"] = canonCodex
	}
	if cfg.WorktreePort != nil {
		envMap["WORKTREE_PORT"] = strconv.Itoa(*cfg.WorktreePort)
	}
	if cfg.PlaywrightPort != nil {
		envMap["PLAYWRIGHT_PORT"] = strconv.Itoa(*cfg.PlaywrightPort)
	}

	for k, v := range cfg.ExtraAllowed {
		key := strings.TrimSpace(k)
		if key == "" || IsForbiddenEnvKey(key) {
			continue
		}
		// Never allow ExtraAllowed to override forced safety controls.
		switch key {
		case "AGY_CLI_DISABLE_AUTO_UPDATE", "TMPDIR", "LINGER_RUN_ID":
			continue
		}
		envMap[key] = v
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		if IsForbiddenEnvKey(k) {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out, nil
}

// Dynamic redaction rules built without raw token prefix literals in source.
var redactPatterns = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"github_classic_token", regexp.MustCompile(`\b` + `gh` + `[pousr]_[A-Za-z0-9_]{8,}`)},
	{"github_fine_grained_token", regexp.MustCompile(`\b` + `github_` + `pat_[A-Za-z0-9_]{8,}`)},
	{"api_secret_key_prefix", regexp.MustCompile(`\b` + `s` + `k-[A-Za-z0-9_-]{8,}`)},
	{"bearer_authorization_header", regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)\S+`)},
	{"aws_access_key_id", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"aws_secret_assignment", regexp.MustCompile(`(?i)(aws_secret(?:_access_key)?\s*[:=]\s*)\S+`)},
	{"private_key_pem", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)},
}

// RedactSecrets scans text via isolation.ScanForSecrets and scrubs detected tokens
// and explicit envValues before persisting logs or interaction contexts.
func RedactSecrets(text string, envValues []string) (string, []isolation.SecretFinding) {
	findings := isolation.ScanForSecrets(text, envValues)
	if len(findings) == 0 {
		return text, nil
	}
	redacted := text
	for _, p := range redactPatterns {
		switch p.kind {
		case "bearer_authorization_header", "aws_secret_assignment":
			redacted = p.re.ReplaceAllString(redacted, "${1}[REDACTED:"+p.kind+"]")
		default:
			redacted = p.re.ReplaceAllString(redacted, "[REDACTED:"+p.kind+"]")
		}
	}
	for _, val := range envValues {
		if len(val) < 6 {
			continue
		}
		redacted = strings.ReplaceAll(redacted, val, "[REDACTED:env_value_leak]")
	}
	return redacted, findings
}
