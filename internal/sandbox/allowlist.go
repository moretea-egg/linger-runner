package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/state"
)

// 4-level command/binary/argument allowlist sentinel errors (R5-05).
var (
	ErrBinaryNotAllowed        = errors.New("binary not in allowlist")
	ErrShellWrapperForbidden   = errors.New("shell wrapper binary or shell command flag is forbidden")
	ErrSymlinkNotAllowed       = errors.New("unapproved symlink binary path is forbidden")
	ErrBinaryHashMismatch      = errors.New("binary sha256 digest mismatch")
	ErrMetacharacterForbidden  = errors.New("shell metacharacter or redirection token is forbidden")
	ErrDangerousFlagForbidden  = errors.New("globally banned dangerous flag or command is forbidden")
	ErrReadOnlyWriteForbidden  = errors.New("write-capable subcommand or hook flag forbidden in read-only role")
	ErrRestrictedPiFlagForbidden = errors.New("conflicting tool/mcp flag forbidden in restricted pi mode")
	ErrStageCLIMismatch        = errors.New("worker_cli or command args do not match stage and execution_role")
)

// AllowedBinaryEntry pins a single approved binary by canonical realpath and optional SHA-256.
type AllowedBinaryEntry struct {
	LogicalName  string `json:"logical_name"`
	RealPath     string `json:"realpath"`
	SHA256       string `json:"sha256,omitempty"`
	AllowSymlink bool   `json:"allow_symlink,omitempty"`
}

// BinaryAllowlist represents config/binary-allowlist.json.
type BinaryAllowlist struct {
	SchemaVersion string                        `json:"schema_version"`
	Binaries      map[string]AllowedBinaryEntry `json:"binaries"`
}

// CommandSpec describes a candidate command invocation before 4-level validation.
type CommandSpec struct {
	TicketID       string
	RunID          string
	Stage          string
	ExecutionRole  string
	WorkerCLI      string
	LogicalBinary  string
	BinaryPath     string
	Args           []string
	RestrictedMode bool
}

// ValidatedCommand holds an immutable, verified binary realpath and argument slice ready
// for direct exec.CommandContext execution without any shell interpolation.
type ValidatedCommand struct {
	BinaryPath string
	SHA256     string
	Args       []string
	ReadOnly   bool
}

// AllowlistRejectionError carries structured rejection details for run_events persistence.
type AllowlistRejectionError struct {
	Sentinel error
	Level    int
	Reason   string
	Binary   string
	Detail   string
}

func (e *AllowlistRejectionError) Error() string {
	return fmt.Sprintf("allowlist level %d rejected (%s): %s", e.Level, e.Reason, e.Detail)
}

func (e *AllowlistRejectionError) Unwrap() error {
	return e.Sentinel
}

var forbiddenShellBinaries = map[string]struct{}{
	"sh":        {},
	"bash":      {},
	"zsh":       {},
	"dash":      {},
	"fish":      {},
	"csh":       {},
	"tcsh":      {},
	"ksh":       {},
	"osascript": {},
}

var globallyBannedFlags = map[string]struct{}{
	"--dangerously-bypass-approvals-and-sandbox": {},
	"--dangerously-skip-permissions":             {},
	"--yolo":                                     {},
	"/logout":                                    {},
	"--no-sandbox":                               {},
}

var restrictedPiBannedFlags = map[string]struct{}{
	"--tools":    {},
	"-t":         {},
	"--no-tools": {},
	"--no-mcp":   {},
}

var readOnlyForbiddenGitFlags = map[string]struct{}{
	"-c":          {},
	"-o":          {},
	"--config":    {},
	"--ext-diff":  {},
	"--exec-path": {},
	"--upload-pack": {},
	"--git-dir":   {},
	"--work-tree": {},
}

var readOnlyForbiddenGitSubcmds = map[string]struct{}{
	"apply":       {},
	"checkout":    {},
	"commit":      {},
	"push":        {},
	"reset":       {},
	"clean":       {},
	"rm":          {},
	"mv":          {},
	"add":         {},
	"merge":       {},
	"rebase":      {},
	"stash":       {},
	"switch":      {},
	"cherry-pick": {},
	"revert":      {},
	"am":          {},
	"tag":         {},
}

var readOnlyForbiddenGHFlags = map[string]struct{}{
	"-X":          {},
	"-f":          {},
	"-F":          {},
	"--method":    {},
	"--field":     {},
	"--raw-field": {},
	"--web":       {},
	"-w":          {},
}

var readOnlyForbiddenGHSubcmds = map[string]struct{}{
	"merge":   {},
	"close":   {},
	"edit":    {},
	"comment": {},
	"create":  {},
	"delete":  {},
	"review":  {},
	"auth":    {},
}

// LoadBinaryAllowlist reads and parses config/binary-allowlist.json.
func LoadBinaryAllowlist(path string) (*BinaryAllowlist, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read binary allowlist %s: %w", path, err)
	}
	var list BinaryAllowlist
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("parse binary allowlist %s: %w", path, err)
	}
	if list.Binaries == nil {
		list.Binaries = make(map[string]AllowedBinaryEntry)
	}
	return &list, nil
}

// ComputeFileSHA256 computes the lowercase hex SHA-256 digest of file path.
func ComputeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s for sha256: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyBinary enforces Level 1 binary identity: rejects shell wrappers, unapproved symlinks,
// proxy wrapper paths, and verifies canonical realpath + optional SHA-256 against allowlist.
func VerifyBinary(logicalName, candidatePath string, allowlist *BinaryAllowlist) (string, string, error) {
	trimmed := strings.TrimSpace(candidatePath)
	if trimmed == "" {
		return "", "", &AllowlistRejectionError{
			Sentinel: ErrBinaryNotAllowed,
			Level:    1,
			Reason:   "empty_binary_path",
			Detail:   "binary path cannot be empty",
		}
	}

	rawBase := strings.ToLower(filepath.Base(trimmed))
	if _, isShell := forbiddenShellBinaries[rawBase]; isShell {
		return "", "", &AllowlistRejectionError{
			Sentinel: ErrShellWrapperForbidden,
			Level:    1,
			Reason:   "shell_binary_forbidden",
			Binary:   trimmed,
			Detail:   fmt.Sprintf("shell wrapper %q is forbidden", rawBase),
		}
	}

	// Reject relative command lookups with shell wrappers or missing path check via LookPath first if bare name.
	checkPath := trimmed
	if !strings.ContainsRune(checkPath, filepath.Separator) {
		resolvedLP, lpErr := exec.LookPath(checkPath)
		if lpErr != nil {
			return "", "", &AllowlistRejectionError{
				Sentinel: ErrBinaryNotAllowed,
				Level:    1,
				Reason:   "binary_lookup_failed",
				Binary:   trimmed,
				Detail:   lpErr.Error(),
			}
		}
		checkPath = resolvedLP
	}

	linfo, err := os.Lstat(checkPath)
	if err != nil {
		return "", "", &AllowlistRejectionError{
			Sentinel: ErrBinaryNotAllowed,
			Level:    1,
			Reason:   "binary_lstat_failed",
			Binary:   checkPath,
			Detail:   err.Error(),
		}
	}
	isSymlink := linfo.Mode()&os.ModeSymlink != 0

	canonPath, err := isolation.CanonicalPath(checkPath)
	if err != nil {
		return "", "", &AllowlistRejectionError{
			Sentinel: ErrBinaryNotAllowed,
			Level:    1,
			Reason:   "binary_realpath_failed",
			Binary:   checkPath,
			Detail:   err.Error(),
		}
	}

	canonBase := strings.ToLower(filepath.Base(canonPath))
	if _, isShell := forbiddenShellBinaries[canonBase]; isShell {
		return "", "", &AllowlistRejectionError{
			Sentinel: ErrShellWrapperForbidden,
			Level:    1,
			Reason:   "symlink_to_shell_forbidden",
			Binary:   canonPath,
			Detail:   fmt.Sprintf("binary resolves to forbidden shell %q", canonBase),
		}
	}

	lowerCanon := strings.ToLower(canonPath)
	lowerRaw := strings.ToLower(checkPath)
	if strings.Contains(lowerRaw, "antigravity-proxy") || strings.Contains(lowerCanon, "antigravity-proxy") || strings.Contains(lowerRaw, "oauth-proxy") || strings.Contains(lowerCanon, "oauth-proxy") {
		return "", "", &AllowlistRejectionError{
			Sentinel: ErrSymlinkNotAllowed,
			Level:    1,
			Reason:   "proxy_wrapper_forbidden",
			Binary:   checkPath,
			Detail:   fmt.Sprintf("proxy wrapper path rejected: %s", checkPath),
		}
	}

	if allowlist != nil {
		key := strings.TrimSpace(logicalName)
		if key == "" {
			key = canonBase
		}
		entry, ok := allowlist.Binaries[key]
		if !ok {
			return "", "", &AllowlistRejectionError{
				Sentinel: ErrBinaryNotAllowed,
				Level:    1,
				Reason:   "missing_allowlist_entry",
				Binary:   canonPath,
				Detail:   fmt.Sprintf("logical binary %q not in allowlist", key),
			}
		}
		if isSymlink && !entry.AllowSymlink {
			return "", "", &AllowlistRejectionError{
				Sentinel: ErrSymlinkNotAllowed,
				Level:    1,
				Reason:   "unapproved_symlink",
				Binary:   checkPath,
				Detail:   fmt.Sprintf("symlink %s -> %s not approved", checkPath, canonPath),
			}
		}
		expectedCanon, err := isolation.CanonicalPath(entry.RealPath)
		if err != nil || canonPath != expectedCanon {
			return "", "", &AllowlistRejectionError{
				Sentinel: ErrBinaryNotAllowed,
				Level:    1,
				Reason:   "realpath_mismatch",
				Binary:   canonPath,
				Detail:   fmt.Sprintf("resolved realpath %q does not match allowlisted %q", canonPath, entry.RealPath),
			}
		}
		shaHex, err := ComputeFileSHA256(canonPath)
		if err != nil {
			return "", "", &AllowlistRejectionError{
				Sentinel: ErrBinaryNotAllowed,
				Level:    1,
				Reason:   "sha256_read_failed",
				Binary:   canonPath,
				Detail:   err.Error(),
			}
		}
		if entry.SHA256 != "" && !strings.EqualFold(shaHex, strings.TrimSpace(entry.SHA256)) {
			return "", "", &AllowlistRejectionError{
				Sentinel: ErrBinaryHashMismatch,
				Level:    1,
				Reason:   "sha256_mismatch",
				Binary:   canonPath,
				Detail:   fmt.Sprintf("sha256 %s != allowlisted %s", shaHex, entry.SHA256),
			}
		}
		return canonPath, shaHex, nil
	}

	if isSymlink {
		return "", "", &AllowlistRejectionError{
			Sentinel: ErrSymlinkNotAllowed,
			Level:    1,
			Reason:   "unapproved_symlink",
			Binary:   checkPath,
			Detail:   fmt.Sprintf("symlink %s -> %s rejected without explicit allowlist approval", checkPath, canonPath),
		}
	}

	shaHex, err := ComputeFileSHA256(canonPath)
	if err != nil {
		return "", "", &AllowlistRejectionError{
			Sentinel: ErrBinaryNotAllowed,
			Level:    1,
			Reason:   "sha256_read_failed",
			Binary:   canonPath,
			Detail:   err.Error(),
		}
	}
	return canonPath, shaHex, nil
}

// IsReadOnlyRole reports whether (stage, executionRole) is strictly read-only.
func IsReadOnlyRole(stage, executionRole string) bool {
	if stage == "1" || stage == "5" {
		return true
	}
	role := strings.ToLower(strings.TrimSpace(executionRole))
	return role == "code_analysis" || role == "spec_review" || role == "acceptance_review"
}

// ValidateCommand executes the 4-level command/binary/argument allowlist pipeline (R5-05).
func ValidateCommand(spec CommandSpec, allowlist *BinaryAllowlist) (ValidatedCommand, error) {
	// Level 1: Binary identity verification.
	logical := strings.TrimSpace(spec.LogicalBinary)
	if logical == "" {
		logical = strings.TrimSpace(spec.WorkerCLI)
	}
	if logical == "" {
		logical = strings.ToLower(filepath.Base(strings.TrimSpace(spec.BinaryPath)))
	}
	canonBin, shaHex, err := VerifyBinary(logical, spec.BinaryPath, allowlist)
	if err != nil {
		return ValidatedCommand{}, err
	}

	readOnly := IsReadOnlyRole(spec.Stage, spec.ExecutionRole)

	// Level 2: (stage, execution_role) mapping & native invocation shape.
	if err := validateStageRoleAndShape(spec, logical, readOnly); err != nil {
		return ValidatedCommand{}, err
	}

	// Level 3 & Level 4: Argument metacharacters, banned flags, restricted pi flags,
	// and read-only write/hook flag/subcommand restrictions.
	if err := validateArguments(spec, logical, canonBin, readOnly); err != nil {
		return ValidatedCommand{}, err
	}

	return ValidatedCommand{
		BinaryPath: canonBin,
		SHA256:     shaHex,
		Args:       slices.Clone(spec.Args),
		ReadOnly:   readOnly,
	}, nil
}

// ValidateAndAuditCommand runs ValidateCommand and persists a structured rejection event
// to run_events without ever spawning a child process when validation fails.
func ValidateAndAuditCommand(ctx context.Context, store *state.Store, spec CommandSpec, allowlist *BinaryAllowlist) (ValidatedCommand, error) {
	vc, err := ValidateCommand(spec, allowlist)
	if err == nil {
		return vc, nil
	}

	if store != nil && strings.TrimSpace(spec.TicketID) != "" {
		var runPtr *string
		if strings.TrimSpace(spec.RunID) != "" {
			r := spec.RunID
			runPtr = &r
		}
		level := 0
		reason := "validation_failed"
		var rejErr *AllowlistRejectionError
		if errors.As(err, &rejErr) {
			level = rejErr.Level
			reason = rejErr.Reason
		}
		_ = store.RecordRunEvent(ctx, spec.TicketID, runPtr, "COMMAND_ALLOWLIST_REJECTED", nil, nil, map[string]any{
			"level":          level,
			"reason":         reason,
			"stage":          spec.Stage,
			"execution_role": spec.ExecutionRole,
			"worker_cli":     spec.WorkerCLI,
			"binary":         spec.BinaryPath,
			"error":          err.Error(),
		})
	}
	return ValidatedCommand{}, err
}

func validateStageRoleAndShape(spec CommandSpec, logical string, readOnly bool) error {
	switch spec.Stage {
	case "1":
		if spec.WorkerCLI != "codex" && spec.WorkerCLI != "code_analysis" && spec.WorkerCLI != "" {
			return &AllowlistRejectionError{
				Sentinel: ErrStageCLIMismatch,
				Level:    2,
				Reason:   "stage_cli_mismatch",
				Binary:   spec.BinaryPath,
				Detail:   fmt.Sprintf("stage 1 requires codex or code_analysis, got %q", spec.WorkerCLI),
			}
		}
	case "2", "4A":
		if spec.WorkerCLI != "agy" {
			return &AllowlistRejectionError{
				Sentinel: ErrStageCLIMismatch,
				Level:    2,
				Reason:   "stage_cli_mismatch",
				Binary:   spec.BinaryPath,
				Detail:   fmt.Sprintf("stage %s requires agy, got %q", spec.Stage, spec.WorkerCLI),
			}
		}
	case "3":
		if spec.WorkerCLI != "pi" {
			return &AllowlistRejectionError{
				Sentinel: ErrStageCLIMismatch,
				Level:    2,
				Reason:   "stage_cli_mismatch",
				Binary:   spec.BinaryPath,
				Detail:   fmt.Sprintf("stage 3 requires pi, got %q", spec.WorkerCLI),
			}
		}
	case "5":
		if spec.WorkerCLI != "codex" && spec.WorkerCLI != "code_analysis" && spec.WorkerCLI != "" {
			return &AllowlistRejectionError{
				Sentinel: ErrStageCLIMismatch,
				Level:    2,
				Reason:   "stage_cli_mismatch",
				Binary:   spec.BinaryPath,
				Detail:   fmt.Sprintf("stage 5 requires read-only reviewer CLI, got %q", spec.WorkerCLI),
			}
		}
	}

	if logical == "agy" || spec.WorkerCLI == "agy" {
		if len(spec.Args) == 0 || spec.Args[0] != "acp" {
			return &AllowlistRejectionError{
				Sentinel: ErrStageCLIMismatch,
				Level:    2,
				Reason:   "agy_requires_acp",
				Binary:   spec.BinaryPath,
				Detail:   "agy must be invoked strictly as `agy acp`",
			}
		}
		for _, arg := range spec.Args {
			if arg == "-p" || arg == "--print" || arg == "--conversation" || strings.HasPrefix(arg, "--conversation=") {
				return &AllowlistRejectionError{
					Sentinel: ErrDangerousFlagForbidden,
					Level:    2,
					Reason:   "agy_forbidden_mode_flag",
					Binary:   spec.BinaryPath,
					Detail:   fmt.Sprintf("agy flag %q is forbidden", arg),
				}
			}
		}
	}

	if (logical == "codex" || spec.WorkerCLI == "codex") && readOnly {
		// Read-only codex must execute with `-s read-only` and never writable sandbox modes.
		hasReadOnly := false
		for i := 0; i < len(spec.Args); i++ {
			a := spec.Args[i]
			if a == "-s" && i+1 < len(spec.Args) && spec.Args[i+1] == "read-only" {
				hasReadOnly = true
			}
			if a == "--sandbox=read-only" {
				hasReadOnly = true
			}
			if a == "workspace-write" || a == "danger-full-access" || strings.Contains(a, "workspace-write") || strings.Contains(a, "danger-full-access") {
				return &AllowlistRejectionError{
					Sentinel: ErrReadOnlyWriteForbidden,
					Level:    2,
					Reason:   "codex_writable_sandbox_forbidden",
					Binary:   spec.BinaryPath,
					Detail:   fmt.Sprintf("writable codex sandbox flag %q forbidden in read-only role", a),
				}
			}
		}
		if len(spec.Args) < 2 || spec.Args[0] != "exec" || !hasReadOnly {
			return &AllowlistRejectionError{
				Sentinel: ErrStageCLIMismatch,
				Level:    2,
				Reason:   "codex_requires_exec_readonly",
				Binary:   spec.BinaryPath,
				Detail:   "read-only codex requires `exec ... -s read-only`",
			}
		}
	}

	return nil
}

func validateArguments(spec CommandSpec, logical, canonBin string, readOnly bool) error {
	base := strings.ToLower(filepath.Base(canonBin))
	isGit := logical == "git" || base == "git"
	isGH := logical == "gh" || base == "gh"
	isPi := logical == "pi" || spec.WorkerCLI == "pi" || base == "pi"

	for idx, arg := range spec.Args {
		// Reject shell metacharacters & redirections across all arguments.
		if meta, bad := detectShellMetachar(arg); bad {
			return &AllowlistRejectionError{
				Sentinel: ErrMetacharacterForbidden,
				Level:    3,
				Reason:   "shell_metacharacter_or_redirect",
				Binary:   canonBin,
				Detail:   fmt.Sprintf("arg[%d] contains forbidden token %q", idx, meta),
			}
		}

		// Reject shell wrapper invocations like `-c` or `-lc` on non-git binaries.
		if idx == 0 && !isGit && (arg == "-c" || arg == "-lc") {
			return &AllowlistRejectionError{
				Sentinel: ErrShellWrapperForbidden,
				Level:    3,
				Reason:   "shell_eval_flag_forbidden",
				Binary:   canonBin,
				Detail:   fmt.Sprintf("shell inline command flag %q is forbidden", arg),
			}
		}

		// Globally banned dangerous flags.
		normFlag := arg
		if eq := strings.IndexByte(normFlag, '='); eq > 0 {
			normFlag = normFlag[:eq]
		}
		if _, banned := globallyBannedFlags[normFlag]; banned {
			return &AllowlistRejectionError{
				Sentinel: ErrDangerousFlagForbidden,
				Level:    3,
				Reason:   "globally_banned_flag",
				Binary:   canonBin,
				Detail:   fmt.Sprintf("globally banned token %q rejected", arg),
			}
		}

		// Restricted/pi mode conflicting tool flags.
		if isPi && (spec.RestrictedMode || readOnly) {
			if _, banned := restrictedPiBannedFlags[normFlag]; banned {
				return &AllowlistRejectionError{
					Sentinel: ErrRestrictedPiFlagForbidden,
					Level:    3,
					Reason:   "restricted_pi_conflicting_flag",
					Binary:   canonBin,
					Detail:   fmt.Sprintf("conflicting pi flag %q forbidden in restricted mode", arg),
				}
			}
		}

		// Level 4: Read-only git & gh write/hook rejections.
		if readOnly && isGit {
			if _, bad := readOnlyForbiddenGitFlags[normFlag]; bad {
				return &AllowlistRejectionError{
					Sentinel: ErrReadOnlyWriteForbidden,
					Level:    4,
					Reason:   "git_write_or_hook_flag_forbidden",
					Binary:   canonBin,
					Detail:   fmt.Sprintf("git flag %q forbidden in read-only role", arg),
				}
			}
			// Check -cKEY=VAL compact form.
			if strings.HasPrefix(arg, "-c") && len(arg) > 2 && arg != "-C" {
				return &AllowlistRejectionError{
					Sentinel: ErrReadOnlyWriteForbidden,
					Level:    4,
					Reason:   "git_config_override_forbidden",
					Binary:   canonBin,
					Detail:   fmt.Sprintf("git flag %q forbidden in read-only role", arg),
				}
			}
			if _, badSub := readOnlyForbiddenGitSubcmds[strings.ToLower(arg)]; badSub {
				return &AllowlistRejectionError{
					Sentinel: ErrReadOnlyWriteForbidden,
					Level:    4,
					Reason:   "git_write_subcommand_forbidden",
					Binary:   canonBin,
					Detail:   fmt.Sprintf("git subcommand %q forbidden in read-only role", arg),
				}
			}
		}

		if readOnly && isGH {
			if _, bad := readOnlyForbiddenGHFlags[normFlag]; bad {
				return &AllowlistRejectionError{
					Sentinel: ErrReadOnlyWriteForbidden,
					Level:    4,
					Reason:   "gh_write_flag_forbidden",
					Binary:   canonBin,
					Detail:   fmt.Sprintf("gh flag %q forbidden in read-only role", arg),
				}
			}
			if _, badSub := readOnlyForbiddenGHSubcmds[strings.ToLower(arg)]; badSub {
				return &AllowlistRejectionError{
					Sentinel: ErrReadOnlyWriteForbidden,
					Level:    4,
					Reason:   "gh_write_subcommand_forbidden",
					Binary:   canonBin,
					Detail:   fmt.Sprintf("gh subcommand %q forbidden in read-only role", arg),
				}
			}
		}
	}

	return nil
}

func detectShellMetachar(arg string) (string, bool) {
	if strings.ContainsRune(arg, '\x00') || strings.ContainsAny(arg, "\r\n") {
		return "control_char", true
	}
	for _, seq := range []string{">>", "&&", "||", "$(", "${", "`", ">", "<", "|", ";"} {
		if strings.Contains(arg, seq) {
			return seq, true
		}
	}
	return "", false
}
