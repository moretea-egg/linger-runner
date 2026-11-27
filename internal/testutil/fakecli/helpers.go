package fakecli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/sandbox"
)

// Binaries holds compiled real executable paths and SHA-256 allowlist for Fake CLIs.
type Binaries struct {
	Dir       string
	Agy       string
	Codex     string
	Pi        string
	CodeCA    string
	Allowlist *sandbox.BinaryAllowlist
}

// Scenario mirrors the JSON config read from $TMPDIR/fake_scenario.json by the Fake CLI binary.
type Scenario struct {
	Mode            string `json:"mode"`
	WorktreePath    string `json:"worktree_path,omitempty"`
	SleepMS         int    `json:"sleep_ms,omitempty"`
	SecretNote      string `json:"secret_note,omitempty"`
	UnknownPermOnly bool   `json:"unknown_perm_only,omitempty"`
	TimingLogFile   string `json:"timing_log_file,omitempty"`
	GrandchildPIDF  string `json:"grandchild_pid_file,omitempty"`
	WaitFile        string `json:"wait_file,omitempty"`
}

// BuildBinaries compiles the standalone Fake CLI Go binary and installs real copies at
// <temp>/bin/{agy,codex,pi,code_analysis} with matching SHA-256 entries in BinaryAllowlist.
func BuildBinaries(t *testing.T) Binaries {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatalf("runtime.Caller failed")
	}
	pkgDir := filepath.Dir(thisFile)
	srcPkg := filepath.Join(pkgDir, "cmd", "fakecli")

	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}

	masterBin := filepath.Join(binDir, "fakecli-master")
	cmd := exec.Command("go", "build", "-o", masterBin, srcPkg)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fakecli failed: %v\n%s", err, string(out))
	}
	rawBin, err := os.ReadFile(masterBin)
	if err != nil {
		t.Fatalf("read built binary: %v", err)
	}
	_ = os.Remove(masterBin)

	bins := Binaries{
		Dir: binDir,
		Allowlist: &sandbox.BinaryAllowlist{
			SchemaVersion: "r5.allowlist.test.v1",
			Binaries:      make(map[string]sandbox.AllowedBinaryEntry),
		},
	}

	writeCopy := func(logicalName string) string {
		p := filepath.Join(binDir, logicalName)
		if err := os.WriteFile(p, rawBin, 0o700); err != nil {
			t.Fatalf("write %s: %v", logicalName, err)
		}
		canon, err := isolation.CanonicalPath(p)
		if err != nil {
			t.Fatalf("CanonicalPath %s: %v", p, err)
		}
		sha, err := sandbox.ComputeFileSHA256(canon)
		if err != nil {
			t.Fatalf("ComputeFileSHA256 %s: %v", canon, err)
		}
		bins.Allowlist.Binaries[logicalName] = sandbox.AllowedBinaryEntry{
			LogicalName: logicalName,
			RealPath:    canon,
			SHA256:      sha,
		}
		return canon
	}

	bins.Agy = writeCopy("agy")
	bins.Codex = writeCopy("codex")
	bins.Pi = writeCopy("pi")
	bins.CodeCA = writeCopy("code_analysis")
	return bins
}

// WriteScenario writes <home>/tmp/<run_id>/fake_scenario.json before launching SuperviseRun.
func WriteScenario(t *testing.T, tmpDir, runID string, sc Scenario) {
	t.Helper()
	runTmp := filepath.Join(tmpDir, runID)
	if err := os.MkdirAll(runTmp, 0o700); err != nil {
		t.Fatalf("mkdir runTmp: %v", err)
	}
	raw, err := json.Marshal(sc)
	if err != nil {
		t.Fatalf("marshal scenario: %v", err)
	}
	if err := os.WriteFile(filepath.Join(runTmp, "fake_scenario.json"), raw, 0o600); err != nil {
		t.Fatalf("write fake_scenario.json: %v", err)
	}
}
