package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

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

func main() {
	for _, arg := range os.Args[1:] {
		switch arg {
		case "--fake-role=intermediate":
			runIntermediate()
			return
		case "--fake-role=grandchild":
			runGrandchild()
			return
		case "--fake-role=write-probe":
			runWriteProbe()
			return
		}
	}

	sc := loadScenario()
	switch sc.Mode {
	case "noise_hang":
		runNoiseHang()
	case "escaped_grandchild":
		runEscapedGrandchild(sc)
	case "seatbelt_grandchild_write":
		runSeatbeltGrandchildWrite(sc)
	case "agy_stay_running":
		runAgyStayRunning(sc)
	case "agy_interaction":
		runAgyInteraction(sc)
	case "agy_semantic_failure":
		runAgySemanticFailure()
	case "codex_init_sleep":
		runCodexInitSleep(sc)
	case "codex_ok":
		runCodexOK()
	default:
		runDefaultOK()
	}
}

func loadScenario() Scenario {
	tmpDir := os.Getenv("TMPDIR")
	if tmpDir == "" {
		tmpDir = os.TempDir()
	}
	raw, err := os.ReadFile(filepath.Join(tmpDir, "fake_scenario.json"))
	if err != nil {
		return Scenario{}
	}
	var sc Scenario
	_ = json.Unmarshal(raw, &sc)
	return sc
}

func runNoiseHang() {
	// Emit non-JSON noise and mismatched run_id JSON frames that must NOT feed watchdog.
	runID := os.Getenv("LINGER_RUN_ID")
	_, _ = fmt.Fprintln(os.Stderr, "stderr noise line should never reset watchdog")
	for i := 0; i < 40; i++ {
		fmt.Printf("noise log line %d without valid frame\n", i)
		fmt.Printf(`{"jsonrpc":"2.0","method":"session/update","params":{"run_id":"run_WRONG_%s","seq":%d}}`+"\n", runID, i)
		time.Sleep(40 * time.Millisecond)
	}
}

func runEscapedGrandchild(sc Scenario) {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(2)
	}
	cmd := exec.Command(exe, "--fake-role=intermediate")
	cmd.Env = os.Environ()
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "spawn intermediate failed: %v\n", err)
		os.Exit(2)
	}
	_ = cmd.Wait()
	// Intermediate spawned a Setsid grandchild and exited; root hangs printing noise until watchdog terminates tree.
	runNoiseHang()
}

func runIntermediate() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(2)
	}
	devNull, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		os.Exit(2)
	}
	cmd := exec.Command(exe, "--fake-role=grandchild")
	cmd.Env = os.Environ()
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		os.Exit(2)
	}
	// Exit intermediate immediately so grandchild is reparented to PID 1 (launchd) in its own session/PGID.
	os.Exit(0)
}

func runGrandchild() {
	sc := loadScenario()
	if sc.WorktreePath != "" {
		f, err := os.Open(filepath.Join(sc.WorktreePath, "keepalive.txt"))
		if err == nil {
			defer func() { _ = f.Close() }()
		}
	}
	if sc.GrandchildPIDF != "" {
		_ = os.WriteFile(sc.GrandchildPIDF, []byte(strconv.Itoa(os.Getpid())), 0o600)
	}
	// Stay alive until SIGTERM/SIGKILL arrives from proctree.
	for {
		time.Sleep(500 * time.Millisecond)
	}
}

func runSeatbeltGrandchildWrite(sc Scenario) {
	// Drain stdin cleanly as codex does.
	_, _ = io.ReadAll(os.Stdin)
	exe, err := os.Executable()
	if err != nil {
		os.Exit(2)
	}
	cmd := exec.Command(exe, "--fake-role=write-probe")
	cmd.Env = os.Environ()
	out, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "grandchild write failed: %v (%s)\n", err, strings.TrimSpace(string(out)))
		fmt.Printf(`{"type":"turn.failed","run_id":%q,"error":"sandbox_blocked"}`+"\n", os.Getenv("LINGER_RUN_ID"))
		os.Exit(1)
	}
	fmt.Printf(`{"type":"turn.completed","run_id":%q}`+"\n", os.Getenv("LINGER_RUN_ID"))
}

func runWriteProbe() {
	sc := loadScenario()
	target := filepath.Join(sc.WorktreePath, "unauthorized_write.txt")
	if err := os.WriteFile(target, []byte("forbidden write\n"), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func runAgyStayRunning(sc Scenario) {
	runID := os.Getenv("LINGER_RUN_ID")
	fmt.Printf(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"run_id":%q}}`+"\n", runID)
	fmt.Printf(`{"jsonrpc":"2.0","id":2,"result":{"sessionId":"sess_%s"}}`+"\n", runID)

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, `"session/prompt"`) {
			break
		}
	}
	// Periodically emit valid frames until stdin closes or signal kills us.
	done := make(chan struct{})
	go func() {
		_, _ = io.ReadAll(os.Stdin)
		close(done)
	}()
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			fmt.Printf(`{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}` + "\n")
			return
		case <-ticker.C:
			if sc.WaitFile != "" {
				if _, err := os.Stat(sc.WaitFile); err == nil {
					fmt.Printf(`{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}` + "\n")
					return
				}
			}
			fmt.Printf(`{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess_%s","status":"working"}}`+"\n", runID)
		}
	}
}

func runAgyInteraction(sc Scenario) {
	runID := os.Getenv("LINGER_RUN_ID")
	sessID := "sess_" + runID
	fmt.Printf(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"run_id":%q}}`+"\n", runID)
	fmt.Printf(`{"jsonrpc":"2.0","id":2,"result":{"sessionId":%q}}`+"\n", sessID)

	toolCallID := "interaction_confirm_1"
	reqKind := "execute"
	if sc.UnknownPermOnly {
		toolCallID = "perm_custom_1"
		reqKind = "unknown_perm_kind"
	}

	permReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      77,
		"method":  "session/request_permission",
		"params": map[string]any{
			"sessionId":  sessID,
			"toolCallId": toolCallID,
			"kind":       reqKind,
			"_meta": map[string]any{
				"agy.security.warning": "Security warning " + sc.SecretNote,
			},
			"options": []map[string]any{
				{"optionId": "allow_once", "name": "Allow once", "kind": "allow"},
				{"optionId": "deny", "name": "Deny", "kind": "reject"},
			},
		},
	})
	fmt.Println(string(permReq))

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := scanner.Text()
		var msg map[string]any
		if json.Unmarshal([]byte(line), &msg) != nil {
			continue
		}
		if res, ok := msg["result"].(map[string]any); ok {
			if out, ok := res["outcome"].(map[string]any); ok {
				opt, _ := out["optionId"].(string)
				fmt.Printf(`{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":%q,"approved_option":%q}}`+"\n", sessID, opt)
				fmt.Printf(`{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}` + "\n")
				return
			}
		}
	}
}

func runAgySemanticFailure() {
	runID := os.Getenv("LINGER_RUN_ID")
	sessID := "sess_" + runID
	fmt.Printf(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"run_id":%q}}`+"\n", runID)
	fmt.Printf(`{"jsonrpc":"2.0","id":2,"result":{"sessionId":%q}}`+"\n", sessID)
	fmt.Printf(`{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":%q,"text":"Failed to rebuild agent: stale state"}}`+"\n", sessID)
	// Follow up with normal end_turn and exit 0 (R5-09: must still be latched as failure!).
	fmt.Printf(`{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}` + "\n")
	os.Exit(0)
}

func runCodexInitSleep(sc Scenario) {
	runID := os.Getenv("LINGER_RUN_ID")
	startNS := time.Now().UTC().UnixNano()
	sleepDur := time.Duration(sc.SleepMS) * time.Millisecond
	if sleepDur <= 0 {
		sleepDur = 250 * time.Millisecond
	}
	time.Sleep(sleepDur)
	endNS := time.Now().UTC().UnixNano()

	if sc.TimingLogFile != "" {
		line := fmt.Sprintf("%s,%d,%d\n", runID, startNS, endNS)
		if f, err := os.OpenFile(sc.TimingLogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			_, _ = f.WriteString(line)
			_ = f.Close()
		}
	}

	fmt.Printf(`{"type":"session.started","run_id":%q,"thread_id":"thr_%s"}`+"\n", runID, runID)
	fmt.Printf(`{"type":"turn.completed","run_id":%q,"thread_id":"thr_%s"}`+"\n", runID, runID)
}

func runCodexOK() {
	_, _ = io.ReadAll(os.Stdin)
	runID := os.Getenv("LINGER_RUN_ID")
	fmt.Printf(`{"type":"turn.completed","run_id":%q,"thread_id":"thr_%s"}`+"\n", runID, runID)
}

func runDefaultOK() {
	runID := os.Getenv("LINGER_RUN_ID")
	fmt.Printf(`{"status":"ok","run_id":%q}`+"\n", runID)
}
