package supervisor

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/moretea-egg/linger-runner/internal/adapters"
	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/state"
)

// Darwin sun_path limit is 104 bytes; keep direct socket bind paths <= 100 bytes.
const maxDirectUnixSocketPathBytes = 100

// HumanReceipt is the 5-tuple bound approval payload sent to `submit-human-receipt`.
type HumanReceipt struct {
	TicketID                   string `json:"ticket_id"`
	Stage                      string `json:"stage"`
	ExecutionRole              string `json:"execution_role"`
	RunID                      string `json:"run_id"`
	OriginalInteractionRequest string `json:"original_interaction_request"`
	AuthorizationRef           string `json:"authorization_ref"`
	SelectedOptionID           string `json:"selected_option_id"`
}

// UDSRequest is a single newline-delimited JSON control command over the 0600 UDS socket.
type UDSRequest struct {
	Command string        `json:"command"`
	Receipt *HumanReceipt `json:"receipt,omitempty"`
}

// UDSResponse is the JSON control reply emitted over the 0600 UDS socket.
type UDSResponse struct {
	OK        bool           `json:"ok"`
	Status    string         `json:"status"`
	Code      string         `json:"code,omitempty"`
	Error     string         `json:"error,omitempty"`
	RunStatus map[string]any `json:"run_status,omitempty"`
}

// ResolveSocketPath determines the logical <runCtlDir>/<run_id>.sock path and, if
// it exceeds Darwin's 104-byte sun_path limit (common inside deep t.TempDir paths),
// creates a deterministic 0700 short bind directory under /tmp and symlinks logicalPath -> bindPath.
func ResolveSocketPath(runCtlDir, runID string) (logicalPath, bindPath string, cleanup func(), err error) {
	if strings.TrimSpace(runCtlDir) == "" || strings.TrimSpace(runID) == "" {
		return "", "", nil, fmt.Errorf("runCtlDir and runID are required")
	}
	if err := os.MkdirAll(runCtlDir, 0o700); err != nil {
		return "", "", nil, fmt.Errorf("mkdir run-ctl %s: %w", runCtlDir, err)
	}
	_ = os.Chmod(runCtlDir, 0o700)

	canonDir, err := isolation.CanonicalPath(runCtlDir)
	if err != nil {
		return "", "", nil, fmt.Errorf("canonical run-ctl %s: %w", runCtlDir, err)
	}
	logicalPath = filepath.Join(canonDir, runID+".sock")
	if len(logicalPath) <= maxDirectUnixSocketPathBytes {
		return logicalPath, logicalPath, func() {
			_ = os.Remove(logicalPath)
		}, nil
	}

	dirSum := sha256.Sum256([]byte(canonDir))
	runSum := sha256.Sum256([]byte(runID))
	shortDir := filepath.Join("/tmp", fmt.Sprintf("lr-%d-%s", os.Getuid(), hex.EncodeToString(dirSum[:])[:12]))
	if err := os.MkdirAll(shortDir, 0o700); err != nil {
		return "", "", nil, fmt.Errorf("mkdir short uds dir %s: %w", shortDir, err)
	}
	_ = os.Chmod(shortDir, 0o700)

	bindPath = filepath.Join(shortDir, hex.EncodeToString(runSum[:])[:16]+".sock")
	cleanup = func() {
		_ = os.Remove(logicalPath)
		_ = os.Remove(bindPath)
	}
	return logicalPath, bindPath, cleanup, nil
}

// InteractionDeliverer injects a validated selectedOptionID into the live supervised
// worker stdin for the pending interaction identified by toolCallID.
type InteractionDeliverer func(ctx context.Context, toolCallID, selectedOptionID string) error

// ControlServer serves 0600 UDS status, stop, and 5-tuple submit-human-receipt commands
// for a single active supervised run.
type ControlServer struct {
	store       *state.Store
	runID       string
	logicalPath string
	bindPath    string
	cleanupPath func()
	listener    net.Listener
	deliverFn   InteractionDeliverer
	stopFn      func()
	statusFn    func() map[string]any

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// StartControlServer binds a 0600 Unix Domain Socket for runID inside runCtlDir.
func StartControlServer(
	ctx context.Context,
	store *state.Store,
	runCtlDir string,
	runID string,
	deliverFn InteractionDeliverer,
	stopFn func(),
	statusFn func() map[string]any,
) (*ControlServer, error) {
	logicalPath, bindPath, cleanupFn, err := ResolveSocketPath(runCtlDir, runID)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(bindPath)
	_ = os.Remove(logicalPath)

	ln, err := net.Listen("unix", bindPath)
	if err != nil {
		cleanupFn()
		return nil, fmt.Errorf("listen unix %s: %w", bindPath, err)
	}
	if err := os.Chmod(bindPath, 0o600); err != nil {
		_ = ln.Close()
		cleanupFn()
		return nil, fmt.Errorf("chmod 0600 %s: %w", bindPath, err)
	}
	if logicalPath != bindPath {
		if err := os.Symlink(bindPath, logicalPath); err != nil {
			_ = ln.Close()
			cleanupFn()
			return nil, fmt.Errorf("symlink %s -> %s: %w", logicalPath, bindPath, err)
		}
	}

	srv := &ControlServer{
		store:       store,
		runID:       runID,
		logicalPath: logicalPath,
		bindPath:    bindPath,
		cleanupPath: cleanupFn,
		listener:    ln,
		deliverFn:   deliverFn,
		stopFn:      stopFn,
		statusFn:    statusFn,
	}

	srv.wg.Add(1)
	go srv.acceptLoop(ctx)
	return srv, nil
}

// SocketPath returns the logical socket path under run-ctl/<run_id>.sock.
func (s *ControlServer) SocketPath() string {
	return s.logicalPath
}

// BindPath returns the physical socket path bound on disk (checked for 0600 permissions).
func (s *ControlServer) BindPath() string {
	return s.bindPath
}

func (s *ControlServer) acceptLoop(ctx context.Context) {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { _ = c.Close() }()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *ControlServer) handleConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	if !scanner.Scan() {
		writeUDSResp(conn, UDSResponse{OK: false, Status: "error", Code: "empty_request", Error: "empty UDS request"})
		return
	}
	var req UDSRequest
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		writeUDSResp(conn, UDSResponse{OK: false, Status: "error", Code: "invalid_json", Error: err.Error()})
		return
	}

	switch req.Command {
	case "status":
		var st map[string]any
		if s.statusFn != nil {
			st = s.statusFn()
		}
		writeUDSResp(conn, UDSResponse{OK: true, Status: "ok", RunStatus: st})
	case "stop":
		if s.stopFn != nil {
			s.stopFn()
		}
		writeUDSResp(conn, UDSResponse{OK: true, Status: "ok", Code: "stop_requested"})
	case "submit-human-receipt":
		if req.Receipt == nil {
			writeUDSResp(conn, UDSResponse{OK: false, Status: "error", Code: "missing_receipt", Error: "receipt payload is required"})
			return
		}
		resp := s.handleHumanReceipt(ctx, *req.Receipt)
		writeUDSResp(conn, resp)
	default:
		writeUDSResp(conn, UDSResponse{OK: false, Status: "error", Code: "unknown_command", Error: fmt.Sprintf("unknown command %q", req.Command)})
	}
}

func (s *ControlServer) handleHumanReceipt(ctx context.Context, receipt HumanReceipt) UDSResponse {
	recordRejection := func(ticketID, code, msg string) UDSResponse {
		if s.store != nil && strings.TrimSpace(ticketID) != "" {
			rID := s.runID
			_ = s.store.RecordRunEvent(ctx, ticketID, &rID, "INTERACTION_RECEIPT_REJECTED", nil, nil, map[string]any{
				"code":    code,
				"error":   msg,
				"receipt": receipt,
			})
		}
		return UDSResponse{OK: false, Status: "error", Code: code, Error: msg}
	}

	run, err := s.store.GetRun(ctx, s.runID)
	if err != nil {
		return UDSResponse{OK: false, Status: "error", Code: "run_not_found", Error: err.Error()}
	}
	ticket, err := s.store.GetTicketState27(ctx, run.TicketID)
	if err != nil {
		return UDSResponse{OK: false, Status: "error", Code: "ticket_not_found", Error: err.Error()}
	}

	// 1. Validate live 5-tuple binding against the active run.
	if receipt.RunID != run.RunID ||
		receipt.TicketID != run.TicketID ||
		receipt.Stage != run.Stage ||
		receipt.ExecutionRole != run.ExecutionRole ||
		strings.TrimSpace(receipt.OriginalInteractionRequest) == "" {
		return recordRejection(run.TicketID, "five_tuple_mismatch", fmt.Sprintf(
			"5-tuple mismatch: receipt=(%s,%s,%s,%s,%s) active=(%s,%s,%s,%s)",
			receipt.TicketID, receipt.Stage, receipt.ExecutionRole, receipt.RunID, receipt.OriginalInteractionRequest,
			run.TicketID, run.Stage, run.ExecutionRole, run.RunID,
		))
	}

	// 2. Validate active authorization_ref.
	authRef := strings.TrimSpace(receipt.AuthorizationRef)
	if authRef == "" || (authRef != run.AuthorizationRef && authRef != ticket.AuthorizationRef) {
		return recordRejection(run.TicketID, "invalid_authorization_ref", fmt.Sprintf(
			"authorization_ref %q does not match active authorization", receipt.AuthorizationRef,
		))
	}

	// 3. Verify run is actually awaiting_human and live.
	if ticket.Status != state.StatusAwaitingHuman || run.Liveness != state.LivenessRunning {
		return recordRejection(run.TicketID, "run_not_awaiting_human", fmt.Sprintf(
			"run %s status=%s liveness=%s cannot accept interaction receipt", run.RunID, ticket.Status, run.Liveness,
		))
	}

	// 4. Lookup pending interaction_requests row matching original_interaction_request.
	pending, err := s.store.GetPendingInteraction(ctx, run.RunID, receipt.OriginalInteractionRequest)
	if err != nil {
		if errors.Is(err, state.ErrInteractionNotFound) {
			return recordRejection(run.TicketID, "interaction_not_found_or_expired", "pending interaction not found or already resolved/expired")
		}
		return recordRejection(run.TicketID, "interaction_lookup_failed", err.Error())
	}

	if pending.TicketID != receipt.TicketID || pending.Stage != receipt.Stage || pending.ExecutionRole != receipt.ExecutionRole {
		return recordRejection(run.TicketID, "interaction_binding_mismatch", "interaction record does not match 5-tuple")
	}

	// 5. Verify selected_option_id is strictly in offered options (no freestyle text overrides).
	var offered []adapters.PermissionOption
	if err := json.Unmarshal([]byte(pending.AllowedOptionsJSON), &offered); err != nil {
		return recordRejection(run.TicketID, "corrupt_allowed_options", err.Error())
	}
	optionAllowed := false
	for _, opt := range offered {
		if opt.OptionID == receipt.SelectedOptionID && opt.OptionID != "" {
			optionAllowed = true
			break
		}
	}
	if !optionAllowed {
		return recordRejection(run.TicketID, "option_not_offered", fmt.Sprintf("selected_option_id %q is not in offered options", receipt.SelectedOptionID))
	}

	// 6. Deliver choice to live worker stdin first so dead stdio pipes fail before DB state returns to running.
	if s.deliverFn == nil {
		return recordRejection(run.TicketID, "no_live_stdin_pipe", "supervisor has no active worker stdio delivery channel")
	}
	if err := s.deliverFn(ctx, pending.ToolCallID, receipt.SelectedOptionID); err != nil {
		return recordRejection(run.TicketID, "stdin_delivery_failed", err.Error())
	}

	receiptBytes, _ := json.Marshal(receipt)
	if err := s.store.ResolveInteractionRequest(ctx, pending.InteractionID, run.TicketID, run.RunID, receipt.SelectedOptionID, string(receiptBytes), authRef); err != nil {
		return recordRejection(run.TicketID, "resolve_interaction_failed", err.Error())
	}

	return UDSResponse{
		OK:     true,
		Status: "ok",
		Code:   "interaction_resumed",
		RunStatus: map[string]any{
			"ticket_id":          run.TicketID,
			"run_id":             run.RunID,
			"interaction_id":     pending.InteractionID,
			"tool_call_id":       pending.ToolCallID,
			"selected_option_id": receipt.SelectedOptionID,
			"ticket_status":      state.StatusRunning,
		},
	}
}

// Close closes the UDS listener, waits for active handlers, and cleans up socket files.
func (s *ControlServer) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	err := s.listener.Close()
	s.wg.Wait()
	if s.cleanupPath != nil {
		s.cleanupPath()
	}
	return err
}

func writeUDSResp(conn net.Conn, resp UDSResponse) {
	raw, _ := json.Marshal(resp)
	_, _ = conn.Write(append(raw, '\n'))
}

// SendUDSCommand connects to a run's 0600 control socket and sends one command.
func SendUDSCommand(ctx context.Context, runCtlDir, runID string, req UDSRequest) (UDSResponse, error) {
	if strings.TrimSpace(runCtlDir) == "" || strings.TrimSpace(runID) == "" {
		return UDSResponse{}, fmt.Errorf("runCtlDir and runID are required")
	}
	sockPath := filepath.Join(runCtlDir, runID+".sock")
	if resolved, err := filepath.EvalSymlinks(sockPath); err == nil {
		sockPath = resolved
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return UDSResponse{}, fmt.Errorf("dial UDS %s: %w", sockPath, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	raw, err := json.Marshal(req)
	if err != nil {
		return UDSResponse{}, err
	}
	if _, err := conn.Write(append(raw, '\n')); err != nil {
		return UDSResponse{}, fmt.Errorf("write UDS request: %w", err)
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	if !scanner.Scan() {
		if sErr := scanner.Err(); sErr != nil {
			return UDSResponse{}, fmt.Errorf("read UDS response: %w", sErr)
		}
		return UDSResponse{}, fmt.Errorf("empty UDS response")
	}

	var resp UDSResponse
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return UDSResponse{}, fmt.Errorf("decode UDS response: %w", err)
	}
	return resp, nil
}

// SubmitHumanReceipt validates 5-tuple human receipt fields against the persisted run/interaction
// state before forwarding over the live 0600 UDS socket (failing cleanly if supervisor/pipe is offline).
func SubmitHumanReceipt(ctx context.Context, store *state.Store, layout *state.HomeLayout, receipt HumanReceipt) (UDSResponse, error) {
	if layout == nil {
		return UDSResponse{}, fmt.Errorf("layout is required")
	}
	// Pre-check 5-tuple against DB so stale/wrong-ticket receipts still get audited cleanly even if offline.
	if store != nil && strings.TrimSpace(receipt.RunID) != "" {
		run, err := store.GetRun(ctx, receipt.RunID)
		if err != nil {
			return UDSResponse{OK: false, Status: "error", Code: "run_not_found", Error: err.Error()}, err
		}
		if receipt.TicketID != run.TicketID || receipt.Stage != run.Stage || receipt.ExecutionRole != run.ExecutionRole {
			msg := fmt.Sprintf("5-tuple mismatch against run %s: got (%s,%s,%s) want (%s,%s,%s)",
				run.RunID, receipt.TicketID, receipt.Stage, receipt.ExecutionRole,
				run.TicketID, run.Stage, run.ExecutionRole)
			rID := run.RunID
			_ = store.RecordRunEvent(ctx, run.TicketID, &rID, "INTERACTION_RECEIPT_REJECTED", nil, nil, map[string]any{
				"code":    "five_tuple_mismatch",
				"error":   msg,
				"receipt": receipt,
			})
			return UDSResponse{OK: false, Status: "error", Code: "five_tuple_mismatch", Error: msg}, errors.New(msg)
		}
	}

	resp, err := SendUDSCommand(ctx, layout.RunCtlDir, receipt.RunID, UDSRequest{
		Command: "submit-human-receipt",
		Receipt: &receipt,
	})
	if err != nil {
		return UDSResponse{OK: false, Status: "error", Code: "uds_unreachable", Error: err.Error()}, err
	}
	if !resp.OK {
		return resp, fmt.Errorf("%s: %s", resp.Code, resp.Error)
	}
	return resp, nil
}
