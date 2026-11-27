package pool

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/moretea-egg/linger-runner/internal/state"
)

// IsPortAvailableOnHost checks whether TCP 127.0.0.1:port can be bound right now.
func IsPortAvailableOnHost(port int) bool {
	if port < 1024 || port > 65535 {
		return false
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// PortManager inspects and safely releases ticket port allocations.
type PortManager struct {
	store *state.Store
}

// NewPortManager creates a PortManager bound to store.
func NewPortManager(store *state.Store) *PortManager {
	return &PortManager{store: store}
}

// ListAllocations returns all persisted port_allocations ordered by port number.
func (pm *PortManager) ListAllocations(ctx context.Context) ([]state.PortAllocationRecord, error) {
	snap, err := pm.store.GetPoolSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return snap.PortAllocations, nil
}

// ReleaseTicketPorts releases non-frozen ports owned by ticketID only after exit is proven.
func (pm *PortManager) ReleaseTicketPorts(ctx context.Context, ticketID string, exitProven bool) error {
	if !exitProven {
		return state.ErrExitProofRequiredForRelease
	}
	if strings.TrimSpace(ticketID) == "" {
		return fmt.Errorf("ticket_id is required")
	}

	tx, err := pm.store.BeginImmediate(ctx)
	if err != nil {
		return fmt.Errorf("begin immediate ReleaseTicketPorts: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM tickets WHERE ticket_id = ?`, ticketID).Scan(&status); err != nil {
		return fmt.Errorf("query ticket %s: %w", ticketID, err)
	}
	if status == state.StatusFrozen {
		return fmt.Errorf("%w: ticket %s is frozen", state.ErrPortFrozen, ticketID)
	}

	var activeUnproven int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM runs
		WHERE ticket_id = ? AND active_slot_held = 1 AND liveness != 'exit_proven'`, ticketID).Scan(&activeUnproven); err != nil {
		return fmt.Errorf("check unproven runs for %s: %w", ticketID, err)
	}
	if activeUnproven > 0 {
		return fmt.Errorf("%w: ticket %s still has active unproven run", state.ErrExitProofRequiredForRelease, ticketID)
	}

	var frozenCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM port_allocations WHERE ticket_id = ? AND state = 'frozen'`, ticketID).Scan(&frozenCount); err != nil {
		return fmt.Errorf("check frozen ports for %s: %w", ticketID, err)
	}
	if frozenCount > 0 {
		return fmt.Errorf("%w: ticket %s has frozen port allocations", state.ErrPortFrozen, ticketID)
	}

	ts := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `
		UPDATE port_allocations
		SET state = 'released',
			holder_run_id = NULL,
			released_at = ?
		WHERE ticket_id = ? AND state != 'released'`, ts, ticketID); err != nil {
		return fmt.Errorf("release ports for %s: %w", ticketID, err)
	}

	return tx.Commit()
}
