//go:build darwin

package supervisor

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/moretea-egg/linger-runner/internal/pool"
	"github.com/moretea-egg/linger-runner/internal/proctree"
	"github.com/moretea-egg/linger-runner/internal/state"
)

// RecoverOptions tunes crash-recovery execution.
type RecoverOptions struct {
	StopTimings proctree.StopTimings
	SysOps      proctree.SysOps
}

// RecoveryAction summarizes the deterministic recovery disposition for one incomplete run.
type RecoveryAction struct {
	TicketID         string `json:"ticket_id"`
	RunID            string `json:"run_id"`
	SpawnIntentState string `json:"spawn_intent_state"`
	Action           string `json:"action"`
	ProofKind        string `json:"proof_kind,omitempty"`
	ExitProofRef     string `json:"exit_proof_ref,omitempty"`
	TicketStatus     string `json:"ticket_status"`
	Detail           string `json:"detail,omitempty"`
}

// Recover scans active/incomplete runs and executes the RFC §3.3 crash-recovery matrix:
//   - intent_recorded / aborted_before_spawn (process_ref IS NULL): emit not_started_confirmed and release slots.
//   - spawning_in_flight (process_ref IS NULL): NEVER assume not started -> scan host & fail-closed unverifiable -> frozen.
//   - spawned (process_ref present): verify live supervisor UDS + (pid, pgid, start_time_us); stop & prove or freeze.
func Recover(ctx context.Context, store *state.Store, layout *state.HomeLayout, opts RecoverOptions) ([]RecoveryAction, error) {
	if store == nil || layout == nil {
		return nil, fmt.Errorf("store and layout are required")
	}
	ops := opts.SysOps
	if ops == nil {
		ops = proctree.DefaultSysOps()
	}

	runs, err := store.ListActiveRuns(ctx)
	if err != nil {
		return nil, err
	}

	actions := make([]RecoveryAction, 0, len(runs))
	for _, run := range runs {
		switch run.SpawnIntentState {
		case state.SpawnIntentRecorded, state.SpawnAbortedBeforeSpawn:
			if run.ProcessRef != nil && strings.TrimSpace(*run.ProcessRef) != "" {
				// Defensive fail-closed if process_ref somehow exists without Spawned state.
				act, err := freezeUnverifiableRun(ctx, store, layout, run, ops, "unexpected process_ref in intent_recorded state")
				if err != nil {
					return actions, err
				}
				actions = append(actions, act)
				continue
			}
			epRef := fmt.Sprintf("ep_recover_not_started_%s", run.RunID)
			if run.SpawnIntentState == state.SpawnIntentRecorded {
				if err := store.AbortBeforeSpawn(ctx, run.RunID, epRef, "crash_recovery_before_spawn"); err != nil {
					return actions, fmt.Errorf("AbortBeforeSpawn %s: %w", run.RunID, err)
				}
			} else if run.Liveness != state.LivenessExitProven {
				if err := proctree.PersistExitProof(ctx, store, layout, proctree.ExitProof{
					ExitProofRef: epRef,
					RunID:        run.RunID,
					TicketID:     run.TicketID,
					ProofKind:    state.ProofKindNotStartedConfirmed,
					Census: proctree.ProcessCensus{
						SysctlSucceeded: true,
						LsofSucceeded:   true,
					},
				}); err != nil {
					return actions, err
				}
			}
			if run.WorkerCLI != nil && *run.WorkerCLI == "agy" {
				_, _, _ = pool.NewACPManager(store).ReleaseSlotWithExitProof(ctx, run.RunID)
			}
			tView, _ := store.GetTicketState27(ctx, run.TicketID)
			st := state.StatusQueued
			if tView != nil {
				st = tView.Status
			}
			actions = append(actions, RecoveryAction{
				TicketID:         run.TicketID,
				RunID:            run.RunID,
				SpawnIntentState: run.SpawnIntentState,
				Action:           "confirmed_not_started",
				ProofKind:        state.ProofKindNotStartedConfirmed,
				ExitProofRef:     epRef,
				TicketStatus:     st,
			})

		case state.SpawnInFlight:
			// RFC §3.3: spawning_in_flight with process_ref IS NULL MUST NEVER assume not started!
			// Scan host processes matching LINGER_RUN_ID / worktree_path / port, then fail-closed unverifiable -> frozen.
			act, err := freezeUnverifiableRun(ctx, store, layout, run, ops, "crash inside spawning_in_flight window without recorded process_ref")
			if err != nil {
				return actions, err
			}
			actions = append(actions, act)

		case state.Spawned:
			if run.ProcessRef == nil || strings.TrimSpace(*run.ProcessRef) == "" {
				act, err := freezeUnverifiableRun(ctx, store, layout, run, ops, "spawned run missing process_ref")
				if err != nil {
					return actions, err
				}
				actions = append(actions, act)
				continue
			}

			pid, pgid, startUS, pErr := proctree.ParseProcessRef(*run.ProcessRef)
			if pErr != nil {
				act, err := freezeUnverifiableRun(ctx, store, layout, run, ops, fmt.Sprintf("invalid process_ref: %v", pErr))
				if err != nil {
					return actions, err
				}
				actions = append(actions, act)
				continue
			}

			// Check if live supervisor UDS is reachable and the root process still matches (pid, start_time_us).
			if udsResp, uErr := SendUDSCommand(ctx, layout.RunCtlDir, run.RunID, UDSRequest{Command: "status"}); uErr == nil && udsResp.OK {
				if kp, found, lErr := proctree.LookupProcess(pid); lErr == nil && found && proctree.SameProcess(proctree.TrackedProc{PID: pid, StartTimeUS: startUS}, kp) {
					tView, _ := store.GetTicketState27(ctx, run.TicketID)
					st := state.StatusRunning
					if tView != nil {
						st = tView.Status
					}
					actions = append(actions, RecoveryAction{
						TicketID:         run.TicketID,
						RunID:            run.RunID,
						SpawnIntentState: run.SpawnIntentState,
						Action:           "healthy_live",
						TicketStatus:     st,
					})
					continue
				}
			}

			// Supervisor missing or dead: take over stop verification & ExitProof.
			wtPath := ""
			if run.WorktreePath != nil {
				wtPath = *run.WorktreePath
			}
			var ports []int
			if run.WorktreePort != nil {
				ports = append(ports, *run.WorktreePort)
			}
			proof, err := proctree.TerminateAndProve(ctx, proctree.TerminateConfig{
				RunID:        run.RunID,
				TicketID:     run.TicketID,
				RootPID:      pid,
				PGID:         pgid,
				StartTimeUS:  startUS,
				UID:          uint32(os.Getuid()),
				WorktreePath: wtPath,
				Ports:        ports,
				ForceStop:    true,
				Timings:      opts.StopTimings,
				Ops:          ops,
			})
			if err != nil {
				return actions, err
			}
			if err := proctree.PersistExitProof(ctx, store, layout, proof); err != nil {
				return actions, err
			}
			if proof.ProofKind != state.ProofKindUnverifiable {
				_ = store.TransitionTicket(ctx, run.TicketID, state.StatusRetryPending, "", "CRASH_RECOVERY_PROVEN_EXIT", &run.RunID, map[string]any{
					"exit_proof_ref": proof.ExitProofRef,
					"proof_kind":     proof.ProofKind,
				})
				if run.WorkerCLI != nil && *run.WorkerCLI == "agy" {
					_, _, _ = pool.NewACPManager(store).ReleaseSlotWithExitProof(ctx, run.RunID)
				}
			}
			tView, _ := store.GetTicketState27(ctx, run.TicketID)
			st := state.StatusFrozen
			if tView != nil {
				st = tView.Status
			}
			actions = append(actions, RecoveryAction{
				TicketID:         run.TicketID,
				RunID:            run.RunID,
				SpawnIntentState: run.SpawnIntentState,
				Action:           "recovered_spawned_tree",
				ProofKind:        proof.ProofKind,
				ExitProofRef:     proof.ExitProofRef,
				TicketStatus:     st,
			})
		}
	}

	return actions, nil
}

func freezeUnverifiableRun(
	ctx context.Context,
	store *state.Store,
	layout *state.HomeLayout,
	run state.RunRecord,
	ops proctree.SysOps,
	detail string,
) (RecoveryAction, error) {
	wtPath := ""
	if run.WorktreePath != nil {
		wtPath = *run.WorktreePath
	}
	var ports []int
	if run.WorktreePort != nil {
		ports = append(ports, *run.WorktreePort)
	}

	tracker := proctree.NewTracker(run.RunID, proctree.TrackedProc{UID: uint32(os.Getuid())}, wtPath, ports, ops)
	_, _ = tracker.Snapshot(ctx)

	census := proctree.ProcessCensus{
		TrackedDescendants: tracker.Tracked(),
		RemainingInPGID:    []int{},
		RemainingTracked:   tracker.Tracked(),
		OpenWorktreeFDs:    []proctree.OpenFDRecord{},
		PortListeners:      []proctree.PortListener{},
	}
	if _, err := ops.ListProcs(ctx); err == nil {
		census.SysctlSucceeded = true
	}
	if fds, err := ops.ScanWorktreeFDs(ctx, wtPath); err == nil {
		census.OpenWorktreeFDs = fds
		census.LsofSucceeded = true
	}
	if pls, err := ops.ScanPortListeners(ctx, ports); err == nil {
		census.PortListeners = pls
	} else {
		census.LsofSucceeded = false
	}

	proof := proctree.ExitProof{
		ExitProofRef: fmt.Sprintf("ep_unverifiable_rec_%s", run.RunID),
		RunID:        run.RunID,
		TicketID:     run.TicketID,
		ProofKind:    state.ProofKindUnverifiable,
		SignalsSent:  []proctree.SignalEvent{},
		Census:       census,
	}
	if err := proctree.PersistExitProof(ctx, store, layout, proof); err != nil {
		return RecoveryAction{}, err
	}

	return RecoveryAction{
		TicketID:         run.TicketID,
		RunID:            run.RunID,
		SpawnIntentState: run.SpawnIntentState,
		Action:           "frozen_unverifiable",
		ProofKind:        state.ProofKindUnverifiable,
		ExitProofRef:     proof.ExitProofRef,
		TicketStatus:     state.StatusFrozen,
		Detail:           detail,
	}, nil
}
