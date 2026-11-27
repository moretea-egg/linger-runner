# linger-runner

Deterministic execution kernel and `03` explicit state layer for DevScheduler r5 (`module github.com/moretea-egg/linger-runner`, Go `1.25.6`, `darwin/arm64`).

## Architecture Boundaries (Decisions D1–D5)

- **D1 (Single Static Binary)**: Go (`1.25.6`, `darwin/arm64`) with strictly minimal dependencies (`modernc.org/sqlite`, `golang.org/x/sys`, Go stdlib).
- **D2 (Repository Separation)**: Standalone runner codebase separated from `moretea-egg/linger-hq` (ledger/docs only) and business repositories.
- **D3 (Defense in Depth)**: Startup `/usr/bin/sandbox-exec` Seatbelt canary probe + Profile A/B isolation, 4-level command/binary/argument allowlist, canonical `EvalSymlinks` path containment, and APFS CoW `.env*` cloning.
- **D4 (Non-Resident CLI + WAL + Per-Run Supervisor)**: Short-lived CLI invocations backed by SQLite WAL (`SetMaxOpenConns(1)`, `BEGIN IMMEDIATE`, `busy_timeout=5000`, `synchronous=FULL`, `foreign_keys=ON`) launching `Setsid` `supervise` processes with `0600` UDS control channels.
- **D5 (Outbox Foundation)**: Secret-scanned `ledger_outbox` persistence (including immediate freeze escalations) and `<!-- linger-event-key:... -->` marker helpers (GitHub projection executes in M2).

## Milestone Status

> **Acceptance Suite Note**: `R5-03`–`R5-10`, `R5-14`, and `R5-15` (plus Seatbelt canary, `unix.Flock`, Darwin `sysctl`/`lsof` `ExitProof`, schema integrity, and CLI smoke tests) are **implemented and passing at M1**. `R5-01`, `R5-02`, `R5-11`–`R5-13`, `R5-16`, and `R5-17` remain scheduled for M2.

| Milestone | Scope | Status |
| --- | --- | --- |
| **M0** | Repo skeleton, `schemas/policy.r5.json` (`sha256` verified), SQLite WAL DDL + `v_ticket_state_27`, state transition validator, Phase A atomic admission + idempotency, deduplicated dual counters, canonical path guard, APFS CoW `.env*` clone + secret scanner, dirty worktree guard, Seatbelt canary, `unix.Flock`, sanitized `ledger_outbox` foundation | **Implemented** |
| **M1** | 4-level command/binary/argument allowlist & Profile B Seatbelt (`R5-05`), Phase A worktree lease/port/4-slot ACP pool + FIFO queue & `CODEX_HOME` `unix.Flock` (`R5-06`, `R5-07`, `R5-15`), Darwin `sysctl`/`lsof` `ExitProof` process-tree tracking & fail-closed freeze (`R5-04`), 120s valid-frame watchdog, `0600` UDS 5-tuple human receipt injection (`R5-08`), crash recovery (`recover`), `agy acp` semantic failure latch (`R5-09`), `codex`/`pi`/`code_analysis` adapters, CLI (`admit-and-run`, `supervise`, `submit-human-receipt`, `verify-exit`, `recover`, `status --pool`) | **Implemented** |
| **M2** | Jev `LocalRuleRouter` shadow mode (`route-shadow`), `run-4b` counterfactual repair verification + static quality gates, Stage 5 cross-family eligibility (`stage5_eligibility`), `sync-ledger` outbox delivery & `close-gate` (`R5-01`, `R5-02`, `R5-11`–`R5-13`, `R5-16`, `R5-17`) | Planned |
| **M3** | End-to-end isolated trial runs (`1` complex frontend + `1` standard ticket) to `closed` | Planned |

## Repository Layout

- `cmd/linger-runner/main.go`: CLI entry point
- `internal/cli/`: Deterministic JSON subcommands (`version`, `init-db`, `preflight`, `admit-and-run`, `supervise`, `submit-human-receipt`, `verify-exit`, `recover`, `status`, M2 `not_implemented` stubs)
- `internal/state/`: Embedded `schema.sql`, SQLite WAL store, `v_ticket_state_27`, `AllowedTransitions`, Phase A admission + resource reservation (`Admit`), interaction persistence, dual counters
- `internal/isolation/`: `pathguard.go`, APFS `unix.Clonefile` `.env*` isolator + `ScanForSecrets`, non-forced `SafeRemoveWorktree`
- `internal/sandbox/`: 4-level binary/arg allowlist (`allowlist.go`), Seatbelt Profile A/B generator & live `/usr/bin/sandbox-exec` canary probe
- `internal/pool/`: Shared 4-slot ACP pool + FIFO wait queue (`acp_pool.go`), port allocations (`ports.go`), `unix.Flock` + `CODEX_HOME` startup lock (`flock.go`, `codex_lock.go`)
- `internal/proctree/`: Darwin `sysctl(KERN_PROC_ALL)` / `KERN_PROCARGS2` / `lsof` process-tree tracker, `(pid, start_time_us)` reuse guard, ordered termination & `ExitProof`
- `internal/adapters/`: Allowlist `env.go`, `agy_acp.go` (`withheldCommands: ["logout"]`, field drift normalizer, semantic failure latch, `interaction_*`), `codex.go`, `pi.go`, `code_analysis.go`
- `internal/supervisor/`: Valid-frame `watchdog.go`, `0600` UDS 5-tuple `uds.go`, detached `supervise.go`, crash-recovery `recover.go`
- `internal/outbox/`: Secret-scanned `ledger_outbox` enqueue & marker helpers
- `internal/testutil/fakecli/`: Fake CLI subprocess test binary and M1 `R5-04`–`R5-09`, `R5-15` acceptance tests
- `schemas/`: Byte-for-byte `policy.r5.json` and embedded loader

## Build, Test & Preflight

```sh
go vet ./...
go test -race -v -count=1 ./...
go build -o ./linger-runner ./cmd/linger-runner
./linger-runner version
./linger-runner preflight
./linger-runner init-db --home /tmp/linger-runner-dev
./linger-runner status --home /tmp/linger-runner-dev --pool
```
