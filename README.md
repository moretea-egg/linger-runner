# linger-runner

Deterministic execution kernel and `03` explicit state layer for DevScheduler r5 (`module github.com/moretea-egg/linger-runner`, Go `1.25`, `darwin/arm64`).

## Architecture Boundaries (Decisions D1–D5)

- **D1 (Single Static Binary)**: Go (`1.25.6`, `darwin/arm64`) with strictly minimal dependencies (`modernc.org/sqlite`, `golang.org/x/sys/unix`, Go stdlib).
- **D2 (Repository Separation)**: Standalone runner codebase separated from `moretea-egg/linger-hq` (ledger/docs only) and business repositories.
- **D3 (Defense in Depth)**: Startup `/usr/bin/sandbox-exec` Seatbelt read-only canary probe, canonical `EvalSymlinks` path containment, and APFS CoW `.env*` isolation.
- **D4 (Non-Resident CLI + WAL)**: Short-lived CLI invocations backed by SQLite WAL (`SetMaxOpenConns(1)`, `BEGIN IMMEDIATE`, `busy_timeout=5000`, `synchronous=FULL`, `foreign_keys=ON`), ready for per-run `supervise` subprocesses in M1.
- **D5 (Outbox Foundation)**: Secret-scanned `ledger_outbox` persistence and `<!-- linger-event-key:... -->` marker helpers (GitHub projection executes in M2).

## Milestone Status

> **Acceptance Suite Note**: `R5-01`–`R5-17` overall verification is **partially implemented at M0** (`R5-03`, `R5-10`, `R5-14`, Seatbelt canary, `unix.Flock`, schema integrity, and CLI smoke tests are implemented and passing; M1/M2 suites remain scheduled).

| Milestone | Scope | Status |
| --- | --- | --- |
| **M0** | Repo skeleton, `schemas/policy.r5.json` (`sha256` verified), SQLite WAL DDL + `v_ticket_state_27`, state transition validator, Phase A atomic admission + idempotency, deduplicated dual counters, canonical path guard, APFS CoW `.env*` clone + secret scanner, dirty worktree guard, Seatbelt canary, `unix.Flock`, sanitized `ledger_outbox` foundation, CLI (`version`, `init-db`, `preflight`, `status`, M1/M2 stubs) | **Implemented** |
| **M1** | `supervise` subprocesses, Darwin `sysctl`/`lsof` `ExitProof` process-tree tracking, 120s frame watchdog, 4-slot ACP pool + FIFO queue, `CODEX_HOME` lock integration, `codex`/`agy acp`/`pi` adapters, `submit-human-receipt` 5-tuple UDS injection (`R5-04`–`R5-09`, `R5-15`) | Planned |
| **M2** | Jev `LocalRuleRouter` shadow mode (`route-shadow`), `run-4b` counterfactual repair verification + static quality gates, Stage 5 cross-family eligibility, `sync-ledger` outbox delivery & `close-gate` (`R5-01`, `R5-02`, `R5-11`–`R5-13`, `R5-16`, `R5-17`) | Planned |
| **M3** | End-to-end isolated trial runs (`1` complex frontend + `1` standard ticket) to `closed` | Planned |

## Repository Layout

- `cmd/linger-runner/main.go`: CLI entry point
- `internal/cli/`: Deterministic JSON subcommands (`version`, `init-db`, `preflight`, `status`, M1/M2 `not_implemented` stubs)
- `internal/state/`: Embedded `schema.sql`, SQLite WAL store, `v_ticket_state_27`, `AllowedTransitions`, Phase A admission (`Admit`), dual counters (`RecordInfraFailure`, `RecordFixRound`)
- `internal/isolation/`: `pathguard.go`, APFS `unix.Clonefile` `.env*` isolator + `ScanForSecrets`, non-forced `SafeRemoveWorktree`
- `internal/sandbox/`: Seatbelt `.sb` profile generator & live `/usr/bin/sandbox-exec` canary probe
- `internal/pool/`: `unix.Flock` advisory locking (`TryLock`, `LockBlocking`, `LockBlockingContext`)
- `internal/outbox/`: Secret-scanned `ledger_outbox` enqueue & marker helpers
- `schemas/`: Byte-for-byte `policy.r5.json` and embedded loader

## Build, Test & Preflight

```sh
go vet ./...
go test -race -count=1 ./...
go build -o ./linger-runner ./cmd/linger-runner
./linger-runner version
./linger-runner preflight
./linger-runner init-db --home /tmp/linger-runner-dev
./linger-runner status --home /tmp/linger-runner-dev --ticket-id HQ-1
```
