# Architecture

Part of [Watch Out Kitty](../README.md).

The Rust 2024 workspace contains `crates/syswatch-core` for telemetry,
`crates/syswatch-daemon` for foreground sampling, and `crates/syswatch-cli` for status,
process-ranking, and advisory findings output. The Rust core is independent of Kitty
rendering, daemon runtime, and CLI frameworks. The workspace uses Rust edition
2024; no numeric `rustc` version is set. Run
`cargo run -p syswatch-core --example snapshot` for one diagnostic snapshot.

## Update check

The daemon reads the build version from one workspace value and reports it in
`wok --version` and in its startup line. It checks once at startup and then
once a day whether GitHub publishes a newer release. The check runs on its own
thread and never delays sampling or a reply. It makes one bounded request with a
3-second deadline, sends no machine identifier, and stays silent on every
failure: offline, DNS failure, and rate limiting print nothing and are not
retried before the next daily check. Set `WOK_DISABLE_UPDATE_CHECK=1` to
stop the check entirely.

## Tree detector

`crates/syswatch-core/src/tree.rs` builds one validated parent/child forest from
one scan's provenance. An edge needs a parent identity from the same scan; an
unvalidated or missing parent truncates the subtree. The detector in
`detector.rs` selects user-owned roots without a controlling terminal; root
subtrees are disjoint, so each node belongs to at most one root's subtree. It derives coverage by joining member
observations on scan timestamps from bounded history; coverage starts no earlier
than the latest in-window member parent change, and a parent pid that is reused
keeps the same value, so a reparent hidden by reuse remains a limit. Evidence carries aggregate
member and root-child counts, summed resident bytes and summed CPU; summed
resident bytes are a plain sum, not reclaimable memory. Before the daemon serves
suggestions, `suppress_overlaps` drops nested tree findings, drops a tree whose
root or ancestor has an abandonment finding, drops individual memory
findings under a reported tree, and drops worker or dev-service findings whose
process lies in a reported tree or under an abandonment finding. The detector
runs on process-sampling ticks alongside the idle-memory, detached-context,
abandonment, executable-generation, duplicate-worker and development-service
detectors; a request serves the cached result and never recomputes it. See [Measurement semantics](measurements.md)
for thresholds and evidence fields.

## Abandonment detector

`IdleAbandonmentDetector` in `detector.rs` also evaluates the validated forest.
It reads parent identity transitions from bounded process history and the current
parent identity from one scan's provenance. A candidate is a reportable root with
no active terminal, a long-lived start time, and retained ticks spanning enough
time. It evaluates the current tree members across retained ticks without
recomputing membership for each tick, and it keeps the full retained window
rather than starting after a parent change, because its pre-change ticks
corroborate a parent change or loss. It needs a lifecycle signal: a resolved parent identity change or the loss
of the previous parent identity. A second observed signal must corroborate it:
sustained low CPU across the retained ticks. Signals inferred from one tick,
such as age, detached context or lingering descendants, cannot form that pair.
The detector never consults the idle-memory floor, so a small tree can qualify.
It is advisory only and never action-eligible; only `memory` is. Its evidence is
aggregate counts and bytes, with no member identities, names, paths, argv or
environment data.

## Generation detector

`ExecutableGenerationDetector` in `detector.rs` compares families observed in one
scan. Executable paths are resolved once by the daemon into sanitized family
keys, versions and roles; those values are stored per identity in bounded history
and never cross the socket. The detector groups current-scan identities by family
and owner UID, requires two distinct recognized versions in the group, and
reports identities numerically below the newest observed version. Each candidate
must also be at least 3 600 seconds old, have at least six valid observations
spanning 120 000 milliseconds, stay at or below 1.0% CPU on every retained tick,
and have a newest supporting observation within 30 000 milliseconds. Missing or
replaced executable flags attach to an otherwise qualifying finding only.
Evidence carries version strings sanitized to digits and dots and capped at 32
bytes; versions describe what was observed, never an installed or latest release.
The kind is advisory only and never action-eligible.

## Duplicate worker detector

`DuplicateWorkerDetector` in `detector.rs` groups current-scan identities by
program key, install key, role, owner UID and supervisor bucket. The bucket is
the same-scan resolved parent identity, or the session/process-group id when the
parent is unresolved; without either the identity joins no group. It reports one
finding per group, anchored at the earliest first-seen idle identity, only when
at least three members share the group, at least two are idle under the
provisional 1.0% / six-observation / 120-second floors, no member has a
controlling terminal, and supervisor or session evidence corroborates the group.
Each candidate identity gets an evaluation record, including rejections.
Evidence is numeric and categorical only: counts, booleans, a role category and
an observed span. No peer identity, path, name, session id or version crosses
the socket. The `worker` kind is advisory only and never action-eligible.

## Development service detector

`ServiceDetector` in `detector.rs` reads a closed role and optional port hint
from `ProcessProvenance.service`, and a bounded listening endpoint from
`ProcessProvenance.listeners`. It requires a provisional one-day (24-hour) age
floor, at least six observations spanning at least 120 seconds, a detached
context and no active terminal. A live, unchanged parent labelled `launchd`, `systemd` or
`init` is rejected. No memory or CPU gate applies, and no confidence `low`
report is emitted. Evidence splits into `observed` and `inferred` groups; no
name, path, argv, environment data, peer address or socket identity crosses the
socket. The kind is advisory only and never action-eligible.

## Module map

| Path | Contents |
| --- | --- |
| `crates/syswatch-core` | Telemetry library |
| `crates/syswatch-core/src/collector.rs` | System sampling |
| `crates/syswatch-core/src/provenance.rs` | Internal process provenance metadata |
| `crates/syswatch-core/src/exe_family.rs` | Sanitized executable family, version and role identification |
| `crates/syswatch-core/src/session.rs` | Collector advisory terminal and session evidence |
| `crates/syswatch-core/src/service_role.rs` | Closed development-server role classification from a bounded argument prefix |
| `crates/syswatch-core/src/listener.rs` | Bounded, identity-keyed listening-endpoint observations |
| `crates/syswatch-core/src/config.rs` | Validated monitoring intervals |
| `crates/syswatch-core/src/detector.rs` | Advisory idle memory, detached-context, idle-process-tree, idle-abandonment, executable-generation, duplicate-worker and development-service detectors |
| `crates/syswatch-core/src/tree.rs` | Validated process forest, subtree traversal, coverage and overlap suppression |
| `crates/syswatch-core/src/findings.rs` | Advisory findings, evidence, and cached suggestions payload |
| `crates/syswatch-core/src/advisory.rs` | Read-only report eligibility and attachment verdicts from one scan's evidence |
| `crates/syswatch-core/src/eligibility.rs` | Action eligibility; separate from report eligibility in `advisory.rs` |
| `crates/syswatch-core/src/evaluation.rs` | Per-process, per-detector evaluation records |
| `crates/syswatch-core/src/explain.rs` | Evidence-only explanation types |
| `crates/syswatch-core/src/history.rs` | Bounded process observation history |
| `crates/syswatch-core/src/ipc.rs` | Daemon socket path resolution |
| `crates/syswatch-core/src/lib.rs` | Public core modules and exports |
| `crates/syswatch-core/src/snapshot.rs` | CPU, memory, and process data types |
| `crates/syswatch-core/src/report.rs` | Human-readable formatting |
| `crates/syswatch-core/src/preflight.rs` | Dry-run process-action assessment and preview |
| `crates/syswatch-core/src/action.rs` | Typed action service; requests one SIGTERM after a fresh allowed preflight |
| `crates/syswatch-core/src/alerts.rs` | Alert eligibility policy with a fixed cooldown |
| `crates/syswatch-core/src/protocol.rs` | Protocol version 6: monitoring, dismiss and explain are read-only or non-action requests; close requests are the only action requests |
| `crates/syswatch-core/src/update.rs` | Release tag comparison and the one-key dismissal state file |
| `crates/syswatch-core/examples/snapshot.rs` | One-time snapshot example |
| `crates/syswatch-core/examples/tree_bench.rs` | Synthetic tree evaluation timing harness |
| `crates/syswatch-core/examples/exe_group_bench.rs` | Synthetic executable-generation and duplicate-worker timing harness |
| `crates/syswatch-core/examples/service_bench.rs` | Synthetic development-service evaluation timing harness |
| `crates/syswatch-daemon` | Foreground monitoring daemon |
| `crates/syswatch-daemon/src/action.rs` | Daemon close handler: preview and guarded confirmation from the latest scan |
| `crates/syswatch-daemon/src/clock.rs` | Interruptible monotonic clock |
| `crates/syswatch-daemon/src/ipc.rs` | Unix socket server |
| `crates/syswatch-daemon/src/scheduler.rs` | Independent sampling schedule |
| `crates/syswatch-daemon/src/dismissal.rs` | Bounded in-memory registry of dismissed advisory findings |
| `crates/syswatch-daemon/src/latest.rs` | Cached latest snapshot and advisory suggestions |
| `crates/syswatch-daemon/src/lib.rs` | Daemon lifecycle and server startup |
| `crates/syswatch-daemon/src/main.rs` | Foreground daemon entry point |
| `crates/syswatch-daemon/src/sampler.rs` | Collector, process history, and advisory evaluation |
| `crates/syswatch-daemon/src/signals.rs` | SIGINT and SIGTERM handling |
| `crates/syswatch-daemon/src/update_check.rs` | Detached daily release check and its one-line prompt |
| `crates/syswatch-daemon/tests` | End-to-end daemon and socket tests |
| `crates/syswatch-cli` | Status, process-ranking, advisory-inspection, and confirmed-close command-line client |
| `crates/syswatch-cli/src/args.rs` | Command-line argument parsing |
| `crates/syswatch-cli/src/client.rs` | Daemon IPC client |
| `crates/syswatch-cli/src/main.rs` | Command dispatch and process entry point |
| `crates/syswatch-cli/src/output.rs` | Status, process, and advisory report rendering |
| `kitty/wok_client.py` | Read-only Python client for cached status and suggestions |
| `kitty/wok_cache.py` | In-memory cache of status and suggestions, request scheduler, shared instance |
| `kitty/wok_transport.py` | Nonblocking one-request socket state machine with a whole-request deadline |
| `kitty/wok_refresh.py` | Main-loop timer chain that drives the cache; no threads |
| `kitty/wok_redraw.py` | Tab-bar repaint timer on non-public Kitty symbols, with a fallback |
| `kitty/tab_bar.py` | Installable Kitty tab bar: Kitty's tab drawing plus the CPU/RAM indicator and advisory marker |
| `kitty/wok_indicator.py` | Indicator and advisory-marker text from the cached view; pure, no I/O |
| `kitty/test_*.py` | Python client tests (`unittest`) |
| `install.sh` | `curl` installer: target detection, archive download, the two binaries, one `PATH` line |
| `tests/test_install.py` | Installer tests (`unittest`, stubbed download, temporary `HOME`) |
| `.github/workflows/ci.yml` | Ubuntu checks: Rust formatting, Clippy, build and tests, the Python suite, and the installer suite |
| `.github/workflows/release.yml` | Builds one archive per target from a `v*` tag and attaches the archives to the generated-notes release; the only publisher |
| `LICENSE` | Apache-2.0 license |
