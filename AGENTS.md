# Agent guidance

## Workspace and crate scope

The Rust 2024 workspace contains `crates/syswatch-core` for telemetry,
`crates/syswatch-daemon` for foreground sampling, and `crates/syswatch-cli` for status,
process-ranking, and advisory findings output. The core exposes system collection, bounded process
history, socket path resolution, snapshot data types, text reporting, and
advisory findings and eligibility through `src/collector.rs`, `src/detector.rs`, `src/tree.rs`, `src/findings.rs`,
`src/eligibility.rs`, `src/history.rs`, `src/ipc.rs`, `src/preflight.rs`, `src/action.rs` (the typed
action service that requests at most one SIGTERM after a fresh allowed preflight), `src/alerts.rs`
(alert eligibility policy), `src/snapshot.rs`,
and `src/report.rs`.
The CLI modules are `src/args.rs`, `src/client.rs`, `src/output.rs`, and `src/main.rs`.
The core's `examples/snapshot.rs` prints one diagnostic snapshot and
`examples/tree_bench.rs` times tree evaluation over a synthetic forest. See `README.md`
for setup, and `docs/architecture.md` for the example and the module map.

## Architecture boundary

Keep the Rust core independent of Kitty rendering, daemon runtime, and CLI
frameworks unless a scoped issue changes that architecture.

## Build and validation

Use Rust stable. Run these commands from the workspace root:

```sh
cargo build --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
python3 -m unittest discover -s kitty -t kitty -p 'test_*.py'
python3 -m unittest discover -s tests -t tests -p 'test_*.py'
```

Add or update relevant tests for behavior changes. CI runs formatting, Clippy,
tests, the Python client suite, and the installer suite (Python 3.15) on
Ubuntu 24.04; it does not run a separate build job.

One version governs the workspace: the `[workspace.package] version` in the root
manifest, which every crate inherits. `wok --version` and the daemon startup
line both read it, so a release changes one value. Releases are tags of the form
`vMAJOR.MINOR.PATCH`; pushing one makes `.github/workflows/release.yml` create a
GitHub release with generated notes. That workflow is the only publisher.

The Python suite is part of the gate. It runs headless and must stay standard
library only. It must not require Kitty, a display, a running daemon, the
user's socket path, or network access; use fakes and temporary sockets. The
installer suite stubs the download and uses a temporary `HOME`. It is the only
suite that runs a subprocess. Behavior that needs a real Kitty session
(rendering, repaint cadence, themes, single-tab visibility, config reload) is
verified by the manual checklist in `docs/kitty-adapter.md` and recorded in the
pull request, never by a skipped test.

## Data semantics

Memory fields and process memory use bytes. Usage fields are percentages.
A tree's summed RSS is a plain sum over validated members, is not de-duplicated,
and is not reclaimable memory. `MemorySnapshot` reports occupied physical RAM,
not macOS memory pressure.
The first CPU sample is a warm-up and is not representative; CPU sampling
requires an interval between refreshes. Per-process CPU can exceed 100% when a
process uses multiple cores. Process identity is `(pid, start_time_secs)`;
operating systems reuse PIDs. A finding reference is `pid-start_time_secs-kind`; `wok inspect`
matches the full identity, so a reference cannot select a process whose PID was reused. The command is
read-only and performs no process action. Process names use lossy decoding and may contain
replacement characters.
Process provenance is collector advisory metadata keyed by `(pid, start_time_secs)`;
`None` means denied or unavailable. A bounded argument prefix (at most 8 arguments,
512 bytes) is inspected during collection solely to classify a recognized service
role; only a closed role enum and an optional port hint are retained in provenance;
no argument string, path, or full command line is retained, exposed, or serialized.
Environment variables are not collected. Provenance is not
serialized. The daemon stores each scan's provenance with that scan's processes
(`ProcessScan`), so in-daemon preflight observes one scan. Provenance never
crosses the socket: a separate reply could read a newer scan than the processes
it describes. Session evidence is also collector advisory metadata keyed by
`(pid, start_time_secs)`. It carries process group, controlling terminal and
terminal foreground group, contains no argv or environment data, and never
crosses the socket. A parent relationship is trustworthy only when the parent's
start time comes from the same scan. A zero start time is an unverifiable identity:
advisory findings and eligibility exclude it, while read-only telemetry still
shows it. A matching PID or program label does not validate identity.

Listener metadata is also collector advisory metadata keyed by
`(pid, start_time_secs)`: a closed port and bind scope observed on a slow cadence,
never a connection, peer, path, or socket inode. One pass reads at most 64
candidate identities — those with a recognized service role — and retains at
most 4 endpoints per identity, dropping port 0. The pass runs at most once per
60-second listener interval on the daemon main loop, never on a process scan or
a `suggestions` request; a pass slower than the interval is not retried early.
The probe is macOS-only and other platforms yield no observation. A `None`
observation means never probed or unreadable; `Some` with no endpoints means
read and not listening. Listener metadata is never serialized and never crosses
the socket.

The daemon evaluates advisory findings during process sampling and serves the
most recent cached result through the read-only `suggestions` request. Requests
never recompute findings. The reply carries finding identity, confidence,
timestamps, explanation, and aggregate numeric evidence only; it contains no
process names, paths, argv, or environment data. The `tree` kind describes a
sustained idle subtree; it is advisory and never action-eligible. Its evidence
carries aggregate counts only, with no member identities. The `abandonment` kind
describes a long-lived idle tree with a corroborated parent identity change or
parent loss. It is advisory and never action-eligible. Its evidence carries
aggregate counts and bytes, with no member identities, names, paths, argv or
environment data. A parent change or parent loss is evidence for review, never a
verdict about the tree. Suppression drops nested `tree` findings, drops a tree
whose root or ancestor has an abandonment finding, and drops individual `memory`
findings under a reported tree. The `dev_service` kind describes a recognized development server in a detached, unwatched context. It is advisory and never action-eligible. Its evidence splits into observed endpoint, age, context and parent signals and an inferred closed role with an optional port hint; it carries no name, path, argv, peer address or socket identity, and claims no request or usage evidence. A `dev_service` finding inside a reported tree or under an abandonment finding is dropped; memory, worker and generation findings stay.
`wok explain <pid> [--start
<secs>]` serves cached evaluation records as typed reasons; an explanation is
evidence only and never authorizes a process action.

Dismissals of advisory findings are reachable through `wok dismiss <reference>`,
but are in-memory and daemon-lifetime only; a
daemon restart clears them. A dismissal is keyed by the complete finding
identity `(pid, start_time_secs, kind)` and expires when that
`(pid, start_time_secs)` is absent from a process sample, so a reused PID never
inherits a dismissal. The registry is bounded. The cached findings stay raw;
only the served suggestions view omits dismissed findings.

Alert eligibility state is in-memory and daemon-lifetime only. A finding absent
from a process tick loses its cooldown, so its return alerts as new.
`alert_events()` holds only the events of the latest tick that carried
suggestions, is never sent on the wire, and is replaced on the next such tick.
A consumer that polls slower than the process tick misses intermediate events.

The Kitty adapter caches `status` and `suggestions` in memory and refreshes
them from a main-loop timer chain with nonblocking socket requests and no Python
threads; drawing hooks only read the immutable cached view. The redraw timer is an isolated capability-checked shim,
and without it updates occur only on Kitty-driven redraws.

The daemon also checks, once at startup and then once every 24 hours, whether a
newer release is published. The check runs on its own detached thread with a
3-second bound, never on the sampling path, the reply path, or the Kitty redraw
timer chain, and it never blocks the main loop. Every failure is silent: no
output, no retry before the next interval. The request carries a fixed user agent
and the release feed URL, nothing about the machine, and sends no telemetry.
`status` reports the result as the additive optional `update` field, and the
adapter shows one caret. Dismissal is a one-key file owned by the core, written by
`wok update dismiss` and re-read once per process tick; the daemon holds it
in memory otherwise. A dismissal hides the notice until a newer release appears.
`WOK_DISABLE_UPDATE_CHECK` turns the check off. The check requests no process
action and never authorizes one.

## Process lifecycle policy

The crate does not declare a process stale and never forces termination. It requests a signal only through the action service, and only for one explicitly confirmed finding identity. Advisory findings never request one. Any future
stale-process detection must use evidence. Parent PID 1 alone does not show
that a process is abandoned. Process termination requires explicit safeguards
and confirmation. Advisory findings describe observed evidence and never
authorize a process action. Report eligibility and action eligibility are
separate. Report eligibility decides whether a process may appear in a read-only
finding; action eligibility decides whether a later advisory rule may consider
it. A finding kind declares action eligibility: only `memory` is eligible, and
new kinds, including `tree`, `abandonment` and `dev_service`, default to false. Action eligibility reads no CPU,
memory, or lifetime signal, and unknown terminal association does not mean detached.
A zero start time is insufficient identity for advice; `Unknown` there is not
evidence that the process is abandoned. A preflight assessment decides only
whether a later confirmation may be offered; it sends no signal and is never
permission to act.

The action service in `src/action.rs` takes one finding identity, an admitted
preflight result, and a delivery-time observation. It runs the preflight rules
again at delivery, requires the target's owner UID to equal the caller's UID
(the caller supplies its real UID), then calls an injected sender at most once. The only signal
it can request is one SIGTERM. A requested signal is not an exit: the outcome
records only that the request was accepted. The check-to-signal window is not
atomic on macOS, which has no `pidfd`; the kernel applies the signal to
whichever process holds the PID at delivery. Prohibited: SIGKILL, retry,
escalation, force, sudo, bulk actions, and advisor-triggered actions. Admission
by preflight is not permission for any of them.

`wok close` is the only command that may lead to a signal. It requires an interactive terminal
and an exact `yes` at the prompt. Background sampling, advisory findings, the release check, and
Kitty rendering stay read-only; the release check makes the one documented outbound request and
nothing else leaves the machine. A requested signal is not an exit: report it as a request, never as
a confirmed exit.

## Change discipline

Keep diffs narrowly scoped and do not modify unrelated files. Describe
tradeoffs in pull requests. Add a dependency only for a scoped issue.
