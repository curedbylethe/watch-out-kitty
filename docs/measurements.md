# Measurement semantics

Part of [Watch Out Kitty](../README.md).

## Reading the measurements

Per-process CPU can exceed 100% when a process uses multiple cores. The first
CPU sample is not representative. Memory reports occupied physical RAM, not
macOS memory pressure. All values are point-in-time samples. Process names may
contain replacement characters and are shortened to 24 characters; finding
explanations are shortened to 160 characters. The daemon
keeps its last successful sample in memory between refreshes. The daemon exposes
cached samples through the per-user socket described above. Process data can be
older than aggregate data; the `*_updated_at_ms` fields show sample times.
`wok top` reads the cached process list and does not scan on demand. The
age line under the table (for example, `process data: 4.2 s old`) shows its age;
before the first scan it prints `process data: unavailable`. Per-process CPU
can exceed 100%; nonfinite CPU values render as `n/a`. Rows sort by the selected
key, then by PID and start time.

The collector retains best-effort process provenance keyed by process identity:
executable path, capped file name of `argv[0]`, numeric owner UID, and parent
identity. A bounded argument prefix (at most 8 arguments and 512 bytes) is
inspected during collection only to classify a closed service role; only that
role and an optional port hint are retained. No argument string, path or full
command line is exposed or serialized through snapshots or IPC. Environment
variables are not collected. Provenance is not part of `ProcessSnapshot` or the
`processes` response. The daemon keeps each scan's provenance with that scan's
processes, and preflight reads both from one scan. Provenance never crosses the
socket.

Listening-endpoint evidence is a bounded, macOS-only measurement. A separate
pass probes at most 64 identities with a recognized service role once per
60-second interval, on the daemon main loop and never on a process scan or a
`suggestions` request. At most 4 listening endpoints per identity are kept, ordered
by port, with port 0 dropped; each endpoint records only a local port and a
closed bind scope (loopback, wildcard, specific, unknown). No connection, peer
address, path, socket inode, or argument string is retained or serialized. Other
platforms return no observation. The platform reader is a thin libproc adapter;
its binary layout is checked by compile-time assertions but the syscall itself
cannot be exercised in CI, which runs on Linux. Verify the reader manually with
a local listener on macOS, as recorded in the pull request.

### Advisory findings

An advisory finding describes a process identity, finding kind, confidence,
observation time, explanation, and evidence aggregated from retained process
history samples. Evidence covers sampled CPU and memory activity; a detached
finding also records its corroborator and run length, an abandonment finding
records its classified signals and aggregates, a generation finding records
sanitized observed version strings and idle-history aggregates, a worker
finding records counts, booleans, a role category and an observed span, and a
dev-service finding records observed endpoint, age, context and parent signals
beside an inferred role and port hint. The kind is `cpu`, `memory`, `tree`,
`detached`, `abandonment`, `generation`, `worker` or `dev_service`.
Only `memory` is action-eligible; the other kinds are read-only advice.

Confidence describes evidence coverage for the finding's kind. Low means fewer
than two retained observations support the finding, or no valid measurement
exists. Medium means at least two observations support the finding, but one or
more retained observations lack a valid measurement. High means every retained
observation has a valid measurement and at least two observations are retained.
Confidence does not say whether a process is stale, safe, or safe to terminate.
A finding invites inspection.

A finding reference is `<pid>-<start_time_secs>-<kind>`. It names the same `(pid, start_time_secs)`
identity the rest of the tool uses, so a reference cannot select a process whose PID was reused.
`wok inspect` matches all three fields. A reference absent from the current reply is reported
as not found and may have expired.

The detector considers eligible processes holding at least 256 MiB, with CPU
usage at or below 1.0% across at least six valid samples spanning at least
120 seconds. The latest supporting observation must be no more than 30 seconds
old. At the default 5-second interval, the 64-observation cap permits about
315 seconds of retained evidence. The detector reports the observed span.
The detached-context detector requires a `NonInteractiveWrapper` attachment
verdict on at least 12 consecutive scans fewer than two process intervals apart
(so scheduler jitter counts but a missed tick does not), spanning at least 300
seconds. A plain `Detached` chain with no shell anywhere is a normal launchd
agent and is rejected as `NoShellWrapper`. One corroborator must accompany the
run:
sampled CPU above the 1% idle ceiling, sampled memory at or above the 256 MiB
floor, or at least 3 validated ancestry links that reach the root without a
controlling terminal. Confidence is `High` only for the ancestry-chain
corroborator and `Medium` otherwise, subject to the missing-evidence cap in
[Advisory eligibility](#advisory-eligibility).
History marks each scan whose verdict was `NonInteractiveWrapper`, within the
existing per-process observation cap. An interactive, unknown, plain detached or
missing scan ends the run, and corroborators count only inside the run.
Warm-up and invalid CPU samples do not count; genuine zero readings can still
be cold, so this evidence does not prove idleness. A process whose start time
is unknown (zero) is not assessed as a candidate, because `(pid, start_time_secs)`
is the identity and a matching PID or executable name does not establish it.
This exclusion affects advice only. The `processes` reply and `wok top` still
include the process; the reply keeps its reported `start_time_secs`. Explanations
omit process names; any renderer adding them must sanitize them as `report.rs`
does. Findings
do not claim a process is safe or safe to terminate. The idle-memory and
detached-context detectors do not declare a process orphaned, stale, or abandoned
and perform no process control.
The daemon evaluates findings on process-sampling ticks and serves the cached
result over IPC without recomputing it per request. `wok suggestions` prints
the cached findings. The Kitty tab bar shows only their count; see [Advisory badge](../README.md#advisory-badge). A finding describes
observed evidence and never authorizes a process action.

The `tree` detector builds one parent/child forest from a single scan's
validated provenance. An edge needs a parent identity with the same start time
in that scan; an unvalidated or missing parent truncates the subtree. Only
user-owned roots with an absent or unknown controlling terminal are candidates.
A root is reported when at least three members, including the root, hold at
least 134 217 728 bytes (128 MiB) of summed resident memory, the aligned tree
ticks that carry a finite summed CPU sample span at least 120 seconds, at least
six ticks have such a sample, and summed CPU stays at or below 1.0% on every
tick. The newest tick with a finite summed CPU sample must be no more than 30
seconds old. Tree coverage joins each member's retained observations on scan
timestamps, from the later of the newest member's first scan and the latest
observed member parent change, to the earliest member exit; a parent pid that is
reused keeps the same value, so a reparent hidden by reuse remains a limit; the
first CPU sample is cold, so one tick can lack CPU and does not extend the span. Summed resident memory is a
plain sum over members, is not de-duplicated, and is not reclaimable memory.
Several processes below the 256 MiB individual floor can clear the tree floor
together. Tree evidence is aggregate: `sample_count`, `span_ms`, CPU maximum,
mean and valid-sample count, memory latest and maximum bytes, plus
`TreeEvidence` with `member_count` and `root_children`. Member identities are
not carried as tree evidence or exposed by `wok suggestions`. Before serving
suggestions, suppression keeps the outermost reported tree and drops nested
`tree` findings and individual `memory` findings covered by a reported tree.
The `tree` kind is never action-eligible and requests no process control.

The abandonment detector reads parent identity transitions from bounded history
and the current parent identity from one scan's provenance. It uses the same
validated forest builder and coverage join as the tree detector, but keeps the
full retained window, because its pre-change ticks corroborate a parent change
or loss.
Candidates are reportable roots with no active terminal. The defaults require a
root at least 3 600 seconds old, at least three retained ticks spanning at least
120 000 milliseconds, and two observed signals. One signal must be a lifecycle
signal: a resolved parent identity change or the loss of the previous parent
identity. The other must be sustained low CPU across the retained ticks. Signals
inferred from one tick, such as root age, detached context or lingering
descendants, do not count toward the pair. A parent PID 1 with no recorded
change is rejected as a supervised root, not treated as evidence. The detector
never consults the idle-memory floor, so a small tree can qualify; it does not
consult the tree floor either. Evidence carries classified `observed`,
`inferred` and `contradictory` signals, `member_count`, `subtree_rss_bytes` as a
plain sum, `age_secs`, `observed_ticks`, `observation_span_ms`,
`previous_parent_pid` and `parent_changed_at_ms`. No member identities, names,
paths, argv or environment data are carried. Suppression drops a tree whose root
or ancestor has an abandonment finding. The `abandonment` kind is advisory only
and never action-eligible; it reports parentage evidence for review, not proof
that a tree was abandoned.

Tree evaluation cost was measured on 2026-11-29 on an Apple M1 with
`cargo run --release -p syswatch-core --example tree_bench`. The harness builds
1 024 identities in one nested tree, records 26 scans at the default 5-second
interval, warms up once, then times 1 000 `IdleProcessTreeDetector::evaluate`
calls over the same view. It printed:

```
scans=26 nodes=1024 findings_per_eval=1 evaluations=1000 total_us=1256129 per_eval_us=1256
```

Timing varies between runs; this is one measured run, not a bound. The figures
cover evaluation only. They do not measure per-scan collection,
provenance or session reads, history insertion, a coverage join on a real scan,
IPC, or rendering, and they are not a wall-clock budget for the daemon path.

The generation detector groups current-scan identities by executable family and
owner UID. A group needs at least two distinct recognized versions in that scan;
each member numerically below the newest observed version is a candidate. The
provisional floors are a start time at least 3 600 seconds old, at least
six valid observations spanning at least 120 000 milliseconds, no retained tick
above 1.0% CPU, and a newest supporting observation no older than 30 000
milliseconds. A missing or replaced executable is evidence on a candidate that
already clears those gates, never a finding on its own. Evidence carries
`older_version` and `newer_version` sanitized to digits and dots and capped at
32 bytes, `version_recognized`, `observed_versions`, `newer_generation_seen`,
`executable_missing`, `executable_replaced`, `age_secs` and `idle_ticks`. The
versions describe what was observed, never what is installed, current or latest.
No names, paths, argv, environment data or symlink targets are carried. The
`generation` kind is advisory only and never action-eligible.

The duplicate worker detector groups current-scan identities by program key,
install key, role, owner UID and supervisor bucket. A resolved parent identity
from the same scan is the supervisor bucket; when the parent is unresolved it
falls back to a session or process-group id. Without either, the identity is
rejected with `family_unresolved` and joins no group. An unrecognized role is
rejected with `role_unrecognized`. A group is reported only when it holds at
least three members, at least two members idle at or below 1.0% CPU on every
retained tick with at least six valid observations spanning at least 120 seconds,
and a shared supervisor identity or shared session/pgrp. One member with a
positive controlling terminal rejects the whole group as `multiple_sessions`,
so intentional concurrent sessions are not flagged. Otherwise a too-small,
too-busy or uncorroborated group is `redundancy_uncorroborated`. These floors
are provisional. One finding is emitted per group, anchored at the
earliest first-seen idle identity with a `(pid, start_time_secs)` tie-break;
`peer_count` is the group size. Each candidate identity gets an evaluation
record, including rejections, so `wok explain` answers for peers. Evidence
carries `peer_count`, `idle_peers`, `shared_supervisor`, `shared_session`, `role`
and `observed_span_ms` only: no pid list, name, path, session id, version,
argv or environment data. A worker finding whose anchor lies in a reported tree
or under an abandonment finding is dropped in the same suppression pass;
generation findings are unaffected. The `worker` kind is advisory only and
never action-eligible.

The dev-service detector reads a recognized role from a bounded argument prefix
and a listening endpoint from the identity-keyed probe, then requires wall-clock
age of at least 86 400 seconds, at least six valid observations spanning at
least 120 000 milliseconds, a newest observation no older than 30 000
milliseconds, a detached context and no active terminal. A live, unchanged
parent labelled `launchd`, `systemd` or `init` is rejected as supervised.
Neither memory nor CPU is gated: a 2 MiB service qualifies. There is no
confidence `low` report; weaker evidence is a named rejection. An observed
endpoint, a recognized role, a changed or lost parent and a positively absent
terminal give `high`; anything else gives `medium`, including a missing
listener observation. Evidence splits into `observed` (endpoint state, port,
bind, observation age, wall-clock age, detached scans, terminal and parent
signal) and `inferred` (closed role and port hint). No name, path, argv,
environment data, peer address or socket identity is carried, and no request or
usage evidence is claimed. A dev-service finding inside a reported tree or
under an abandonment finding is dropped in the same suppression pass; memory,
worker and generation findings are unaffected. The `dev_service` kind is
advisory only and never action-eligible.

Service evaluation cost was measured on 2026-11-30 on an Apple M1 with
`cargo run --release -p syswatch-core --example service_bench`. The harness
builds 1 024 identities in one forest, records 26 scans at the default 5-second
interval, gives one identity in 32 a `PythonHttpServer` hint and a loopback
listener on port 3099, warms up once, then times 1 000
`ServiceDetector::evaluate` calls over the same view. It printed:

```
scans=26 nodes=1024 services=32 findings_per_eval=32 evaluations=1000 total_us=175902 per_eval_us=175
```

Timing varies between runs; this is one measured run, not a bound. The figures
cover evaluation only. They do not measure the macOS listener probe, which is
bounded by constants (64 candidate identities, one pass per 60 seconds, four
endpoints per identity), nor process scan collection, history insertion, IPC
or rendering.

Executable grouping cost was measured on 2026-11-30 on an Apple M1 with
`cargo run --release -p syswatch-core --example exe_group_bench`. The harness
builds 1 024 identities in one executable family across three versions, records
26 scans at the default 5-second interval, warms up once, then times 1 000
evaluations of `ExecutableGenerationDetector` and 1 000 of
`DuplicateWorkerDetector` over the same view. It printed:

```
scans=26 nodes=1024 findings_per_eval=1 evaluations=1000 total_us=2544661 per_eval_us=2544
```

Timing varies between runs; this is one measured run, not a bound. The figures
cover evaluation only. They do not measure per-scan collection, filesystem
resolution, history insertion, IPC or rendering. Both detectors group a single
pass over at most `HistoryLimits::max_processes` (1 024) identities with a
`BTreeMap` key per group, so the code relies on O(n log n) cost independent of
process count beyond that cap.

### Advisory eligibility

Report eligibility and action eligibility are separate assessments. Report
eligibility in `crates/syswatch-core/src/advisory.rs` decides whether a process
may appear in a read-only finding. Action eligibility in
`crates/syswatch-core/src/eligibility.rs` decides whether a later confirmation
may be offered; it is unchanged and stays conservative.

Report eligibility suppresses a report only on positive evidence: the monitor
process or a validated monitor ancestor, a privileged owner (UID 0), a system
owner, or a controlling terminal on the process or a validated ancestor. A
terminal, shell or multiplexer label on the process or an ancestor is recorded
separately as `own_terminal_program` or `ancestor_terminal_program` and does not
suppress a report. Missing session metadata, an unvalidated parent, an ancestry
cycle, or excessive depth leave the identity reportable with a named reason and
cap confidence at `Medium`; missing evidence is never detachment. A zero start
time is unverifiable and is never reported.

Attachment evidence yields one of four verdicts. `Interactive` means a
controlling terminal was observed on the process or a validated ancestor.
`NonInteractiveWrapper` means a shell label (`zsh`, `bash`, `fish`, `sh` or
`dash`) was validated in the ancestry without a controlling terminal,
with complete evidence: every terminal read is absent and the chain reaches the
root. A terminal emulator or multiplexer label such as `tmux` is not a shell.
`Detached` means a controlling terminal was positively absent across a
validated chain that reaches the root.
`Unknown(gap)` names the evidence that prevents a stronger verdict. A parent
relationship is trusted only when the parent's start time comes from the same
scan. On macOS the collector reads process group, controlling terminal device
and terminal foreground group with one `sysctl` call per process; the
platform exposes no session id. On Linux it reads the same fields from
`/proc/<pid>/stat`. A denied or malformed read reports unknown terminal
metadata, not absence. A background PTY has a controlling terminal exactly like
one a person watches, so this evidence alone cannot tell them apart.
Session reads stop at 1,024 processes per scan. The collector picks processes
with their whole validated ancestry, so a chosen process never lacks its root's
evidence; a process whose chain does not fit is not read and stays unknown.

### Evaluation records and explanations
Once the observation window is ready, each process tick produces one
evaluation record per process per detector, with a named outcome. The seven
detectors are idle memory, detached context, tree, abandonment, executable
generation, duplicate worker and development service. The daemon caches at most seven records per process, 7 168 at the default process limit, for that tick, and
keeps no uncapped copy. Records are kept in identity order, so an
identity beyond the bound explains as not evaluated. The records never cross the socket as raw session evidence: `wok
explain` serves typed reasons, verdicts and detector outcomes from the cached
tick only, resolves a PID against that tick, and reports an unobserved PID as
`not_observed`. An explanation is evidence only; it never authorizes a process
action. Dismissals of advisory findings are in-memory and daemon-lifetime only;
a daemon restart clears them. A dismissal is keyed by the complete finding
identity and expires when that `(pid, start_time_secs)` is absent from a process
sample, so a reused PID never inherits a dismissal. The registry is bounded.
The raw findings stay cached; only the served suggestions view omits dismissed
findings.

### Process-action preflight

A preflight assesses one requested process action. It takes the full finding
identity, a fresh process scan with provenance, the monitor's identity, the
current time, and the caller's maximum observation age. It returns one of three outcomes: allowed for
confirmation, denied, or needs fresh evidence. A zero start time, a missing or
reused identity, and every protected, monitor, terminal, ownership, or
incomplete-evidence result denies.

Passing preflight is not permission. It means only that a later confirmation
step may be offered. The preflight sends no signal. A separate action service
in `crates/syswatch-core/src/action.rs` may, on explicit instruction, request
one SIGTERM after it obtains a fresh allowed preflight result. Immediately
before the request, it revalidates the identity, existence, and eligibility of
the process, and that the process belongs to the caller's UID. The caller
supplies its real UID. A requested signal does not mean the process exited. The kernel
applies the signal to whichever process holds the PID when the signal is sent;
macOS has no `pidfd`, so identity-safe signalling is not atomic. Prohibited:
SIGKILL, escalation, retry, force, sudo, bulk actions, and advisor-triggered
actions. The preflight performs no lookup of its own. The close requests carry its
typed result over the socket; the protocol is at version 6.

The daemon runs preflight itself, on its latest cached scan, which supplies the
processes, provenance, and monitor identity together. A separate read-only
provenance reply was rejected. Two requests can read two different scans, and
matching them would need a scan token and a retry loop. Provenance also stays
off the socket.

The preview prints the same finding reference that `suggestions` and `inspect`
use, described above, and states that nothing was executed.

### Requesting a graceful stop

`wok close <pid>-<start_time_secs>-<kind>` is the only command that can lead to
a signal. The reference is the complete finding identity, as in `inspect`. A PID
alone, a list number, or an unspecified target is a usage error (exit 2). The
command has no `--yes`, `--force`, `--all`, or `--kill` option.

Flow:

1. Without an interactive terminal on stdin, the command exits 1 before it
   connects to the daemon.
2. The daemon runs the preflight on its latest cached scan and returns a preview:
   the reference, process name, owner UID when known, verdict, reasons,
   observation age, and the line `nothing was executed; no signal was sent`.
   Evidence older than two process intervals (10 seconds at the default
   interval) is stale. Preflight denies a non-actionable kind with
   `not_actionable` after the observation, exit and reuse checks, so
   an advisory-only kind never reaches eligibility.
3. A denied or stale preview ends with `aborted: no action was requested` and
   exit 1. No prompt appears.
4. Otherwise the command prints `Type yes to request SIGTERM for <reference>:`.
   Only the exact line `yes` continues. Empty input, end of input, `y`, `YES`,
   and padded input abort with exit 1 and send nothing more.
5. The daemon revalidates the identity, the scan age, the monitor and ancestor
   protection, and the owner UID at delivery. A reused PID, a changed scan, or
   protected context denies without a signal. The daemon requests at most one
   SIGTERM.

A finding that the daemon no longer caches is reported as `not_found`.

Exit codes:

| Exit | Meaning |
| :--- | :--- |
| 0 | The daemon accepted a SIGTERM request. This is not confirmed exit. |
| 1 | Aborted, denied, failed, already exited, not found, unavailable, or a connection or protocol error. |
| 2 | Usage error. |

Output for an accepted request states `signal requested: SIGTERM`, names the process,
and says that the daemon accepted the request but did not confirm an exit. Run
`wok inspect <reference>` to check again.

Failure modes that exit 1: cancellation at the prompt, end of input, non-terminal
stdin, stale evidence, a finding that is no longer cached, PID reuse, protected
or monitor context, a different owner UID, a permission refusal from the operating
system, a daemon that is down, and an older daemon that answers
`unsupported_command`.

Safety limits. The command sends at most one SIGTERM per run. It never sends
SIGKILL, retries, escalates, uses sudo, or acts on several processes. Background
sampling, advisory findings, and any Kitty rendering stay read-only. A requested
signal is not an exit: the kernel applies it to whichever process holds the PID at
delivery, and macOS has no `pidfd` to close that gap. `wok close` refuses every
advisory-only reference (`cpu`, `tree`, `detached`, `abandonment`, `generation`, `worker`, `dev_service`) before connecting, as a
courtesy; the core preflight is the guard. A dismissed memory finding can still
be closed by its full reference; the preview shows its current evidence.
