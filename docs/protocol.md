# Socket protocol

Part of [Watch Out Kitty](../README.md).

## Protocol

The socket server and command-line client exchange one UTF-8 JSON
value per line. Each request and reply uses one line with no embedded newline.
Clients send one request per line and read each reply through its line ending.
Requests over 4096 bytes are rejected. A transport reader must cap buffered
input at `MAX_REQUEST_BYTES + 1` bytes while waiting for LF; if no LF appears
within that bound, it must return `malformed_request`. Lines end with LF only;
CR is rejected.

Protocol version is `6`. Clients send the version they speak. A request for
another version is rejected with `unsupported_version` naming both versions, so
a version-2 request is rejected naming 2 and 6. Version 5 is the previous
version: it carries the same request and reply shapes, but its finding-kind
domain stops at `cpu`, `memory`, `tree`, `detached`, `abandonment`, `generation`
and `worker`. Changes to required fields, field meanings, or command behavior
require a bump; a new finding kind is a required-field domain change, so adding
`detached` raised the version to 2, adding `tree` raised it to 3, adding
`abandonment` raised it to 4, adding `generation` and `worker` raised it to 5,
and adding `dev_service` raised it to 6. The `dev_service` evidence field is
additive on its own; the kind domain requires the bump.

A `status` reply also carries `build_version`, and `update` with `latest_version`
and `url` when the daemon found a newer release. Both are additive fields in
version 2 and informational; they never carry a process action.

`wok inspect` reads the same cached reply and adds no request type; a finding reference is not a
wire field and adds nothing to the reply. `wok close` sends `close_preview` and
`close_confirm`; each carries one complete `finding` object and nothing else.
`dismiss` carries one complete `finding` object. `explain` carries a `pid` and an
optional `start_time_secs`. Monitoring requests and `explain` reject a `finding`
field; only `explain` accepts a `pid` or a start time, and a start time without a
`pid` is malformed. The close requests are the only action requests; `dismiss`
and `explain` send no signal.

The monitoring requests, the two non-action requests, the two close requests, and example replies:

```text
{"version":6,"command":"status"}
{"version":6,"command":"processes"}
{"version":6,"command":"suggestions"}
{"version":6,"command":"dismiss","finding":{"pid":42,"start_time_secs":1700000000,"kind":"detached"}}
{"version":6,"command":"explain","pid":42,"start_time_secs":1700000000}
{"version":6,"command":"close_preview","finding":{"pid":42,"start_time_secs":1700000000,"kind":"memory"}}
{"version":6,"command":"close_confirm","finding":{"pid":42,"start_time_secs":1700000000,"kind":"memory"}}
{"kind":"status","version":6,"aggregate":{"timestamp_ms":1700000000123,"cpu_usage_percent":42.5,"cpu_updated_at_ms":1700000000123,"memory":{"total_bytes":17179869184,"used_bytes":8589934592}},"process_count":2,"processes_updated_at_ms":1700000000100,"build_version":"0.1.0"}
{"kind":"status","version":6,"aggregate":{"timestamp_ms":1700000000123,"cpu_usage_percent":42.5,"cpu_updated_at_ms":1700000000123,"memory":{"total_bytes":17179869184,"used_bytes":8589934592}},"process_count":2,"processes_updated_at_ms":1700000000100,"build_version":"0.1.0","update":{"latest_version":"0.2.0","url":"https://github.com/curedbylethe/watch-out-kitty/releases/tag/v0.2.0"}}
{"kind":"processes","version":6,"observed_at_ms":1700000000123,"processes_updated_at_ms":1700000000100,"processes":[{"pid":42,"parent_pid":1,"name":"worker","cpu_usage_percent":12.5,"memory_bytes":4096,"start_time_secs":1700000000}]}
{"kind":"suggestions","version":6,"evaluated_at_ms":7,"processes_updated_at_ms":6,"findings":[{"id":{"pid":42,"start_time_secs":5,"kind":"memory"},"confidence":"medium","observed_at_ms":6,"explanation":"Observed idle memory use","evidence":{"sample_count":2,"span_ms":4,"cpu":{"max_percent":1.0,"mean_percent":0.5,"valid_samples":2},"memory":{"latest_bytes":100,"max_bytes":200}}}]}
{"kind":"suggestions","version":6,"evaluated_at_ms":7,"processes_updated_at_ms":6,"findings":[{"id":{"pid":43,"start_time_secs":5,"kind":"detached"},"confidence":"medium","observed_at_ms":6,"explanation":"Observed detached context","evidence":{"sample_count":2,"span_ms":4,"cpu":{"max_percent":1.0,"mean_percent":0.5,"valid_samples":2},"memory":{"latest_bytes":100,"max_bytes":200},"detachment":{"run_scans":12,"corroborator":"cpu"}}}]}
{"kind":"suggestions","version":6,"evaluated_at_ms":1700003600000,"processes_updated_at_ms":1700003599000,"findings":[{"id":{"pid":42,"start_time_secs":1700000000,"kind":"abandonment"},"confidence":"medium","observed_at_ms":1700003599000,"explanation":"tree of 3 members showed 2 corroborating signals across 26 ticks over 125 s with 90 MiB summed memory; review this tree","evidence":{"sample_count":26,"span_ms":125000,"cpu":{"max_percent":0.8,"mean_percent":0.4,"valid_samples":25},"memory":{"latest_bytes":94371840,"max_bytes":100663296},"abandonment":{"observed":["parent_identity_changed","prolonged_low_activity"],"inferred":["root_older_than_history","lingering_descendants"],"contradictory":[],"member_count":3,"subtree_rss_bytes":94371840,"age_secs":3600,"observed_ticks":26,"observation_span_ms":125000,"previous_parent_pid":7,"parent_changed_at_ms":1700003420000}}}]}
{"kind":"dismiss_result","version":6,"dismissed":{"pid":42,"start_time_secs":5,"kind":"memory"}}
{"kind":"explain","version":6,"explanation":{"query":{"pid":42,"start_time_secs":5},"resolution":{"kind":"resolved","pid":42,"start_time_secs":5},"report":{"state":"reportable","reasons":[]},"evaluations":[{"kind":"memory","outcome":{"reported":{"confidence":"medium"}}}],"dispositions":[{"kind":"served","reference":"42-5-memory"}]}}
{"kind":"close_preview","version":6,"assessment":{...},"process":{...}}
{"kind":"close_result","version":6,"outcome":"sigterm_requested"}
{"kind":"error","version":6,"code":"unsupported_version","message":"unsupported protocol version 2; this server speaks 6"}
{"kind":"error","version":6,"code":"unsupported_command","message":"unsupported command \"kill\""}
{"kind":"error","version":6,"code":"malformed_request","message":"request is not a JSON object with integer version and string command"}
{"kind":"error","version":6,"code":"unavailable","message":"process data has not been collected yet"}
{"kind":"error","version":6,"code":"unavailable","message":"suggestions are not available until enough process history has been collected"}
{"kind":"error","version":6,"code":"not_found","message":"finding 42-1700000000-memory is not among the current advisory findings"}
{"kind":"suggestions","version":6,"evaluated_at_ms":1700003600000,"processes_updated_at_ms":1700003599000,"findings":[{"id":{"pid":42,"start_time_secs":1700000000,"kind":"generation"},"confidence":"high","observed_at_ms":1700003599000,"explanation":"pid 42 observed version 2.1.330 while version 2.1.332 was observed in the same scan; idle across 6 observations over 120 s at age 3720 s; review this older generation","evidence":{"sample_count":7,"span_ms":120000,"cpu":{"max_percent":0.1,"mean_percent":0.1,"valid_samples":6},"memory":{"latest_bytes":20480,"max_bytes":20480},"generation":{"older_version":"2.1.330","newer_version":"2.1.332","version_recognized":true,"observed_versions":2,"newer_generation_seen":true,"executable_missing":false,"executable_replaced":false,"age_secs":3720,"idle_ticks":6}}}]}
{"kind":"suggestions","version":6,"evaluated_at_ms":1700003600000,"processes_updated_at_ms":1700003599000,"findings":[{"id":{"pid":42,"start_time_secs":1700000000,"kind":"worker"},"confidence":"high","observed_at_ms":1700003599000,"explanation":"Three idle workers share a supervisor; review this group","evidence":{"sample_count":7,"span_ms":120000,"cpu":{"max_percent":0.1,"mean_percent":0.1,"valid_samples":6},"memory":{"latest_bytes":20480,"max_bytes":20480},"worker":{"peer_count":3,"idle_peers":3,"shared_supervisor":true,"shared_session":true,"role":"daemon","observed_span_ms":120000}}}]}
```


The `abandonment` finding uses the same identity, confidence, timestamp,
explanation and aggregate fields as the other kinds. Its reference is
`<pid>-<start_time_secs>-abandonment`, for example
`42-1700000000-abandonment`. Its evidence adds one `abandonment` block:
`observed` holds signals joined across retained ticks, namely a change in the
resolved parent identity, the loss of the previous parent identity and
sustained low CPU. `inferred` holds signals read from one tick, such as root age,
detached context, lingering descendants and unresolved ancestry. `contradictory`
holds signals that weigh against the candidate. A corroborating pair needs a
parentage signal plus another observed signal; age, parent PID 1 and low CPU on
one tick cannot form it. The remaining fields are aggregates: `member_count`,
`subtree_rss_bytes` (a plain sum, not reclaimable memory), `age_secs`,
`observed_ticks`, `observation_span_ms`, `previous_parent_pid` and
`parent_changed_at_ms`, with the last two `null` when no change was retained.
The block carries no names, paths, argv, member identities or environment data.
The kind is advisory only; only `memory` is action-eligible.

The `generation` finding carries the same identity, confidence, timestamp and
explanation fields. Its reference is `<pid>-<start_time_secs>-generation`. The
additive `generation` block reports `older_version`, `newer_version`,
`version_recognized`, `observed_versions`, `newer_generation_seen`,
`executable_missing`, `executable_replaced`, `age_secs` and `idle_ticks`. Version
strings contain only digits and dots, are capped at 32 bytes, and describe what
was observed in one scan; they make no claim about what is installed or current.
Missing or replaced executable flags are evidence on a finding that already
meets the generation gates, never proof that a process is stale. The block carries
no names, paths, argv, environment data or symlink targets. The kind is advisory
only and never action-eligible.

The `worker` finding uses reference `<pid>-<start_time_secs>-worker`. Its
`worker` evidence block contains `peer_count`, `idle_peers`,
`shared_supervisor`, `shared_session`, `role` and `observed_span_ms`. It carries
aggregate evidence, not peer identities. The kind is advisory and never
action-eligible.

The `dev_service` finding uses reference `<pid>-<start_time_secs>-dev_service`.
Its `service` evidence block has two groups. `observed` carries `endpoint`
(`state` is `observed`, `absent` or `unknown`, with `port`, `bind` and
`observed_age_secs` when observed), `age_secs`, `detached_scans`, `terminal`
(`present`, `absent` or `unknown`) and `parent` (`unchanged`, `changed`, `lost`
or `unknown`). `inferred` carries only the closed `role` and an optional
`port_hint`. Bind scope is context, never a security verdict. The block has no
name, path, argv, environment data, peer address, socket inode, session id or
connection detail, and claims no request or usage evidence. The kind is
advisory, never action-eligible, and reports at `medium` when no endpoint was
observed.

Suggestions contain at most 64 findings, sorted by finding identity and then
observation time. The existing per-user socket permissions apply. A suggestions
reply contains a list, possibly empty when nothing qualified, or an unavailable
error before enough history is collected; `findings` is never `null`.
A `dismiss_result` reply names the identity hidden from the served view. An
`explain` reply carries the query, its resolution against the cached tick, the
report state with its named reasons, one detector outcome per kind, and one
disposition per reported finding of that identity: `served`, `dismissed`, or
`withheld` when the finding falls beyond the 64-finding cap. An empty
`dispositions` list means nothing was reported. The served view is the one the
suggestions reply carries: dismissed findings removed, then sorted and capped.
A query that does not resolve to one process (`not_observed`,
`start_time_mismatch` or `ambiguous`) carries `"report":null` and
`"evaluations":null`, because no assessment happened. The daemon stores at most
7,168 evaluation records per tick, seven per identity in identity order; a
resolved identity beyond that bound carries `"evaluations":null`, meaning it
was not evaluated, never that every detector passed it. A PID absent from that
tick resolves as `not_observed`; `explain` answers `unavailable` until suggestions are available; `dismiss`
of an identity outside the served view, including a withheld one, answers
`not_found`. A dismissed finding stays in the cached action state.

The report state comes from the detector records of that tick. A detector that
rejects an identity on a measurement rule before the report check contributes no
report reason, so `report` can read `reportable` with no reasons while the
detector line shows the measurement rejection. Report suppression appears only
when a detector reaches the report check.

`cpu_updated_at_ms`, `process_count`, and `processes_updated_at_ms` can be
`null` during warm-up. For example:

```text
{"kind":"status","version":6,"aggregate":{"timestamp_ms":1700000000123,"cpu_usage_percent":0.0,"cpu_updated_at_ms":null,"memory":{"total_bytes":17179869184,"used_bytes":8589934592}},"process_count":null,"processes_updated_at_ms":null,"build_version":"0.1.0"}
```

| Error code | Meaning |
| :--- | :--- |
| `unsupported_version` | Requested protocol version is not supported; the message names both versions. |
| `unsupported_command` | Request names an unsupported command. |
| `malformed_request` | Request line is malformed or too large. |
| `unavailable` | Requested data has not been collected yet. |
| `not_found` | The finding identity is not among the current advisory findings. |

The transport is local: the owner-only socket (`0600`, inside a `0700` directory) is
the only access control, with no authentication layer and no remote access. The
daemon creates a missing final directory with mode `0700` and refuses a directory
other users can access. A client sends one JSON request line per connection; the
server closes the connection after its reply. The
monitoring requests are read-only and take no arguments. `dismiss` changes only
the served view for this daemon's lifetime. `explain` is evidence-only and sends
no signal. The close requests are the only process-control operations, and they
carry only one finding identity.
The protocol has no filesystem paths, argv, environment data, raw session
evidence, history request, retained-observation payload, or bulk command.
A suggestions reply carries finding identity, confidence, timestamps,
explanation, and aggregate numeric evidence; it contains no process names,
paths, argv, or environment data. Types live in `syswatch_core::protocol`.

`wok status` shows `warming up` before the first CPU sample and `not yet
sampled` before the first process scan. Displayed ages use the sample times.
