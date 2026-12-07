use syswatch_core::{
    AttachmentGap, EvaluationOutcome, RejectionReason, ReportReason, ReportState, Resolution,
    action::{ActionDenial, ActionFailure, ActionOutcome},
    explain::Disposition,
    findings::{self, AbandonmentSignal, EndpointState, FindingId},
    listener::BindScope,
    preflight,
    protocol::{ErrorCode, Response},
    report::{self, ProcessSort, format_bytes, format_cpu_percent},
    service_role::ServiceRole,
    session::TerminalEvidence,
};

/// Data older than three polling intervals is stale, as in the Kitty cache.
const LINE_STATUS_STALE_MS: u64 = 3_000;
const LINE_SUGGESTIONS_STALE_MS: u64 = 15_000;

/// Renders the Kitty tab bar indicator (`kitty/wok_indicator.py`) as one line.
/// `None` is a failed request. `kitty/indicator_cases.json` keeps both renderers equal.
pub fn render_line(
    status: Option<&Response>,
    suggestions: Option<&Response>,
    now_ms: u64,
) -> String {
    let badge = match suggestions {
        Some(Response::Suggestions {
            evaluated_at_ms,
            findings,
            ..
        }) => {
            let count = findings.len();
            if now_ms.saturating_sub(*evaluated_at_ms) > LINE_SUGGESTIONS_STALE_MS {
                format!("!~{count}")
            } else if count > 0 {
                format!("!{count}")
            } else {
                String::new()
            }
        }
        _ => "!?".to_owned(),
    };
    let (mut text, update) = match status {
        Some(Response::Status {
            aggregate, update, ..
        }) => {
            let stale = now_ms.saturating_sub(aggregate.timestamp_ms) > LINE_STATUS_STALE_MS;
            let percent = |value: f64| {
                let prefix = if stale { "~" } else { "" };
                format!(
                    "{prefix}{}%",
                    (value.clamp(0.0, 100.0) + 0.5).floor() as u32
                )
            };
            let cpu = match aggregate.cpu_updated_at_ms {
                Some(_) => percent(aggregate.cpu_usage_percent.into()),
                None => "--".to_owned(),
            };
            let memory = &aggregate.memory;
            let ram = match memory.total_bytes {
                0 => "--".to_owned(),
                total => percent(memory.used_bytes as f64 / total as f64 * 100.0),
            };
            (format!("CPU {cpu}  RAM {ram}"), update.is_some())
        }
        Some(Response::Error {
            code: ErrorCode::Unavailable,
            ..
        }) => ("CPU --  RAM --".to_owned(), false),
        _ => return "wok offline".to_owned(),
    };
    if !badge.is_empty() {
        text = format!("{text}  {badge}");
    }
    if update {
        text.push_str(" ^");
    }
    text
}

pub fn render_status(response: &Response, now_ms: u64) -> Result<String, String> {
    let Response::Status {
        aggregate,
        process_count,
        processes_updated_at_ms,
        update,
        ..
    } = response
    else {
        return Err(match response {
            Response::Error { code, message, .. } => {
                format!("daemon error ({}): {message}", error_code(code))
            }
            _ => "invalid response from daemon: expected status response".to_owned(),
        });
    };
    let cpu = if aggregate.cpu_updated_at_ms.is_some() {
        format_cpu_percent(aggregate.cpu_usage_percent)
    } else {
        "warming up".to_owned()
    };
    let memory = aggregate.memory.usage_percent();
    let processes = process_count.map_or_else(
        || "Processes: not yet sampled".to_owned(),
        |count| {
            let age = processes_updated_at_ms
                .map(|updated| format_age_ms(now_ms, updated))
                .unwrap_or_else(|| "unknown".to_owned());
            format!("Processes: {count} (updated {age} ago)")
        },
    );
    let mut rendered = format!(
        "CPU: {cpu}\nMemory: {} / {} ({})\n{}\nSampled: {} ago",
        format_bytes(aggregate.memory.used_bytes),
        format_bytes(aggregate.memory.total_bytes),
        format_cpu_percent(memory),
        processes,
        format_age_ms(now_ms, aggregate.timestamp_ms),
    );
    rendered.push_str(&update_notice_line(update.as_ref()));
    Ok(rendered)
}

/// One notice line for a newer release, or the empty string when the daemon
/// reported none.
fn update_notice_line(update: Option<&syswatch_core::UpdateNotice>) -> String {
    let Some(notice) = update else {
        return String::new();
    };
    let mut line = format!(
        "\nupdate available: {} - wok update dismiss to stop notices",
        report::sanitize_field(&notice.latest_version, 32)
    );
    if !notice.url.is_empty() {
        line.push_str(&format!(" ({})", report::sanitize_field(&notice.url, 200)));
    }
    line
}

pub fn render_top(
    response: &Response,
    sort: ProcessSort,
    limit: usize,
    now_ms: u64,
) -> Result<String, String> {
    match response {
        Response::Processes {
            processes_updated_at_ms,
            processes,
            ..
        } => Ok(format!(
            "{}\n{}",
            report::render_table(processes, sort, limit),
            report::format_process_age(now_ms, Some(*processes_updated_at_ms))
        )),
        Response::Error {
            code: ErrorCode::Unavailable,
            ..
        } => Ok(report::format_process_age(now_ms, None)),
        Response::Error { code, message, .. } => {
            Err(format!("daemon error ({}): {message}", error_code(code)))
        }
        _ => Err("invalid response from daemon: expected processes response".to_owned()),
    }
}

/// Renders cached findings. `processes` is the optional cached process reply
/// used only to look up names; a missing or foreign reply renders `<unknown>`.
pub fn render_suggestions(
    response: &Response,
    processes: Option<&Response>,
    now_ms: u64,
) -> Result<String, String> {
    match response {
        Response::Suggestions {
            evaluated_at_ms,
            processes_updated_at_ms,
            findings,
            ..
        } => {
            let mut findings = findings.clone();
            findings::sort(&mut findings);
            let mut lines = Vec::new();
            for finding in &findings {
                let id = finding.id;
                let name = match processes {
                    Some(Response::Processes {
                        processes: rows, ..
                    }) => rows
                        .iter()
                        .find(|row| (row.pid, row.start_time_secs) == id.identity())
                        .map_or_else(
                            || "<unknown>".to_owned(),
                            |row| report::sanitize_field(&row.name, 24),
                        ),
                    _ => "<unknown>".to_owned(),
                };
                lines.push(format!(
                    "{}  {}  {name}",
                    id.reference(),
                    finding.confidence,
                ));
                lines.push(format!(
                    "  {}",
                    report::sanitize_field(&finding.explanation, 160)
                ));
            }
            if findings.is_empty() {
                lines.push("(no current suggestions)".to_owned());
            }
            lines.push(format!(
                "findings evaluated {} ago; {}",
                format_age_ms(now_ms, *evaluated_at_ms),
                report::format_process_age(now_ms, Some(*processes_updated_at_ms)),
            ));
            Ok(lines.join("\n"))
        }
        Response::Error {
            code: ErrorCode::Unavailable,
            message,
            ..
        } => Ok(format!("still collecting evidence: {message}")),
        Response::Error { code, message, .. } => {
            Err(format!("daemon error ({}): {message}", error_code(code)))
        }
        _ => Err("invalid response from daemon: expected suggestions response".to_owned()),
    }
}

/// Renders one cached finding, selected by its full identity. The reply
/// carries no process name, argv, or path, so none is printed.
pub fn render_inspect(
    response: &Response,
    reference: FindingId,
    now_ms: u64,
) -> Result<String, String> {
    let finding = match response {
        Response::Suggestions { findings, .. } => findings
            .iter()
            .find(|finding| finding.id == reference)
            .ok_or_else(|| {
                format!(
                    "finding not found: {}; it may have expired",
                    reference.reference()
                )
            })?,
        Response::Error { code, message, .. } => {
            return Err(format!("daemon error ({}): {message}", error_code(code)));
        }
        _ => return Err("invalid response from daemon: expected suggestions response".to_owned()),
    };
    let evidence = &finding.evidence;
    let samples = if evidence.sample_count == 0 {
        "  samples: no retained samples".to_owned()
    } else {
        format!(
            "  samples: {} sample{} over {:.1}s",
            evidence.sample_count,
            plural(evidence.sample_count),
            evidence.span_ms as f64 / 1000.0,
        )
    };
    let abandonment = evidence.abandonment.as_ref().map(|abandonment| {
        let mut lines = vec![
            format!("  Root age: {} s", abandonment.age_secs),
            format!(
                "  Tree: {} member{}, summed RSS {} (plain sum)",
                abandonment.member_count,
                plural(abandonment.member_count),
                format_bytes(abandonment.subtree_rss_bytes),
            ),
            format!(
                "  observed ticks: {} over {:.1}s",
                abandonment.observed_ticks,
                abandonment.observation_span_ms as f64 / 1000.0,
            ),
            format!("  observed: {}", signal_list(&abandonment.observed)),
            format!("  inferred: {}", signal_list(&abandonment.inferred)),
            format!(
                "  also observed: {}",
                signal_list(&abandonment.contradictory)
            ),
        ];
        if let Some(previous_parent_pid) = abandonment.previous_parent_pid {
            lines.push(format!("  previous parent: {previous_parent_pid}"));
        }
        if let Some(parent_changed_at_ms) = abandonment.parent_changed_at_ms {
            lines.push(format!("  parent changed at: {parent_changed_at_ms}"));
        }
        lines.join("\n")
    });
    let tree = evidence.tree.as_ref().map(|tree| {
        format!(
            "  Tree: {} members, {} root children",
            tree.member_count, tree.root_children,
        )
    });
    let generation = evidence.generation.as_ref().map(|generation| {
        let mut lines = vec![
            format!(
                "  Versions: observed {} while {} was observed in the same scan",
                report::sanitize_field(
                    generation.older_version.as_deref().unwrap_or("<unknown>"),
                    32
                ),
                report::sanitize_field(
                    generation.newer_version.as_deref().unwrap_or("<unknown>"),
                    32
                ),
            ),
            format!(
                "  Observed versions: {} (recognized: {})",
                generation.observed_versions, generation.version_recognized,
            ),
            format!(
                "  Generation: newer seen {}, age {} s, {} idle ticks",
                generation.newer_generation_seen, generation.age_secs, generation.idle_ticks,
            ),
        ];
        if generation.executable_missing || generation.executable_replaced {
            lines.push(format!(
                "  Executable: {}{}",
                if generation.executable_missing {
                    "missing at observation"
                } else {
                    "present at observation"
                },
                if generation.executable_replaced {
                    "; family or version changed"
                } else {
                    ""
                },
            ));
        }
        lines.join("\n")
    });
    let worker = evidence.worker.as_ref().map(|worker| {
        format!(
            "  Peers: {} comparable, {} idle, role {}\n  Corroboration: shared supervisor {}, shared session {}\n  Observed span: {:.1}s",
            worker.peer_count,
            worker.idle_peers,
            worker.role,
            worker.shared_supervisor,
            worker.shared_session,
            worker.observed_span_ms as f64 / 1000.0,
        )
    });
    let service = evidence.service.as_ref().map(|service| {
        let observed = &service.observed;
        let endpoint = match observed.endpoint.state {
            EndpointState::Observed => match (observed.endpoint.port, observed.endpoint.bind) {
                (Some(port), Some(scope)) => {
                    format!("port {port} ({})", bind_scope_text(scope))
                }
                (Some(port), None) => format!("port {port} (address unknown)"),
                (None, Some(scope)) => format!("unknown port ({})", bind_scope_text(scope)),
                (None, None) => "unknown port".to_owned(),
            },
            EndpointState::Absent => "none observed".to_owned(),
            EndpointState::Unknown => "not probed".to_owned(),
            _ => "not probed".to_owned(),
        };
        let observed_age = observed
            .endpoint
            .observed_age_secs
            .map_or_else(|| "not observed".to_owned(), |age| format!("{age} s"));
        [
            "Observed:".to_owned(),
            format!("  Endpoint: {endpoint}"),
            format!("  Observed age: {observed_age}"),
            format!("  Age: {} s", observed.age_secs),
            format!(
                "  Detached: {} scan{}",
                observed.detached_scans,
                plural(observed.detached_scans as usize)
            ),
            format!("  Terminal: {}", terminal_text(observed.terminal)),
            format!("  Parent: {}", observed.parent),
            "Inferred from arguments:".to_owned(),
            format!("  Role: {}", service_role_text(service.inferred.role)),
            format!(
                "  Port hint: {}",
                service
                    .inferred
                    .port_hint
                    .map_or_else(|| "none".to_owned(), |port| port.to_string())
            ),
        ]
        .join("\n")
    });
    let cpu = match (&evidence.cpu, &evidence.tree) {
        (None, _) => "  CPU: not measured".to_owned(),
        (Some(cpu), None) => format!(
            "  CPU: mean {}, max {}, {} valid sample{}",
            format_cpu_percent(cpu.mean_percent),
            format_cpu_percent(cpu.max_percent),
            cpu.valid_samples,
            plural(cpu.valid_samples),
        ),
        (Some(cpu), Some(_)) => format!(
            "  CPU: summed mean {}, summed max {}, {} valid sample{}",
            format_cpu_percent(cpu.mean_percent),
            format_cpu_percent(cpu.max_percent),
            cpu.valid_samples,
            plural(cpu.valid_samples),
        ),
    };
    let memory = match (&evidence.memory, &evidence.tree) {
        (None, _) => "  Memory: not measured".to_owned(),
        (Some(memory), None) => format!(
            "  Memory: latest {}, max {}",
            format_bytes(memory.latest_bytes),
            format_bytes(memory.max_bytes),
        ),
        // The wire carries only summed tree memory; it reports no member breakdown.
        (Some(memory), Some(_)) => format!(
            "  Memory: summed latest {}, summed max {}",
            format_bytes(memory.latest_bytes),
            format_bytes(memory.max_bytes),
        ),
    };
    let mut evidence_lines = Vec::new();
    if let Some(abandonment) = abandonment {
        evidence_lines.push(abandonment);
    }
    if let Some(tree) = tree {
        evidence_lines.push(tree);
    }
    if let Some(generation) = generation {
        evidence_lines.push(generation);
    }
    if let Some(worker) = worker {
        evidence_lines.push(worker);
    }
    evidence_lines.extend([samples, cpu, memory]);
    if let Some(service) = service {
        evidence_lines.push(service);
    }
    let evidence_lines = evidence_lines.join("\n");
    let explanation = report::sanitize_line(&finding.explanation, 160);
    let explanation = if explanation.is_empty() {
        "  (none)".to_owned()
    } else {
        format!("  {explanation}")
    };
    Ok(format!(
        "Finding: {}\nKind: {}\nConfidence: {}\nObserved: {} ago ({})\n\nEvidence:\n{evidence_lines}\n\nExplanation:\n{explanation}\n\nReview suggestion only, not proof of abandonment or permission to terminate.",
        reference.reference(),
        reference.kind,
        finding.confidence,
        format_age_ms(now_ms, finding.observed_at_ms),
        finding.observed_at_ms,
    ))
}

/// Renders one evidence-only explanation. No line here authorizes an action.
pub fn render_explain(response: &Response, now_ms: u64) -> Result<String, String> {
    let explanation = match response {
        Response::Explain { explanation, .. } => explanation,
        Response::Error { code, message, .. } => {
            return Err(format!("daemon error ({}): {message}", error_code(code)));
        }
        _ => return Err("invalid response from daemon: expected explain response".to_owned()),
    };
    let identity = match explanation.query.start_time_secs {
        Some(start) => format!(
            "Explanation: pid {} (start {}, {} ago)",
            explanation.query.pid,
            start,
            format_age_ms(now_ms, start.saturating_mul(1000))
        ),
        None => format!(
            "Explanation: pid {} (no start supplied)",
            explanation.query.pid
        ),
    };
    let resolution = match &explanation.resolution {
        Resolution::Resolved {
            pid,
            start_time_secs,
        } => format!("resolution: resolved {pid}-{start_time_secs}"),
        Resolution::Ambiguous { candidates } => format!(
            "resolution: ambiguous; candidates: {}",
            candidates
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Resolution::StartTimeMismatch => "resolution: start time mismatch".to_owned(),
        Resolution::NotObserved => "resolution: not observed".to_owned(),
    };
    let report = match &explanation.report {
        Some(verdict) => {
            let reasons = if verdict.reasons.is_empty() {
                "none".to_owned()
            } else {
                verdict
                    .reasons
                    .iter()
                    .map(report_reason_text)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let state = match verdict.state {
                ReportState::Reportable => "reportable",
                ReportState::Suppressed => "suppressed",
            };
            format!("report: {state}; reasons: {reasons}")
        }
        None => "report: unavailable; no assessment for this query".to_owned(),
    };
    let mut lines = vec![identity, resolution, report];
    match &explanation.evaluations {
        Some(evaluations) => {
            for evaluation in evaluations {
                lines.push(format!(
                    "detector: {} -> {}",
                    evaluation.kind,
                    outcome_text(&evaluation.outcome)
                ));
            }
        }
        None => lines.push("detectors: not evaluated in this tick".to_owned()),
    }
    if explanation.dispositions.is_empty() {
        lines.push("disposition: not reported".to_owned());
    }
    for disposition in &explanation.dispositions {
        lines.push(match disposition {
            Disposition::Served { reference } => format!(
                "disposition: served {}",
                report::sanitize_field(reference, 64)
            ),
            Disposition::Dismissed { reference } => format!(
                "disposition: dismissed {}",
                report::sanitize_field(reference, 64)
            ),
            Disposition::Withheld { reference } => format!(
                "disposition: withheld {} (beyond the suggestions cap)",
                report::sanitize_field(reference, 64)
            ),
        });
    }
    lines.push(
        "Review suggestion only, not proof of abandonment or permission to terminate.".to_owned(),
    );
    Ok(lines.join("\n"))
}

/// Confirms one dismissal. A `not_found` reply is a runtime error for main to print.
pub fn render_dismiss(response: &Response, reference: FindingId) -> Result<String, String> {
    let dismissed = match response {
        Response::DismissResult { dismissed, .. } => dismissed,
        Response::Error { code, message, .. } => {
            return Err(format!("daemon error ({}): {message}", error_code(code)));
        }
        _ => {
            return Err(
                "invalid response from daemon: expected dismiss result response".to_owned(),
            );
        }
    };
    if *dismissed != reference {
        return Err(
            "invalid response from daemon: dismiss result does not match request".to_owned(),
        );
    }
    Ok(format!(
        "dismissed {}; dismissal is in memory for this daemon's lifetime only",
        dismissed.reference()
    ))
}

/// Fallback for enum variants added after this client shipped: print the
/// daemon's own variant name instead of inventing a label.
fn debug_token(value: &impl std::fmt::Debug) -> String {
    let debug = format!("{value:?}");
    let mut token = String::new();
    for (index, character) in debug.chars().enumerate() {
        if character.is_ascii_uppercase() {
            if index > 0 {
                token.push('_');
            }
            token.push(character.to_ascii_lowercase());
        } else {
            token.push(character);
        }
    }
    token
}

fn report_reason_text(reason: &ReportReason) -> String {
    match reason {
        ReportReason::MonitorProcess => "monitor process",
        ReportReason::MonitorAncestor => "monitor ancestor",
        ReportReason::PrivilegedOwner => "privileged owner",
        ReportReason::SystemOwner => "system owner",
        ReportReason::InteractiveTerminal => "interactive terminal",
        ReportReason::InteractiveAncestorTerminal => "ancestor interactive terminal",
        ReportReason::OwnTerminalProgram => "own terminal program",
        ReportReason::AncestorTerminalProgram => "ancestor terminal program",
        ReportReason::ProvenanceUnavailable => "provenance unavailable",
        ReportReason::UnverifiableIdentity => "unverifiable identity",
        ReportReason::MissingSessionEvidence => "missing session evidence",
        ReportReason::AncestryIncomplete => "ancestry incomplete",
        ReportReason::AncestryCycle => "ancestry cycle",
        ReportReason::AncestryTooDeep => "ancestry too deep",
        other => return debug_token(other),
    }
    .to_owned()
}

fn attachment_gap_text(gap: &AttachmentGap) -> String {
    match gap {
        AttachmentGap::ProvenanceUnavailable => "provenance unavailable",
        AttachmentGap::UnverifiableIdentity => "unverifiable identity",
        AttachmentGap::MissingSessionEvidence => "missing session evidence",
        AttachmentGap::AncestryIncomplete => "ancestry incomplete",
        AttachmentGap::AncestryCycle => "ancestry cycle",
        AttachmentGap::AncestryTooDeep => "ancestry too deep",
        other => return debug_token(other),
    }
    .to_owned()
}

/// Plain-language label for one classified abandonment signal. No label here
/// asserts that a process was abandoned or that any action is safe.
fn abandonment_signal_text(signal: &AbandonmentSignal) -> String {
    match signal {
        AbandonmentSignal::ParentIdentityChanged => "parent identity changed",
        AbandonmentSignal::ParentIdentityDisappeared => "previous parent identity vanished",
        AbandonmentSignal::ProlongedLowActivity => "prolonged low activity",
        AbandonmentSignal::RootOlderThanHistory => "root older than retained history",
        AbandonmentSignal::DetachedContext => "no controlling terminal this tick",
        AbandonmentSignal::LingeringDescendants => "descendants still present",
        AbandonmentSignal::AncestryUnresolved => "parent identity unresolved in this scan",
        AbandonmentSignal::InteractiveTerminalPresent => "controlling terminal present",
        AbandonmentSignal::SupervisedByLaunchd => "supervised by launchd",
        AbandonmentSignal::BusyDescendant => "a member exceeded the idle ceiling",
        AbandonmentSignal::HistoryTooShort => "retained history below the coverage floor",
        other => return debug_token(other),
    }
    .to_owned()
}

fn signal_list(signals: &[AbandonmentSignal]) -> String {
    if signals.is_empty() {
        "(none)".to_owned()
    } else {
        signals
            .iter()
            .map(abandonment_signal_text)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn terminal_text(terminal: TerminalEvidence) -> &'static str {
    match terminal {
        TerminalEvidence::Present => "present",
        TerminalEvidence::Absent => "absent",
        TerminalEvidence::Unknown => "unknown",
    }
}

fn bind_scope_text(scope: BindScope) -> &'static str {
    match scope {
        BindScope::Loopback => "loopback",
        BindScope::Wildcard => "wildcard",
        BindScope::Specific => "specific address",
        BindScope::Unknown => "address unknown",
    }
}

fn service_role_text(role: ServiceRole) -> &'static str {
    match role {
        ServiceRole::Unknown => "unknown",
        ServiceRole::PythonHttpServer => "python http server",
        ServiceRole::NodeDevServer => "node dev server",
        ServiceRole::DenoDevServer => "deno dev server",
        ServiceRole::PhpDevServer => "php dev server",
        ServiceRole::RubyHttpd => "ruby httpd",
    }
}

fn rejection_reason_text(reason: &RejectionReason) -> String {
    match reason {
        RejectionReason::NoHistoryRow => "no history row".to_owned(),
        RejectionReason::Disappeared => "disappeared".to_owned(),
        RejectionReason::UnverifiableIdentity => "unverifiable identity".to_owned(),
        RejectionReason::MissingOrFutureObservation => "missing or future observation".to_owned(),
        RejectionReason::StaleObservation => "stale observation".to_owned(),
        RejectionReason::TooFewValidSamples => "too few valid samples".to_owned(),
        RejectionReason::SpanTooShort => "span too short".to_owned(),
        RejectionReason::MemoryBelowFloor => "memory below floor".to_owned(),
        RejectionReason::NotARoot => "not a root".to_owned(),
        RejectionReason::TreeTooSmall => "tree too small".to_owned(),
        RejectionReason::TreeSpanTooShort => "tree span too short".to_owned(),
        RejectionReason::TreeCpuIncomplete => "tree CPU incomplete".to_owned(),
        RejectionReason::CpuAboveIdleCeiling => "CPU above idle ceiling".to_owned(),
        RejectionReason::AttachmentNotDetached => "attachment not detached".to_owned(),
        RejectionReason::NoShellWrapper => "no shell wrapper in the ancestry".to_owned(),
        RejectionReason::AttachmentUnknown(gap) => {
            format!("attachment unknown: {}", attachment_gap_text(gap))
        }
        RejectionReason::DetachedRunTooShort => "detached run too short".to_owned(),
        RejectionReason::DetachedSpanTooShort => "detached span too short".to_owned(),
        RejectionReason::NoDetachedCorroborator => "no detached corroborator".to_owned(),
        RejectionReason::CorroborationMissing => "corroboration missing".to_owned(),
        RejectionReason::LifecycleEvidenceMissing => "lifecycle evidence missing".to_owned(),
        RejectionReason::RootYoungerThanFloor => "root younger than floor".to_owned(),
        RejectionReason::SupervisedRoot => "supervised root".to_owned(),
        RejectionReason::ActiveContext => "active context".to_owned(),
        RejectionReason::BusyDescendant => "busy descendant".to_owned(),
        RejectionReason::AncestryUnresolved => "ancestry unresolved".to_owned(),
        RejectionReason::HistoryTooShort => "history too short".to_owned(),
        RejectionReason::VersionUnrecognized => "version unrecognized".to_owned(),
        RejectionReason::NoNewerGenerationObserved => "no newer generation observed".to_owned(),
        RejectionReason::GenerationNotIdle => "generation not idle".to_owned(),
        RejectionReason::InsufficientHistory => "insufficient history".to_owned(),
        RejectionReason::RedundancyUncorroborated => "redundancy uncorroborated".to_owned(),
        RejectionReason::GroupPeerReported => "group reported at another peer".to_owned(),
        RejectionReason::MultipleSessions => "multiple sessions".to_owned(),
        RejectionReason::RoleUnrecognized => "role unrecognized".to_owned(),
        RejectionReason::FamilyUnresolved => "family unresolved".to_owned(),
        RejectionReason::NoRecognizedServiceRole => "no recognized service role".to_owned(),
        RejectionReason::ServiceTooYoung => "service age below minimum".to_owned(),
        RejectionReason::ServiceSupervised => "service has a supervisor parent".to_owned(),
        RejectionReason::NotReportable(reasons) => format!(
            "not reportable: {}",
            reasons
                .iter()
                .map(report_reason_text)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        other => debug_token(other),
    }
}

fn outcome_text(outcome: &EvaluationOutcome) -> String {
    match outcome {
        EvaluationOutcome::Reported { confidence } => format!("reported ({confidence})"),
        EvaluationOutcome::Rejected(reason) => {
            format!("rejected ({})", rejection_reason_text(reason))
        }
    }
}

/// Renders the labelled preview for one close request. Nothing was executed.
pub fn render_close_preview(response: &Response) -> Result<String, String> {
    match response {
        Response::ClosePreview {
            assessment,
            process,
            ..
        } => Ok(format!(
            "Action preview\n{}",
            preflight::preview(assessment, process.as_ref())
        )),
        Response::Error { code, message, .. } => {
            Err(format!("daemon error ({}): {message}", error_code(code)))
        }
        _ => Err("invalid response from daemon: expected close preview response".to_owned()),
    }
}

/// Renders a close confirmation and its exit code. Only a requested SIGTERM
/// exits 0; the text never claims the process exited.
pub fn render_close_outcome(
    response: &Response,
    reference: FindingId,
) -> Result<(String, i32), String> {
    let outcome = match response {
        Response::CloseResult { outcome, .. } => outcome,
        Response::Error { code, message, .. } => {
            return Err(format!("daemon error ({}): {message}", error_code(code)));
        }
        _ => return Err("invalid response from daemon: expected close result response".to_owned()),
    };
    let reference = reference.reference();
    Ok(match outcome {
        ActionOutcome::SigtermRequested => (
            format!(
                "signal requested: SIGTERM\nprocess: {reference}\nThe daemon accepted the request. This is not confirmation that the process exited.\nRun `wok inspect {reference}` to check again."
            ),
            0,
        ),
        ActionOutcome::AlreadyExited => (
            "no signal sent: the process already exited\nNo signal was requested.".to_owned(),
            1,
        ),
        ActionOutcome::Denied { reasons } => {
            let mut lines = vec!["action denied: no signal was sent".to_owned()];
            lines.extend(
                reasons
                    .iter()
                    .map(|reason| format!("reason: {}", denial_text(reason))),
            );
            (lines.join("\n"), 1)
        }
        ActionOutcome::Failed { failure } => (
            format!(
                "action failed: no signal was confirmed\nreason: {}",
                failure_text(*failure)
            ),
            1,
        ),
        _ => ("action failed: no signal was confirmed".to_owned(), 1),
    })
}

fn denial_text(reason: &ActionDenial) -> String {
    match reason {
        ActionDenial::Preflight(reason) => preflight::reason_text(reason),
        ActionDenial::PreflightNotAllowed => "preflight did not allow the action".to_owned(),
        ActionDenial::PreflightTooOld => "preflight evidence is too old".to_owned(),
        ActionDenial::PreflightMismatch => "preflight was for another finding".to_owned(),
        ActionDenial::OwnerMismatch => "process is not owned by the current user".to_owned(),
        _ => "action refused".to_owned(),
    }
}

fn failure_text(failure: ActionFailure) -> &'static str {
    match failure {
        ActionFailure::PermissionDenied => "permission denied",
        ActionFailure::InvalidTarget => "invalid target",
        _ => "delivery failed",
    }
}

/// Empty suffix for exactly one item, `s` otherwise.
fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

fn error_code(code: &ErrorCode) -> &'static str {
    match code {
        ErrorCode::UnsupportedVersion => "unsupported_version",
        ErrorCode::UnsupportedCommand => "unsupported_command",
        ErrorCode::MalformedRequest => "malformed_request",
        ErrorCode::Unavailable => "unavailable",
        ErrorCode::NotFound => "not_found",
    }
}

pub fn format_age_ms(now_ms: u64, then_ms: u64) -> String {
    format!("{:.1}s", now_ms.saturating_sub(then_ms) as f64 / 1000.0)
}

#[cfg(test)]
mod tests {
    use super::{
        format_age_ms, rejection_reason_text, render_close_outcome, render_close_preview,
        render_dismiss, render_explain, render_inspect, render_status, render_suggestions,
        render_top,
    };
    use syswatch_core::{
        DetectorEvaluation, Disposition, Explanation, ExplanationQuery, MemorySnapshot,
        ReportVerdict, Resolution,
        action::{ActionDenial, ActionFailure, ActionOutcome},
        advisory::{ReportReason, ReportState},
        evaluation::{EvaluationOutcome, RejectionReason},
        findings::{
            AbandonmentEvidence, AbandonmentSignal, AdvisoryFinding, Confidence, CpuActivity,
            EndpointEvidence, EndpointState, FindingEvidence, FindingId, FindingKind,
            GenerationEvidence, MemoryActivity, ParentSignal, ServiceEvidence, ServiceInferred,
            ServiceObserved, TreeEvidence, WorkerEvidence, WorkerRole,
        },
        listener::BindScope,
        preflight::{PreflightAssessment, PreflightConclusion, PreflightReason, RequestedAction},
        protocol::{ErrorCode, PROTOCOL_VERSION, ProtocolError, Response},
        report::ProcessSort,
        service_role::ServiceRole,
        session::TerminalEvidence,
        snapshot::{AggregateSnapshot, ProcessSnapshot},
    };

    fn close_finding() -> FindingId {
        FindingId {
            pid: 42,
            start_time_secs: 1,
            kind: FindingKind::Cpu,
        }
    }

    fn close_assessment(
        conclusion: PreflightConclusion,
        reasons: Vec<PreflightReason>,
    ) -> PreflightAssessment {
        PreflightAssessment {
            finding: close_finding(),
            action: RequestedAction::Close,
            conclusion,
            reasons,
            owner_uid: Some(501),
            observation_age_ms: Some(250),
        }
    }

    fn close_result(outcome: ActionOutcome) -> Response {
        Response::CloseResult {
            version: PROTOCOL_VERSION,
            outcome,
        }
    }

    fn process(pid: u32, name: &str, memory_bytes: u64, cpu_usage_percent: f32) -> ProcessSnapshot {
        ProcessSnapshot {
            pid,
            parent_pid: None,
            name: name.to_owned(),
            cpu_usage_percent,
            memory_bytes,
            start_time_secs: 1,
        }
    }

    fn processes(processes: Vec<ProcessSnapshot>) -> Response {
        Response::Processes {
            version: PROTOCOL_VERSION,
            observed_at_ms: 1_700_000_000_123,
            processes_updated_at_ms: 1_700_000_000_023,
            processes,
        }
    }

    fn status(cpu_updated_at_ms: Option<u64>, process_count: Option<usize>) -> Response {
        Response::Status {
            version: PROTOCOL_VERSION,
            aggregate: AggregateSnapshot {
                timestamp_ms: 1_700_000_000_123,
                cpu_usage_percent: 42.5,
                cpu_updated_at_ms,
                memory: MemorySnapshot {
                    total_bytes: 17_179_869_184,
                    used_bytes: 8_589_934_592,
                },
            },
            process_count,
            processes_updated_at_ms: process_count.map(|_| 1_700_000_000_023),
            build_version: None,
            update: None,
        }
    }

    #[test]
    fn renders_status_measurements_and_ages() {
        assert_eq!(
            render_status(
                &status(Some(1_700_000_000_123), Some(312)),
                1_700_000_000_523
            )
            .unwrap(),
            concat!(
                "CPU: 42.5%\n",
                "Memory: 8.0 GiB / 16.0 GiB (50.0%)\n",
                "Processes: 312 (updated 0.5s ago)\n",
                "Sampled: 0.4s ago"
            )
        );
    }

    #[test]
    fn renders_warmup_and_unsampled_processes() {
        let rendered = render_status(&status(None, None), 1_700_000_000_523).unwrap();
        assert!(rendered.contains("CPU: warming up"));
        assert!(rendered.contains("Processes: not yet sampled"));
    }

    #[test]
    fn zero_total_memory_renders_zero_percent() {
        let mut response = status(Some(1), Some(0));
        if let Response::Status { aggregate, .. } = &mut response {
            aggregate.memory.total_bytes = 0;
            aggregate.memory.used_bytes = 42;
        }
        let rendered = render_status(&response, 1).unwrap();
        assert!(rendered.contains("Memory: 42 B / 0 B (0.0%)"));
    }

    #[test]
    fn renders_one_notice_line_only_when_a_notice_is_present() {
        let plain = render_status(&status(Some(1), Some(3)), 1_700_000_000_523).unwrap();
        assert!(!plain.contains("update available"), "{plain}");

        let mut noticed = status(Some(1), Some(3));
        if let Response::Status { update, .. } = &mut noticed {
            *update = Some(syswatch_core::UpdateNotice {
                latest_version: "1.2.3".to_owned(),
                url: "https://example.invalid/releases/v1.2.3".to_owned(),
            });
        }
        let rendered = render_status(&noticed, 1_700_000_000_523).unwrap();
        assert_eq!(
            rendered.lines().last(),
            Some(
                "update available: 1.2.3 - wok update dismiss to stop notices (https://example.invalid/releases/v1.2.3)"
            )
        );
        assert_eq!(rendered.matches("update available").count(), 1);

        let mut url_less = status(Some(1), Some(3));
        if let Response::Status { update, .. } = &mut url_less {
            *update = Some(syswatch_core::UpdateNotice {
                latest_version: "2.0.0".to_owned(),
                url: String::new(),
            });
        }
        assert_eq!(
            render_status(&url_less, 1).unwrap().lines().last(),
            Some("update available: 2.0.0 - wok update dismiss to stop notices")
        );
    }

    #[test]
    fn age_clamps_future_values() {
        assert_eq!(format_age_ms(10, 11), "0.0s");
    }

    #[test]
    fn unexpected_response_kind_is_reported() {
        let response = Response::error(syswatch_core::protocol::ProtocolError {
            code: syswatch_core::protocol::ErrorCode::MalformedRequest,
            message: "bad".to_owned(),
        });
        assert_eq!(
            render_status(&response, 0).unwrap_err(),
            "daemon error (malformed_request): bad"
        );
    }

    #[test]
    fn top_renders_memory_order_and_equal_memory_by_pid() {
        let response = processes(vec![
            process(3, "three", 20, 1.0),
            process(2, "two", 20, 2.0),
            process(1, "one", 10, 3.0),
        ]);
        let rendered = render_top(&response, ProcessSort::Memory, 10, 1_700_000_000_523).unwrap();
        let rows = rendered.lines().skip(1).take(3).collect::<Vec<_>>();
        assert!(rows[0].starts_with("2"));
        assert!(rows[1].starts_with("3"));
        assert!(rows[2].starts_with("1"));
    }

    #[test]
    fn top_renders_cpu_order_and_applies_limit_before_age_line() {
        let response = processes(vec![
            process(1, "one", 100, 50.0),
            process(2, "two", 200, 125.0),
            process(3, "three", 300, 90.0),
        ]);
        let rendered = render_top(&response, ProcessSort::Cpu, 2, 1_700_000_000_523).unwrap();
        let rows = rendered.lines().skip(1).collect::<Vec<_>>();
        assert!(rows[0].starts_with("2"));
        assert!(rows[0].ends_with("125.0%"));
        assert!(rows[1].starts_with("3"));
        assert_eq!(rows[2], "process data: 0.5 s old");
    }

    #[test]
    fn top_renders_empty_dated_data() {
        assert_eq!(
            render_top(&processes(Vec::new()), ProcessSort::Memory, 10, 100).unwrap(),
            "(no processes observed)\nprocess data: 0.0 s old"
        );
    }

    #[test]
    fn top_renders_unavailable_data() {
        let unavailable = Response::error(ProtocolError {
            code: ErrorCode::Unavailable,
            message: "not sampled".to_owned(),
        });
        assert_eq!(
            render_top(&unavailable, ProcessSort::Cpu, 10, 100).unwrap(),
            "process data: unavailable"
        );
    }

    #[test]
    fn top_reports_daemon_errors_and_wrong_response_kind() {
        let error = Response::error(ProtocolError {
            code: ErrorCode::MalformedRequest,
            message: "bad".to_owned(),
        });
        assert_eq!(
            render_top(&error, ProcessSort::Memory, 10, 0).unwrap_err(),
            "daemon error (malformed_request): bad"
        );
        assert!(
            render_top(&status(Some(1), Some(1)), ProcessSort::Memory, 10, 0)
                .unwrap_err()
                .contains("expected processes response")
        );
    }

    #[test]
    fn top_renders_nonfinite_cpu_as_na_and_ranks_it_last() {
        let response = processes(vec![
            process(1, "nan", 0, f32::NAN),
            process(2, "finite", 0, 1.0),
        ]);
        let rendered = render_top(&response, ProcessSort::Cpu, 10, 1_700_000_000_023).unwrap();
        let rows = rendered.lines().skip(1).take(2).collect::<Vec<_>>();
        assert!(rows[0].starts_with("2"));
        assert!(rows[1].starts_with("1"));
        assert!(rows[1].ends_with("n/a"));
    }

    const NOW: u64 = 1_700_000_000_523;

    fn finding(
        pid: u32,
        kind: FindingKind,
        confidence: Confidence,
        explanation: &str,
    ) -> AdvisoryFinding {
        AdvisoryFinding {
            id: FindingId {
                pid,
                start_time_secs: 1,
                kind,
            },
            confidence,
            observed_at_ms: 1,
            explanation: explanation.to_owned(),
            evidence: FindingEvidence {
                sample_count: 0,
                span_ms: 0,
                cpu: None,
                memory: None,
                detachment: None,
                tree: None,
                abandonment: None,
                generation: None,
                worker: None,
                service: None,
            },
        }
    }

    fn suggestions(findings: Vec<AdvisoryFinding>) -> Response {
        Response::Suggestions {
            version: PROTOCOL_VERSION,
            evaluated_at_ms: 1_700_000_000_123,
            processes_updated_at_ms: 1_700_000_000_023,
            findings,
        }
    }

    const FOOTER: &str = "findings evaluated 0.4s ago; process data: 0.5 s old";

    fn inspect_finding(
        pid: u32,
        start: u64,
        kind: FindingKind,
        explanation: &str,
    ) -> AdvisoryFinding {
        let mut found = finding(pid, kind, Confidence::High, explanation);
        found.id.start_time_secs = start;
        found
    }

    fn reference(pid: u32, start: u64, kind: FindingKind) -> FindingId {
        FindingId {
            pid,
            start_time_secs: start,
            kind,
        }
    }

    #[test]
    fn inspect_renders_the_full_report() {
        let mut found = inspect_finding(
            42,
            1_700_000_000,
            FindingKind::Memory,
            "pid 42 held 512 MiB while idle; review this process",
        );
        found.observed_at_ms = 1_700_000_000_123;
        found.evidence = FindingEvidence {
            sample_count: 7,
            span_ms: 120_000,
            cpu: Some(CpuActivity {
                max_percent: 0.8,
                mean_percent: 0.4,
                valid_samples: 7,
            }),
            memory: Some(MemoryActivity {
                latest_bytes: 512 * 1024 * 1024,
                max_bytes: 600 * 1024 * 1024,
            }),
            detachment: None,
            tree: None,
            abandonment: None,
            generation: None,
            worker: None,
            service: None,
        };
        let rendered = render_inspect(
            &suggestions(vec![found]),
            reference(42, 1_700_000_000, FindingKind::Memory),
            1_700_000_004_323,
        )
        .unwrap();
        assert_eq!(
            rendered,
            [
                "Finding: 42-1700000000-memory",
                "Kind: memory",
                "Confidence: high",
                "Observed: 4.2s ago (1700000000123)",
                "",
                "Evidence:",
                "  samples: 7 samples over 120.0s",
                "  CPU: mean 0.4%, max 0.8%, 7 valid samples",
                "  Memory: latest 512.0 MiB, max 600.0 MiB",
                "",
                "Explanation:",
                "  pid 42 held 512 MiB while idle; review this process",
                "",
                "Review suggestion only, not proof of abandonment or permission to terminate.",
            ]
            .join("\n")
        );
    }

    #[test]
    fn inspect_renders_tree_evidence_and_coverage() {
        let mut found = inspect_finding(
            42,
            1_700_000_000,
            FindingKind::MemoryTree,
            "tree of 3 members held 90 MiB of summed memory while idle; review this tree",
        );
        found.evidence = FindingEvidence {
            sample_count: 6,
            span_ms: 180_000,
            cpu: Some(CpuActivity {
                max_percent: 0.4,
                mean_percent: 0.2,
                valid_samples: 6,
            }),
            memory: Some(MemoryActivity {
                latest_bytes: 90 * 1024 * 1024,
                max_bytes: 96 * 1024 * 1024,
            }),
            detachment: None,
            tree: Some(TreeEvidence {
                member_count: 3,
                root_children: 2,
            }),
            abandonment: None,
            generation: None,
            worker: None,
            service: None,
        };
        let rendered = render_inspect(
            &suggestions(vec![found]),
            reference(42, 1_700_000_000, FindingKind::MemoryTree),
            NOW,
        )
        .unwrap();
        assert!(rendered.starts_with("Finding: 42-1700000000-tree\nKind: tree\n"));
        assert!(rendered.contains("  Tree: 3 members, 2 root children\n"));
        assert!(rendered.contains("  samples: 6 samples over 180.0s\n"));
        assert!(rendered.contains("  CPU: summed mean 0.2%, summed max 0.4%, 6 valid samples\n"));
        assert!(rendered.contains("  Memory: summed latest 90.0 MiB, summed max 96.0 MiB\n"));
    }

    #[test]
    fn inspect_sanitizes_generation_versions() {
        let mut found = inspect_finding(
            42,
            1_700_000_000,
            FindingKind::ExecutableGeneration,
            "pid 42 observed two versions",
        );
        found.evidence.generation = Some(GenerationEvidence {
            older_version: Some("2.1.\u{1b}[31m330".into()),
            newer_version: Some("2.1.332\n".into()),
            version_recognized: true,
            observed_versions: 2,
            newer_generation_seen: true,
            executable_missing: false,
            executable_replaced: false,
            age_secs: 3_720,
            idle_ticks: 6,
        });
        let rendered = render_inspect(
            &suggestions(vec![found]),
            reference(42, 1_700_000_000, FindingKind::ExecutableGeneration),
            NOW,
        )
        .unwrap();
        assert!(rendered.contains(
            "  Versions: observed 2.1.\u{fffd}[31m330 while 2.1.332\u{fffd} was observed in the same scan\n"
        ));
        assert!(!rendered.contains('\u{1b}'));
    }

    #[test]
    fn inspect_renders_generation_evidence_without_an_install_claim() {
        let mut found = inspect_finding(
            42,
            1_700_000_000,
            FindingKind::ExecutableGeneration,
            "pid 42 observed version 2.1.330 while version 2.1.332 was observed in the same scan; review this older generation",
        );
        found.evidence.generation = Some(GenerationEvidence {
            older_version: Some("2.1.330".into()),
            newer_version: Some("2.1.332".into()),
            version_recognized: true,
            observed_versions: 2,
            newer_generation_seen: true,
            executable_missing: true,
            executable_replaced: false,
            age_secs: 3_720,
            idle_ticks: 6,
        });
        let rendered = render_inspect(
            &suggestions(vec![found]),
            reference(42, 1_700_000_000, FindingKind::ExecutableGeneration),
            NOW,
        )
        .unwrap();
        assert!(rendered.starts_with("Finding: 42-1700000000-generation\nKind: generation\n"));
        assert!(rendered.contains(
            "  Versions: observed 2.1.330 while 2.1.332 was observed in the same scan\n"
        ));
        assert!(rendered.contains("  Observed versions: 2 (recognized: true)\n"));
        assert!(rendered.contains("  Generation: newer seen true, age 3720 s, 6 idle ticks\n"));
        assert!(rendered.contains("  Executable: missing at observation\n"));
        for forbidden in ["installed", "current", "latest", "safe to terminate"] {
            assert!(!rendered.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn inspect_renders_worker_evidence_without_peer_identities() {
        let mut found = inspect_finding(
            42,
            1_700_000_000,
            FindingKind::DuplicateWorker,
            "comparable idle background processes: 3 peers, 2 idle, shared supervisor true, shared session true, span 120 s; review this group",
        );
        found.evidence.worker = Some(WorkerEvidence {
            peer_count: 3,
            idle_peers: 2,
            shared_supervisor: true,
            shared_session: true,
            role: WorkerRole::Daemon,
            observed_span_ms: 120_001,
        });
        let rendered = render_inspect(
            &suggestions(vec![found]),
            reference(42, 1_700_000_000, FindingKind::DuplicateWorker),
            NOW,
        )
        .unwrap();
        assert!(rendered.starts_with("Finding: 42-1700000000-worker\nKind: worker\n"));
        assert!(rendered.contains("  Peers: 3 comparable, 2 idle, role daemon\n"));
        assert!(
            rendered.contains("  Corroboration: shared supervisor true, shared session true\n")
        );
        assert!(rendered.contains("  Observed span: 120.0s\n"));
    }

    fn service_finding(
        state: EndpointState,
        port: Option<u16>,
        bind: Option<BindScope>,
        observed_age_secs: Option<u64>,
        role: ServiceRole,
        port_hint: Option<u16>,
    ) -> AdvisoryFinding {
        let mut found = inspect_finding(
            42,
            1_700_000_000,
            FindingKind::DevService,
            "detached development service running for days; review this service",
        );
        found.evidence.service = Some(ServiceEvidence {
            observed: ServiceObserved {
                endpoint: EndpointEvidence {
                    state,
                    port,
                    bind,
                    observed_age_secs,
                },
                age_secs: 432_000,
                detached_scans: 3,
                terminal: TerminalEvidence::Absent,
                parent: ParentSignal::Changed,
            },
            inferred: ServiceInferred { role, port_hint },
        });
        found
    }

    #[test]
    fn inspect_renders_observed_service_without_a_verdict() {
        let found = service_finding(
            EndpointState::Observed,
            Some(3099),
            Some(BindScope::Loopback),
            Some(42),
            ServiceRole::PythonHttpServer,
            Some(3099),
        );
        let rendered = render_inspect(
            &suggestions(vec![found]),
            reference(42, 1_700_000_000, FindingKind::DevService),
            NOW,
        )
        .unwrap();
        assert!(rendered.starts_with("Finding: 42-1700000000-dev_service\nKind: dev_service\n"));
        let observed = rendered.find("\nObserved:\n").unwrap();
        let inferred = rendered.find("\nInferred from arguments:\n").unwrap();
        assert!(observed < inferred);
        for line in [
            "  Endpoint: port 3099 (loopback)",
            "  Observed age: 42 s",
            "  Age: 432000 s",
            "  Detached: 3 scans",
            "  Terminal: absent",
            "  Parent: changed",
            "  Role: python http server",
            "  Port hint: 3099",
        ] {
            assert!(rendered.contains(line), "missing {line:?} in {rendered}");
        }
        let evidence = rendered.split("\n\n").nth(1).unwrap();
        let inferred_tail = evidence.split("Inferred from arguments:\n").nth(1).unwrap();
        assert!(
            inferred_tail == "  Role: python http server\n  Port hint: 3099",
            "{inferred_tail:?}"
        );
        for word in ["unused", "abandoned", "forgotten", "safe", "no clients"] {
            assert!(!evidence.contains(word), "{word} in {evidence}");
        }
        assert!(
            !evidence
                .split("Inferred from arguments:")
                .next()
                .unwrap()
                .contains("hint")
        );
    }

    #[test]
    fn inspect_renders_wildcard_endpoint_with_wildcard_address() {
        let found = service_finding(
            EndpointState::Observed,
            Some(8080),
            Some(BindScope::Wildcard),
            Some(12),
            ServiceRole::NodeDevServer,
            Some(8080),
        );
        let rendered = render_inspect(
            &suggestions(vec![found]),
            reference(42, 1_700_000_000, FindingKind::DevService),
            NOW,
        )
        .unwrap();
        assert!(rendered.contains("  Endpoint: port 8080 (wildcard)\n"));
        assert!(rendered.contains("  Role: node dev server\n"));
    }

    #[test]
    fn inspect_renders_absent_and_unprobed_endpoint_lines() {
        for (state, line) in [
            (EndpointState::Absent, "  Endpoint: none observed"),
            (EndpointState::Unknown, "  Endpoint: not probed"),
        ] {
            let found = service_finding(state, None, None, None, ServiceRole::Unknown, None);
            let rendered = render_inspect(
                &suggestions(vec![found]),
                reference(42, 1_700_000_000, FindingKind::DevService),
                NOW,
            )
            .unwrap();
            assert!(rendered.contains(line), "missing {line:?} in {rendered}");
            assert!(rendered.contains("  Observed age: not observed\n"));
            assert!(rendered.contains("  Role: unknown\n"));
            assert!(rendered.contains("  Port hint: none\n"));
        }
    }

    #[test]
    fn inspect_explains_observed_and_inferred_evidence_without_a_verdict() {
        let mut found = inspect_finding(
            42,
            1_700_000_000,
            FindingKind::Abandoned,
            "subtree held memory while idle; review this tree",
        );
        found.evidence = FindingEvidence {
            sample_count: 6,
            span_ms: 180_000,
            cpu: None,
            memory: None,
            detachment: None,
            tree: None,
            abandonment: Some(AbandonmentEvidence {
                observed: vec![
                    AbandonmentSignal::ParentIdentityChanged,
                    AbandonmentSignal::ParentIdentityDisappeared,
                    AbandonmentSignal::ProlongedLowActivity,
                ],
                inferred: vec![
                    AbandonmentSignal::RootOlderThanHistory,
                    AbandonmentSignal::DetachedContext,
                    AbandonmentSignal::LingeringDescendants,
                ],
                contradictory: vec![AbandonmentSignal::AncestryUnresolved],
                member_count: 1,
                subtree_rss_bytes: 90 * 1024 * 1024,
                age_secs: 3600,
                observed_ticks: 6,
                observation_span_ms: 180_000,
                previous_parent_pid: Some(7),
                parent_changed_at_ms: Some(1_700_000_000_100),
            }),
            generation: None,
            worker: None,
            service: None,
        };
        let rendered = render_inspect(
            &suggestions(vec![found]),
            reference(42, 1_700_000_000, FindingKind::Abandoned),
            NOW,
        )
        .unwrap();
        for line in [
            "  Root age: 3600 s",
            "  Tree: 1 member, summed RSS 90.0 MiB (plain sum)",
            "  observed ticks: 6 over 180.0s",
            "  observed: parent identity changed, previous parent identity vanished, prolonged low activity",
            "  inferred: root older than retained history, no controlling terminal this tick, descendants still present",
            "  also observed: parent identity unresolved in this scan",
            "  previous parent: 7",
            "  parent changed at: 1700000000100",
        ] {
            assert!(rendered.contains(line), "missing {line:?} in {rendered}");
        }
        assert!(rendered.starts_with("Finding: 42-1700000000-abandonment\nKind: abandonment\n"));
        assert!(rendered.ends_with(
            "Review suggestion only, not proof of abandonment or permission to terminate."
        ));
        let evidence = rendered.split("\n\n").nth(1).unwrap();
        for word in [
            "safe",
            "kill",
            "terminate",
            "signal",
            "stale",
            "orphan",
            "abandoned",
        ] {
            assert!(!evidence.contains(word), "{word} in {evidence}");
        }
    }

    #[test]
    fn inspect_selects_the_exact_identity() {
        let response = suggestions(vec![
            inspect_finding(42, 1, FindingKind::Memory, "first"),
            inspect_finding(42, 2, FindingKind::Memory, "second"),
            inspect_finding(42, 1, FindingKind::Cpu, "third"),
        ]);
        let rendered =
            render_inspect(&response, reference(42, 1, FindingKind::Memory), NOW).unwrap();
        assert!(rendered.starts_with("Finding: 42-1-memory\n"));
        assert!(rendered.contains("\n  first\n"));
        assert!(!rendered.contains("second") && !rendered.contains("third"));
    }

    #[test]
    fn inspect_reports_a_missing_finding() {
        let response = suggestions(vec![inspect_finding(42, 2, FindingKind::Memory, "other")]);
        assert_eq!(
            render_inspect(&response, reference(42, 1, FindingKind::Memory), NOW),
            Err("finding not found: 42-1-memory; it may have expired".to_owned())
        );
    }

    #[test]
    fn inspect_renders_missing_measurements() {
        let found = inspect_finding(42, 1, FindingKind::Cpu, "");
        let rendered = render_inspect(
            &suggestions(vec![found]),
            reference(42, 1, FindingKind::Cpu),
            NOW,
        )
        .unwrap();
        assert!(rendered.contains("\n  samples: no retained samples\n"));
        assert!(rendered.contains("\n  CPU: not measured\n"));
        assert!(rendered.contains("\n  Memory: not measured\n"));
        assert!(rendered.contains("\nExplanation:\n  (none)\n"));
        assert!(rendered.ends_with("permission to terminate."));
    }

    #[test]
    fn inspect_bounds_and_sanitizes_the_explanation() {
        let explanation = format!("\u{1b}[2J\né{}", "x".repeat(200));
        let found = inspect_finding(42, 1, FindingKind::Cpu, &explanation);
        let rendered = render_inspect(
            &suggestions(vec![found]),
            reference(42, 1, FindingKind::Cpu),
            NOW,
        )
        .unwrap();
        assert!(
            rendered
                .chars()
                .all(|c| c == '\n' || matches!(c, '\u{20}'..='\u{7e}'))
        );
        let line = rendered
            .lines()
            .find(|line| line.starts_with("  ?[2J"))
            .unwrap();
        assert!(line.ends_with("..."));
        assert_eq!(line.chars().count(), 2 + 160);
    }

    #[test]
    fn inspect_keeps_the_closing_advice_of_a_real_explanation() {
        // Same shape as the detector's memory explanation (detector.rs format string).
        let explanation = "pid 42 held 256 MiB memory while using most 0.8% CPU across 6 samples over 120 s; review process";
        let found = inspect_finding(42, 1, FindingKind::Memory, explanation);
        let rendered = render_inspect(
            &suggestions(vec![found]),
            reference(42, 1, FindingKind::Memory),
            NOW,
        )
        .unwrap();
        assert!(
            rendered.contains(&format!("\n  {explanation}\n")),
            "{rendered}"
        );
    }

    #[test]
    fn inspect_reports_daemon_errors_and_wrong_response_kind() {
        let unavailable = Response::error(ProtocolError {
            code: ErrorCode::Unavailable,
            message:
                "suggestions are not available until enough process history has been collected"
                    .to_owned(),
        });
        assert_eq!(
            render_inspect(&unavailable, reference(42, 1, FindingKind::Cpu), NOW),
            Err("daemon error (unavailable): suggestions are not available until enough process history has been collected".to_owned())
        );
        assert_eq!(
            render_inspect(&status(None, None), reference(42, 1, FindingKind::Cpu), NOW),
            Err("invalid response from daemon: expected suggestions response".to_owned())
        );
    }

    fn explain(
        query: ExplanationQuery,
        resolution: Resolution,
        report: Option<ReportVerdict>,
        evaluations: Option<Vec<DetectorEvaluation>>,
        dispositions: Vec<Disposition>,
    ) -> Response {
        Response::Explain {
            version: PROTOCOL_VERSION,
            explanation: Explanation {
                query,
                resolution,
                report,
                evaluations,
                dispositions,
            },
        }
    }

    #[test]
    fn rejection_reason_text_names_every_tree_reason() {
        for (reason, text) in [
            (RejectionReason::NotARoot, "not a root"),
            (RejectionReason::TreeTooSmall, "tree too small"),
            (RejectionReason::TreeSpanTooShort, "tree span too short"),
            (RejectionReason::TreeCpuIncomplete, "tree CPU incomplete"),
        ] {
            assert_eq!(rejection_reason_text(&reason), text);
        }
    }

    #[test]
    fn explain_names_the_abandonment_rejection_reasons() {
        for (reason, text) in [
            (
                RejectionReason::CorroborationMissing,
                "corroboration missing",
            ),
            (
                RejectionReason::LifecycleEvidenceMissing,
                "lifecycle evidence missing",
            ),
            (
                RejectionReason::RootYoungerThanFloor,
                "root younger than floor",
            ),
            (RejectionReason::SupervisedRoot, "supervised root"),
            (RejectionReason::ActiveContext, "active context"),
            (RejectionReason::BusyDescendant, "busy descendant"),
            (RejectionReason::AncestryUnresolved, "ancestry unresolved"),
            (RejectionReason::HistoryTooShort, "history too short"),
        ] {
            assert_eq!(rejection_reason_text(&reason), text);
        }
    }

    #[test]
    fn explain_names_the_generation_rejection_reasons() {
        for (reason, text) in [
            (RejectionReason::VersionUnrecognized, "version unrecognized"),
            (
                RejectionReason::NoNewerGenerationObserved,
                "no newer generation observed",
            ),
            (RejectionReason::GenerationNotIdle, "generation not idle"),
            (RejectionReason::InsufficientHistory, "insufficient history"),
        ] {
            assert_eq!(rejection_reason_text(&reason), text);
        }
    }

    #[test]
    fn explain_names_the_worker_rejection_reasons() {
        for (reason, text) in [
            (
                RejectionReason::RedundancyUncorroborated,
                "redundancy uncorroborated",
            ),
            (
                RejectionReason::GroupPeerReported,
                "group reported at another peer",
            ),
            (RejectionReason::MultipleSessions, "multiple sessions"),
            (RejectionReason::RoleUnrecognized, "role unrecognized"),
            (RejectionReason::FamilyUnresolved, "family unresolved"),
        ] {
            assert_eq!(rejection_reason_text(&reason), text);
        }
    }

    #[test]
    fn explain_names_the_service_rejection_reasons() {
        for (reason, text) in [
            (
                RejectionReason::NoRecognizedServiceRole,
                "no recognized service role",
            ),
            (
                RejectionReason::ServiceTooYoung,
                "service age below minimum",
            ),
            (
                RejectionReason::ServiceSupervised,
                "service has a supervisor parent",
            ),
        ] {
            assert_eq!(rejection_reason_text(&reason), text);
        }
    }

    #[test]
    fn explain_renders_an_unobserved_pid_without_finding_data() {
        let reply = explain(
            ExplanationQuery {
                pid: 99,
                start_time_secs: None,
            },
            Resolution::NotObserved,
            None,
            None,
            Vec::new(),
        );
        assert_eq!(
            render_explain(&reply, NOW).unwrap(),
            concat!(
                "Explanation: pid 99 (no start supplied)\n",
                "resolution: not observed\n",
                "report: unavailable; no assessment for this query\n",
                "detectors: not evaluated in this tick\n",
                "disposition: not reported\n",
                "Review suggestion only, not proof of abandonment or permission to terminate."
            )
        );
    }

    #[test]
    fn explain_renders_resolution_every_reason_and_each_detector() {
        let reply = explain(
            ExplanationQuery {
                pid: 42,
                start_time_secs: Some(1_700_000_000),
            },
            Resolution::Resolved {
                pid: 42,
                start_time_secs: 1_700_000_000,
            },
            Some(ReportVerdict {
                state: ReportState::Reportable,
                reasons: vec![
                    ReportReason::MonitorProcess,
                    ReportReason::AncestryIncomplete,
                ],
            }),
            Some(vec![
                DetectorEvaluation {
                    kind: FindingKind::Cpu,
                    outcome: EvaluationOutcome::Rejected(RejectionReason::TooFewValidSamples),
                },
                DetectorEvaluation {
                    kind: FindingKind::Detached,
                    outcome: EvaluationOutcome::Reported {
                        confidence: Confidence::Medium,
                    },
                },
            ]),
            vec![
                Disposition::Withheld {
                    reference: "42-1700000000-cpu".to_owned(),
                },
                Disposition::Served {
                    reference: "42-1700000000-detached".to_owned(),
                },
            ],
        );
        assert_eq!(
            render_explain(&reply, NOW).unwrap(),
            concat!(
                "Explanation: pid 42 (start 1700000000, 0.5s ago)\n",
                "resolution: resolved 42-1700000000\n",
                "report: reportable; reasons: monitor process, ancestry incomplete\n",
                "detector: cpu -> rejected (too few valid samples)\n",
                "detector: detached -> reported (medium)\n",
                "disposition: withheld 42-1700000000-cpu (beyond the suggestions cap)\n",
                "disposition: served 42-1700000000-detached\n",
                "Review suggestion only, not proof of abandonment or permission to terminate."
            )
        );
    }

    #[test]
    fn explain_distinguishes_a_start_mismatch_from_not_observed() {
        let reply = explain(
            ExplanationQuery {
                pid: 42,
                start_time_secs: Some(7),
            },
            Resolution::StartTimeMismatch,
            None,
            None,
            Vec::new(),
        );
        let rendered = render_explain(&reply, NOW).unwrap();
        assert!(
            rendered.contains("resolution: start time mismatch"),
            "{rendered}"
        );
        assert!(!rendered.contains("not observed"), "{rendered}");
        assert!(
            rendered.contains("report: unavailable; no assessment for this query"),
            "{rendered}"
        );
        assert!(!rendered.contains("reportable"), "{rendered}");
    }

    #[test]
    fn explain_reports_daemon_errors_and_wrong_response_kind() {
        let unavailable = Response::error(ProtocolError {
            code: ErrorCode::Unavailable,
            message: "no process tick has completed".to_owned(),
        });
        assert_eq!(
            render_explain(&unavailable, NOW),
            Err("daemon error (unavailable): no process tick has completed".to_owned())
        );
        assert_eq!(
            render_explain(&status(None, None), NOW),
            Err("invalid response from daemon: expected explain response".to_owned())
        );
    }

    #[test]
    fn dismiss_renders_one_confirmation_and_reports_not_found() {
        let reference = reference(42, 1, FindingKind::Memory);
        let reply = Response::DismissResult {
            version: PROTOCOL_VERSION,
            dismissed: reference,
        };
        assert_eq!(
            render_dismiss(&reply, reference).unwrap(),
            "dismissed 42-1-memory; dismissal is in memory for this daemon's lifetime only"
        );
        let not_found = Response::error(ProtocolError {
            code: ErrorCode::NotFound,
            message: "finding 42-1-memory is not among the current advisory findings".to_owned(),
        });
        assert_eq!(
            render_dismiss(&not_found, reference),
            Err("daemon error (not_found): finding 42-1-memory is not among the current advisory findings".to_owned())
        );
    }

    #[test]
    fn render_suggestions_lists_findings_with_reference_and_name() {
        let response = suggestions(vec![finding(
            42,
            FindingKind::Memory,
            Confidence::Medium,
            "pid 42 held 256 MiB",
        )]);
        let names = processes(vec![process(42, "worker", 1, 0.0)]);
        let rendered = render_suggestions(&response, Some(&names), NOW).unwrap();
        assert_eq!(
            rendered,
            format!("42-1-memory  medium  worker\n  pid 42 held 256 MiB\n{FOOTER}")
        );
    }

    #[test]
    fn render_suggestions_orders_by_shared_sort_key() {
        let response = suggestions(vec![
            finding(43, FindingKind::Memory, Confidence::Low, "later"),
            finding(42, FindingKind::Cpu, Confidence::Low, "earlier"),
        ]);
        let rendered = render_suggestions(&response, None, NOW).unwrap();
        let headers = rendered
            .lines()
            .filter(|line| !line.starts_with("  "))
            .collect::<Vec<_>>();
        assert!(headers[0].starts_with("42-1-cpu"));
        assert!(headers[1].starts_with("43-1-memory"));
    }

    #[test]
    fn render_suggestions_reports_an_empty_list() {
        assert_eq!(
            render_suggestions(&suggestions(Vec::new()), None, NOW).unwrap(),
            format!("(no current suggestions)\n{FOOTER}")
        );
    }

    #[test]
    fn render_suggestions_reports_still_collecting() {
        let response = Response::error(ProtocolError {
            code: ErrorCode::Unavailable,
            message:
                "suggestions are not available until enough process history has been collected"
                    .to_owned(),
        });
        assert_eq!(
            render_suggestions(&response, None, NOW).unwrap(),
            "still collecting evidence: suggestions are not available until enough process history has been collected"
        );
    }

    #[test]
    fn render_suggestions_reports_other_daemon_errors() {
        let response = Response::error(ProtocolError {
            code: ErrorCode::MalformedRequest,
            message: "bad".to_owned(),
        });
        assert_eq!(
            render_suggestions(&response, None, NOW).unwrap_err(),
            "daemon error (malformed_request): bad"
        );
    }

    #[test]
    fn render_suggestions_rejects_a_foreign_response() {
        assert_eq!(
            render_suggestions(&status(Some(1), Some(1)), None, NOW).unwrap_err(),
            "invalid response from daemon: expected suggestions response"
        );
    }

    #[test]
    fn render_suggestions_tolerates_a_missing_process_reply() {
        let response = suggestions(vec![finding(42, FindingKind::Cpu, Confidence::High, "x")]);
        let foreign = status(Some(1), Some(1));
        for names in [None, Some(&foreign)] {
            let rendered = render_suggestions(&response, names, NOW).unwrap();
            assert!(rendered.starts_with("42-1-cpu  high  <unknown>\n"));
        }
    }

    #[test]
    fn render_suggestions_sanitizes_names_and_explanations() {
        let response = suggestions(vec![finding(
            42,
            FindingKind::Cpu,
            Confidence::Low,
            &format!("a\nb{}", "y".repeat(200)),
        )]);
        let names = processes(vec![process(
            42,
            &format!("a\u{1b}{}", "x".repeat(40)),
            1,
            0.0,
        )]);
        let rendered = render_suggestions(&response, Some(&names), NOW).unwrap();
        let lines = rendered.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 3, "explanation must stay on one line");
        assert_eq!(
            lines[0],
            format!("42-1-cpu  low  a\u{fffd}{}", "x".repeat(22))
        );
        assert_eq!(lines[1].chars().count(), 2 + 160);
        assert!(!rendered.contains('\u{1b}'));
    }

    #[test]
    fn render_suggestions_keeps_closing_advice_of_real_explanation() {
        // Same shape as the detector's memory explanation (detector.rs format string).
        let explanation = "pid 4294967295 held 9999 MiB of memory while using at most 100.0% CPU across 9999 samples over 9999 s; review this process";
        let response = suggestions(vec![finding(
            42,
            FindingKind::Memory,
            Confidence::Medium,
            explanation,
        )]);
        let rendered = render_suggestions(&response, None, NOW).unwrap();
        assert_eq!(
            rendered.lines().nth(1),
            Some(format!("  {explanation}").as_str())
        );
    }

    #[test]
    fn render_suggestions_keeps_stale_findings_and_reports_their_age() {
        let response = Response::Suggestions {
            version: PROTOCOL_VERSION,
            evaluated_at_ms: NOW - 600_000,
            processes_updated_at_ms: NOW - 600_000,
            findings: vec![finding(
                42,
                FindingKind::Memory,
                Confidence::Medium,
                "pid 42 held 256 MiB",
            )],
        };
        let names = processes(vec![process(42, "worker", 1, 0.0)]);
        let rendered = render_suggestions(&response, Some(&names), NOW).unwrap();
        assert!(rendered.starts_with("42-1-memory  medium  worker\n"));
        assert!(rendered.ends_with("findings evaluated 600.0s ago; process data: 600.0 s old"));
    }

    #[test]
    fn render_suggestions_reports_data_age_and_future_timestamps() {
        let response = Response::Suggestions {
            version: PROTOCOL_VERSION,
            evaluated_at_ms: NOW + 10,
            processes_updated_at_ms: 1_700_000_000_023,
            findings: Vec::new(),
        };
        assert!(
            render_suggestions(&response, None, NOW)
                .unwrap()
                .ends_with("findings evaluated 0.0s ago; process data: 0.5 s old")
        );
    }

    #[test]
    fn render_suggestions_never_mentions_actions() {
        let response = suggestions(vec![
            finding(42, FindingKind::Memory, Confidence::High, "held memory"),
            finding(
                43,
                FindingKind::Abandoned,
                Confidence::Medium,
                "subtree held memory while idle; review this tree",
            ),
        ]);
        let rendered = render_suggestions(&response, None, NOW).unwrap();
        assert!(rendered.contains("43-1-abandonment"), "{rendered}");
        for word in [
            "safe",
            "kill",
            "terminate",
            "signal",
            "stale",
            "orphan",
            "abandoned",
        ] {
            assert!(!rendered.contains(word), "{word} in {rendered}");
        }
    }

    #[test]
    fn close_preview_labels_the_allowed_block_and_asks_for_confirmation() {
        let response = Response::ClosePreview {
            version: PROTOCOL_VERSION,
            assessment: close_assessment(PreflightConclusion::AllowedForConfirmation, vec![]),
            process: Some(process(42, "worker", 0, 0.0)),
        };
        assert_eq!(
            render_close_preview(&response).unwrap(),
            "Action preview\nprocess: 42-1-cpu (worker)\nowner uid: 501\naction: close\nverdict: allowed for confirmation\nobservation age: 250 ms\nnothing was executed; no signal was sent\na separate explicit confirmation is required before any action"
        );
    }

    #[test]
    fn close_preview_of_a_stale_assessment_states_the_reason_without_confirmation() {
        let response = Response::ClosePreview {
            version: PROTOCOL_VERSION,
            assessment: close_assessment(
                PreflightConclusion::NeedsFreshEvidence,
                vec![PreflightReason::StaleObservation],
            ),
            process: None,
        };
        assert_eq!(
            render_close_preview(&response).unwrap(),
            "Action preview\nprocess: 42-1-cpu (<unknown>)\nowner uid: 501\naction: close\nverdict: needs fresh evidence\nreason: observation is older than the allowed age\nobservation age: 250 ms\nnothing was executed; no signal was sent"
        );
    }

    #[test]
    fn close_sigterm_request_is_exit_zero_and_not_a_confirmed_exit() {
        let (text, code) = render_close_outcome(
            &close_result(ActionOutcome::SigtermRequested),
            close_finding(),
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(
            text,
            "signal requested: SIGTERM\nprocess: 42-1-cpu\nThe daemon accepted the request. This is not confirmation that the process exited.\nRun `wok inspect 42-1-cpu` to check again."
        );
    }

    #[test]
    fn close_already_exited_and_denied_and_failed_are_exit_one() {
        let (text, code) =
            render_close_outcome(&close_result(ActionOutcome::AlreadyExited), close_finding())
                .unwrap();
        assert_eq!(code, 1);
        assert_eq!(
            text,
            "no signal sent: the process already exited\nNo signal was requested."
        );

        let denied = close_result(ActionOutcome::Denied {
            reasons: vec![ActionDenial::PreflightTooOld, ActionDenial::OwnerMismatch],
        });
        let (text, code) = render_close_outcome(&denied, close_finding()).unwrap();
        assert_eq!(code, 1);
        assert_eq!(
            text,
            "action denied: no signal was sent\nreason: preflight evidence is too old\nreason: process is not owned by the current user"
        );

        let failed = close_result(ActionOutcome::Failed {
            failure: ActionFailure::PermissionDenied,
        });
        let (text, code) = render_close_outcome(&failed, close_finding()).unwrap();
        assert_eq!(code, 1);
        assert_eq!(
            text,
            "action failed: no signal was confirmed\nreason: permission denied"
        );
    }

    #[test]
    fn close_daemon_errors_are_reported_not_rendered() {
        let error = Response::error(ProtocolError {
            code: ErrorCode::NotFound,
            message: "finding 42-1-cpu is not among the current advisory findings".into(),
        });
        assert_eq!(
            render_close_outcome(&error, close_finding()).unwrap_err(),
            "daemon error (not_found): finding 42-1-cpu is not among the current advisory findings"
        );
        assert_eq!(
            render_close_preview(&error).unwrap_err(),
            "daemon error (not_found): finding 42-1-cpu is not among the current advisory findings"
        );
    }

    #[test]
    fn line_matches_the_shared_indicator_cases() {
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../../kitty/indicator_cases.json"))
                .expect("fixture is JSON");
        assert!(!cases.is_empty());
        let reply = |value: &serde_json::Value| {
            (!value.is_null()).then(|| {
                serde_json::from_value::<Response>(value.clone()).expect("fixture reply decodes")
            })
        };
        for case in &cases {
            let status = reply(&case["status"]);
            let suggestions = reply(&case["suggestions"]);
            assert_eq!(
                super::render_line(
                    status.as_ref(),
                    suggestions.as_ref(),
                    case["now_ms"].as_u64().expect("now_ms")
                ),
                case["line"].as_str().expect("line"),
                "{}",
                case["name"]
            );
        }
    }
}
