#![cfg(unix)]

mod common;

use common::{
    Daemon, TempDir, field_f64, field_is_null, field_u64, poll, request, request_line, socket_path,
};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
};
use syswatch_core::{
    AbandonmentEvidence, AbandonmentSignal, AdvisoryFinding, Confidence, DetachmentCorroborator,
    DetachmentEvidence, EvaluationOutcome, EvaluationRecord, FindingEvidence, FindingId,
    FindingKind, ProcessSnapshot, SuggestionsSnapshot, UnixSignalSender,
    collector::timestamp_ms,
    protocol::{
        ErrorCode, PROTOCOL_VERSION, ProtocolError, Request, RequestCommand, Response, encode_line,
    },
};
use syswatch_daemon::{
    action,
    ipc::{ServerHandle, start},
    latest::LatestSnapshot,
    sampler::ProcessScan,
};

#[test]
fn suggestions_are_unavailable_until_enough_history_is_collected() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);
    let line = poll(&daemon, RequestCommand::Suggestions, |line| {
        line.contains("\"kind\":\"error\"")
    });
    assert!(line.contains("\"code\":\"unavailable\""));
    assert!(
        line.contains(
            "suggestions are not available until enough process history has been collected"
        )
    );
    assert!(!line.contains("no snapshot has been collected yet"));
}

#[test]
fn status_response_carries_the_aggregate_and_freshness() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);
    let line = poll(&daemon, RequestCommand::Status, |line| {
        line.contains("\"kind\":\"status\"")
    });
    assert!(line.contains("\"version\":6"));
    assert!(field_u64(&line, "timestamp_ms").is_some());
    let cpu = field_f64(&line, "cpu_usage_percent").unwrap();
    assert!(cpu.is_finite() && (0.0..=100.0).contains(&cpu));
    let total = field_u64(&line, "total_bytes").unwrap();
    let used = field_u64(&line, "used_bytes").unwrap();
    assert!(total > 0);
    assert!(used <= total);
    assert!(field_u64(&line, "process_count").is_some() || field_is_null(&line, "process_count"));
    assert!(
        field_u64(&line, "processes_updated_at_ms").is_some()
            || field_is_null(&line, "processes_updated_at_ms")
    );
}

#[test]
fn status_response_carries_the_build_version_and_no_update_while_check_is_disabled() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);
    let line = poll(&daemon, RequestCommand::Status, |line| {
        line.contains("\"kind\":\"status\"")
    });
    assert!(line.contains("\"build_version\":\""));
    assert!(line.contains(&format!(
        "\"build_version\":\"{}\"",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(!line.contains("\"update\""));
}

#[test]
fn status_freshens_after_an_aggregate_interval() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);
    let first = poll(&daemon, RequestCommand::Status, |line| {
        line.contains("\"kind\":\"status\"")
    });
    let first_timestamp = field_u64(&first, "timestamp_ms").unwrap();
    let line = poll(&daemon, RequestCommand::Status, |line| {
        line.contains("\"kind\":\"status\"")
            && field_u64(line, "timestamp_ms").is_some_and(|time| time > first_timestamp)
    });
    let cpu_updated = field_u64(&line, "cpu_updated_at_ms").unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i128;
    assert!((-5_000..=60_000).contains(&(now - cpu_updated as i128)));
}

#[test]
fn process_list_returns_the_cached_scan() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);
    let line = poll(&daemon, RequestCommand::Processes, |line| {
        line.contains("\"kind\":\"processes\"")
            && process_entries(line)
                .any(|entry| field_u64(entry, "start_time_secs").is_some_and(|time| time > 0))
    });
    assert!(field_u64(&line, "observed_at_ms").unwrap() > 0);
    assert!(field_u64(&line, "processes_updated_at_ms").unwrap() > 0);
    let process = process_entries(&line)
        .find(|entry| field_u64(entry, "start_time_secs").is_some_and(|time| time > 0))
        .unwrap();
    assert!(field_u64(process, "pid").unwrap() > 0);
    assert!(process.contains("\"name\":"));
    assert!(field_u64(process, "memory_bytes").is_some());
    assert!(field_f64(process, "cpu_usage_percent").unwrap().is_finite());
}

fn process_entries(line: &str) -> impl Iterator<Item = &str> {
    line.split_once("\"processes\":[")
        .map(|(_, entries)| entries.split("},{"))
        .into_iter()
        .flatten()
}

#[test]
fn several_sequential_clients_are_served() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);
    for index in 0..8 {
        let line = request(daemon.socket(), &request_line(RequestCommand::Status)).unwrap();
        assert!(line.contains("\"kind\":"), "client {index} got {line}");
        if index == 7 {
            assert!(field_u64(&line, "timestamp_ms").is_some());
        }
    }
}

#[test]
fn concurrent_clients_are_served() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);
    thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                let line = request(daemon.socket(), &request_line(RequestCommand::Status)).unwrap();
                assert!(line.contains("\"kind\":"));
            });
        }
    });
}

#[test]
fn process_and_status_agree_on_freshness_fields() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);
    let status = poll(&daemon, RequestCommand::Status, |line| {
        line.contains("\"kind\":\"status\"") && field_u64(line, "processes_updated_at_ms").is_some()
    });
    let processes = poll(&daemon, RequestCommand::Processes, |line| {
        line.contains("\"kind\":\"processes\"")
    });
    let status_time = field_u64(&status, "processes_updated_at_ms").unwrap();
    let process_time = field_u64(&processes, "processes_updated_at_ms").unwrap();
    assert!((status_time.abs_diff(process_time)) <= 60_000);
}

fn detached_finding(pid: u32, start_time_secs: u64) -> AdvisoryFinding {
    AdvisoryFinding {
        id: FindingId {
            pid,
            start_time_secs,
            kind: FindingKind::Detached,
        },
        confidence: Confidence::Medium,
        observed_at_ms: timestamp_ms(),
        explanation: "pid ran without an interactive session".into(),
        evidence: FindingEvidence {
            sample_count: 12,
            span_ms: 300_000,
            cpu: None,
            memory: None,
            detachment: Some(DetachmentEvidence {
                run_scans: 12,
                corroborator: DetachmentCorroborator::Cpu,
            }),
            tree: None,
            abandonment: None,
            generation: None,
            worker: None,
            service: None,
        },
    }
}

fn memory_finding(pid: u32, start_time_secs: u64) -> AdvisoryFinding {
    let mut finding = detached_finding(pid, start_time_secs);
    finding.id.kind = FindingKind::Memory;
    finding.evidence.detachment = None;
    finding
}

fn abandonment_finding(pid: u32, start_time_secs: u64) -> AdvisoryFinding {
    AdvisoryFinding {
        id: FindingId {
            pid,
            start_time_secs,
            kind: FindingKind::Abandoned,
        },
        confidence: Confidence::High,
        observed_at_ms: timestamp_ms(),
        explanation: "subtree held memory while idle; review this tree".into(),
        evidence: FindingEvidence {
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
                ],
                inferred: vec![AbandonmentSignal::RootOlderThanHistory],
                contradictory: vec![AbandonmentSignal::AncestryUnresolved],
                member_count: 3,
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
        },
    }
}

fn reported_record(finding: &AdvisoryFinding) -> EvaluationRecord {
    EvaluationRecord {
        identity: finding.id.identity(),
        kind: finding.id.kind,
        observed_at_ms: Some(finding.observed_at_ms),
        outcome: EvaluationOutcome::Reported {
            confidence: finding.confidence,
        },
    }
}

fn seeded_scan(findings: Vec<AdvisoryFinding>) -> ProcessScan {
    let now_ms = timestamp_ms();
    let processes = findings
        .iter()
        .map(|finding| ProcessSnapshot {
            pid: finding.id.pid,
            parent_pid: Some(1),
            name: "worker".into(),
            cpu_usage_percent: 0.0,
            memory_bytes: 1,
            start_time_secs: finding.id.start_time_secs,
        })
        .collect();
    let evaluations = findings.iter().map(reported_record).collect();
    ProcessScan {
        processes,
        observed_at_ms: now_ms,
        suggestions: Some(SuggestionsSnapshot {
            evaluated_at_ms: now_ms,
            processes_updated_at_ms: now_ms,
            findings,
        }),
        provenance: std::collections::BTreeMap::new(),
        session_evidence: std::collections::BTreeMap::new(),
        monitor: Some((999_999, 999_999)),
        evaluations,
        report: std::collections::BTreeMap::new(),
    }
}

fn line(
    command: RequestCommand,
    finding: Option<FindingId>,
    pid: Option<u32>,
    start_time_secs: Option<u64>,
) -> String {
    format!(
        "{}\n",
        encode_line(&Request {
            version: PROTOCOL_VERSION,
            command,
            finding,
            pid,
            start_time_secs,
        })
        .unwrap()
    )
}

/// Serves a seeded cache over a real socket. No sampling runs on the request path.
fn seeded_server(
    dir: &TempDir,
    scan: Option<ProcessScan>,
) -> (ServerHandle, Arc<Mutex<LatestSnapshot>>, PathBuf) {
    let latest = Arc::new(Mutex::new(LatestSnapshot::default()));
    if let Some(scan) = scan {
        latest.lock().unwrap().set_processes(scan);
    }
    let cache = Arc::clone(&latest);
    let commands = Arc::clone(&latest);
    let socket = socket_path(dir);
    let handle = start(
        socket.clone(),
        move || cache.lock().unwrap().cached(),
        move |request: &Request| match request.command {
            RequestCommand::ClosePreview | RequestCommand::CloseConfirm => {
                let finding = request.finding.expect("close requires a finding");
                let latest = commands.lock().unwrap();
                action::answer(
                    request.command,
                    finding,
                    latest.action_state().as_ref(),
                    60_000,
                    &mut UnixSignalSender,
                )
            }
            RequestCommand::Dismiss => {
                let finding = request.finding.expect("dismiss requires a finding");
                let mut latest = commands.lock().unwrap();
                if !latest.served(&finding) {
                    return Response::error(ProtocolError {
                        code: ErrorCode::NotFound,
                        message: format!("finding {} is not served", finding.reference()),
                    });
                }
                latest.dismiss(finding);
                Response::dismiss_result(finding)
            }
            RequestCommand::Explain => {
                let pid = request.pid.expect("explain requires a pid");
                commands
                    .lock()
                    .unwrap()
                    .explanation(pid, request.start_time_secs)
                    .map_or_else(
                        || {
                            Response::error(ProtocolError {
                                code: ErrorCode::Unavailable,
                                message: "no process tick has completed".into(),
                            })
                        },
                        Response::explain,
                    )
            }
            RequestCommand::Status | RequestCommand::Processes | RequestCommand::Suggestions => {
                Response::error(ProtocolError {
                    code: ErrorCode::UnsupportedCommand,
                    message: "not a command for this handler".into(),
                })
            }
        },
    )
    .unwrap();
    (handle, latest, socket)
}

#[test]
fn detached_finding_is_served_and_cannot_authorize_a_signal() {
    let dir = TempDir::new();
    let finding = detached_finding(42, 100);
    let (server, _, socket) = seeded_server(&dir, Some(seeded_scan(vec![finding.clone()])));

    let suggestions = request(
        &socket,
        &line(RequestCommand::Suggestions, None, None, None),
    )
    .unwrap();
    assert!(
        suggestions.contains("\"kind\":\"detached\""),
        "{suggestions}"
    );
    assert!(suggestions.contains("\"run_scans\":12"), "{suggestions}");

    let finding_line = line(RequestCommand::ClosePreview, Some(finding.id), None, None);
    let preview = request(&socket, &finding_line).unwrap();
    assert!(preview.contains("\"conclusion\":\"denied\""), "{preview}");
    assert!(preview.contains("\"not_actionable\""), "{preview}");
    assert!(!preview.contains("sigterm"), "{preview}");

    let confirm = request(
        &socket,
        &line(RequestCommand::CloseConfirm, Some(finding.id), None, None),
    )
    .unwrap();
    assert!(confirm.contains("\"denied\""), "{confirm}");
    assert!(!confirm.contains("sigterm"), "{confirm}");
    server.shutdown().unwrap();
}

#[test]
fn suggestions_serve_one_abandonment_finding_and_dismiss_it() {
    let dir = TempDir::new();
    let finding = abandonment_finding(42, 100);
    let (server, _, socket) = seeded_server(&dir, Some(seeded_scan(vec![finding.clone()])));

    let suggestions = request(
        &socket,
        &line(RequestCommand::Suggestions, None, None, None),
    )
    .unwrap();
    assert_eq!(
        suggestions.matches("\"kind\":\"abandonment\"").count(),
        1,
        "{suggestions}"
    );
    assert!(
        suggestions.contains(r#""previous_parent_pid":7"#),
        "{suggestions}"
    );
    assert!(suggestions.contains(r#""member_count":3"#), "{suggestions}");

    let dismissed = request(
        &socket,
        &line(RequestCommand::Dismiss, Some(finding.id), None, None),
    )
    .unwrap();
    assert!(
        dismissed.contains("\"kind\":\"dismiss_result\""),
        "{dismissed}"
    );

    let suggestions = request(
        &socket,
        &line(RequestCommand::Suggestions, None, None, None),
    )
    .unwrap();
    assert!(
        !suggestions.contains("\"kind\":\"abandonment\""),
        "{suggestions}"
    );
    server.shutdown().unwrap();
}

#[test]
fn dismissal_removes_a_finding_from_suggestions_but_not_from_action_state() {
    let dir = TempDir::new();
    let served = memory_finding(42, 100);
    let other = memory_finding(43, 100);
    let (server, latest, socket) =
        seeded_server(&dir, Some(seeded_scan(vec![served.clone(), other.clone()])));

    let reply = request(
        &socket,
        &line(RequestCommand::Dismiss, Some(served.id), None, None),
    )
    .unwrap();
    assert!(reply.contains("\"kind\":\"dismiss_result\""), "{reply}");
    assert!(reply.contains("\"pid\":42"), "{reply}");
    assert!(reply.contains("\"kind\":\"memory\""), "{reply}");

    let suggestions = request(
        &socket,
        &line(RequestCommand::Suggestions, None, None, None),
    )
    .unwrap();
    assert!(!suggestions.contains("\"pid\":42"), "{suggestions}");
    assert!(suggestions.contains("\"pid\":43"), "{suggestions}");

    let raw = latest.lock().unwrap();
    let state = raw.action_state().unwrap();
    assert_eq!(state.findings.len(), 2);
    assert!(state.findings.iter().any(|item| item.id == served.id));
    drop(raw);

    let repeated = request(
        &socket,
        &line(RequestCommand::Dismiss, Some(served.id), None, None),
    )
    .unwrap();
    assert!(repeated.contains("\"code\":\"not_found\""), "{repeated}");
    assert!(repeated.contains(&served.id.reference()), "{repeated}");
    server.shutdown().unwrap();
}

#[test]
fn explanation_is_served_for_a_reported_detached_finding() {
    let dir = TempDir::new();
    let finding = detached_finding(42, 100);
    let (server, _, socket) = seeded_server(&dir, Some(seeded_scan(vec![finding.clone()])));

    let reply = request(
        &socket,
        &line(RequestCommand::Explain, None, Some(42), Some(100)),
    )
    .unwrap();
    assert!(reply.contains("\"kind\":\"explain\""), "{reply}");
    assert!(
        reply.contains(r#""resolution":{"kind":"resolved","pid":42,"start_time_secs":100}"#),
        "{reply}"
    );
    assert!(
        reply.contains("\"dispositions\":[{\"kind\":\"served\""),
        "{reply}"
    );
    assert!(reply.contains(&finding.id.reference()), "{reply}");
    assert!(reply.contains("\"outcome\":{\"reported\""), "{reply}");
    // The seeded scan carries no report assessment, so none is invented.
    assert!(reply.contains("\"report\":null"), "{reply}");
    server.shutdown().unwrap();
}

#[test]
fn explanation_is_served_for_an_unobserved_pid_without_finding_data() {
    let dir = TempDir::new();
    let (server, _, socket) = seeded_server(&dir, Some(seeded_scan(vec![])));

    let reply = request(
        &socket,
        &line(RequestCommand::Explain, None, Some(99), None),
    )
    .unwrap();
    assert!(
        reply.contains("\"resolution\":{\"kind\":\"not_observed\"}"),
        "{reply}"
    );
    assert!(reply.contains("\"evaluations\":null"), "{reply}");
    assert!(reply.contains("\"report\":null"), "{reply}");
    assert!(reply.contains("\"dispositions\":[]"), "{reply}");
    assert!(!reply.contains("\"detachment\""), "{reply}");
    assert!(!reply.contains("\"kind\":\"served\""), "{reply}");
    server.shutdown().unwrap();
}

#[test]
fn explanation_before_the_first_process_tick_is_unavailable() {
    let dir = TempDir::new();
    let (server, _, socket) = seeded_server(&dir, None);

    let reply = request(
        &socket,
        &line(RequestCommand::Explain, None, Some(42), None),
    )
    .unwrap();
    assert!(reply.contains("\"code\":\"unavailable\""), "{reply}");
    assert!(reply.contains("no process tick has completed"), "{reply}");
    server.shutdown().unwrap();
}
