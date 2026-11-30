#![cfg(unix)]

mod common;

use common::{
    CLIENT_TIMEOUT, Daemon, TempDir, cli_binary, field_u64, request, request_line, run_cli,
    socket_path, wait_for_exit, wait_until,
};
use std::{
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use syswatch_core::{
    AbandonmentEvidence, AbandonmentSignal, AdvisoryFinding, Confidence, DetachmentCorroborator,
    DetachmentEvidence, EvaluationOutcome, EvaluationRecord, FindingEvidence, FindingId,
    FindingKind, ProcessSnapshot, RejectionReason, SuggestionsSnapshot, UnixSignalSender,
    collector::timestamp_ms,
    protocol::{
        ErrorCode, PROTOCOL_VERSION, ProtocolError, Request, RequestCommand, Response, encode_line,
    },
    provenance::{ParentContext, ProcessProvenance},
};
use syswatch_daemon::{
    action,
    ipc::{ServerHandle, start},
    latest::LatestSnapshot,
    sampler::ProcessScan,
};

#[test]
fn status_command_prints_the_cached_telemetry() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);
    let status = request_line(RequestCommand::Status);

    assert!(wait_until(CLIENT_TIMEOUT + Duration::from_secs(3), || {
        request(daemon.socket(), &status)
            .ok()
            .and_then(|line| field_u64(&line, "cpu_updated_at_ms"))
            .is_some()
    }));

    let output = run_cli(daemon.socket(), &["status"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(!stdout.is_empty());
    for token in ["CPU:", "Memory:", "Processes:", "Sampled:", "%"] {
        assert!(stdout.contains(token), "missing {token:?} in {stdout}");
    }
    assert!(
        [" B", " KiB", " MiB", " GiB", " TiB"]
            .iter()
            .any(|unit| stdout.contains(unit)),
        "missing binary memory unit in {stdout}"
    );
    assert!(!stdout.contains("error"));
}

#[test]
fn status_command_uses_the_daemon_socket() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);
    let socket = daemon.socket().to_owned();

    assert!(run_cli(&socket, &["status"]).status.success());
}

#[test]
fn status_command_does_not_disturb_the_daemon() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);

    assert!(run_cli(daemon.socket(), &["status"]).status.success());
    assert!(request(daemon.socket(), &request_line(RequestCommand::Status)).is_ok());
    assert!(daemon.socket().exists());
}

const STILL_COLLECTING: &str = "still collecting evidence: suggestions are not available until enough process history has been collected";

#[test]
fn suggestions_command_reports_still_collecting() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);

    let output = run_cli(daemon.socket(), &["suggestions"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "stderr: {:?}", output.stderr);
    assert_eq!(stdout.trim_end(), STILL_COLLECTING);
    for token in ["safe", "kill", "terminate", "orphan"] {
        assert!(!stdout.contains(token), "{token:?} in {stdout}");
    }
    assert!(output.stderr.is_empty());
}

#[test]
fn suggestions_command_reports_a_missing_daemon() {
    let dir = TempDir::new();

    let output = run_cli(&socket_path(&dir), &["suggestions"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot connect to daemon"), "{stderr}");
}

#[test]
fn suggestions_command_prints_usage_for_help() {
    let dir = TempDir::new();

    for spelling in ["--help", "-h"] {
        let output = run_cli(&socket_path(&dir), &["suggestions", spelling]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{spelling}");
        assert!(stdout.contains("suggestions"), "{stdout}");
        assert!(!stdout.contains("--limit") && !stdout.contains("--sort"));
    }
}

#[test]
fn suggestions_rejects_the_bare_help_word() {
    let dir = TempDir::new();

    let output = run_cli(&socket_path(&dir), &["suggestions", "help"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr.contains("Usage: wok <COMMAND>"), "{stderr}");
}

#[test]
fn suggestions_command_rejects_unknown_arguments() {
    let dir = TempDir::new();

    let output = run_cli(&socket_path(&dir), &["suggestions", "--limit", "3"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr.contains("Usage: wok <COMMAND>"), "{stderr}");
}

#[test]
fn suggestions_command_leaves_the_daemon_serving() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);

    assert!(run_cli(daemon.socket(), &["suggestions"]).status.success());
    let status = request(daemon.socket(), &request_line(RequestCommand::Status)).unwrap();
    assert!(status.contains(r#""kind":"status""#), "{status}");
    assert!(daemon.socket().exists());
}

#[test]
fn inspect_reports_the_unavailable_state() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);

    let output = run_cli(daemon.socket(), &["inspect", "42-1700000000-memory"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        stderr.contains(
            "wok: daemon error (unavailable): suggestions are not available until enough process history has been collected"
        ),
        "{stderr}"
    );
}

#[test]
fn inspect_reports_a_missing_daemon() {
    let dir = TempDir::new();

    let output = run_cli(&socket_path(&dir), &["inspect", "42-1700000000-memory"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot connect to daemon"), "{stderr}");
}

#[test]
fn inspect_rejects_a_malformed_reference_before_connecting() {
    let dir = TempDir::new();

    let output = run_cli(&socket_path(&dir), &["inspect", "42-5"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Usage: wok"), "{stderr}");
    assert!(
        stderr.contains("invalid finding reference: expected pid-start_time_secs-kind"),
        "{stderr}"
    );
    assert!(!stderr.contains("cannot connect"), "{stderr}");
}

#[test]
fn inspect_help_exits_zero() {
    let dir = TempDir::new();

    let output = run_cli(&socket_path(&dir), &["inspect", "--help"]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Usage: wok inspect"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn close_rejects_selectors_and_flags_before_connecting() {
    let dir = TempDir::new();
    for args in [&["close"][..], &["close", "42"], &["close", "--yes"]] {
        let output = run_cli(&socket_path(&dir), args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Usage: wok close"), "{stderr}");
        assert!(!stderr.contains("cannot connect"), "{stderr}");
    }
}

#[test]
fn close_without_a_terminal_aborts_before_any_request() {
    let dir = TempDir::new();

    let output = run_cli(&socket_path(&dir), &["close", "42-1-memory"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("wok: close requires an interactive terminal; no action was requested"),
        "{stderr}"
    );
    assert!(!stderr.contains("cannot connect"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[test]
fn version_command_prints_the_binary_version_without_a_daemon() {
    let dir = TempDir::new();
    let socket = socket_path(&dir);

    for spelling in ["version", "-V", "--version"] {
        let output = run_cli(&socket, &[spelling]);
        assert!(output.status.success(), "{spelling}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("wok {}\n", env!("CARGO_PKG_VERSION")),
            "{spelling}"
        );
        assert!(output.stderr.is_empty(), "{spelling}");
    }
}

#[test]
fn close_help_exits_zero() {
    let dir = TempDir::new();

    for args in [&["close", "--help"][..], &["help", "close"]] {
        let output = run_cli(&socket_path(&dir), args);
        assert!(output.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("Usage: wok close <finding-reference>"),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

/// One row per command: the argv before the help spelling, the block's first
/// line, and the flags that block must document. `help` has no row of its own;
/// its block is the usage block checked by the byte-identity test.
const HELP_BLOCKS: [(&[&str], &str, &[&str]); 8] = [
    (&["status"], "Usage: wok status", &["-h", "--help"]),
    (
        &["top"],
        "Usage: wok top [--sort memory|cpu] [--limit N]",
        &["--sort", "--limit", "-h", "--help"],
    ),
    (
        &["suggestions"],
        "Usage: wok suggestions",
        &["-h", "--help"],
    ),
    (
        &["inspect"],
        "Usage: wok inspect <finding-reference>",
        &["<finding-reference>", "-h", "--help"],
    ),
    (
        &["close"],
        "Usage: wok close <finding-reference>",
        &["<finding-reference>", "-h", "--help"],
    ),
    (
        &["update"],
        "Usage: wok update <COMMAND>",
        &["dismiss", "-h", "--help"],
    ),
    (
        &["update", "dismiss"],
        "Usage: wok update dismiss",
        &["-h", "--help"],
    ),
    (&["version"], "Usage: wok version", &["-h", "--help"]),
];

#[test]
fn every_command_answers_both_help_spellings_with_its_own_block() {
    let dir = TempDir::new();
    let socket = socket_path(&dir);

    for (prefix, first_line, flags) in HELP_BLOCKS {
        for spelling in ["-h", "--help"] {
            let mut args = prefix.to_vec();
            args.push(spelling);
            let output = run_cli(&socket, &args);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(output.status.code(), Some(0), "{args:?}");
            assert!(output.stderr.is_empty(), "{args:?}: {:?}", output.stderr);
            assert!(stdout.starts_with(first_line), "{args:?}: {stdout}");
            for flag in flags {
                assert!(stdout.contains(flag), "{args:?} lacks {flag:?}: {stdout}");
            }
        }
    }
}

#[test]
fn the_three_top_level_help_spellings_print_the_same_block() {
    let dir = TempDir::new();
    let socket = socket_path(&dir);

    let outputs: Vec<Output> = ["--help", "-h", "help"]
        .into_iter()
        .map(|spelling| run_cli(&socket, &[spelling]))
        .collect();
    for output in &outputs {
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    }
    assert_eq!(outputs[0].stdout, outputs[1].stdout);
    assert_eq!(outputs[0].stdout, outputs[2].stdout);

    let stdout = String::from_utf8_lossy(&outputs[0].stdout);
    for section in [
        "Usage: wok <COMMAND>",
        "Commands:",
        "Options:",
        "Exit codes:",
    ] {
        assert!(stdout.contains(section), "missing {section:?} in {stdout}");
    }
    for code in ["0  Success", "1  Runtime failure", "2  Usage error"] {
        assert!(stdout.contains(code), "missing {code:?} in {stdout}");
    }
}

#[test]
fn help_topic_prints_that_commands_block() {
    let dir = TempDir::new();
    let socket = socket_path(&dir);

    for (prefix, first_line, _) in HELP_BLOCKS {
        let [name] = prefix else { continue };
        let output = run_cli(&socket, &["help", *name]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{name}");
        assert!(output.stderr.is_empty(), "{name}: {:?}", output.stderr);
        assert!(stdout.starts_with(first_line), "{name}: {stdout}");
    }

    let output = run_cli(&socket, &["help", "help"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    assert!(stdout.starts_with("Usage: wok <COMMAND>"), "{stdout}");
}

#[test]
fn the_lowercase_v_is_an_unknown_command() {
    let dir = TempDir::new();

    let output = run_cli(&socket_path(&dir), &["-v"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert!(stderr.contains("unrecognized command: -v"), "{stderr}");
    assert!(stderr.contains("Usage: wok <COMMAND>"), "{stderr}");
    assert!(stderr.contains("Exit codes:"), "{stderr}");
}

/// Runs the CLI with the update state path pointed at a temporary file.
fn run_cli_with_state(socket: &Path, state: &Path, args: &[&str]) -> Output {
    let child = Command::new(cli_binary())
        .args(args)
        .env("WOK_SOCKET", socket)
        .env("WOK_UPDATE_STATE", state)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wok CLI");
    wait_for_exit(child, Duration::from_secs(5))
}

const UPDATE_USAGE_FIRST_LINE: &str = "Usage: wok update <COMMAND>";

#[test]
fn update_without_a_sub_command_prints_its_usage() {
    let dir = TempDir::new();

    let output = run_cli(&socket_path(&dir), &["update"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(stderr.contains(UPDATE_USAGE_FIRST_LINE), "{stderr}");
    assert!(stderr.contains("update requires a sub-command"), "{stderr}");
    assert!(!stderr.contains("cannot connect"), "{stderr}");
}

#[test]
fn update_help_exits_zero() {
    let dir = TempDir::new();

    for spelling in ["--help", "-h"] {
        let output = run_cli(&socket_path(&dir), &["update", spelling]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{spelling}");
        assert!(stdout.contains(UPDATE_USAGE_FIRST_LINE), "{stdout}");
        assert!(stdout.contains("dismiss"), "{stdout}");
        assert!(output.stderr.is_empty(), "{spelling}");
    }
}

#[test]
fn update_rejects_unknown_and_extra_sub_commands() {
    let dir = TempDir::new();

    for args in [
        &["update", "check"][..],
        &["update", "dismiss", "extra"],
        &["update", "--help", "dismiss"],
    ] {
        let output = run_cli(&socket_path(&dir), args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            stderr.contains(UPDATE_USAGE_FIRST_LINE),
            "{args:?}: {stderr}"
        );
        assert!(!stderr.contains("cannot connect"), "{args:?}: {stderr}");
    }
}

#[test]
fn update_dismiss_without_a_notice_writes_nothing() {
    let dir = TempDir::new();
    let daemon = Daemon::start(&dir);
    let state = dir.path().join("state/update.json");

    let output = run_cli_with_state(daemon.socket(), &state, &["update", "dismiss"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "stderr: {:?}", output.stderr);
    assert_eq!(stdout.trim_end(), "no update to dismiss");
    assert!(output.stderr.is_empty());
    assert!(!state.exists(), "{} must not be written", state.display());
    assert!(
        !state.parent().expect("state path has a parent").exists(),
        "the state directory must not be created"
    );
    assert!(daemon.socket().exists());
}

/// One live socket server with a seeded scan: a detached finding is served
/// without waiting minutes for the detector's sustained-evidence thresholds.
#[test]
fn explain_and_dismiss_work_against_a_live_daemon() {
    let dir = TempDir::new();
    let finding = AdvisoryFinding {
        id: FindingId {
            pid: 42,
            start_time_secs: 100,
            kind: FindingKind::Detached,
        },
        confidence: Confidence::Medium,
        observed_at_ms: timestamp_ms(),
        explanation: "pid ran without an interactive session".to_owned(),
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
    };
    let now_ms = timestamp_ms();
    let scan = ProcessScan {
        processes: vec![ProcessSnapshot {
            pid: 42,
            parent_pid: Some(1),
            name: "worker".to_owned(),
            cpu_usage_percent: 0.0,
            memory_bytes: 1,
            start_time_secs: 100,
        }],
        observed_at_ms: now_ms,
        suggestions: Some(SuggestionsSnapshot {
            evaluated_at_ms: now_ms,
            processes_updated_at_ms: now_ms,
            findings: vec![finding.clone()],
        }),
        provenance: std::collections::BTreeMap::new(),
        session_evidence: std::collections::BTreeMap::new(),
        monitor: Some((999_999, 999_999)),
        evaluations: vec![EvaluationRecord {
            identity: finding.id.identity(),
            kind: finding.id.kind,
            observed_at_ms: Some(now_ms),
            outcome: EvaluationOutcome::Reported {
                confidence: finding.confidence,
            },
        }],
        report: std::collections::BTreeMap::new(),
    };
    let latest = Arc::new(Mutex::new(LatestSnapshot::default()));
    latest.lock().unwrap().set_processes(scan);
    let cache = Arc::clone(&latest);
    let commands = Arc::clone(&latest);
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&requests);
    let socket: PathBuf = socket_path(&dir);
    let server: ServerHandle = start(
        socket.clone(),
        move || cache.lock().unwrap().cached(),
        move |request: &Request| {
            counted.fetch_add(1, Ordering::Relaxed);
            match request.command {
                RequestCommand::ClosePreview | RequestCommand::CloseConfirm => {
                    let id = request.finding.expect("close requires a finding");
                    let cached = commands.lock().unwrap();
                    action::answer(
                        request.command,
                        id,
                        cached.action_state().as_ref(),
                        60_000,
                        &mut UnixSignalSender,
                    )
                }
                RequestCommand::Dismiss => {
                    let id = request.finding.expect("dismiss requires a finding");
                    let mut cached = commands.lock().unwrap();
                    if !cached.served(&id) {
                        return Response::error(ProtocolError {
                            code: ErrorCode::NotFound,
                            message: format!("finding {} is not served", id.reference()),
                        });
                    }
                    cached.dismiss(id);
                    Response::dismiss_result(id)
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
                                    message: "no process tick has completed".to_owned(),
                                })
                            },
                            Response::explain,
                        )
                }
                RequestCommand::Suggestions => {
                    Response::suggestions(commands.lock().unwrap().cached().suggestions.as_ref())
                }
                RequestCommand::Status | RequestCommand::Processes => {
                    Response::error(ProtocolError {
                        code: ErrorCode::UnsupportedCommand,
                        message: "not a command for this handler".to_owned(),
                    })
                }
            }
        },
    )
    .expect("start seeded daemon server");

    let explained = run_cli(&socket, &["explain", "42"]);
    let stdout = String::from_utf8_lossy(&explained.stdout);
    assert!(explained.status.success(), "stderr: {:?}", explained.stderr);
    for line in [
        "Explanation: pid 42",
        "resolution: resolved 42-100",
        "detector: detached -> reported (medium)",
        "disposition: served 42-100-detached",
        "Review suggestion only, not proof of abandonment or permission to terminate.",
    ] {
        assert!(stdout.contains(line), "missing {line:?} in {stdout}");
    }

    let dismissed = run_cli(&socket, &["dismiss", "42-100-detached"]);
    let stdout = String::from_utf8_lossy(&dismissed.stdout);
    assert!(dismissed.status.success(), "stderr: {:?}", dismissed.stderr);
    assert_eq!(
        stdout.trim_end(),
        "dismissed 42-100-detached; dismissal is in memory for this daemon's lifetime only"
    );

    let suggestions = run_cli(&socket, &["suggestions"]);
    let stdout = String::from_utf8_lossy(&suggestions.stdout);
    assert!(
        suggestions.status.success(),
        "stderr: {:?}",
        suggestions.stderr
    );
    assert!(!stdout.contains("42-100-detached"), "{stdout}");

    let before_close = requests.load(Ordering::Relaxed);
    let refused = run_cli(&socket, &["close", "42-100-detached"]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("detached findings are advisory only"),
        "{stderr}"
    );
    assert_eq!(requests.load(Ordering::Relaxed), before_close);

    server.shutdown().unwrap();
}

/// The seeded scan mirrors a sampler tick after overlap suppression: the tree
/// root replaces its member's memory finding, and an unrelated memory finding
/// stays visible.
#[test]
fn tree_findings_are_served_once_and_dismissible_against_a_live_daemon() {
    let dir = TempDir::new();
    let now_ms = timestamp_ms();
    let root = FindingId {
        pid: 42,
        start_time_secs: 100,
        kind: FindingKind::MemoryTree,
    };
    let member = FindingId {
        pid: 43,
        start_time_secs: 100,
        kind: FindingKind::Memory,
    };
    let outside = FindingId {
        pid: 44,
        start_time_secs: 100,
        kind: FindingKind::Memory,
    };
    let finding = |id: FindingId| AdvisoryFinding {
        id,
        confidence: Confidence::High,
        observed_at_ms: now_ms,
        explanation: format!("finding {}", id.reference()),
        evidence: FindingEvidence {
            sample_count: 12,
            span_ms: 300_000,
            cpu: None,
            memory: None,
            detachment: None,
            tree: None,
            abandonment: None,
            generation: None,
            worker: None,
            service: None,
        },
    };
    let provenance = |pid: u32, parent: ParentContext| ProcessProvenance {
        pid,
        start_time_secs: 100,
        executable: None,
        program: None,
        owner_uid: None,
        service: None,
        listeners: None,
        parent,
    };
    let scan_provenance = std::collections::BTreeMap::from([
        ((42, 100), provenance(42, ParentContext::NoParent)),
        (
            (43, 100),
            provenance(
                43,
                ParentContext::Resolved {
                    pid: 42,
                    start_time_secs: 100,
                },
            ),
        ),
        ((44, 100), provenance(44, ParentContext::NoParent)),
    ]);
    let mut findings = vec![finding(root), finding(member), finding(outside)];
    let _ = syswatch_core::tree::suppress_overlaps(&mut findings, &scan_provenance);
    assert_eq!(
        findings
            .iter()
            .map(|finding| finding.id)
            .collect::<Vec<_>>(),
        vec![root, outside]
    );
    let scan = ProcessScan {
        processes: [42, 43, 44]
            .into_iter()
            .map(|pid| ProcessSnapshot {
                pid,
                parent_pid: (pid == 43).then_some(42),
                name: "worker".to_owned(),
                cpu_usage_percent: 0.0,
                memory_bytes: 1,
                start_time_secs: 100,
            })
            .collect(),
        observed_at_ms: now_ms,
        suggestions: Some(SuggestionsSnapshot {
            evaluated_at_ms: now_ms,
            processes_updated_at_ms: now_ms,
            findings,
        }),
        provenance: scan_provenance,
        session_evidence: std::collections::BTreeMap::new(),
        monitor: Some((999_999, 999_999)),
        evaluations: [root, member, outside]
            .into_iter()
            .map(|id| EvaluationRecord {
                identity: id.identity(),
                kind: id.kind,
                observed_at_ms: Some(now_ms),
                outcome: EvaluationOutcome::Reported {
                    confidence: Confidence::High,
                },
            })
            .collect(),
        report: std::collections::BTreeMap::new(),
    };
    let latest = Arc::new(Mutex::new(LatestSnapshot::default()));
    latest.lock().unwrap().set_processes(scan);
    let cache = Arc::clone(&latest);
    let commands = Arc::clone(&latest);
    let socket: PathBuf = socket_path(&dir);
    let server: ServerHandle = start(
        socket.clone(),
        move || cache.lock().unwrap().cached(),
        move |request: &Request| match request.command {
            RequestCommand::Dismiss => {
                let id = request.finding.expect("dismiss requires a finding");
                let mut cached = commands.lock().unwrap();
                if !cached.served(&id) {
                    return Response::error(ProtocolError {
                        code: ErrorCode::NotFound,
                        message: format!("finding {} is not served", id.reference()),
                    });
                }
                cached.dismiss(id);
                Response::dismiss_result(id)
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
                                message: "no process tick has completed".to_owned(),
                            })
                        },
                        Response::explain,
                    )
            }
            RequestCommand::Suggestions => {
                Response::suggestions(commands.lock().unwrap().cached().suggestions.as_ref())
            }
            RequestCommand::Status
            | RequestCommand::Processes
            | RequestCommand::ClosePreview
            | RequestCommand::CloseConfirm => Response::error(ProtocolError {
                code: ErrorCode::UnsupportedCommand,
                message: "not a command for this handler".to_owned(),
            }),
        },
    )
    .expect("start seeded daemon server");

    let suggestions =
        request(&socket, &request_line(RequestCommand::Suggestions)).expect("suggestions request");
    assert_eq!(
        suggestions.matches("\"kind\":\"tree\"").count(),
        1,
        "{suggestions}"
    );
    assert_eq!(
        suggestions.matches("\"pid\":44").count(),
        1,
        "{suggestions}"
    );
    assert!(!suggestions.contains("\"pid\":43"), "{suggestions}");

    let explain = format!(
        "{}\n",
        encode_line(&Request {
            version: PROTOCOL_VERSION,
            command: RequestCommand::Explain,
            finding: None,
            pid: Some(root.pid),
            start_time_secs: None,
        })
        .unwrap()
    );
    let explained = request(&socket, &explain).expect("explain request");
    assert!(
        explained.contains(
            "\"evaluations\":[{\"kind\":\"tree\",\"outcome\":{\"reported\":{\"confidence\":\"high\"}}}]"
        ),
        "{explained}"
    );
    assert!(
        explained.contains(&format!(
            "\"dispositions\":[{{\"kind\":\"served\",\"reference\":\"{}\"}}]",
            root.reference()
        )),
        "{explained}"
    );

    let dismiss = format!(
        "{}\n",
        encode_line(&Request {
            version: PROTOCOL_VERSION,
            command: RequestCommand::Dismiss,
            finding: Some(root),
            pid: None,
            start_time_secs: None,
        })
        .unwrap()
    );
    let dismissed = request(&socket, &dismiss).expect("dismiss request");
    assert!(
        dismissed.contains("\"kind\":\"dismiss_result\""),
        "{dismissed}"
    );

    let suggestions = request(&socket, &request_line(RequestCommand::Suggestions))
        .expect("suggestions request after dismissal");
    assert!(!suggestions.contains("\"kind\":\"tree\""), "{suggestions}");
    assert_eq!(
        suggestions.matches("\"pid\":44").count(),
        1,
        "{suggestions}"
    );

    server.shutdown().unwrap();
}

/// A seeded abandonment finding is served once, explained from the cached
/// evaluation records, inspected as evidence, and refused by `close`.
#[test]
fn abandonment_finding_is_served_and_close_refuses_it() {
    let dir = TempDir::new();
    let now_ms = timestamp_ms();
    let id = FindingId {
        pid: 42,
        start_time_secs: 100,
        kind: FindingKind::Abandoned,
    };
    let finding = AdvisoryFinding {
        id,
        confidence: Confidence::High,
        observed_at_ms: now_ms,
        explanation: "subtree held memory while idle; review this tree".into(),
        evidence: FindingEvidence {
            sample_count: 6,
            span_ms: 180_000,
            cpu: None,
            memory: None,
            detachment: None,
            tree: None,
            abandonment: Some(AbandonmentEvidence {
                observed: vec![AbandonmentSignal::ParentIdentityChanged],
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
    };
    let reasons = [
        RejectionReason::CorroborationMissing,
        RejectionReason::LifecycleEvidenceMissing,
        RejectionReason::RootYoungerThanFloor,
        RejectionReason::SupervisedRoot,
        RejectionReason::ActiveContext,
        RejectionReason::BusyDescendant,
        RejectionReason::AncestryUnresolved,
        RejectionReason::HistoryTooShort,
    ];
    let scan = ProcessScan {
        processes: vec![ProcessSnapshot {
            pid: 42,
            parent_pid: Some(1),
            name: "worker".into(),
            cpu_usage_percent: 0.0,
            memory_bytes: 1,
            start_time_secs: 100,
        }],
        observed_at_ms: now_ms,
        suggestions: Some(SuggestionsSnapshot {
            evaluated_at_ms: now_ms,
            processes_updated_at_ms: now_ms,
            findings: vec![finding],
        }),
        provenance: std::collections::BTreeMap::new(),
        session_evidence: std::collections::BTreeMap::new(),
        monitor: Some((999_999, 999_999)),
        evaluations: reasons
            .into_iter()
            .map(|reason| EvaluationRecord {
                identity: id.identity(),
                kind: FindingKind::Abandoned,
                observed_at_ms: Some(now_ms),
                outcome: EvaluationOutcome::Rejected(reason),
            })
            .collect(),
        report: std::collections::BTreeMap::new(),
    };
    let latest = Arc::new(Mutex::new(LatestSnapshot::default()));
    latest.lock().unwrap().set_processes(scan);
    let cache = Arc::clone(&latest);
    let commands = Arc::clone(&latest);
    let socket: PathBuf = socket_path(&dir);
    let server: ServerHandle = start(
        socket.clone(),
        move || cache.lock().unwrap().cached(),
        move |request: &Request| match request.command {
            RequestCommand::Suggestions => {
                Response::suggestions(commands.lock().unwrap().cached().suggestions.as_ref())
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
                                message: "no process tick has completed".to_owned(),
                            })
                        },
                        Response::explain,
                    )
            }
            RequestCommand::Status
            | RequestCommand::Processes
            | RequestCommand::ClosePreview
            | RequestCommand::CloseConfirm
            | RequestCommand::Dismiss => Response::error(ProtocolError {
                code: ErrorCode::UnsupportedCommand,
                message: "not a command for this handler".to_owned(),
            }),
        },
    )
    .expect("start seeded daemon server");

    let suggestions = run_cli(&socket, &["suggestions"]);
    assert!(suggestions.status.success());
    let stdout = String::from_utf8_lossy(&suggestions.stdout);
    assert_eq!(stdout.matches("42-100-abandonment").count(), 1, "{stdout}");

    let inspected = run_cli(&socket, &["inspect", "42-100-abandonment"]);
    assert!(
        inspected.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&inspected.stderr)
    );
    let stdout = String::from_utf8_lossy(&inspected.stdout);
    for line in [
        "  Root age: 3600 s",
        "  Tree: 3 members, summed RSS 90.0 MiB (plain sum)",
        "  observed: parent identity changed",
        "  inferred: root older than retained history",
        "  also observed: parent identity unresolved in this scan",
        "  previous parent: 7",
        "  parent changed at: 1700000000100",
    ] {
        assert!(stdout.contains(line), "missing {line:?} in {stdout}");
    }

    let explained = run_cli(&socket, &["explain", "42", "--start", "100"]);
    assert!(
        explained.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&explained.stderr)
    );
    let stdout = String::from_utf8_lossy(&explained.stdout);
    for text in [
        "corroboration missing",
        "lifecycle evidence missing",
        "root younger than floor",
        "supervised root",
        "active context",
        "busy descendant",
        "ancestry unresolved",
        "history too short",
    ] {
        assert!(stdout.contains(text), "missing {text:?} in {stdout}");
    }

    let refused = run_cli(&socket, &["close", "42-100-abandonment"]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("close refuses 42-100-abandonment"),
        "{stderr}"
    );
    assert!(
        stderr.contains("abandonment findings are advisory only"),
        "{stderr}"
    );

    server.shutdown().unwrap();
}
