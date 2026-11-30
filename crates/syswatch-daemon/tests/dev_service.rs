//! Acceptance fixtures for the `dev_service` finding kind.
//!
//! Every fixture is data: no process is spawned, no port is bound and no
//! platform listener probe runs. The scan is built the way the sampler builds
//! one (all detectors, then overlap suppression), cached, and served over a
//! real IPC socket so the assertions cover the wire shape too.

#![cfg(unix)]

mod common;

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use common::{TempDir, request, request_line, socket_path};
use syswatch_core::{
    DetachedContextDetector, DuplicateWorkerDetector, EvaluationRecord,
    ExecutableGenerationDetector, IdleAbandonmentDetector, IdleMemoryDetector,
    IdleProcessTreeDetector, ProcessHistory, ServiceDetector, UnixSignalSender,
    advisory::{self, ReportAssessment},
    detector::DetectorConfig,
    evaluation::{Detector, EvaluationOutcome, EvaluationView, RejectionReason},
    findings::{
        self, AdvisoryFinding, Confidence, EndpointState, FindingId, FindingKind, ParentSignal,
        SuggestionsSnapshot,
    },
    listener::{BindScope, ListenerEvidence, ListenerObservation},
    preflight::{
        self, PreflightConclusion, PreflightObservation, PreflightReason, PreflightRequest,
        RequestedAction,
    },
    protocol::{PROTOCOL_VERSION, ProtocolError, Request, RequestCommand, Response, encode_line},
    provenance::{ParentContext, ProcessProvenance},
    service_role::{ServiceRole, ServiceRoleHint, classify},
    session::{SessionEvidence, TerminalEvidence},
    snapshot::ProcessSnapshot,
    tree::suppress_overlaps,
};
use syswatch_daemon::{
    action,
    ipc::{ServerHandle, start},
    latest::LatestSnapshot,
    sampler::ProcessScan,
};

const START: u64 = 1_700_000_000;
const NOW_MS: u64 = 1_700_432_000_000; // five days after START
const MEMORY: u64 = 2 * 1024 * 1024; // 2 MiB: no memory floor applies
const SERVICE_PID: u32 = 42;
const CLAUDE_PID: u32 = 10;
const SH_PID: u32 = 20;
const SUPERVISOR_PID: u32 = 1;
const SERVICE: (u32, u64) = (SERVICE_PID, START);
const SERVICE_ID: FindingId = FindingId {
    pid: SERVICE_PID,
    start_time_secs: START,
    kind: FindingKind::DevService,
};

fn stamps(now: u64) -> Vec<u64> {
    (0..7).map(|index| now - 144_000 + index * 24_000).collect()
}

fn snapshot(pid: u32, start: u64, parent_pid: Option<u32>, memory: u64) -> ProcessSnapshot {
    ProcessSnapshot {
        pid,
        parent_pid,
        name: "worker".into(),
        cpu_usage_percent: 0.0,
        memory_bytes: memory,
        start_time_secs: start,
    }
}

/// One seeded scan's inputs. `services` are the identities carrying the
/// classifier hint and a loopback listener; `before` is their parent in the
/// early ticks, changed to the shell at `change_at` when present.
struct Fixture {
    now_ms: u64,
    services: Vec<u32>,
    history: ProcessHistory,
    provenance: BTreeMap<(u32, u64), ProcessProvenance>,
    session: BTreeMap<(u32, u64), SessionEvidence>,
    memory: u64,
}

impl Fixture {
    fn new(services: &[u32]) -> Self {
        let mut fixture = Self {
            now_ms: NOW_MS,
            services: services.to_vec(),
            history: ProcessHistory::new(),
            provenance: BTreeMap::new(),
            session: BTreeMap::new(),
            memory: MEMORY,
        };
        fixture.rebuild(&stamps(NOW_MS), CLAUDE_PID, Some(3));
        fixture
    }

    fn positive() -> Self {
        Self::new(&[SERVICE_PID])
    }

    fn rebuild(&mut self, stamps: &[u64], before: u32, change: Option<usize>) {
        let services = self.services.clone();
        let memory = self.memory;
        let mut history = ProcessHistory::new();
        for (index, &at) in stamps.iter().enumerate() {
            let parent = change.map_or(before, |from| if index >= from { SH_PID } else { before });
            let mut processes = vec![
                snapshot(CLAUDE_PID, START, None, memory),
                snapshot(SH_PID, START, Some(CLAUDE_PID), memory),
                snapshot(SUPERVISOR_PID, START, None, memory),
            ];
            processes.extend(
                services
                    .iter()
                    .map(|&pid| snapshot(pid, START, Some(parent), memory)),
            );
            history.record_scan(at, &processes);
            for &pid in &services {
                history.mark_detached((pid, START), at);
            }
        }
        self.history = history;

        let other = |pid: u32, program: &str, parent: ParentContext| ProcessProvenance {
            pid,
            start_time_secs: START,
            executable: None,
            program: Some(program.into()),
            owner_uid: Some(501),
            service: None,
            listeners: None,
            parent,
        };
        let parent_now = change.map_or(before, |_| SH_PID);
        let mut rows = vec![
            other(CLAUDE_PID, "claude", ParentContext::NoParent),
            other(
                SH_PID,
                "sh",
                ParentContext::Resolved {
                    pid: CLAUDE_PID,
                    start_time_secs: START,
                },
            ),
            other(SUPERVISOR_PID, "launchd", ParentContext::NoParent),
        ];
        rows.extend(services.iter().map(|&pid| ProcessProvenance {
            service: Some(ServiceRoleHint {
                role: ServiceRole::PythonHttpServer,
                port_hint: Some(3099),
            }),
            listeners: Some(ListenerObservation {
                observed_at_ms: self.now_ms - 5_000,
                endpoints: vec![ListenerEvidence {
                    port: 3099,
                    bind: BindScope::Loopback,
                }],
            }),
            ..other(
                pid,
                "python3",
                ParentContext::Resolved {
                    pid: parent_now,
                    start_time_secs: START,
                },
            )
        }));
        self.provenance = rows.into_iter().map(|row| (row.identity(), row)).collect();

        self.session = [CLAUDE_PID, SH_PID, SUPERVISOR_PID]
            .into_iter()
            .chain(services.iter().copied())
            .map(|pid| {
                let evidence = SessionEvidence {
                    pid,
                    start_time_secs: START,
                    pgrp: Some(0),
                    session: None,
                    tty: Some(-1),
                    tpgid: Some(-1),
                };
                (evidence.identity(), evidence)
            })
            .collect();
    }

    fn service_row(&mut self, pid: u32) -> &mut ProcessProvenance {
        self.provenance
            .get_mut(&(pid, START))
            .expect("service identity has provenance")
    }

    fn evaluate(&self) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
        let view = EvaluationView {
            history: &self.history,
            provenance: &self.provenance,
            session: &self.session,
            monitor: None,
            now_ms: self.now_ms,
        };
        let config = DetectorConfig::default();
        // The same array the sampler evaluates, including suppression.
        let detectors: [&dyn Detector; 7] = [
            &IdleMemoryDetector,
            &DetachedContextDetector,
            &IdleProcessTreeDetector,
            &IdleAbandonmentDetector,
            &ExecutableGenerationDetector,
            &DuplicateWorkerDetector,
            &ServiceDetector,
        ];
        let mut findings = Vec::new();
        let mut records = Vec::new();
        for detector in detectors {
            let (mut found, mut decisions) = detector.evaluate(&view, &config);
            findings.append(&mut found);
            records.append(&mut decisions);
        }
        findings::sort(&mut findings);
        let _ = suppress_overlaps(&mut findings, &self.provenance);
        (findings, records)
    }

    fn outcome(&self, pid: u32) -> EvaluationOutcome {
        self.evaluate()
            .1
            .into_iter()
            .find(|record| {
                record.identity == (pid, START) && record.kind == FindingKind::DevService
            })
            .expect("service identity has a service record")
            .outcome
    }

    fn report(&self) -> BTreeMap<(u32, u64), ReportAssessment> {
        self.provenance
            .keys()
            .map(|&identity| {
                (
                    identity,
                    advisory::assess(identity, &self.provenance, &self.session, None),
                )
            })
            .collect()
    }

    fn scan(&self) -> ProcessScan {
        let (findings, evaluations) = self.evaluate();
        let mut processes = vec![
            snapshot(CLAUDE_PID, START, None, self.memory),
            snapshot(SH_PID, START, Some(CLAUDE_PID), self.memory),
            snapshot(SUPERVISOR_PID, START, None, self.memory),
        ];
        processes.extend(
            self.services
                .iter()
                .map(|&pid| snapshot(pid, START, Some(SH_PID), self.memory)),
        );
        ProcessScan {
            processes,
            observed_at_ms: self.now_ms,
            suggestions: Some(SuggestionsSnapshot {
                evaluated_at_ms: self.now_ms,
                processes_updated_at_ms: self.now_ms,
                findings,
            }),
            provenance: self.provenance.clone(),
            session_evidence: self.session.clone(),
            monitor: Some((999_999, 999_999)),
            evaluations,
            report: self.report(),
        }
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

/// Serves a seeded cache over a real socket. No sampling runs on the wire.
fn seeded_server(
    dir: &TempDir,
    scan: ProcessScan,
) -> (ServerHandle, Arc<Mutex<LatestSnapshot>>, PathBuf) {
    let latest = Arc::new(Mutex::new(LatestSnapshot::default()));
    latest.lock().unwrap().set_processes(scan);
    let cache = Arc::clone(&latest);
    let commands = Arc::clone(&latest);
    let socket = socket_path(dir);
    let handle = start(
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
                                code: syswatch_core::protocol::ErrorCode::Unavailable,
                                message: "no process tick has completed".into(),
                            })
                        },
                        Response::explain,
                    )
            }
            RequestCommand::Dismiss => {
                let finding = request.finding.expect("dismiss requires a finding");
                let mut latest = commands.lock().unwrap();
                if !latest.served(&finding) {
                    return Response::error(ProtocolError {
                        code: syswatch_core::protocol::ErrorCode::NotFound,
                        message: format!("finding {} is not served", finding.reference()),
                    });
                }
                latest.dismiss(finding);
                Response::dismiss_result(finding)
            }
            RequestCommand::ClosePreview | RequestCommand::CloseConfirm => action::answer(
                request.command,
                request.finding.expect("close requires a finding"),
                commands.lock().unwrap().action_state().as_ref(),
                u64::MAX,
                &mut UnixSignalSender,
            ),
            RequestCommand::Status | RequestCommand::Processes => Response::error(ProtocolError {
                code: syswatch_core::protocol::ErrorCode::UnsupportedCommand,
                message: "not a command for this handler".into(),
            }),
        },
    )
    .expect("start seeded daemon server");
    (handle, latest, socket)
}

fn suggestions(socket: &std::path::Path) -> String {
    request(socket, &request_line(RequestCommand::Suggestions)).expect("suggestions request")
}

fn explained(socket: &std::path::Path, pid: u32, start: u64) -> String {
    request(
        socket,
        &line(RequestCommand::Explain, None, Some(pid), Some(start)),
    )
    .expect("explain request")
}

#[test]
fn ac1_forgotten_http_server_is_reported_once_without_a_memory_gate() {
    let fixture = Fixture::positive();
    let (findings, records) = fixture.evaluate();

    assert_eq!(findings.len(), 1, "{findings:?}");
    let found = &findings[0];
    assert_eq!(found.id, SERVICE_ID);
    assert_eq!(found.id.reference(), "42-1700000000-dev_service");
    assert_eq!(found.confidence, Confidence::High);
    let service = found.evidence.service.as_ref().expect("service evidence");
    assert_eq!(service.observed.endpoint.state, EndpointState::Observed);
    assert_eq!(service.observed.endpoint.port, Some(3099));
    assert_eq!(service.observed.endpoint.bind, Some(BindScope::Loopback));
    assert_eq!(service.observed.endpoint.observed_age_secs, Some(5));
    assert!(service.observed.age_secs >= 432_000);
    assert_eq!(service.observed.terminal, TerminalEvidence::Absent);
    assert_eq!(service.observed.parent, ParentSignal::Changed);
    assert!(service.observed.detached_scans > 0);
    assert_eq!(service.inferred.role, ServiceRole::PythonHttpServer);
    assert_eq!(service.inferred.port_hint, Some(3099));

    let memory = found.evidence.memory.as_ref().expect("aggregate memory");
    assert!(
        memory.latest_bytes < 256 * 1024 * 1024,
        "2 MiB service must clear without a memory floor"
    );
    assert!(
        !findings
            .iter()
            .any(|item| item.id.pid == SERVICE_PID && item.id.kind == FindingKind::Memory)
    );
    assert!(records.iter().any(|record| record.identity == SERVICE
        && record.kind == FindingKind::DevService
        && record.outcome
            == EvaluationOutcome::Reported {
                confidence: Confidence::High
            }));

    // The classifier is the same pure function the collector calls on the
    // bounded argument prefix. The fixture carries its result, not the argv.
    let hint = classify(
        "python3",
        &["-m".into(), "http.server".into(), "3099".into()],
    );
    assert_eq!(hint.role, service.inferred.role);
    assert_eq!(hint.port_hint, service.inferred.port_hint);

    // No disuse claim: the finding is evidence for review, never a verdict.
    for forbidden in [
        "unused",
        "abandoned",
        "forgotten",
        "no clients",
        "idle means",
    ] {
        assert!(
            !found.explanation.contains(forbidden),
            "{}",
            found.explanation
        );
    }
    assert!(found.explanation.contains("loopback:3099"));
}

#[test]
fn ac1_wire_stays_anonymous_and_cannot_authorize_a_signal() {
    let dir = TempDir::new();
    let fixture = Fixture::positive();
    let (server, _latest, socket) = seeded_server(&dir, fixture.scan());

    let reply = suggestions(&socket);
    assert_eq!(
        reply.matches("\"kind\":\"dev_service\"").count(),
        1,
        "{reply}"
    );
    assert!(reply.contains(&format!("\"pid\":{SERVICE_PID}")), "{reply}");
    assert!(reply.contains("\"confidence\":\"high\""), "{reply}");
    assert!(reply.contains("\"explanation\":\""), "{reply}");
    assert!(reply.contains("\"port\":3099"), "{reply}");
    assert!(reply.contains("\"role\":\"python_http_server\""), "{reply}");
    assert!(reply.contains("\"port_hint\":3099"), "{reply}");
    assert!(reply.contains("\"state\":\"observed\""), "{reply}");
    for forbidden in ["/", "http.server", "Claude", "MiB", "python3"] {
        assert!(!reply.contains(forbidden), "found {forbidden} in {reply}");
    }
    // The only `python` words are the closed enum token and, in the detector's
    // own prose, the closed role display; neither identifies a process.
    let without_vocabulary = reply
        .replace("python_http_server", "")
        .replace("python http", "");
    assert!(!without_vocabulary.contains("python"), "{reply}");

    let explicit = request(
        &socket,
        &line(
            RequestCommand::Explain,
            None,
            Some(SERVICE_PID),
            Some(START),
        ),
    )
    .expect("explain request");
    assert!(explicit.contains(&SERVICE_ID.reference()), "{explicit}");
    for forbidden in ["/", "python", "http.server", "Claude", "MiB"] {
        assert!(
            !explicit.contains(forbidden),
            "found {forbidden} in {explicit}"
        );
    }

    let preview = request(
        &socket,
        &line(RequestCommand::ClosePreview, Some(SERVICE_ID), None, None),
    )
    .expect("close preview");
    assert!(preview.contains("\"conclusion\":\"denied\""), "{preview}");
    assert!(preview.contains("\"not_actionable\""), "{preview}");
    let confirm = request(
        &socket,
        &line(RequestCommand::CloseConfirm, Some(SERVICE_ID), None, None),
    )
    .expect("close confirm");
    assert!(confirm.contains("\"denied\""), "{confirm}");
    assert!(confirm.contains("\"not_actionable\""), "{confirm}");
    assert!(!confirm.contains("sigterm"), "{confirm}");
    assert!(!confirm.contains("sigterm_requested"), "{confirm}");

    server.shutdown().unwrap();
}

#[test]
fn ac2_negative_matrix_names_each_rejection() {
    let mut young = Fixture::positive();
    let young_now = START * 1_000 + 300_000;
    young.now_ms = young_now;
    young.rebuild(&stamps(young_now), CLAUDE_PID, Some(3));
    young.service_row(SERVICE_PID).listeners = Some(ListenerObservation {
        observed_at_ms: young_now - 5_000,
        endpoints: vec![ListenerEvidence {
            port: 3099,
            bind: BindScope::Loopback,
        }],
    });

    let mut supervised = Fixture::positive();
    supervised.rebuild(&stamps(NOW_MS), SUPERVISOR_PID, None);
    supervised
        .provenance
        .get_mut(&(SUPERVISOR_PID, START))
        .unwrap()
        .program = Some("init".into());

    let mut no_role = Fixture::positive();
    no_role.service_row(SERVICE_PID).service = None;
    no_role.service_row(SERVICE_PID).listeners = None;

    let mut stale = Fixture::positive();
    stale.now_ms += 60_000;

    let mut short_span = Fixture::positive();
    short_span.rebuild(
        &(0..7)
            .map(|index| NOW_MS - 12_000 + index * 2_000)
            .collect::<Vec<_>>(),
        CLAUDE_PID,
        Some(3),
    );

    let mut disappeared = Fixture::positive();
    disappeared
        .history
        .record_scan(disappeared.now_ms + 1_000, &[]);
    disappeared.now_ms += 1_000;

    let mut interactive = Fixture::positive();
    interactive.session.get_mut(&SERVICE).unwrap().tty = Some(3);
    interactive.session.get_mut(&SERVICE).unwrap().pgrp = Some(7);
    interactive.session.get_mut(&SERVICE).unwrap().tpgid = Some(7);

    let rows = [
        ("too young", RejectionReason::ServiceTooYoung, young),
        (
            "active terminal",
            RejectionReason::ActiveContext,
            interactive,
        ),
        ("supervised", RejectionReason::ServiceSupervised, supervised),
        (
            "unknown role and no endpoint",
            RejectionReason::NoRecognizedServiceRole,
            no_role,
        ),
        (
            "stale observation",
            RejectionReason::StaleObservation,
            stale,
        ),
        (
            "detached span too short",
            RejectionReason::SpanTooShort,
            short_span,
        ),
        (
            "disappeared identity",
            RejectionReason::Disappeared,
            disappeared,
        ),
    ];

    for (name, reason, fixture) in &rows {
        let (findings, records) = fixture.evaluate();
        assert!(
            records.iter().any(|record| {
                record.identity == SERVICE
                    && record.kind == FindingKind::DevService
                    && record.outcome == EvaluationOutcome::Rejected(reason.clone())
            }) && !findings
                .iter()
                .any(|finding| finding.id.identity() == SERVICE),
            "{name}: expected {reason:?} rejection; findings {:?}",
            findings
        );
    }
}

#[test]
fn ac2_supervisor_labels_that_reject() {
    for label in ["launchd", "systemd", "init"] {
        let mut fixture = Fixture::positive();
        fixture.rebuild(&stamps(NOW_MS), SUPERVISOR_PID, None);
        fixture
            .provenance
            .get_mut(&(SUPERVISOR_PID, START))
            .unwrap()
            .program = Some(label.into());
        assert_eq!(
            fixture.outcome(SERVICE_PID),
            EvaluationOutcome::Rejected(RejectionReason::ServiceSupervised),
            "supervisor {label}"
        );
    }
}

#[test]
fn ac2_missing_listener_is_reported_at_medium_with_absent_endpoint() {
    let mut fixture = Fixture::positive();
    fixture.service_row(SERVICE_PID).listeners = Some(ListenerObservation {
        observed_at_ms: NOW_MS - 5_000,
        endpoints: vec![],
    });
    let (findings, _) = fixture.evaluate();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].confidence, Confidence::Medium);
    let service = findings[0].evidence.service.as_ref().unwrap();
    assert_eq!(service.observed.endpoint.state, EndpointState::Absent);
    assert_eq!(service.observed.endpoint.port, None);
}

#[test]
fn ac2_loopback_and_wildcard_share_a_port_without_changing_confidence() {
    let mut fixture = Fixture::new(&[SERVICE_PID, 43]);
    fixture.service_row(43).listeners = Some(ListenerObservation {
        observed_at_ms: NOW_MS - 5_000,
        endpoints: vec![ListenerEvidence {
            port: 3099,
            bind: BindScope::Wildcard,
        }],
    });
    let (findings, _) = fixture.evaluate();
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(
        findings
            .iter()
            .all(|finding| finding.confidence == Confidence::High)
    );
    let binds: Vec<_> = findings
        .iter()
        .map(|finding| {
            finding
                .evidence
                .service
                .as_ref()
                .unwrap()
                .observed
                .endpoint
                .bind
        })
        .collect();
    assert_eq!(binds.len(), 2);
    assert!(binds.contains(&Some(BindScope::Loopback)), "{binds:?}");
    assert!(binds.contains(&Some(BindScope::Wildcard)), "{binds:?}");
    for finding in &findings {
        assert_eq!(
            finding
                .evidence
                .service
                .as_ref()
                .unwrap()
                .observed
                .endpoint
                .port,
            Some(3099)
        );
    }

    let wildcard = findings
        .iter()
        .find(|finding| finding.id.pid == 43)
        .expect("wildcard finding");
    let scan = fixture.scan();
    let assessment = preflight::assess(
        &PreflightRequest {
            finding: wildcard.id,
            action: RequestedAction::Close,
            now_ms: NOW_MS,
            max_observation_age_ms: 60_000,
        },
        Some(&PreflightObservation {
            processes: &scan.processes,
            provenance: &scan.provenance,
            observed_at_ms: scan.observed_at_ms,
            monitor: (CLAUDE_PID, START),
        }),
    );
    assert_eq!(assessment.conclusion, PreflightConclusion::Denied);
    assert_eq!(assessment.reasons, vec![PreflightReason::NotActionable]);
}

#[test]
fn ac2_port_reuse_does_not_attach_a_stale_observation() {
    let dir = TempDir::new();
    let old = Fixture::positive();
    let (server, latest, socket) = seeded_server(&dir, old.scan());
    let served = suggestions(&socket);
    assert!(served.contains("\"kind\":\"dev_service\""), "{served}");
    assert!(served.contains("\"pid\":42"), "{served}");

    let reused = (43, START + 10);
    let now = NOW_MS + 1_000;

    let mut history = old.history.clone();
    history.record_scan(
        now,
        &[
            snapshot(CLAUDE_PID, START, None, MEMORY),
            snapshot(SH_PID, START, Some(CLAUDE_PID), MEMORY),
            snapshot(SUPERVISOR_PID, START, None, MEMORY),
            snapshot(reused.0, reused.1, Some(SH_PID), MEMORY),
        ],
    );
    history.mark_detached(reused, now);

    let mut provenance = old.provenance.clone();
    provenance.remove(&SERVICE);
    provenance.insert(
        reused,
        ProcessProvenance {
            pid: reused.0,
            start_time_secs: reused.1,
            executable: None,
            program: Some("python3".into()),
            owner_uid: Some(501),
            service: Some(ServiceRoleHint {
                role: ServiceRole::PythonHttpServer,
                port_hint: Some(3099),
            }),
            listeners: None,
            parent: ParentContext::Resolved {
                pid: SH_PID,
                start_time_secs: START,
            },
        },
    );
    let mut session = old.session.clone();
    session.remove(&SERVICE);
    session.insert(
        reused,
        SessionEvidence {
            pid: reused.0,
            start_time_secs: reused.1,
            pgrp: Some(0),
            session: None,
            tty: Some(-1),
            tpgid: Some(-1),
        },
    );
    let mut next = Fixture {
        now_ms: now,
        services: vec![reused.0],
        history,
        provenance,
        session,
        memory: MEMORY,
    };

    fn scan(fixture: &Fixture) -> ProcessScan {
        let (findings, evaluations) = fixture.evaluate();
        ProcessScan {
            processes: vec![
                snapshot(CLAUDE_PID, START, None, MEMORY),
                snapshot(SH_PID, START, Some(CLAUDE_PID), MEMORY),
                snapshot(SUPERVISOR_PID, START, None, MEMORY),
                snapshot(43, START + 10, Some(SH_PID), MEMORY),
            ],
            observed_at_ms: fixture.now_ms,
            suggestions: Some(SuggestionsSnapshot {
                evaluated_at_ms: fixture.now_ms,
                processes_updated_at_ms: fixture.now_ms,
                findings,
            }),
            provenance: fixture.provenance.clone(),
            session_evidence: fixture.session.clone(),
            monitor: Some((999_999, 999_999)),
            evaluations,
            report: fixture.report(),
        }
    }

    // The old identity exits; the new identity is unprobed at first.
    let (_, records) = next.evaluate();
    assert!(records.iter().any(|record| {
        record.identity == SERVICE
            && record.kind == FindingKind::DevService
            && record.outcome == EvaluationOutcome::Rejected(RejectionReason::Disappeared)
    }));
    latest.lock().unwrap().set_processes(scan(&next));
    let reply = suggestions(&socket);
    assert!(!reply.contains("\"pid\":42"), "{reply}");
    assert!(!reply.contains("\"kind\":\"dev_service\""), "{reply}");

    for index in 1..7 {
        let at = now + index * 24_000;
        next.history.record_scan(
            at,
            &[
                snapshot(CLAUDE_PID, START, None, MEMORY),
                snapshot(SH_PID, START, Some(CLAUDE_PID), MEMORY),
                snapshot(SUPERVISOR_PID, START, None, MEMORY),
                snapshot(reused.0, reused.1, Some(SH_PID), MEMORY),
            ],
        );
        next.history.mark_detached(reused, at);
    }
    next.now_ms = now + 6 * 24_000;

    // Its own observation, made after the old one, is the one that attaches.
    next.provenance.get_mut(&reused).unwrap().listeners = Some(ListenerObservation {
        observed_at_ms: next.now_ms - 5_000,
        endpoints: vec![ListenerEvidence {
            port: 3099,
            bind: BindScope::Loopback,
        }],
    });
    let (findings, _) = next.evaluate();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].id.identity(), reused);
    let endpoint = &findings[0]
        .evidence
        .service
        .as_ref()
        .unwrap()
        .observed
        .endpoint;
    assert_eq!(endpoint.port, Some(3099));
    assert_eq!(endpoint.state, EndpointState::Observed);
    assert_eq!(endpoint.observed_age_secs, Some(5));

    latest.lock().unwrap().set_processes(scan(&next));
    let reply = suggestions(&socket);
    assert!(reply.contains("\"pid\":43"), "{reply}");
    assert!(reply.contains("\"start_time_secs\":1700000010"), "{reply}");
    assert!(reply.contains("\"kind\":\"dev_service\""), "{reply}");
    assert!(!reply.contains("\"pid\":42"), "{reply}");
    server.shutdown().unwrap();
}

#[test]
fn ac2_pid_reuse_after_dismissal_is_a_different_identity() {
    let dir = TempDir::new();
    let old = Fixture::positive();
    let (server, latest, socket) = seeded_server(&dir, old.scan());
    let dismissed = request(
        &socket,
        &line(RequestCommand::Dismiss, Some(SERVICE_ID), None, None),
    )
    .expect("dismiss old identity");
    assert!(
        dismissed.contains("\"kind\":\"dismiss_result\""),
        "{dismissed}"
    );
    let old_explain = explained(&socket, SERVICE_PID, START);
    assert!(
        old_explain.contains(&SERVICE_ID.reference()),
        "{old_explain}"
    );
    assert!(
        old_explain.contains("\"kind\":\"dismissed\""),
        "{old_explain}"
    );

    // A reused PID with a newer start time is a different identity. The old
    // dismissal expires because the old identity is absent from this scan.
    let reused = (SERVICE_PID, START + 5);
    let mut fixture = Fixture::new(&[SERVICE_PID]);
    let mut history = ProcessHistory::new();
    for (index, &at) in stamps(NOW_MS).iter().enumerate() {
        let parent = if index >= 3 { SH_PID } else { CLAUDE_PID };
        history.record_scan(
            at,
            &[
                snapshot(CLAUDE_PID, START, None, MEMORY),
                snapshot(SH_PID, START, Some(CLAUDE_PID), MEMORY),
                snapshot(SUPERVISOR_PID, START, None, MEMORY),
                snapshot(reused.0, reused.1, Some(parent), MEMORY),
            ],
        );
    }
    fixture.history = history;
    fixture.provenance.remove(&SERVICE);
    fixture.session.remove(&SERVICE);
    fixture.provenance.insert(
        reused,
        ProcessProvenance {
            service: Some(ServiceRoleHint {
                role: ServiceRole::PythonHttpServer,
                port_hint: Some(3099),
            }),
            listeners: Some(ListenerObservation {
                observed_at_ms: NOW_MS - 5_000,
                endpoints: vec![ListenerEvidence {
                    port: 3099,
                    bind: BindScope::Loopback,
                }],
            }),
            ..ProcessProvenance {
                pid: reused.0,
                start_time_secs: reused.1,
                executable: None,
                program: Some("python3".into()),
                owner_uid: Some(501),
                service: None,
                listeners: None,
                parent: ParentContext::Resolved {
                    pid: SH_PID,
                    start_time_secs: START,
                },
            }
        },
    );
    fixture.session.insert(
        reused,
        SessionEvidence {
            pid: reused.0,
            start_time_secs: reused.1,
            pgrp: Some(0),
            session: None,
            tty: Some(-1),
            tpgid: Some(-1),
        },
    );

    let (findings, _) = fixture.evaluate();
    assert_eq!(findings.len(), 1, "{findings:?}");
    let new_id = findings[0].id;
    assert_ne!(new_id, SERVICE_ID);
    assert_eq!(new_id.reference(), "42-1700000005-dev_service");

    let mut scan = fixture.scan();
    for process in &mut scan.processes {
        if process.pid == SERVICE_PID {
            process.start_time_secs = reused.1;
        }
    }
    latest.lock().unwrap().set_processes(scan);
    let reply = suggestions(&socket);
    assert!(
        reply.contains(&format!("\"start_time_secs\":{}", reused.1)),
        "{reply}"
    );
    assert_eq!(reply.matches("\"kind\":\"dev_service\"").count(), 1);
    assert!(
        !reply.contains(&format!("\"start_time_secs\":{START}")),
        "{reply}"
    );

    let new_explain = explained(&socket, SERVICE_PID, reused.1);
    assert!(new_explain.contains(&new_id.reference()), "{new_explain}");
    assert!(new_explain.contains("\"kind\":\"served\""), "{new_explain}");
    let mismatch = explained(&socket, SERVICE_PID, START);
    assert!(
        mismatch.contains("\"kind\":\"start_time_mismatch\""),
        "{mismatch}"
    );
    server.shutdown().unwrap();
}

#[test]
fn dismissal_hides_the_reference_but_keeps_the_raw_finding() {
    let dir = TempDir::new();
    let fixture = Fixture::positive();
    let (server, latest, socket) = seeded_server(&dir, fixture.scan());

    assert_eq!(
        suggestions(&socket)
            .matches("\"kind\":\"dev_service\"")
            .count(),
        1
    );
    let dismissed = request(
        &socket,
        &line(RequestCommand::Dismiss, Some(SERVICE_ID), None, None),
    )
    .expect("dismiss request");
    assert!(
        dismissed.contains("\"kind\":\"dismiss_result\""),
        "{dismissed}"
    );
    assert!(
        dismissed.contains("\"start_time_secs\":1700000000"),
        "{dismissed}"
    );
    let reply = suggestions(&socket);
    assert!(!reply.contains("\"kind\":\"dev_service\""), "{reply}");

    let raw = latest.lock().unwrap();
    let state = raw.action_state().expect("action state");
    assert!(
        state
            .findings
            .iter()
            .any(|finding| finding.id == SERVICE_ID)
    );
    drop(raw);

    let explicit = explained(&socket, SERVICE_PID, START);
    assert!(explicit.contains(&SERVICE_ID.reference()), "{explicit}");
    assert!(
        explicit.contains("\"dispositions\":[{\"kind\":\"dismissed\""),
        "{explicit}"
    );
    server.shutdown().unwrap();
}

#[test]
fn service_inside_a_reported_tree_is_dropped_and_outside_reports() {
    let mut inside = Fixture::positive();
    inside.memory = 64 * 1024 * 1024;
    // The reparent must land early enough that the tree window still spans the
    // 120 s floor: coverage now starts at the latest member parent change.
    inside.rebuild(&stamps(NOW_MS), CLAUDE_PID, Some(1));
    let (findings, _) = inside.evaluate();
    assert!(
        findings
            .iter()
            .any(|finding| finding.id.kind == FindingKind::MemoryTree),
        "a reported tree must exist: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|finding| finding.id.kind == FindingKind::DevService),
        "nested service must be suppressed: {findings:?}"
    );

    let outside = Fixture::positive();
    let (findings, _) = outside.evaluate();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].id, SERVICE_ID);
}
