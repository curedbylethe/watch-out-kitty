use std::collections::BTreeMap;
use std::path::PathBuf;

use syswatch_core::explain::{
    DetectorEvaluation, Disposition, Explanation, ExplanationQuery, ReportVerdict, Resolution,
};
use syswatch_core::protocol::MAX_SUGGESTIONS;
use syswatch_core::provenance::ProcessProvenance;
use syswatch_core::update::{self, Version};
use syswatch_core::{
    AdvisoryFinding, AggregateSnapshot, AlertEvent, AlertPolicy, FindingId, HistoryLimits,
    ProcessSnapshot, SuggestionsSnapshot, SystemSnapshot, UpdateNotice, findings,
};

use crate::{
    dismissal::DismissedFindings,
    sampler::{DETECTOR_COUNT, ProcessScan},
};

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Cached {
    pub snapshot: Option<SystemSnapshot>,
    pub suggestions: Option<SuggestionsSnapshot>,
    pub update: Option<UpdateNotice>,
}

/// Borrowed process evidence from one scan; see [`LatestSnapshot::action_state`].
pub struct ActionState<'a> {
    pub processes: &'a [ProcessSnapshot],
    pub provenance: &'a BTreeMap<(u32, u64), ProcessProvenance>,
    pub observed_at_ms: u64,
    pub monitor: Option<(u32, u64)>,
    pub findings: &'a [AdvisoryFinding],
}

#[derive(Default)]
pub struct LatestSnapshot {
    aggregate: Option<AggregateSnapshot>,
    processes: Option<ProcessScan>,
    dismissed: DismissedFindings,
    alerts: AlertPolicy,
    alert_events: Vec<AlertEvent>,
    update: Option<UpdateNotice>,
    dismissed_version: Option<Version>,
    state_path: Option<PathBuf>,
}

impl LatestSnapshot {
    pub fn set_aggregate(&mut self, aggregate: AggregateSnapshot) {
        self.aggregate = Some(aggregate);
    }
    pub fn set_processes(&mut self, mut processes: ProcessScan) {
        // Bound the stored records once, in place: one record per process per
        // detector, for DETECTOR_COUNT detectors. Sort by identity first: the
        // sampler appends detector-major, so a plain prefix of the cap would
        // keep the first detector only for later identities. An identity past
        // the bound explains as not evaluated.
        processes
            .evaluations
            .sort_by_key(|record| (record.identity, record.kind));
        processes
            .evaluations
            .truncate(HistoryLimits::default().max_processes * DETECTOR_COUNT);
        self.refresh_dismissal();
        self.dismissed
            .retain_observed(processes.processes.iter().map(|process| process.identity()));
        if let Some(suggestions) = &processes.suggestions {
            let visible = suggestions
                .findings
                .iter()
                .filter(|finding| !self.dismissed.is_dismissed(&finding.id))
                .cloned()
                .collect::<Vec<_>>();
            self.alert_events = self.alerts.evaluate(&visible, processes.observed_at_ms);
        }
        self.processes = Some(processes);
    }

    pub fn dismiss(&mut self, id: FindingId) {
        self.dismissed.dismiss(id);
    }

    /// The suggestions view the wire serves: dismissed findings removed, then
    /// sorted and capped exactly as the suggestions reply is.
    fn served_view(&self) -> Option<SuggestionsSnapshot> {
        let mut visible = self.processes.as_ref()?.suggestions.clone()?;
        visible
            .findings
            .retain(|finding| !self.dismissed.is_dismissed(&finding.id));
        findings::sort(&mut visible.findings);
        visible.findings.truncate(MAX_SUGGESTIONS);
        Some(visible)
    }

    /// Whether this exact identity is in the served suggestions view.
    pub fn served(&self, id: &FindingId) -> bool {
        self.served_view()
            .is_some_and(|view| view.findings.iter().any(|finding| &finding.id == id))
    }

    /// Builds an explanation from the cached tick only. No sampling, no
    /// re-evaluation and no eligibility assessment happens on the request path.
    /// Returns `None` until the observation window has cached a report
    /// assessment; before that there is nothing truthful to explain.
    pub fn explanation(&self, pid: u32, start_time_secs: Option<u64>) -> Option<Explanation> {
        let scan = self.processes.as_ref()?;
        scan.suggestions.as_ref()?;
        let candidates: Vec<u64> = scan
            .processes
            .iter()
            .filter(|process| process.pid == pid)
            .map(|process| process.start_time_secs)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let resolution = if candidates.is_empty() {
            Resolution::NotObserved
        } else if let Some(start) = start_time_secs {
            if candidates.contains(&start) {
                Resolution::Resolved {
                    pid,
                    start_time_secs: start,
                }
            } else {
                Resolution::StartTimeMismatch
            }
        } else if let [start] = candidates.as_slice() {
            Resolution::Resolved {
                pid,
                start_time_secs: *start,
            }
        } else {
            Resolution::Ambiguous {
                candidates: candidates.clone(),
            }
        };

        let mut report = None;
        let mut evaluations = None;
        if let Resolution::Resolved {
            start_time_secs: start,
            ..
        } = &resolution
        {
            let identity = (pid, *start);
            report = scan.report.get(&identity).map(|assessment| ReportVerdict {
                state: assessment.state,
                reasons: assessment.reasons.clone(),
            });
            let mut found: Vec<DetectorEvaluation> = scan
                .evaluations
                .iter()
                .filter(|record| record.identity == identity)
                .map(|record| DetectorEvaluation {
                    kind: record.kind,
                    outcome: record.outcome.clone(),
                })
                .collect();
            found.sort_by_key(|entry| entry.kind);
            evaluations = (!found.is_empty()).then_some(found);
        }
        let mut dispositions = Vec::new();
        if let Resolution::Resolved {
            start_time_secs: start,
            ..
        } = &resolution
        {
            let served = self.served_view();
            let mut reported: Vec<FindingId> = scan
                .suggestions
                .iter()
                .flat_map(|suggestions| &suggestions.findings)
                .map(|finding| finding.id)
                .filter(|id| id.pid == pid && id.start_time_secs == *start)
                .collect();
            reported.sort_by_key(|id| id.kind);
            for id in reported {
                let reference = id.reference();
                dispositions.push(if self.dismissed.is_dismissed(&id) {
                    Disposition::Dismissed { reference }
                } else if served
                    .as_ref()
                    .is_some_and(|view| view.findings.iter().any(|finding| finding.id == id))
                {
                    Disposition::Served { reference }
                } else {
                    Disposition::Withheld { reference }
                });
            }
        }

        Some(Explanation {
            query: ExplanationQuery {
                pid,
                start_time_secs,
            },
            resolution,
            report,
            evaluations,
            dispositions,
        })
    }

    /// Path of the durable dismissal state file. `None` disables dismissal.
    pub fn set_state_path(&mut self, path: Option<PathBuf>) {
        self.state_path = path;
    }

    /// Publishes the latest update check result. The notice is filtered on the
    /// way out, so a dismissal that arrives later hides it.
    pub fn set_update(&mut self, update: Option<UpdateNotice>) {
        self.update = update;
    }

    /// Re-reads the dismissal state once per process tick. Never called on the
    /// request path.
    fn refresh_dismissal(&mut self) {
        self.dismissed_version = self.state_path.as_deref().and_then(update::load_state);
    }

    /// Alert events from the latest process tick that carried suggestions.
    pub fn alert_events(&self) -> &[AlertEvent] {
        &self.alert_events
    }

    pub fn snapshot(&self) -> Option<SystemSnapshot> {
        let aggregate = self.aggregate.as_ref()?;
        let processes = self.processes.as_ref();
        Some(SystemSnapshot {
            timestamp_ms: aggregate.timestamp_ms,
            cpu_usage_percent: aggregate.cpu_usage_percent,
            cpu_updated_at_ms: aggregate.cpu_updated_at_ms,
            memory: aggregate.memory.clone(),
            processes: processes.map_or_else(Vec::new, |scan| scan.processes.clone()),
            processes_updated_at_ms: processes.map(|scan| scan.observed_at_ms),
        })
    }

    /// Borrowed view of the latest scan for action preflight. Returns `None`
    /// until a scan with computed findings exists. Dismissals are not applied:
    /// an explicitly named finding stays checkable.
    pub fn action_state(&self) -> Option<ActionState<'_>> {
        let scan = self.processes.as_ref()?;
        let suggestions = scan.suggestions.as_ref()?;
        Some(ActionState {
            processes: &scan.processes,
            provenance: &scan.provenance,
            observed_at_ms: scan.observed_at_ms,
            monitor: scan.monitor,
            findings: &suggestions.findings,
        })
    }

    /// Serves the cached suggestions without dismissed findings, sorted and
    /// capped as the wire reply is. The raw scan keeps every finding. A notice is served unless the durable dismissal is
    /// at least as new as it.
    pub fn cached(&self) -> Cached {
        Cached {
            snapshot: self.snapshot(),
            suggestions: self.served_view(),
            update: self
                .update
                .clone()
                .filter(|notice| !is_dismissed(self.dismissed_version, notice)),
        }
    }
}

/// A notice is suppressed when the dismissed version is not older than it.
fn is_dismissed(dismissed: Option<Version>, notice: &UpdateNotice) -> bool {
    update::parse_tag(&notice.latest_version)
        .is_some_and(|noticed| update::is_dismissed(dismissed, noticed))
}

#[cfg(test)]
mod tests {
    use super::{Cached, LatestSnapshot};
    use crate::sampler::{DETECTOR_COUNT, ProcessScan};
    use syswatch_core::advisory::{
        AttachmentEvidence, AttachmentGap, AttachmentVerdict, ReportAssessment, ReportReason,
        ReportState,
    };
    use syswatch_core::explain::{Disposition, Resolution};
    use syswatch_core::session::TerminalEvidence;
    use syswatch_core::{
        AdvisoryFinding, AggregateSnapshot, AlertReason, Confidence, DEFAULT_ALERT_COOLDOWN_MS,
        EvaluationOutcome, EvaluationRecord, FindingEvidence, FindingId, FindingKind,
        HistoryLimits, MemorySnapshot, ProcessSnapshot, SuggestionsSnapshot, UpdateNotice,
    };

    const T: u64 = 1_700_000_000_000;

    fn aggregate(timestamp_ms: u64) -> AggregateSnapshot {
        AggregateSnapshot {
            timestamp_ms,
            cpu_usage_percent: 0.0,
            cpu_updated_at_ms: None,
            memory: MemorySnapshot {
                total_bytes: 10,
                used_bytes: 5,
            },
        }
    }

    #[test]
    fn latest_snapshot_is_empty_before_the_first_tick() {
        assert!(LatestSnapshot::default().snapshot().is_none());
    }

    #[test]
    fn cached_is_empty_before_the_first_tick() {
        assert_eq!(LatestSnapshot::default().cached(), Cached::default());
    }

    #[test]
    fn cached_exposes_the_latest_tick_suggestions() {
        let mut latest = LatestSnapshot::default();
        let suggestions = SuggestionsSnapshot {
            evaluated_at_ms: 20,
            processes_updated_at_ms: 20,
            findings: vec![],
        };
        latest.set_aggregate(aggregate(10));
        latest.set_processes(crate::sampler::ProcessScan {
            processes: vec![],
            observed_at_ms: 20,
            suggestions: Some(suggestions.clone()),
            provenance: Default::default(),
            session_evidence: Default::default(),
            monitor: None,
            report: Default::default(),
            evaluations: Vec::new(),
        });
        let cached = latest.cached();
        assert!(cached.snapshot.is_some());
        assert_eq!(cached.suggestions, Some(suggestions));
    }

    #[test]
    fn latest_snapshot_combines_aggregate_and_process_parts() {
        let mut latest = LatestSnapshot::default();
        latest.set_aggregate(aggregate(10));
        latest.set_processes(crate::sampler::ProcessScan {
            processes: vec![],
            observed_at_ms: 20,
            suggestions: None,
            provenance: Default::default(),
            session_evidence: Default::default(),
            monitor: None,
            report: Default::default(),
            evaluations: Vec::new(),
        });
        let snapshot = latest.snapshot().unwrap();
        assert_eq!(snapshot.timestamp_ms, 10);
        assert_eq!(snapshot.processes_updated_at_ms, Some(20));
    }

    fn process(pid: u32, start_time_secs: u64) -> ProcessSnapshot {
        ProcessSnapshot {
            pid,
            parent_pid: Some(1),
            name: "worker".into(),
            cpu_usage_percent: 0.0,
            memory_bytes: 1,
            start_time_secs,
        }
    }

    fn finding(pid: u32, start_time_secs: u64) -> AdvisoryFinding {
        AdvisoryFinding {
            id: FindingId {
                pid,
                start_time_secs,
                kind: FindingKind::Cpu,
            },
            confidence: Confidence::High,
            observed_at_ms: 20,
            explanation: "pid used CPU continuously".into(),
            evidence: FindingEvidence {
                sample_count: 2,
                span_ms: 120_000,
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

    fn scan(processes: Vec<ProcessSnapshot>, findings: Vec<AdvisoryFinding>) -> ProcessScan {
        scan_at(20, processes, findings)
    }

    fn scan_at(
        observed_at_ms: u64,
        processes: Vec<ProcessSnapshot>,
        findings: Vec<AdvisoryFinding>,
    ) -> ProcessScan {
        ProcessScan {
            processes,
            observed_at_ms,
            suggestions: Some(SuggestionsSnapshot {
                evaluated_at_ms: 20,
                processes_updated_at_ms: 20,
                findings,
            }),
            provenance: Default::default(),
            session_evidence: Default::default(),
            monitor: None,
            report: Default::default(),
            evaluations: Vec::new(),
        }
    }

    fn visible_ids(latest: &LatestSnapshot) -> Vec<(u32, u64)> {
        latest
            .cached()
            .suggestions
            .unwrap()
            .findings
            .iter()
            .map(|finding| (finding.id.pid, finding.id.start_time_secs))
            .collect()
    }

    fn scan_with_evaluations(
        processes: Vec<ProcessSnapshot>,
        findings: Vec<AdvisoryFinding>,
        evaluations: Vec<EvaluationRecord>,
    ) -> ProcessScan {
        let mut scan = scan(processes, findings);
        scan.evaluations = evaluations;
        scan
    }

    /// Replaces the scan's cached report assessments.
    fn with_report(mut scan: ProcessScan, report: Vec<ReportAssessment>) -> ProcessScan {
        scan.report = report
            .into_iter()
            .map(|assessment| (assessment.identity, assessment))
            .collect();
        scan
    }

    fn assessment(
        pid: u32,
        start_time_secs: u64,
        state: ReportState,
        reasons: Vec<ReportReason>,
    ) -> ReportAssessment {
        ReportAssessment {
            identity: (pid, start_time_secs),
            state,
            reasons,
            attachment: AttachmentEvidence {
                identity: (pid, start_time_secs),
                verdict: AttachmentVerdict::Unknown(AttachmentGap::MissingSessionEvidence),
                own_program: None,
                terminal: TerminalEvidence::Unknown,
                terminal_ancestor: None,
                ancestry: None,
            },
            owner_uid: None,
        }
    }

    fn reported_record(id: FindingId) -> EvaluationRecord {
        EvaluationRecord {
            identity: id.identity(),
            kind: id.kind,
            observed_at_ms: Some(20),
            outcome: EvaluationOutcome::Reported {
                confidence: Confidence::High,
            },
        }
    }

    #[test]
    fn cached_evaluation_records_are_bounded_per_process_and_detector() {
        let limit = HistoryLimits::default().max_processes;
        let rejected = |identity| EvaluationRecord {
            identity,
            kind: FindingKind::Memory,
            observed_at_ms: Some(20),
            outcome: EvaluationOutcome::Rejected(syswatch_core::RejectionReason::NoHistoryRow),
        };
        // Detector-major order, as the sampler produces it: every memory record
        // is appended before the detached, tree, abandonment, generation,
        // worker and dev_service records. A plain prefix of the cap would keep
        // memory records only.
        let mut records: Vec<EvaluationRecord> =
            (0..=limit as u32).map(|pid| rejected((pid, 1))).collect();
        records.extend((0..=limit as u32).map(|pid| EvaluationRecord {
            kind: FindingKind::Detached,
            ..rejected((pid, 1))
        }));
        records.extend((0..=limit as u32).map(|pid| EvaluationRecord {
            kind: FindingKind::MemoryTree,
            ..rejected((pid, 1))
        }));
        records.extend((0..=limit as u32).map(|pid| EvaluationRecord {
            kind: FindingKind::Abandoned,
            ..rejected((pid, 1))
        }));
        records.extend((0..=limit as u32).map(|pid| EvaluationRecord {
            kind: FindingKind::ExecutableGeneration,
            ..rejected((pid, 1))
        }));
        records.extend((0..=limit as u32).map(|pid| EvaluationRecord {
            kind: FindingKind::DuplicateWorker,
            ..rejected((pid, 1))
        }));
        records.extend((0..=limit as u32).map(|pid| EvaluationRecord {
            kind: FindingKind::DevService,
            ..rejected((pid, 1))
        }));
        let mut latest = LatestSnapshot::default();
        latest.set_processes(scan_with_evaluations(
            vec![process(limit as u32, 1)],
            vec![],
            records,
        ));
        let stored = &latest.processes.as_ref().unwrap().evaluations;
        assert_eq!(stored.len(), limit * DETECTOR_COUNT);
        assert!(stored.iter().any(|record| {
            record.identity == ((limit - 1) as u32, 1) && record.kind == FindingKind::Detached
        }));
        assert!(stored.iter().any(|record| {
            record.identity == ((limit - 1) as u32, 1) && record.kind == FindingKind::MemoryTree
        }));
        assert!(stored.iter().any(|record| {
            record.identity == ((limit - 1) as u32, 1) && record.kind == FindingKind::Abandoned
        }));
        assert!(stored.iter().any(|record| {
            record.identity == ((limit - 1) as u32, 1) && record.kind == FindingKind::DevService
        }));
        assert!(
            !stored
                .iter()
                .any(|record| record.identity == (limit as u32, 1))
        );
        // The identity past the bound resolves but explains as not evaluated.
        let explanation = latest.explanation(limit as u32, None).unwrap();
        assert!(matches!(
            explanation.resolution,
            Resolution::Resolved { .. }
        ));
        assert_eq!(explanation.evaluations, None);
    }

    #[test]
    fn explanation_is_unavailable_before_the_first_process_tick() {
        assert!(LatestSnapshot::default().explanation(42, None).is_none());
    }

    #[test]
    fn explanation_is_unavailable_before_the_observation_window() {
        let mut latest = LatestSnapshot::default();
        latest.set_processes(crate::sampler::ProcessScan {
            processes: vec![process(42, 1)],
            observed_at_ms: 20,
            suggestions: None,
            provenance: Default::default(),
            session_evidence: Default::default(),
            monitor: None,
            evaluations: Vec::new(),
            report: Default::default(),
        });
        assert!(latest.explanation(42, None).is_none());
    }

    #[test]
    fn explanation_reports_the_cached_assessment_verdict_and_reasons() {
        let mut latest = LatestSnapshot::default();
        latest.set_processes(with_report(
            scan_at(20, vec![process(42, 1), process(43, 1)], vec![]),
            vec![
                assessment(
                    42,
                    1,
                    ReportState::Suppressed,
                    vec![ReportReason::InteractiveTerminal],
                ),
                assessment(
                    43,
                    1,
                    ReportState::Reportable,
                    vec![ReportReason::MissingSessionEvidence],
                ),
            ],
        ));
        let suppressed = latest.explanation(42, None).unwrap();
        let report = suppressed.report.unwrap();
        assert_eq!(report.state, ReportState::Suppressed);
        assert_eq!(report.reasons, [ReportReason::InteractiveTerminal]);
        let reportable = latest.explanation(43, None).unwrap();
        let report = reportable.report.unwrap();
        assert_eq!(report.state, ReportState::Reportable);
        assert_eq!(report.reasons, [ReportReason::MissingSessionEvidence]);
    }

    #[test]
    fn explanation_resolves_and_serves_a_reported_identity() {
        let id = finding(42, 1).id;
        let mut latest = LatestSnapshot::default();
        latest.set_processes(scan_with_evaluations(
            vec![process(42, 1)],
            vec![finding(42, 1)],
            vec![reported_record(id)],
        ));
        let explanation = latest.explanation(42, None).unwrap();
        assert_eq!(
            explanation.resolution,
            Resolution::Resolved {
                pid: 42,
                start_time_secs: 1
            }
        );
        let evaluations = explanation.evaluations.unwrap();
        assert_eq!(evaluations.len(), 1);
        assert_eq!(evaluations[0].kind, FindingKind::Cpu);
        assert_eq!(evaluations[0].outcome, reported_record(id).outcome);
        assert_eq!(
            explanation.dispositions,
            vec![Disposition::Served {
                reference: id.reference()
            }]
        );
        assert!(latest.served(&id));
    }

    #[test]
    fn dismissed_identity_explains_as_dismissed_and_stays_actionable() {
        let id = finding(42, 1).id;
        let mut latest = LatestSnapshot::default();
        latest.set_processes(scan_with_evaluations(
            vec![process(42, 1)],
            vec![finding(42, 1)],
            vec![reported_record(id)],
        ));
        latest.dismiss(id);
        let explanation = latest.explanation(42, Some(1)).unwrap();
        assert_eq!(
            explanation.dispositions,
            vec![Disposition::Dismissed {
                reference: id.reference()
            }]
        );
        assert!(!latest.served(&id));
        assert_eq!(latest.action_state().unwrap().findings.len(), 1);
    }

    #[test]
    fn unobserved_pid_explains_as_not_observed_without_evaluations() {
        let mut latest = LatestSnapshot::default();
        latest.set_processes(scan_with_evaluations(
            vec![process(42, 1)],
            vec![],
            vec![reported_record(finding(42, 1).id)],
        ));
        let explanation = latest.explanation(99, None).unwrap();
        assert_eq!(explanation.resolution, Resolution::NotObserved);
        assert_eq!(explanation.report, None);
        assert_eq!(explanation.evaluations, None);
        assert!(explanation.dispositions.is_empty());
    }

    #[test]
    fn explain_and_dismiss_follow_the_capped_served_view() {
        let count = syswatch_core::protocol::MAX_SUGGESTIONS as u32 + 1;
        let mut latest = LatestSnapshot::default();
        latest.set_processes(scan(
            (1..=count).map(|pid| process(pid, 1)).collect(),
            (1..=count).map(|pid| finding(pid, 1)).collect(),
        ));
        let last = finding(count, 1).id;
        assert_eq!(
            latest.cached().suggestions.unwrap().findings.len(),
            syswatch_core::protocol::MAX_SUGGESTIONS
        );
        assert!(!latest.served(&last));
        assert_eq!(
            latest.explanation(count, None).unwrap().dispositions,
            vec![Disposition::Withheld {
                reference: last.reference()
            }]
        );

        // Dismissing a served finding brings the withheld one into view.
        latest.dismiss(finding(1, 1).id);
        assert!(latest.served(&last));
    }

    #[test]
    fn each_finding_of_one_identity_has_its_own_disposition() {
        let cpu = finding(42, 1);
        let mut memory = finding(42, 1);
        memory.id.kind = FindingKind::Memory;
        let mut latest = LatestSnapshot::default();
        latest.set_processes(scan(
            vec![process(42, 1)],
            vec![cpu.clone(), memory.clone()],
        ));
        latest.dismiss(cpu.id);
        assert_eq!(
            latest.explanation(42, Some(1)).unwrap().dispositions,
            vec![
                Disposition::Dismissed {
                    reference: cpu.id.reference()
                },
                Disposition::Served {
                    reference: memory.id.reference()
                },
            ]
        );
    }

    #[test]
    fn start_time_mismatch_is_not_confused_with_pid_reuse() {
        let mut latest = LatestSnapshot::default();
        latest.set_processes(scan_with_evaluations(
            vec![process(42, 1), process(42, 2)],
            vec![],
            vec![],
        ));
        let mismatch = latest.explanation(42, Some(3)).unwrap();
        assert_eq!(mismatch.resolution, Resolution::StartTimeMismatch);
        assert_eq!(mismatch.report, None);
        assert_eq!(
            latest.explanation(42, None).unwrap().resolution,
            Resolution::Ambiguous {
                candidates: vec![1, 2]
            }
        );
    }

    #[test]
    fn dismissed_finding_is_hidden_but_stays_in_the_raw_scan() {
        let mut latest = LatestSnapshot::default();
        latest.set_processes(scan(
            vec![process(42, 1), process(43, 1)],
            vec![finding(42, 1), finding(43, 1)],
        ));
        latest.dismiss(finding(42, 1).id);
        assert_eq!(visible_ids(&latest), vec![(43, 1)]);
        let raw = latest
            .processes
            .as_ref()
            .unwrap()
            .suggestions
            .as_ref()
            .unwrap();
        assert_eq!(raw.findings.len(), 2);
    }

    #[test]
    fn dismissal_survives_repeated_scans_and_expires_on_absence() {
        let mut latest = LatestSnapshot::default();
        let both = scan(
            vec![process(42, 1), process(43, 1)],
            vec![finding(42, 1), finding(43, 1)],
        );
        latest.set_processes(both.clone());
        latest.dismiss(finding(42, 1).id);
        latest.set_processes(both);
        assert_eq!(visible_ids(&latest), vec![(43, 1)]);

        latest.set_processes(scan(vec![process(43, 1)], vec![finding(43, 1)]));
        latest.set_processes(scan(
            vec![process(42, 1), process(43, 1)],
            vec![finding(42, 1), finding(43, 1)],
        ));
        assert_eq!(visible_ids(&latest), vec![(42, 1), (43, 1)]);
    }

    #[test]
    fn reused_pid_is_visible_and_old_identity_is_not_dismissed() {
        let mut latest = LatestSnapshot::default();
        latest.set_processes(scan(vec![process(42, 1)], vec![finding(42, 1)]));
        latest.dismiss(finding(42, 1).id);
        latest.set_processes(scan(vec![process(42, 2)], vec![finding(42, 2)]));
        assert_eq!(visible_ids(&latest), vec![(42, 2)]);
        assert!(!latest.dismissed.is_dismissed(&finding(42, 1).id));
    }

    #[test]
    fn missing_suggestions_stay_none_after_dismissal() {
        let mut latest = LatestSnapshot::default();
        latest.set_processes(ProcessScan {
            processes: vec![process(42, 1)],
            observed_at_ms: 20,
            suggestions: None,
            provenance: Default::default(),
            session_evidence: Default::default(),
            monitor: None,
            report: Default::default(),
            evaluations: Vec::new(),
        });
        latest.dismiss(finding(42, 1).id);
        assert!(latest.cached().suggestions.is_none());
    }

    fn notice(latest_version: &str) -> UpdateNotice {
        UpdateNotice {
            latest_version: latest_version.into(),
            url: "https://example.invalid/releases".into(),
        }
    }

    /// Writes a dismissal state file and returns its directory and path.
    fn state_file(name: &str, dismissed: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("latest-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("update.json");
        syswatch_core::update::save_state(
            &path,
            &syswatch_core::update::parse_tag(dismissed).unwrap(),
        )
        .unwrap();
        (dir, path)
    }

    #[test]
    fn cached_omits_a_notice_the_state_file_already_dismissed() {
        let (dir, path) = state_file("dismissed", "1.2.3");
        let mut latest = LatestSnapshot::default();
        latest.set_state_path(Some(path));
        latest.set_update(Some(notice("1.2.3")));
        latest.set_processes(scan(vec![], vec![]));
        assert_eq!(latest.cached().update, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cached_keeps_a_notice_newer_than_the_dismissed_version() {
        let (dir, path) = state_file("newer", "1.2.2");
        let mut latest = LatestSnapshot::default();
        latest.set_state_path(Some(path));
        latest.set_update(Some(notice("1.2.3")));
        latest.set_processes(scan(vec![], vec![]));
        assert_eq!(latest.cached().update, Some(notice("1.2.3")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_dismissals_and_reads_leave_consistent_final_state() {
        use std::sync::{Arc, Mutex};

        let findings = (1..=8).map(|pid| finding(pid, 1)).collect::<Vec<_>>();
        let processes = (1..=8).map(|pid| process(pid, 1)).collect::<Vec<_>>();
        let mut seeded = LatestSnapshot::default();
        seeded.set_processes(scan(processes, findings));
        let shared = Arc::new(Mutex::new(seeded));

        let writers = (0..2).map(|slot| {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || {
                for pid in [slot * 2 + 1, slot * 2 + 2] {
                    shared.lock().unwrap().dismiss(finding(pid, 1).id);
                }
            })
        });
        let readers = (0..2).map(|_| {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || {
                for _ in 0..50 {
                    let _ = shared.lock().unwrap().cached();
                }
            })
        });
        for handle in writers.chain(readers) {
            handle.join().unwrap();
        }

        let latest = shared.lock().unwrap();
        assert_eq!(visible_ids(&latest), vec![(5, 1), (6, 1), (7, 1), (8, 1)]);
        let raw = latest
            .processes
            .as_ref()
            .unwrap()
            .suggestions
            .as_ref()
            .unwrap();
        assert_eq!(raw.findings.len(), 8);
    }

    fn alert_reasons(latest: &LatestSnapshot) -> Vec<AlertReason> {
        latest
            .alert_events()
            .iter()
            .map(|event| event.reason)
            .collect()
    }

    fn alerting_pids(latest: &LatestSnapshot) -> Vec<u32> {
        latest
            .alert_events()
            .iter()
            .map(|event| event.id.pid)
            .collect()
    }

    #[test]
    fn identical_repeated_scans_emit_one_new_event() {
        let mut latest = LatestSnapshot::default();
        let same = |at| scan_at(at, vec![process(42, 1)], vec![finding(42, 1)]);
        latest.set_processes(same(T));
        assert_eq!(alert_reasons(&latest), [AlertReason::New]);
        latest.set_processes(same(T + 5_000));
        assert!(latest.alert_events().is_empty());
        latest.set_processes(same(T + 10_000));
        assert!(latest.alert_events().is_empty());
    }

    #[test]
    fn cooldown_expires_exactly_at_the_boundary_through_the_daemon() {
        let mut latest = LatestSnapshot::default();
        let same = |at| scan_at(at, vec![process(42, 1)], vec![finding(42, 1)]);
        latest.set_processes(same(T));
        latest.set_processes(same(T + DEFAULT_ALERT_COOLDOWN_MS - 1));
        assert!(latest.alert_events().is_empty());
        latest.set_processes(same(T + DEFAULT_ALERT_COOLDOWN_MS));
        assert_eq!(alert_reasons(&latest), [AlertReason::CooldownExpired]);
    }

    #[test]
    fn changed_finding_inside_cooldown_emits_evidence_changed() {
        let mut latest = LatestSnapshot::default();
        let mut medium = finding(42, 1);
        medium.confidence = Confidence::Medium;
        latest.set_processes(scan_at(T, vec![process(42, 1)], vec![medium]));
        latest.set_processes(scan_at(
            T + 5_000,
            vec![process(42, 1)],
            vec![finding(42, 1)],
        ));
        assert_eq!(alert_reasons(&latest), [AlertReason::EvidenceChanged]);
    }

    #[test]
    fn dismissed_finding_never_alerts_and_alerts_again_after_expiry() {
        let mut latest = LatestSnapshot::default();
        let both = |at| {
            scan_at(
                at,
                vec![process(42, 1), process(43, 1)],
                vec![finding(42, 1), finding(43, 1)],
            )
        };
        latest.dismiss(finding(42, 1).id);
        latest.set_processes(both(T));
        assert_eq!(alerting_pids(&latest), [43]);
        assert_eq!(visible_ids(&latest), vec![(43, 1)]);

        latest.set_processes(scan_at(T + 1, vec![process(43, 1)], vec![finding(43, 1)]));
        latest.set_processes(both(T + 2));
        assert_eq!(alerting_pids(&latest), [42]);
        assert_eq!(alert_reasons(&latest), [AlertReason::New]);
        assert_eq!(visible_ids(&latest), vec![(42, 1), (43, 1)]);
    }

    #[test]
    fn alert_activity_leaves_suggestions_unchanged() {
        let mut latest = LatestSnapshot::default();
        let input = scan_at(T, vec![process(42, 1)], vec![finding(42, 1)]);
        let expected = input.suggestions.clone();
        latest.set_processes(input);
        assert_eq!(alert_reasons(&latest), [AlertReason::New]);
        assert_eq!(latest.cached().suggestions, expected);
        let raw = latest
            .processes
            .as_ref()
            .and_then(|scan| scan.suggestions.clone());
        assert_eq!(raw, expected);
    }

    #[test]
    fn missing_suggestions_leave_previous_alert_events_unchanged() {
        let mut latest = LatestSnapshot::default();
        latest.set_processes(scan_at(T, vec![process(42, 1)], vec![finding(42, 1)]));
        let before = latest.alert_events().to_vec();
        latest.set_processes(ProcessScan {
            processes: vec![process(42, 1)],
            observed_at_ms: T + 5_000,
            suggestions: None,
            provenance: Default::default(),
            session_evidence: Default::default(),
            monitor: None,
            report: Default::default(),
            evaluations: Vec::new(),
        });
        assert_eq!(latest.alert_events(), before.as_slice());
        latest.set_processes(scan_at(
            T + 10_000,
            vec![process(42, 1)],
            vec![finding(42, 1)],
        ));
        assert!(latest.alert_events().is_empty());
    }

    #[test]
    fn action_state_is_none_until_a_scan_has_findings() {
        let mut latest = LatestSnapshot::default();
        assert!(latest.action_state().is_none());
        latest.set_processes(ProcessScan {
            processes: vec![process(42, 1)],
            observed_at_ms: 20,
            suggestions: None,
            provenance: Default::default(),
            session_evidence: Default::default(),
            monitor: None,
            report: Default::default(),
            evaluations: Vec::new(),
        });
        assert!(latest.action_state().is_none());
        latest.set_processes(scan(vec![process(42, 1)], vec![finding(42, 1)]));
        assert!(latest.action_state().is_some());
    }

    #[test]
    fn action_state_keeps_dismissed_findings_and_scan_monitor() {
        let mut latest = LatestSnapshot::default();
        let mut input = scan(vec![process(42, 1)], vec![finding(42, 1)]);
        input.monitor = Some((7, 9));
        latest.set_processes(input);
        latest.dismiss(finding(42, 1).id);
        let state = latest.action_state().unwrap();
        assert_eq!(state.findings, [finding(42, 1)]);
        assert_eq!(state.monitor, Some((7, 9)));
        assert_eq!(state.observed_at_ms, 20);
        assert_eq!(state.processes.len(), 1);
    }
}
