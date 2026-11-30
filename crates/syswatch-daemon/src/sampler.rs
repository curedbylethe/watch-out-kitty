use std::collections::BTreeMap;

use syswatch_core::advisory::{self, AttachmentVerdict};
use syswatch_core::provenance::ProcessProvenance;
use syswatch_core::session::SessionEvidence;
use syswatch_core::{
    AdvisoryFinding, AggregateSnapshot, Collector, DetachedContextDetector, Detector,
    DetectorConfig, DuplicateWorkerDetector, EvaluationRecord, EvaluationView,
    ExecutableGenerationDetector, IdleAbandonmentDetector, IdleMemoryDetector,
    IdleProcessTreeDetector, ProcessHistory, ProcessSnapshot, ResolveCache, ServiceDetector,
    SuggestionsSnapshot, eligibility::monitor_identity, findings,
};

/// Number of detectors in the sampling array; also bounds the explain cache.
pub(crate) const DETECTOR_COUNT: usize = 7;

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessScan {
    pub processes: Vec<ProcessSnapshot>,
    pub observed_at_ms: u64,
    pub suggestions: Option<SuggestionsSnapshot>,
    /// Provenance from the same scan. Daemon-local: never serialized.
    pub provenance: BTreeMap<(u32, u64), ProcessProvenance>,
    /// Session evidence from the same scan. Daemon-local: never serialized.
    pub session_evidence: BTreeMap<(u32, u64), SessionEvidence>,
    /// Identity of this daemon's own process, when it appears in the scan.
    pub monitor: Option<(u32, u64)>,
    /// One evaluation per process and detector from this scan. Never serialized
    /// directly; only the explanation view crosses the socket.
    pub evaluations: Vec<syswatch_core::EvaluationRecord>,
    /// Report assessment per scanned identity. Daemon-local: never serialized.
    /// Empty until the observation window is ready, like `suggestions`.
    pub report: BTreeMap<(u32, u64), syswatch_core::advisory::ReportAssessment>,
}

pub trait Sampler {
    fn refresh_aggregate(&mut self) -> AggregateSnapshot;
    fn refresh_processes(&mut self) -> ProcessScan;
    fn refresh_listeners(&mut self);
}

pub struct LiveSampler {
    collector: Collector,
    history: ProcessHistory,
    resolve_cache: ResolveCache,
    detector_config: DetectorConfig,
    started_at_ms: Option<u64>,
    scans: u64,
}

impl LiveSampler {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            collector: Collector::new().map_err(|error| error.to_string())?,
            history: ProcessHistory::new(),
            resolve_cache: ResolveCache::new(),
            detector_config: DetectorConfig::default(),
            started_at_ms: None,
            scans: 0,
        })
    }

    pub fn history(&self) -> &ProcessHistory {
        &self.history
    }
}

impl Sampler for LiveSampler {
    fn refresh_aggregate(&mut self) -> AggregateSnapshot {
        self.collector.refresh_aggregate()
    }

    fn refresh_listeners(&mut self) {
        self.collector.refresh_listeners();
    }

    fn refresh_processes(&mut self) -> ProcessScan {
        let processes = self.collector.refresh_processes().to_vec();
        let observed_at_ms = self
            .collector
            .processes_updated_at_ms()
            .expect("process refresh sets timestamp");
        self.history.record_scan(observed_at_ms, &processes);
        let started_at_ms = *self.started_at_ms.get_or_insert(observed_at_ms);
        self.scans = self.scans.saturating_add(1);
        let provenance = self.collector.provenance().clone();
        let session_evidence = self.collector.session_evidence().clone();
        self.resolve_cache.clear();
        // History is capped, so a scan can name identities it no longer retains.
        let observations: BTreeMap<_, _> = provenance
            .iter()
            .filter(|(identity, _)| self.history.get(**identity).is_some())
            .filter_map(|(identity, provenance)| {
                provenance
                    .executable
                    .as_ref()
                    .map(|path| (*identity, self.resolve_cache.observe(path)))
            })
            .collect();
        self.history
            .observe_executables(observed_at_ms, &observations);
        let monitor = monitor_identity(&provenance);
        // Every tick, so a detached run accumulates during warm-up too.
        let assessments: BTreeMap<_, _> = processes
            .iter()
            .map(|process| {
                let identity = process.identity();
                (
                    identity,
                    advisory::assess(identity, &provenance, &session_evidence, monitor),
                )
            })
            .collect();
        for (identity, assessment) in &assessments {
            if assessment.attachment.verdict == AttachmentVerdict::NonInteractiveWrapper {
                self.history
                    .mark_non_interactive_wrapper(*identity, observed_at_ms);
            }
            if matches!(
                assessment.attachment.verdict,
                AttachmentVerdict::Detached | AttachmentVerdict::NonInteractiveWrapper
            ) {
                self.history.mark_detached(*identity, observed_at_ms);
            }
        }
        let mut evaluations = Vec::new();
        let mut suggestions = None;
        let mut report = BTreeMap::new();
        if suggestions_ready(
            started_at_ms,
            observed_at_ms,
            self.scans,
            &self.detector_config,
        ) {
            let view = EvaluationView {
                history: &self.history,
                provenance: &provenance,
                session: &session_evidence,
                monitor,
                now_ms: observed_at_ms,
            };
            let (findings, mut records) = evaluate_suggestions(&view, &self.detector_config);
            evaluations.append(&mut records);
            suggestions = Some(SuggestionsSnapshot {
                evaluated_at_ms: observed_at_ms,
                processes_updated_at_ms: observed_at_ms,
                findings,
            });
            report = assessments;
        }
        ProcessScan {
            processes,
            observed_at_ms,
            suggestions,
            provenance,
            session_evidence,
            monitor,
            evaluations,
            report,
        }
    }
}

/// Runs every detector against one view and returns what the sampler may
/// publish: sorted findings with overlapping advisory kinds suppressed, plus
/// the per-detector evaluation records.
fn evaluate_suggestions(
    view: &EvaluationView<'_>,
    config: &DetectorConfig,
) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
    let detectors: [&dyn Detector; DETECTOR_COUNT] = [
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
        let (mut found, mut evaluated) = detector.evaluate(view, config);
        findings.append(&mut found);
        records.append(&mut evaluated);
    }
    findings::sort(&mut findings);
    let _ = syswatch_core::tree::suppress_overlaps(&mut findings, view.provenance);
    (findings, records)
}

fn suggestions_ready(started_at_ms: u64, now_ms: u64, scans: u64, config: &DetectorConfig) -> bool {
    scans > config.min_valid_observations as u64
        && now_ms.saturating_sub(started_at_ms) >= config.min_span_ms
}

#[cfg(test)]
mod tests {
    use super::{LiveSampler, Sampler, evaluate_suggestions, suggestions_ready};
    use std::collections::BTreeMap;
    use syswatch_core::provenance::{ParentContext, ProcessProvenance};
    use syswatch_core::{
        Detector, DetectorConfig, EvaluationView, FindingId, FindingKind, IdleMemoryDetector,
        IdleProcessTreeDetector, ProcessHistory, ProcessSnapshot, SessionEvidence,
    };

    #[test]
    fn suggestions_are_unavailable_before_the_observation_window() {
        let scan = LiveSampler::new().unwrap().refresh_processes();
        assert!(scan.suggestions.is_none());
        assert!(scan.report.is_empty());
    }

    #[test]
    fn suggestions_ready_requires_scan_count_and_span() {
        let config = DetectorConfig {
            min_valid_observations: 3,
            min_span_ms: 1000,
            ..DetectorConfig::default()
        };
        assert!(!suggestions_ready(0, 1000, 3, &config));
        assert!(suggestions_ready(0, 1000, 4, &config));
        assert!(!suggestions_ready(0, 999, 4, &config));
        assert!(suggestions_ready(0, 1001, 4, &config));
    }

    #[test]
    fn live_sampler_records_every_process_scan_in_history() {
        let mut sampler = LiveSampler::new().unwrap();
        let scan = sampler.refresh_processes();
        assert_eq!(
            sampler.history().len(),
            scan.processes
                .len()
                .min(sampler.history().limits().max_processes)
        );
        let len = sampler.history().len();
        sampler.refresh_aggregate();
        assert_eq!(sampler.history().len(), len);
        sampler.refresh_processes();
    }

    #[test]
    fn live_scan_carries_provenance_and_monitor_for_this_process() {
        let scan = LiveSampler::new().unwrap().refresh_processes();
        let pid = std::process::id();
        assert!(
            scan.provenance
                .keys()
                .any(|(candidate, _)| *candidate == pid)
        );
        assert_eq!(scan.monitor.map(|(candidate, _)| candidate), Some(pid));
    }

    #[test]
    fn ready_window_publishes_suggestions_stamped_with_the_scan_time() {
        let mut sampler = LiveSampler::new().unwrap();
        sampler.detector_config = DetectorConfig {
            min_valid_observations: 1,
            min_span_ms: 0,
            ..DetectorConfig::default()
        };
        sampler.refresh_processes();
        let scan = sampler.refresh_processes();
        let suggestions = scan.suggestions.expect("second scan is ready");
        assert_eq!(suggestions.evaluated_at_ms, scan.observed_at_ms);
        assert_eq!(suggestions.processes_updated_at_ms, scan.observed_at_ms);
        assert!(
            scan.evaluations
                .iter()
                .any(|record| record.kind == FindingKind::Memory)
        );
        assert!(
            scan.evaluations
                .iter()
                .any(|record| record.kind == FindingKind::Detached)
        );
        assert!(
            scan.evaluations
                .iter()
                .any(|record| record.kind == FindingKind::MemoryTree)
        );
        assert!(
            scan.evaluations
                .iter()
                .any(|record| record.kind == FindingKind::Abandoned)
        );
        assert!(
            scan.evaluations
                .iter()
                .any(|record| record.kind == FindingKind::ExecutableGeneration)
        );
        assert!(
            scan.evaluations
                .iter()
                .any(|record| record.kind == FindingKind::DuplicateWorker)
        );
        assert!(
            scan.evaluations
                .iter()
                .any(|record| record.kind == FindingKind::DevService)
        );
        assert_eq!(scan.report.len(), scan.processes.len());
    }

    #[test]
    fn live_sampler_observes_executables_for_identities_with_paths() {
        let mut sampler = LiveSampler::new().unwrap();
        let scan = sampler.refresh_processes();
        let with_paths: Vec<_> = scan
            .provenance
            .iter()
            .filter(|(identity, provenance)| {
                provenance.executable.is_some() && sampler.history().get(**identity).is_some()
            })
            .map(|(identity, _)| *identity)
            .collect();
        assert!(!with_paths.is_empty());

        for identity in with_paths {
            let executable = sampler
                .history()
                .get(identity)
                .and_then(syswatch_core::ProcessRecord::executable)
                .unwrap_or_else(|| panic!("identity {identity:?} has no executable record"));
            assert_eq!(executable.first_observed_ms, scan.observed_at_ms);
        }
    }

    const HOST: (u32, u64) = (100, 10);
    const TICKS: [u64; 7] = [0, 1, 24_001, 48_001, 72_001, 96_001, 120_001];
    const HOST_BYTES: u64 = 14 * 1_048_576 + 512 * 1024;
    const MEMBER_BYTES: u64 = 300 * 1_048_576;
    const CHILD_BYTES: u64 = 1_048_576;

    fn parent_of(identity: (u32, u64)) -> ParentContext {
        ParentContext::Resolved {
            pid: identity.0,
            start_time_secs: identity.1,
        }
    }

    fn provenance_row(
        pid: u32,
        start_time_secs: u64,
        owner_uid: u32,
        parent: ParentContext,
        program: &str,
    ) -> ProcessProvenance {
        ProcessProvenance {
            pid,
            start_time_secs,
            executable: None,
            program: Some(program.into()),
            owner_uid: Some(owner_uid),
            service: None,
            listeners: None,
            parent,
        }
    }

    fn no_terminal(identity: (u32, u64)) -> SessionEvidence {
        SessionEvidence {
            pid: identity.0,
            start_time_secs: identity.1,
            pgrp: Some(1),
            session: Some(1),
            tty: Some(0),
            tpgid: Some(1),
        }
    }

    type Seed = (
        ProcessHistory,
        BTreeMap<(u32, u64), ProcessProvenance>,
        BTreeMap<(u32, u64), SessionEvidence>,
    );

    /// Mirrors the core tree fixture: an idle root with a worker and five
    /// children, where the worker alone exceeds the individual memory floor.
    fn tree_seed() -> Seed {
        let members = [
            HOST,
            (101, 11),
            (102, 12),
            (103, 12),
            (104, 12),
            (105, 12),
            (106, 12),
        ];
        let memories = [
            HOST_BYTES,
            MEMBER_BYTES,
            CHILD_BYTES,
            CHILD_BYTES,
            CHILD_BYTES,
            CHILD_BYTES,
            CHILD_BYTES,
        ];
        let mut history = ProcessHistory::new();
        for &time in &TICKS {
            let processes: Vec<_> = members
                .iter()
                .zip(memories)
                .map(|(&(pid, start), memory_bytes)| ProcessSnapshot {
                    pid,
                    parent_pid: None,
                    name: "worker".into(),
                    cpu_usage_percent: 0.1,
                    memory_bytes,
                    start_time_secs: start,
                })
                .collect();
            history.record_scan(time, &processes);
        }
        let mut rows = vec![
            provenance_row(1, 1, 0, ParentContext::NoParent, "launchd"),
            provenance_row(100, 10, 501, parent_of((1, 1)), "claude"),
            provenance_row(101, 11, 501, parent_of(HOST), "worker"),
        ];
        rows.extend(
            (102..=106).map(|pid| provenance_row(pid, 12, 501, parent_of((101, 11)), "mcp")),
        );
        let provenance = rows.into_iter().map(|row| (row.identity(), row)).collect();
        let session = [no_terminal((1, 1)), no_terminal(HOST)]
            .into_iter()
            .map(|row| (row.identity(), row))
            .collect();
        (history, provenance, session)
    }

    #[test]
    fn publish_drops_a_member_memory_finding_when_a_tree_is_reported() {
        let (history, provenance, session) = tree_seed();
        let view = EvaluationView {
            history: &history,
            provenance: &provenance,
            session: &session,
            monitor: None,
            now_ms: 120_001,
        };
        let config = DetectorConfig::default();
        let tree_id = FindingId {
            pid: 100,
            start_time_secs: 10,
            kind: FindingKind::MemoryTree,
        };
        let member_id = FindingId {
            pid: 101,
            start_time_secs: 11,
            kind: FindingKind::Memory,
        };

        // The seed must produce both findings, or the assertion below is vacuous.
        let (trees, _) = IdleProcessTreeDetector.evaluate(&view, &config);
        assert_eq!(
            trees.iter().map(|finding| finding.id).collect::<Vec<_>>(),
            vec![tree_id]
        );
        let (members, _) = IdleMemoryDetector.evaluate(&view, &config);
        assert_eq!(
            members.iter().map(|finding| finding.id).collect::<Vec<_>>(),
            vec![member_id]
        );

        let (published, _) = evaluate_suggestions(&view, &config);
        let ids: Vec<_> = published.iter().map(|finding| finding.id).collect();
        assert_eq!(ids, vec![tree_id]);
        assert!(!ids.iter().any(|id| id.kind == FindingKind::Memory));
    }
}
