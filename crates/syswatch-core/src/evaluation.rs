//! Per-process decisions produced by detectors from one immutable scan view.
//!
//! A record explains why an observed process did or did not become an advisory
//! finding. Records are read-only explanations; no record requests a process
//! action.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::advisory::{AttachmentGap, ReportReason};
use crate::detector::DetectorConfig;
use crate::findings::{AdvisoryFinding, Confidence, FindingKind};
use crate::history::ProcessHistory;
use crate::provenance::ProcessProvenance;
use crate::session::SessionEvidence;

/// Everything a detector may read during one evaluation.
#[derive(Debug, Clone, Copy)]
pub struct EvaluationView<'a> {
    /// Retained process history, including processes absent from this scan.
    pub history: &'a ProcessHistory,
    /// Advisory provenance collected during this scan.
    pub provenance: &'a BTreeMap<(u32, u64), ProcessProvenance>,
    /// Best-effort terminal metadata collected during this scan.
    pub session: &'a BTreeMap<(u32, u64), SessionEvidence>,
    /// Identity of the monitoring process, when known.
    pub monitor: Option<(u32, u64)>,
    /// Evaluation time in milliseconds since the Unix epoch.
    pub now_ms: u64,
}

/// Named check that kept a process from becoming a finding.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReason {
    /// The scan had no history row for this identity.
    NoHistoryRow,
    /// The history row was marked disappeared before the scan.
    Disappeared,
    /// Start time is zero, so the identity cannot be verified.
    UnverifiableIdentity,
    /// No observation at or before the evaluation time.
    MissingOrFutureObservation,
    /// Newest available evidence is older than the configured maximum.
    StaleObservation,
    /// Fewer valid samples than the configured minimum.
    TooFewValidSamples,
    /// Valid samples span less than the configured minimum.
    SpanTooShort,
    /// Newest memory is below the configured floor.
    MemoryBelowFloor,
    /// A valid sample exceeds the configured idle CPU ceiling.
    CpuAboveIdleCeiling,
    /// The scan's attachment verdict was not detached.
    AttachmentNotDetached,
    /// Attachment is detached but no interactive shell marks it suspicious.
    NoShellWrapper,
    /// Attachment evidence was insufficient; the named gap prevents a verdict.
    AttachmentUnknown(AttachmentGap),
    /// Fewer consecutive scans than the configured detached-run minimum.
    DetachedRunTooShort,
    /// The detached run spans less than the configured minimum.
    DetachedSpanTooShort,
    /// No corroborating signal accompanied the detached run.
    NoDetachedCorroborator,
    /// Identity is not a validated root of this scan's forest.
    NotARoot,
    /// Subtree has fewer members than the configured minimum.
    TreeTooSmall,
    /// Stable tree observations span less than the configured minimum.
    TreeSpanTooShort,
    /// Too few stable tree ticks have a complete summed CPU sample.
    TreeCpuIncomplete,
    /// Report eligibility suppressed the identity for the named reasons.
    NotReportable(Vec<ReportReason>),
    /// Fewer independent signals than the corroboration floor.
    CorroborationMissing,
    /// No lifecycle signal was observed across retained ticks.
    LifecycleEvidenceMissing,
    /// Wall-clock age is below the configured minimum.
    RootYoungerThanFloor,
    /// The root was supervised from its first observation.
    SupervisedRoot,
    /// Terminal or session evidence shows an active context.
    ActiveContext,
    /// A subtree member exceeded the idle CPU ceiling.
    BusyDescendant,
    /// The claimed parent change lacks a same-scan parent identity.
    AncestryUnresolved,
    /// Retained history is below the configured coverage floor.
    HistoryTooShort,
    /// No recognized version was observed for this identity.
    VersionUnrecognized,
    /// No numerically newer generation was observed in the same scan.
    NoNewerGenerationObserved,
    /// A retained tick exceeded the idle CPU ceiling.
    GenerationNotIdle,
    /// Age, retained ticks, span or staleness did not meet the generation floor.
    InsufficientHistory,
    /// Too few peers, too few idle peers, or no corroborated supervision.
    RedundancyUncorroborated,
    /// An idle peer belongs to a reported group anchored at another peer.
    GroupPeerReported,
    /// A group member had a positive interactive terminal association.
    MultipleSessions,
    /// The executable role was not recognized from a basename token.
    RoleUnrecognized,
    /// Neither a same-scan supervisor nor session evidence was available.
    FamilyUnresolved,
    /// No recognized service role and no observed listening endpoint.
    NoRecognizedServiceRole,
    /// Wall-clock age is below the configured service minimum.
    ServiceTooYoung,
    /// A live, unchanged parent carries a known supervisor label.
    ServiceSupervised,
}

/// Outcome of one detector for one observed process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationOutcome {
    /// A finding was emitted with this confidence.
    Reported { confidence: Confidence },
    /// No finding was emitted; the named check rejected the process.
    Rejected(RejectionReason),
}

/// One decision for one process and one detector.
#[derive(Debug, Clone, PartialEq)]
pub struct EvaluationRecord {
    /// Process identity, including start time.
    pub identity: (u32, u64),
    /// Finding kind this detector would emit.
    pub kind: FindingKind,
    /// Newest observation used, when one was available.
    pub observed_at_ms: Option<u64>,
    /// Decision for this process.
    pub outcome: EvaluationOutcome,
}

/// One advisory detector, evaluated against one immutable scan view.
pub trait Detector {
    /// Finding kind this detector emits.
    fn kind(&self) -> FindingKind;

    /// Emits findings and one record per observed process.
    fn evaluate(
        &self,
        view: &EvaluationView<'_>,
        config: &DetectorConfig,
    ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::{DEFAULT_MIN_MEMORY_BYTES, IdleMemoryDetector};
    use crate::provenance::ParentContext;
    use crate::snapshot::ProcessSnapshot;

    const BASE: u64 = DEFAULT_MIN_MEMORY_BYTES;

    fn process(pid: u32, start: u64, cpu: f32, memory: u64) -> ProcessSnapshot {
        ProcessSnapshot {
            pid,
            parent_pid: None,
            name: "worker".into(),
            cpu_usage_percent: cpu,
            memory_bytes: memory,
            start_time_secs: start,
        }
    }

    fn idle_samples(memory: u64) -> Vec<(u64, f32, u64)> {
        vec![
            (0, 0.0, memory),
            (1, 0.0, memory),
            (24_001, 0.0, memory),
            (48_001, 0.0, memory),
            (72_001, 0.0, memory),
            (96_001, 0.0, memory),
            (120_001, 0.0, memory),
        ]
    }

    fn history_with(pid: u32, start: u64, samples: &[(u64, f32, u64)]) -> ProcessHistory {
        let mut h = ProcessHistory::new();
        for &(time, cpu, memory) in samples {
            h.record_scan(time, &[process(pid, start, cpu, memory)]);
        }
        h
    }

    fn eligible(pid: u32, start: u64, owner: Option<u32>) -> ProcessProvenance {
        ProcessProvenance {
            pid,
            start_time_secs: start,
            executable: None,
            program: Some("worker".into()),
            owner_uid: owner,
            service: None,
            listeners: None,
            parent: ParentContext::NoParent,
        }
    }

    fn scan(rows: Vec<ProcessProvenance>) -> BTreeMap<(u32, u64), ProcessProvenance> {
        rows.into_iter().map(|row| (row.identity(), row)).collect()
    }

    fn evaluate(
        h: &ProcessHistory,
        rows: &BTreeMap<(u32, u64), ProcessProvenance>,
        now: u64,
    ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
        let session = BTreeMap::new();
        let view = EvaluationView {
            history: h,
            provenance: rows,
            session: &session,
            monitor: None,
            now_ms: now,
        };
        IdleMemoryDetector.evaluate(&view, &DetectorConfig::default())
    }

    fn outcome(
        h: &ProcessHistory,
        rows: &BTreeMap<(u32, u64), ProcessProvenance>,
        now: u64,
    ) -> EvaluationOutcome {
        evaluate(h, rows, now).1.remove(0).outcome
    }

    #[test]
    fn one_record_per_process_including_unreported() {
        let samples = idle_samples(BASE);
        let mut h = ProcessHistory::new();
        for &(time, cpu, memory) in &samples {
            h.record_scan(
                time,
                &[process(42, 1, cpu, memory), process(43, 1, 12.5, memory)],
            );
        }
        let rows = scan(vec![eligible(42, 1, Some(501)), eligible(43, 1, Some(501))]);
        let (findings, records) = evaluate(&h, &rows, 120_001);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id.identity(), (42, 1));
        let decisions: Vec<_> = records
            .iter()
            .map(|record| (record.identity, &record.outcome))
            .collect();
        assert_eq!(
            decisions,
            [
                (
                    (42, 1),
                    &EvaluationOutcome::Reported {
                        confidence: Confidence::Medium
                    }
                ),
                (
                    (43, 1),
                    &EvaluationOutcome::Rejected(RejectionReason::CpuAboveIdleCeiling)
                ),
            ]
        );
    }

    #[test]
    fn every_rejection_variant_is_produced() {
        let rows = scan(vec![eligible(42, 1, Some(501))]);

        let empty = ProcessHistory::new();
        assert_eq!(
            outcome(&empty, &rows, 120_001),
            EvaluationOutcome::Rejected(RejectionReason::NoHistoryRow)
        );

        let zero = history_with(42, 0, &idle_samples(BASE));
        let zero_rows = scan(vec![eligible(42, 0, Some(501))]);
        assert_eq!(
            outcome(&zero, &zero_rows, 120_001),
            EvaluationOutcome::Rejected(RejectionReason::UnverifiableIdentity)
        );

        let mut disappeared = history_with(42, 1, &idle_samples(BASE));
        disappeared.record_scan(120_002, &[]);
        assert_eq!(
            outcome(&disappeared, &rows, 120_002),
            EvaluationOutcome::Rejected(RejectionReason::Disappeared)
        );

        let future = history_with(42, 1, &[(120_001, 0.0, BASE), (120_002, 0.0, BASE)]);
        assert_eq!(
            outcome(&future, &rows, 0),
            EvaluationOutcome::Rejected(RejectionReason::MissingOrFutureObservation)
        );

        let stale = history_with(42, 1, &idle_samples(BASE));
        assert_eq!(
            outcome(&stale, &rows, 150_002),
            EvaluationOutcome::Rejected(RejectionReason::StaleObservation)
        );

        let mut few = idle_samples(BASE);
        few.remove(2);
        let few = history_with(42, 1, &few);
        assert_eq!(
            outcome(&few, &rows, 120_001),
            EvaluationOutcome::Rejected(RejectionReason::TooFewValidSamples)
        );

        let mut short = idle_samples(BASE);
        short[6].0 -= 1;
        let short = history_with(42, 1, &short);
        assert_eq!(
            outcome(&short, &rows, 120_001),
            EvaluationOutcome::Rejected(RejectionReason::SpanTooShort)
        );

        let small = history_with(42, 1, &idle_samples(BASE - 1));
        assert_eq!(
            outcome(&small, &rows, 120_001),
            EvaluationOutcome::Rejected(RejectionReason::MemoryBelowFloor)
        );

        let mut busy = idle_samples(BASE);
        busy[3].1 = 1.01;
        let busy = history_with(42, 1, &busy);
        assert_eq!(
            outcome(&busy, &rows, 120_001),
            EvaluationOutcome::Rejected(RejectionReason::CpuAboveIdleCeiling)
        );

        let privileged = scan(vec![eligible(42, 1, Some(0))]);
        let idle = history_with(42, 1, &idle_samples(BASE));
        assert_eq!(
            outcome(&idle, &privileged, 120_001),
            EvaluationOutcome::Rejected(RejectionReason::NotReportable(vec![
                ReportReason::PrivilegedOwner,
                ReportReason::SystemOwner,
            ]))
        );
    }

    #[test]
    fn records_are_bounded_by_observed_processes_and_ordered() {
        let samples = idle_samples(BASE);
        let mut h = ProcessHistory::new();
        for &(time, cpu, memory) in &samples {
            h.record_scan(
                time,
                &[
                    process(43, 1, cpu, memory),
                    process(42, 1, cpu, memory),
                    process(44, 1, cpu, memory),
                ],
            );
        }
        let rows = scan(vec![
            eligible(44, 1, Some(501)),
            eligible(42, 1, Some(501)),
            eligible(43, 1, Some(501)),
        ]);
        let observed = h.len();
        let (findings, records) = evaluate(&h, &rows, 120_001);
        assert_eq!(findings.len(), observed);
        assert_eq!(records.len(), observed);
        assert!(records.len() <= observed);
        assert_eq!(
            records.iter().map(|r| r.identity).collect::<Vec<_>>(),
            [(42, 1), (43, 1), (44, 1)]
        );
        assert!(records.iter().all(|r| r.kind == FindingKind::Memory));
    }
}
