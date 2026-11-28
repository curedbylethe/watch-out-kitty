//! Per-process decisions produced by detectors from one immutable scan view.
//!
//! A record explains why an observed process did or did not become an advisory
//! finding. Records are read-only explanations; no record requests a process
//! action.

use std::collections::BTreeMap;

use crate::advisory::ReportReason;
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Report eligibility suppressed the identity for the named reasons.
    NotReportable(Vec<ReportReason>),
}

/// Outcome of one detector for one observed process.
#[derive(Debug, Clone, PartialEq)]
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
