//! Core types and logic for wok.

pub mod action;
pub mod advisory;
pub mod alerts;
pub mod collector;
pub mod config;
pub mod detector;
pub mod eligibility;
pub mod evaluation;
pub mod exe_family;
pub mod explain;
pub mod findings;
pub mod history;
#[cfg(unix)]
pub mod ipc;
pub mod listener;
pub mod preflight;
pub mod protocol;
pub mod provenance;
pub mod report;
pub mod service_role;
pub mod session;
pub mod snapshot;
pub mod tree;
pub mod update;
#[cfg(unix)]
pub use action::UnixSignalSender;
pub use action::{
    ActionDenial, ActionFailure, ActionOutcome, ActionRequest, SignalDelivery, SignalSender,
};
pub use advisory::{
    AttachmentAncestor, AttachmentEvidence, AttachmentGap, AttachmentVerdict, ReportAssessment,
    ReportReason, ReportState,
};
pub use alerts::{AlertEvent, AlertPolicy, AlertReason, DEFAULT_ALERT_COOLDOWN_MS};
pub use collector::Collector;
pub use config::{ConfigError, MonitoringConfig};
pub use detector::{
    DEFAULT_MAX_GENERATION_IDLE_CPU_PERCENT, DEFAULT_MAX_GENERATION_STALENESS_MS,
    DEFAULT_MAX_SERVICE_STALENESS_MS, DEFAULT_MAX_WORKER_IDLE_CPU_PERCENT,
    DEFAULT_MAX_WORKER_STALENESS_MS, DEFAULT_MIN_CORROBORATING_ANCESTRY_HOPS,
    DEFAULT_MIN_DETACHED_SCANS, DEFAULT_MIN_DETACHED_SPAN_MS, DEFAULT_MIN_GENERATION_AGE_SECS,
    DEFAULT_MIN_GENERATION_OBSERVATIONS, DEFAULT_MIN_GENERATION_SPAN_MS,
    DEFAULT_MIN_IDLE_WORKER_PEERS, DEFAULT_MIN_SERVICE_AGE_SECS, DEFAULT_MIN_SERVICE_OBSERVATIONS,
    DEFAULT_MIN_SERVICE_SPAN_MS, DEFAULT_MIN_TREE_MEMBERS, DEFAULT_MIN_TREE_MEMORY_BYTES,
    DEFAULT_MIN_TREE_SPAN_MS, DEFAULT_MIN_TREE_VALID_OBSERVATIONS, DEFAULT_MIN_WORKER_OBSERVATIONS,
    DEFAULT_MIN_WORKER_PEERS, DEFAULT_MIN_WORKER_SPAN_MS, DEFAULT_SCAN_INTERVAL_MS,
    DetachedContextDetector, DetectorConfig, DuplicateWorkerDetector, ExecutableGenerationDetector,
    IdleAbandonmentDetector, IdleMemoryCandidate, IdleMemoryDetector, IdleProcessTreeDetector,
    ServiceDetector,
};
pub use eligibility::{
    Ancestry, AncestryOutcome, EligibilityAssessment, EligibilityReason, EligibilityState,
    MAX_ANCESTRY_DEPTH, SYSTEM_UID_THRESHOLD, TERMINAL_PROGRAMS, TerminalAssociation,
};
pub use evaluation::{
    Detector, EvaluationOutcome, EvaluationRecord, EvaluationView, RejectionReason,
};
pub use exe_family::{
    ExeVersion, ExecutableFamily, ExecutableObservation, ExecutableRole, LinkState, ResolveCache,
};
pub use explain::{
    DetectorEvaluation, Disposition, Explanation, ExplanationQuery, ReportVerdict, Resolution,
};
pub use findings::{
    AbandonmentEvidence, AbandonmentSignal, AdvisoryFinding, Confidence, CpuActivity,
    DetachmentCorroborator, DetachmentEvidence, EndpointEvidence, EndpointState, FindingEvidence,
    FindingId, FindingKind, GenerationEvidence, MemoryActivity, ParentSignal, ServiceEvidence,
    ServiceInferred, ServiceObserved, SuggestionsSnapshot, TreeEvidence, WorkerEvidence,
    WorkerRole,
};
pub use history::{
    ExecutableRecord, HistoryLimits, ProcessHistory, ProcessObservation, ProcessRecord,
};
pub use listener::{
    BindScope, ListenerEvidence, ListenerObservation, ListenerProbe, MAX_LISTENER_ENDPOINTS,
    SystemListenerProbe, cap_endpoints, classify_addr, classify_v4, classify_v6,
};
pub use preflight::{
    PreflightAssessment, PreflightConclusion, PreflightObservation, PreflightReason,
    PreflightRequest, RequestedAction,
};
pub use protocol::UpdateNotice;
pub use service_role::{
    MAX_INSPECTED_ARGS, MAX_INSPECTED_BYTES, ServiceRole, ServiceRoleHint, classify,
    is_known_runtime,
};
pub use session::{SessionEvidence, TerminalEvidence};
pub use snapshot::{AggregateSnapshot, MemorySnapshot, ProcessSnapshot, SystemSnapshot};
pub use tree::{
    OverlapDecision, TreeCoverage, TreeForest, TreeMembers, TreeTick, ancestry, build_forest,
    coverage, select_roots, suppress_overlaps, traverse,
};
pub use update::{
    CommandRunner, CurlRunner, Release, StatePathError, UPDATE_FEED_URL, Version, check, disabled,
    load_state, parse_tag, save_state, state_path,
};

#[cfg(test)]
mod tests {
    #[test]
    fn crate_name_matches_package() {
        assert_eq!(env!("CARGO_PKG_NAME"), "syswatch-core");
    }
}
