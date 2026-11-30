//! Advisory findings describe evidence and invite inspection.
//!
//! A confidence level describes evidence coverage. No level asserts that a
//! process is safe or safe to terminate.

use crate::history::ProcessRecord;
use crate::listener::BindScope;
use crate::service_role::ServiceRole;
use crate::session::TerminalEvidence;

/// Machine-readable evidence retained for an advisory finding.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FindingEvidence {
    /// Number of retained process observations.
    pub sample_count: usize,
    /// Time span across retained observations, in milliseconds.
    pub span_ms: u64,
    /// Aggregate CPU activity, when any retained sample has valid CPU data.
    pub cpu: Option<CpuActivity>,
    /// Aggregate memory activity, when at least one observation is retained.
    pub memory: Option<MemoryActivity>,
    /// Detachment evidence, only for a `Detached` finding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detachment: Option<DetachmentEvidence>,
    /// Tree evidence, only for a `MemoryTree` finding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree: Option<TreeEvidence>,
    /// Abandonment evidence, only for an `Abandoned` finding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abandonment: Option<AbandonmentEvidence>,
    /// Generation evidence, only for an `ExecutableGeneration` finding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<GenerationEvidence>,
    /// Worker evidence, only for a `DuplicateWorker` finding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker: Option<WorkerEvidence>,
    /// Service evidence, only for a `DevService` finding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceEvidence>,
}

/// Aggregate evidence of a stable idle subtree.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TreeEvidence {
    /// Number of identities in the reported subtree, including the root.
    pub member_count: u32,
    /// Number of validated direct children of the root.
    pub root_children: u32,
}

/// One classified signal contributing to an abandonment assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum AbandonmentSignal {
    /// The resolved parent identity changed between retained ticks.
    ParentIdentityChanged,
    /// The previous parent identity vanished from later scans.
    ParentIdentityDisappeared,
    /// Every valid CPU sample stayed at or below the idle ceiling.
    ProlongedLowActivity,
    /// Wall-clock age exceeds the span of retained history.
    RootOlderThanHistory,
    /// This tick's session evidence reports no controlling terminal.
    DetachedContext,
    /// More than one member was present in the latest tick.
    LingeringDescendants,
    /// The parent whose change is claimed lacks a same-scan identity.
    AncestryUnresolved,
    /// A controlling terminal is present this tick.
    InteractiveTerminalPresent,
    /// The root was supervised by launchd from its first observation.
    SupervisedByLaunchd,
    /// A member exceeded the idle CPU ceiling.
    BusyDescendant,
    /// Retained history is below the coverage floor.
    HistoryTooShort,
}

/// Evidence of a corroborated abandonment candidate.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AbandonmentEvidence {
    /// Signals joined across ticks, read directly from history.
    pub observed: Vec<AbandonmentSignal>,
    /// Signals inferred from this tick only.
    pub inferred: Vec<AbandonmentSignal>,
    /// Signals that weigh against the candidate.
    pub contradictory: Vec<AbandonmentSignal>,
    /// Number of identities in the reported subtree, including the root.
    pub member_count: usize,
    /// Plain sum of member RSS, in bytes; neither de-duplicated nor reclaimable.
    pub subtree_rss_bytes: u64,
    /// Wall-clock age from the root's start time, in seconds.
    pub age_secs: u64,
    /// Number of retained ticks contributing to this assessment.
    pub observed_ticks: u32,
    /// Time span across contributing ticks, in milliseconds.
    pub observation_span_ms: u64,
    /// Parent PID recorded before the change, when one was retained.
    pub previous_parent_pid: Option<u32>,
    /// Time of the parent change, in milliseconds since the Unix epoch.
    pub parent_changed_at_ms: Option<u64>,
}

/// Evidence of an older executable generation observed alongside a newer one.
///
/// Version strings are sanitized to digits and dots and capped at 32 bytes.
/// They describe what was observed, not what is installed or current.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GenerationEvidence {
    /// Sanitized version of the older generation, when recognized.
    pub older_version: Option<String>,
    /// Sanitized newest version observed in the same scan, when recognized.
    pub newer_version: Option<String>,
    /// Whether this identity carried a recognized version.
    pub version_recognized: bool,
    /// Number of distinct recognized versions observed in the group.
    pub observed_versions: u32,
    /// Whether a numerically newer generation was observed in the same scan.
    pub newer_generation_seen: bool,
    /// Whether the executable path was absent at observation time.
    pub executable_missing: bool,
    /// Whether the observed family or version changed for this identity.
    pub executable_replaced: bool,
    /// Wall-clock age from this identity's start time, in seconds.
    pub age_secs: u64,
    /// Number of retained idle ticks supporting the finding.
    pub idle_ticks: u32,
}

/// Evidence of comparable background processes that appear redundant.
///
/// Only counts, booleans, a closed role category and an observed span are
/// carried. No peer identity, path, name, session id or version is exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WorkerEvidence {
    /// Number of identities in the reported group, including the anchor.
    pub peer_count: u32,
    /// Number of group members that cleared the idle gates.
    pub idle_peers: u32,
    /// Whether group members shared one same-scan supervisor identity.
    pub shared_supervisor: bool,
    /// Whether group members shared a session or process-group identity.
    pub shared_session: bool,
    /// Closed role category shared by the group.
    pub role: WorkerRole,
    /// Span of the anchor's valid idle observations, in milliseconds.
    pub observed_span_ms: u64,
}

/// Closed role vocabulary for a duplicate worker group.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum WorkerRole {
    /// Long-lived service role.
    Daemon,
    /// Worker role.
    Worker,
    /// Helper role.
    Helper,
    /// Spare role.
    Spare,
    /// Unrecognized role; never reported.
    Unknown,
}

/// Observed and inferred evidence for a development service.
///
/// The observed group holds what history and the current scan recorded. The
/// inferred group holds only a closed role category and an optional port hint.
/// Neither group carries a name, path, argv, environment data, peer address,
/// socket identity, session id or connection detail.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServiceEvidence {
    /// Evidence read from retained history and the current scan.
    pub observed: ServiceObserved,
    /// Closed classification from a bounded argument prefix.
    pub inferred: ServiceInferred,
}

/// Evidence observed for a development service.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServiceObserved {
    /// Bounded listening-endpoint observation.
    pub endpoint: EndpointEvidence,
    /// Wall-clock age from this identity's start time, in seconds.
    pub age_secs: u64,
    /// Retained scans marked as detached or non-interactive shell wrappers.
    pub detached_scans: u32,
    /// What this scan's terminal metadata said about the identity.
    pub terminal: TerminalEvidence,
    /// Parent lifecycle signal read from retained history.
    pub parent: ParentSignal,
}

/// One bounded listening-endpoint observation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EndpointEvidence {
    /// Whether an endpoint was observed, read as absent, or unreadable.
    pub state: EndpointState,
    /// Observed local TCP port, when an endpoint was observed.
    pub port: Option<u16>,
    /// Observed bind scope, when an endpoint was observed. Bind scope is
    /// context, not a security verdict.
    pub bind: Option<BindScope>,
    /// Age of the endpoint observation in seconds, when one was observed.
    pub observed_age_secs: Option<u64>,
}

/// Three-state result of the bounded listener probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum EndpointState {
    /// An endpoint was observed.
    Observed,
    /// The process was read and had no listening endpoint.
    Absent,
    /// The probe never ran or could not read the process.
    Unknown,
}

/// Parent lifecycle signal from retained history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum ParentSignal {
    /// The resolved parent was live and unchanged across retained history.
    Unchanged,
    /// The resolved parent identity changed.
    Changed,
    /// The previous parent identity is no longer present.
    Lost,
    /// No same-scan parent identity could establish the parent lifecycle.
    Unknown,
}

/// Closed role and port hint inferred from a bounded argument prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServiceInferred {
    /// Recognized service role, or `Unknown` when only an endpoint was observed.
    pub role: ServiceRole,
    /// Port hint from the inspected argument prefix, when recognized.
    pub port_hint: Option<u16>,
}

/// Evidence of a sustained detached context.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DetachmentEvidence {
    /// Number of consecutive scans in the qualifying run.
    pub run_scans: usize,
    /// Signal that corroborated the run beyond detachment itself.
    pub corroborator: DetachmentCorroborator,
}

/// Corroborating signal for a detached-context finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetachmentCorroborator {
    /// Sampled CPU exceeded the configured idle ceiling.
    Cpu,
    /// Sampled memory reached the configured idle floor.
    Memory,
    /// A validated ancestry chain reached a root without a controlling terminal.
    AncestryChain,
}

/// Aggregate CPU activity from valid retained samples.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CpuActivity {
    /// Maximum valid CPU usage, in percent; values may exceed 100 on multicore systems.
    pub max_percent: f32,
    /// Mean valid CPU usage, in percent; values may exceed 100 on multicore systems.
    pub mean_percent: f32,
    /// Number of finite CPU samples included in the aggregate.
    pub valid_samples: usize,
}

/// Aggregate memory activity from retained observations.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemoryActivity {
    /// Memory usage at the newest observation, in bytes.
    pub latest_bytes: u64,
    /// Maximum memory usage across retained observations, in bytes.
    pub max_bytes: u64,
}

impl FindingEvidence {
    /// Aggregates only the samples currently retained for a process.
    pub fn from_record(record: &ProcessRecord) -> Self {
        let observations = record.observations();
        let sample_count = observations.len();
        let timestamps = || {
            observations
                .iter()
                .map(|observation| observation.timestamp_ms)
        };
        let span_ms = timestamps()
            .max()
            .zip(timestamps().min())
            .map_or(0, |(max, min)| max - min);

        let mut valid_cpu = observations
            .iter()
            .filter_map(|observation| observation.cpu_usage_percent)
            .filter(|value| value.is_finite());
        let cpu = valid_cpu.next().map(|first| {
            let (sum, max, count) = valid_cpu
                .fold((f64::from(first), first, 1), |(sum, max, count), value| {
                    (sum + f64::from(value), max.max(value), count + 1)
                });
            CpuActivity {
                max_percent: max,
                mean_percent: (sum / count as f64) as f32,
                valid_samples: count,
            }
        });

        let memory = observations
            .iter()
            .max_by_key(|observation| observation.timestamp_ms)
            .zip(
                observations
                    .iter()
                    .map(|observation| observation.memory_bytes)
                    .max(),
            )
            .map(|(latest, max_bytes)| MemoryActivity {
                latest_bytes: latest.memory_bytes,
                max_bytes,
            });

        Self {
            sample_count,
            span_ms,
            cpu,
            memory,
            detachment: None,
            tree: None,
            abandonment: None,
            generation: None,
            worker: None,
            service: None,
        }
    }
}

/// Kind of advisory finding.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// CPU activity finding.
    Cpu,
    /// Memory activity finding.
    Memory,
    /// Sustained idle subtree whose summed memory clears a tree floor.
    #[serde(rename = "tree")]
    MemoryTree,
    /// Sustained, corroborated detached-context finding.
    Detached,
    /// Corroborated long-lived tree whose parentage changed or vanished.
    #[serde(rename = "abandonment")]
    Abandoned,
    /// Older idle executable generation running alongside a newer one.
    #[serde(rename = "generation")]
    ExecutableGeneration,
    /// Comparable background processes that appear redundant under shared supervision.
    #[serde(rename = "worker")]
    DuplicateWorker,
    /// Recognized development server in a detached, unwatched context.
    #[serde(rename = "dev_service")]
    DevService,
}

impl FindingKind {
    /// Whether this kind may ever be offered a process action.
    ///
    /// Only a memory finding has a documented close path. All other kinds are
    /// read-only advice.
    pub(crate) fn action_eligible(self) -> bool {
        matches!(self, Self::Memory)
    }
}

/// Stable identity for one finding about one process and kind.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct FindingId {
    /// Operating system process identifier.
    pub pid: u32,
    /// Process start time in seconds since the Unix epoch.
    pub start_time_secs: u64,
    /// Kind of finding.
    pub kind: FindingKind,
}

impl FindingId {
    /// Returns process identity, which includes start time because operating
    /// systems reuse PIDs.
    pub fn identity(&self) -> (u32, u64) {
        (self.pid, self.start_time_secs)
    }

    /// Canonical terminal form `<pid>-<start_time_secs>-<kind>`, the reference
    /// `wok suggestions` prints and `wok inspect` accepts.
    pub fn reference(&self) -> String {
        format!("{}-{}-{}", self.pid, self.start_time_secs, self.kind)
    }
}

impl std::fmt::Display for FindingKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::MemoryTree => "tree",
            Self::Detached => "detached",
            Self::Abandoned => "abandonment",
            Self::ExecutableGeneration => "generation",
            Self::DuplicateWorker => "worker",
            Self::DevService => "dev_service",
        })
    }
}

impl std::fmt::Display for ParentSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unchanged => "unchanged",
            Self::Changed => "changed",
            Self::Lost => "lost",
            Self::Unknown => "unknown",
        })
    }
}

impl std::fmt::Display for WorkerRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Daemon => "daemon",
            Self::Worker => "worker",
            Self::Helper => "helper",
            Self::Spare => "spare",
            Self::Unknown => "unknown",
        })
    }
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// Strength of evidence supporting a finding.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Fewer than two retained observations support the finding, or no valid
    /// measurement exists for its kind.
    Low,
    /// At least two retained observations support the finding, but one or more
    /// retained observations lack a valid measurement for its kind.
    Medium,
    /// Every retained observation has a valid measurement for the finding kind,
    /// and at least two observations are retained.
    High,
}

/// Advisory description of evidence about one process.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AdvisoryFinding {
    /// Stable identity for this process and finding kind.
    pub id: FindingId,
    /// Strength of evidence supporting the finding.
    pub confidence: Confidence,
    /// Timestamp of the newest observation supporting the finding, in
    /// milliseconds since the Unix epoch.
    pub observed_at_ms: u64,
    /// Human-readable explanation naming the process, kind, and observation
    /// window.
    pub explanation: String,
    /// Typed aggregates from retained process observations.
    pub evidence: FindingEvidence,
}

/// Advisory findings evaluated for one process scan.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SuggestionsSnapshot {
    /// Evaluation time in milliseconds since the Unix epoch.
    pub evaluated_at_ms: u64,
    /// Process scan time in milliseconds since the Unix epoch.
    pub processes_updated_at_ms: u64,
    /// Findings from the evaluation.
    pub findings: Vec<AdvisoryFinding>,
}

/// Sorts findings by stable ID, then observation time.
pub fn sort(findings: &mut [AdvisoryFinding]) {
    findings.sort_by_key(|finding| (finding.id, finding.observed_at_ms));
}

#[cfg(test)]
mod tests {
    use super::{
        AbandonmentEvidence, AbandonmentSignal, AdvisoryFinding, Confidence, EndpointEvidence,
        EndpointState, FindingEvidence, FindingId, FindingKind, GenerationEvidence, ParentSignal,
        ServiceEvidence, ServiceInferred, ServiceObserved, WorkerEvidence, WorkerRole, sort,
    };
    use crate::history::{HistoryLimits, ProcessHistory};
    use crate::listener::BindScope;
    use crate::service_role::ServiceRole;
    use crate::session::TerminalEvidence;
    use crate::snapshot::ProcessSnapshot;

    fn process(pid: u32, start_time_secs: u64, cpu: f32, memory: u64) -> ProcessSnapshot {
        ProcessSnapshot {
            pid,
            parent_pid: Some(1),
            name: "worker".into(),
            cpu_usage_percent: cpu,
            memory_bytes: memory,
            start_time_secs,
        }
    }

    fn record(
        samples: &[(u64, f32, u64)],
        max_age_ms: u64,
        max_observations: usize,
    ) -> crate::history::ProcessRecord {
        let mut history = ProcessHistory::with_limits(HistoryLimits {
            max_processes: 10,
            max_observations_per_process: max_observations,
            max_age_ms,
        });
        for &(timestamp, cpu, memory) in samples {
            history.record_scan(timestamp, &[process(42, 1_700_000_000, cpu, memory)]);
        }
        history.get((42, 1_700_000_000)).unwrap().clone()
    }

    fn finding(
        pid: u32,
        start_time_secs: u64,
        kind: FindingKind,
        observed_at_ms: u64,
    ) -> AdvisoryFinding {
        AdvisoryFinding {
            id: FindingId {
                pid,
                start_time_secs,
                kind,
            },
            confidence: Confidence::Medium,
            observed_at_ms,
            explanation: "pid 42 (worker) used CPU continuously over the retained window".into(),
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

    #[test]
    fn finding_id_is_deterministic_for_identical_inputs() {
        let id = FindingId {
            pid: 42,
            start_time_secs: 1_700_000_000,
            kind: FindingKind::Cpu,
        };
        let mut findings = [finding(42, 1_700_000_000, FindingKind::Cpu, 1)];
        let mut repeated = [finding(42, 1_700_000_000, FindingKind::Cpu, 1)];

        assert_eq!(id, repeated[0].id);
        sort(&mut findings);
        sort(&mut repeated);
        assert_eq!(findings, repeated);
    }

    #[test]
    fn pid_reuse_yields_a_different_finding_id() {
        let old = FindingId {
            pid: 42,
            start_time_secs: 1,
            kind: FindingKind::Cpu,
        };
        let new = FindingId {
            pid: 42,
            start_time_secs: 2,
            kind: FindingKind::Cpu,
        };

        assert_ne!(old, new);
        assert_ne!(old.cmp(&new), std::cmp::Ordering::Equal);
        assert_eq!(old.identity(), (42, 1));
    }

    #[test]
    fn finding_kind_changes_the_finding_id() {
        let cpu = FindingId {
            pid: 42,
            start_time_secs: 1,
            kind: FindingKind::Cpu,
        };
        let memory = FindingId {
            kind: FindingKind::Memory,
            ..cpu
        };

        assert_ne!(cpu, memory);
    }

    #[test]
    fn finding_round_trips() {
        let finding = finding(42, 1_700_000_000, FindingKind::Cpu, 1_700_000_000_123);
        let serialized = serde_json::to_string(&finding).unwrap();
        let deserialized: AdvisoryFinding = serde_json::from_str(&serialized).unwrap();

        assert_eq!(deserialized, finding);
        assert_eq!(deserialized.explanation, finding.explanation);
    }

    #[test]
    fn finding_json_shape_is_stable() {
        let finding = finding(42, 1_700_000_000, FindingKind::Cpu, 1_700_000_000_123);

        assert_eq!(
            serde_json::to_string(&finding).unwrap(),
            r#"{"id":{"pid":42,"start_time_secs":1700000000,"kind":"cpu"},"confidence":"medium","observed_at_ms":1700000000123,"explanation":"pid 42 (worker) used CPU continuously over the retained window","evidence":{"sample_count":0,"span_ms":0,"cpu":null,"memory":null}}"#
        );
    }

    #[test]
    fn memory_finding_json_is_unchanged_by_detachment_evidence() {
        let finding = finding(42, 1_700_000_000, FindingKind::Memory, 1_700_000_000_123);

        assert_eq!(
            serde_json::to_string(&finding).unwrap(),
            r#"{"id":{"pid":42,"start_time_secs":1700000000,"kind":"memory"},"confidence":"medium","observed_at_ms":1700000000123,"explanation":"pid 42 (worker) used CPU continuously over the retained window","evidence":{"sample_count":0,"span_ms":0,"cpu":null,"memory":null}}"#
        );
    }

    #[test]
    fn detachment_evidence_round_trips_and_is_omitted_when_absent() {
        use super::{DetachmentCorroborator, DetachmentEvidence};

        let mut with_detachment = finding(42, 1_700_000_000, FindingKind::Detached, 300_001);
        with_detachment.evidence.detachment = Some(DetachmentEvidence {
            run_scans: 61,
            corroborator: DetachmentCorroborator::AncestryChain,
        });
        let serialized = serde_json::to_string(&with_detachment).unwrap();
        assert!(
            serialized.contains(r#""detachment":{"run_scans":61,"corroborator":"ancestry_chain"}"#)
        );
        assert_eq!(
            serde_json::from_str::<AdvisoryFinding>(&serialized).unwrap(),
            with_detachment
        );

        let without = serde_json::to_string(&finding(42, 1, FindingKind::Memory, 1)).unwrap();
        assert!(!without.contains("detachment"));
        assert!(
            serde_json::from_str::<AdvisoryFinding>(&without)
                .unwrap()
                .evidence
                .detachment
                .is_none()
        );
    }

    #[test]
    fn tree_kind_and_evidence_use_stable_wire_names() {
        use super::TreeEvidence;

        assert!(!FindingKind::MemoryTree.action_eligible());
        assert_eq!(FindingKind::MemoryTree.to_string(), "tree");
        assert_eq!(
            serde_json::to_string(&FindingKind::MemoryTree).unwrap(),
            "\"tree\""
        );
        assert_eq!(
            serde_json::from_str::<FindingKind>("\"tree\"").unwrap(),
            FindingKind::MemoryTree
        );

        let mut found = finding(42, 1, FindingKind::MemoryTree, 1);
        let without = serde_json::to_string(&found).unwrap();
        assert!(!without.contains("\"tree\":"));
        assert!(found.evidence.tree.is_none());

        found.evidence.tree = Some(TreeEvidence {
            member_count: 7,
            root_children: 2,
        });
        let serialized = serde_json::to_string(&found).unwrap();
        assert!(serialized.contains(r#""tree":{"member_count":7,"root_children":2}"#));
        assert_eq!(
            serde_json::from_str::<AdvisoryFinding>(&serialized).unwrap(),
            found
        );
    }

    #[test]
    fn only_memory_kind_is_action_eligible() {
        assert!(FindingKind::Memory.action_eligible());
        assert!(!FindingKind::Cpu.action_eligible());
        assert!(!FindingKind::Detached.action_eligible());
        assert!(!FindingKind::MemoryTree.action_eligible());
        assert!(!FindingKind::Abandoned.action_eligible());
        assert!(!FindingKind::ExecutableGeneration.action_eligible());
        assert!(!FindingKind::DuplicateWorker.action_eligible());
        assert!(!FindingKind::DevService.action_eligible());
    }

    #[test]
    fn abandonment_kind_round_trips_through_its_wire_name() {
        assert_eq!(FindingKind::Abandoned.to_string(), "abandonment");
        assert_eq!(
            serde_json::to_string(&FindingKind::Abandoned).unwrap(),
            "\"abandonment\""
        );
        assert_eq!(
            serde_json::from_str::<FindingKind>("\"abandonment\"").unwrap(),
            FindingKind::Abandoned
        );

        let found = finding(42, 1, FindingKind::Abandoned, 1);
        assert!(
            !serde_json::to_string(&found)
                .unwrap()
                .contains("abandonment\":{")
        );
    }

    #[test]
    fn abandonment_reference_uses_its_full_identity() {
        let id = FindingId {
            pid: 42,
            start_time_secs: 1_700_000_000,
            kind: FindingKind::Abandoned,
        };
        assert_eq!(id.reference(), "42-1700000000-abandonment");
        assert_ne!(
            id.reference(),
            FindingId {
                start_time_secs: 1_700_000_001,
                ..id
            }
            .reference()
        );
    }

    #[test]
    fn abandonment_evidence_omits_names_and_paths() {
        let evidence = AbandonmentEvidence {
            observed: vec![
                AbandonmentSignal::ParentIdentityChanged,
                AbandonmentSignal::ProlongedLowActivity,
            ],
            inferred: vec![AbandonmentSignal::LingeringDescendants],
            contradictory: vec![AbandonmentSignal::AncestryUnresolved],
            member_count: 3,
            subtree_rss_bytes: 4_096,
            age_secs: 7_200,
            observed_ticks: 6,
            observation_span_ms: 150_000,
            previous_parent_pid: Some(10),
            parent_changed_at_ms: Some(1_699_999_900_000),
        };
        let serialized = serde_json::to_string(&evidence).unwrap();

        for forbidden in ["claude", "svc-agent", "/usr/bin/", "--flag"] {
            assert!(!serialized.contains(forbidden));
        }
        assert!(
            serialized
                .contains(r#""observed":["parent_identity_changed","prolonged_low_activity"]"#)
        );
        assert!(serialized.contains(r#""contradictory":["ancestry_unresolved"]"#));
        assert_eq!(
            serde_json::from_str::<AbandonmentEvidence>(&serialized).unwrap(),
            evidence
        );
    }

    #[test]
    fn reference_is_stable() {
        let id = |kind| FindingId {
            pid: 42,
            start_time_secs: 1_700_000_000,
            kind,
        };
        assert_eq!(id(FindingKind::Memory).reference(), "42-1700000000-memory");
        assert_eq!(id(FindingKind::Cpu).reference(), "42-1700000000-cpu");
        assert_eq!(
            id(FindingKind::Detached).reference(),
            "42-1700000000-detached"
        );
    }

    #[test]
    fn reference_separates_pid_reuse() {
        let at = |pid, start, kind| FindingId {
            pid,
            start_time_secs: start,
            kind,
        };
        let memory = FindingKind::Memory;
        assert_ne!(at(42, 1, memory).reference(), at(42, 2, memory).reference());
        assert_ne!(
            at(42, 1, memory).reference(),
            at(42, 1, FindingKind::Cpu).reference()
        );
    }

    #[test]
    fn kind_and_confidence_display_matches_wire_names() {
        for kind in [
            FindingKind::Cpu,
            FindingKind::Memory,
            FindingKind::Detached,
            FindingKind::Abandoned,
            FindingKind::ExecutableGeneration,
            FindingKind::DuplicateWorker,
            FindingKind::DevService,
        ] {
            let wire = serde_json::to_string(&kind).unwrap();
            assert_eq!(kind.to_string(), wire.trim_matches('"'));
        }
        for confidence in [Confidence::Low, Confidence::Medium, Confidence::High] {
            let wire = serde_json::to_string(&confidence).unwrap();
            assert_eq!(confidence.to_string(), wire.trim_matches('"'));
        }
    }

    #[test]
    fn kind_and_confidence_use_stable_wire_names() {
        assert_eq!(serde_json::to_string(&FindingKind::Cpu).unwrap(), "\"cpu\"");
        assert_eq!(
            serde_json::to_string(&FindingKind::Memory).unwrap(),
            "\"memory\""
        );
        assert_eq!(
            serde_json::to_string(&FindingKind::Detached).unwrap(),
            "\"detached\""
        );
        assert_eq!(
            serde_json::to_string(&FindingKind::ExecutableGeneration).unwrap(),
            "\"generation\""
        );
        assert_eq!(
            serde_json::to_string(&FindingKind::DuplicateWorker).unwrap(),
            "\"worker\""
        );
        assert_eq!(serde_json::to_string(&Confidence::Low).unwrap(), "\"low\"");
        assert_eq!(
            serde_json::to_string(&Confidence::Medium).unwrap(),
            "\"medium\""
        );
        assert_eq!(
            serde_json::to_string(&Confidence::High).unwrap(),
            "\"high\""
        );

        for kind in [
            FindingKind::Cpu,
            FindingKind::Memory,
            FindingKind::Detached,
            FindingKind::Abandoned,
            FindingKind::ExecutableGeneration,
            FindingKind::DuplicateWorker,
            FindingKind::DevService,
        ] {
            assert_eq!(
                serde_json::from_str::<FindingKind>(&serde_json::to_string(&kind).unwrap())
                    .unwrap(),
                kind
            );
        }
        for confidence in [Confidence::Low, Confidence::Medium, Confidence::High] {
            assert_eq!(
                serde_json::from_str::<Confidence>(&serde_json::to_string(&confidence).unwrap())
                    .unwrap(),
                confidence
            );
        }
    }

    #[test]
    fn sort_is_deterministic_across_repeated_runs() {
        let inputs = [
            finding(43, 1, FindingKind::Cpu, 3),
            finding(42, 1, FindingKind::Memory, 2),
            finding(42, 1, FindingKind::Cpu, 2),
            finding(42, 1, FindingKind::Cpu, 1),
        ];
        let mut first = inputs.clone();
        let mut second = [
            inputs[2].clone(),
            inputs[0].clone(),
            inputs[3].clone(),
            inputs[1].clone(),
        ];

        sort(&mut first);
        sort(&mut second);

        assert_eq!(first, second);
        assert_eq!(first[0].observed_at_ms, 1);
        assert_eq!(first[1].observed_at_ms, 2);
        assert_eq!(first[2].id.kind, FindingKind::Memory);
    }

    #[test]
    fn explanation_survives_round_trip() {
        let explanation = "pid 42 (worker) used CPU continuously over the retained window";
        let finding = finding(42, 1_700_000_000, FindingKind::Cpu, 1);
        let serialized = serde_json::to_string(&finding).unwrap();
        let deserialized: AdvisoryFinding = serde_json::from_str(&serialized).unwrap();

        assert_eq!(deserialized.explanation, explanation);
    }

    #[test]
    fn evidence_aggregates_valid_cpu_samples() {
        let record = record(
            &[(0, f32::NAN, 20), (50, 65.0, 40), (200, 95.0, 60)],
            1_000,
            10,
        );
        let evidence = FindingEvidence::from_record(&record);

        let cpu = evidence.cpu.unwrap();
        assert_eq!(cpu.valid_samples, 2);
        assert_eq!(cpu.max_percent, 95.0);
        assert_eq!(cpu.mean_percent, 80.0);
    }

    #[test]
    fn evidence_ignores_cold_and_invalid_cpu_samples() {
        let record = record(&[(0, f32::NAN, 10)], 1_000, 10);
        assert_eq!(FindingEvidence::from_record(&record).cpu, None);
    }

    #[test]
    fn evidence_without_observations_is_missing() {
        let record = record(&[(0, 50.0, 10)], 1_000, 0);
        let evidence = FindingEvidence::from_record(&record);

        assert_eq!(evidence.sample_count, 0);
        assert_eq!(evidence.span_ms, 0);
        assert_eq!(evidence.cpu, None);
        assert_eq!(evidence.memory, None);
    }

    #[test]
    fn evidence_span_uses_retained_samples_only() {
        let record = record(&[(0, 50.0, 10), (50, 55.0, 20), (200, 60.0, 30)], 10, 10);
        let evidence = FindingEvidence::from_record(&record);

        assert_eq!(record.first_seen_ms, 0);
        assert_eq!(evidence.sample_count, 1);
        assert_eq!(evidence.span_ms, 0);
    }

    #[test]
    fn evidence_memory_latest_uses_greatest_timestamp() {
        let record = record(&[(200, 50.0, 20), (100, 55.0, 80)], 1_000, 10);
        let evidence = FindingEvidence::from_record(&record);
        let memory = evidence.memory.unwrap();

        assert_eq!(evidence.span_ms, 100);
        assert_eq!(memory.latest_bytes, 20);
        assert_eq!(memory.max_bytes, 80);
    }

    #[test]
    fn evidence_round_trips_with_missing_measurements() {
        let mut finding = finding(42, 1_700_000_000, FindingKind::Cpu, 10);
        finding.evidence.sample_count = 3;
        finding.evidence.span_ms = 200;
        let serialized = serde_json::to_string(&finding).unwrap();
        assert!(serialized.contains("\"cpu\":null"));

        let decoded: AdvisoryFinding = serde_json::from_str(&serialized).unwrap();
        assert_eq!(decoded, finding);
    }

    #[test]
    fn evidence_json_shape_is_stable() {
        let mut finding = finding(42, 1_700_000_000, FindingKind::Cpu, 1_700_000_000_200);
        finding.evidence = FindingEvidence::from_record(&record(
            &[(0, f32::NAN, 8_192), (100, 65.0, 4_096), (200, 95.0, 6_144)],
            1_000,
            10,
        ));

        assert_eq!(
            serde_json::to_string(&finding).unwrap(),
            r#"{"id":{"pid":42,"start_time_secs":1700000000,"kind":"cpu"},"confidence":"medium","observed_at_ms":1700000000200,"explanation":"pid 42 (worker) used CPU continuously over the retained window","evidence":{"sample_count":3,"span_ms":200,"cpu":{"max_percent":95.0,"mean_percent":80.0,"valid_samples":2},"memory":{"latest_bytes":6144,"max_bytes":8192}}}"#
        );
    }

    #[test]
    fn generation_json_shape_is_stable() {
        let mut found = finding(42, 1_700_000_000, FindingKind::ExecutableGeneration, 10);
        found.evidence.generation = Some(GenerationEvidence {
            older_version: Some("2.1.330".into()),
            newer_version: Some("2.1.332".into()),
            version_recognized: true,
            observed_versions: 2,
            newer_generation_seen: true,
            executable_missing: false,
            executable_replaced: false,
            age_secs: 3_600,
            idle_ticks: 7,
        });
        let serialized = serde_json::to_string(&found).unwrap();
        assert_eq!(
            serialized,
            r#"{"id":{"pid":42,"start_time_secs":1700000000,"kind":"generation"},"confidence":"medium","observed_at_ms":10,"explanation":"pid 42 (worker) used CPU continuously over the retained window","evidence":{"sample_count":0,"span_ms":0,"cpu":null,"memory":null,"generation":{"older_version":"2.1.330","newer_version":"2.1.332","version_recognized":true,"observed_versions":2,"newer_generation_seen":true,"executable_missing":false,"executable_replaced":false,"age_secs":3600,"idle_ticks":7}}}"#
        );
        assert_eq!(
            serde_json::from_str::<AdvisoryFinding>(&serialized).unwrap(),
            found
        );

        found.evidence.generation = None;
        let serialized = serde_json::to_string(&found).unwrap();
        assert!(!serialized.contains("\"generation\":{"));
        assert_eq!(
            serde_json::from_str::<AdvisoryFinding>(&serialized).unwrap(),
            found
        );
    }

    #[test]
    fn worker_kind_and_evidence_use_stable_wire_names() {
        assert_eq!(FindingKind::DuplicateWorker.to_string(), "worker");
        assert_eq!(
            serde_json::to_string(&FindingKind::DuplicateWorker).unwrap(),
            "\"worker\""
        );
        assert_eq!(
            serde_json::from_str::<FindingKind>("\"worker\"").unwrap(),
            FindingKind::DuplicateWorker
        );
        let id = FindingId {
            pid: 42,
            start_time_secs: 1_700_000_000,
            kind: FindingKind::DuplicateWorker,
        };
        assert_eq!(id.reference(), "42-1700000000-worker");

        let mut found = finding(42, 1_700_000_000, FindingKind::DuplicateWorker, 10);
        assert!(
            !serde_json::to_string(&found)
                .unwrap()
                .contains("\"worker\":{")
        );
        found.evidence.worker = Some(WorkerEvidence {
            peer_count: 3,
            idle_peers: 2,
            shared_supervisor: true,
            shared_session: false,
            role: WorkerRole::Daemon,
            observed_span_ms: 120_001,
        });
        let serialized = serde_json::to_string(&found).unwrap();
        assert_eq!(
            serialized,
            r#"{"id":{"pid":42,"start_time_secs":1700000000,"kind":"worker"},"confidence":"medium","observed_at_ms":10,"explanation":"pid 42 (worker) used CPU continuously over the retained window","evidence":{"sample_count":0,"span_ms":0,"cpu":null,"memory":null,"worker":{"peer_count":3,"idle_peers":2,"shared_supervisor":true,"shared_session":false,"role":"daemon","observed_span_ms":120001}}}"#
        );
        assert_eq!(
            serde_json::from_str::<AdvisoryFinding>(&serialized).unwrap(),
            found
        );
        let block = serialized.split("\"worker\":").nth(1).unwrap();
        for forbidden in ["/usr/bin/", "svc-agent", "--flag", "1700000000"] {
            assert!(!block.contains(forbidden), "{forbidden} leaked");
        }
    }

    #[test]
    fn generation_kind_uses_its_wire_name_in_a_reference() {
        let id = FindingId {
            pid: 42,
            start_time_secs: 1_700_000_000,
            kind: FindingKind::ExecutableGeneration,
        };
        assert_eq!(id.reference(), "42-1700000000-generation");
        assert_eq!(FindingKind::ExecutableGeneration.to_string(), "generation");
    }

    #[test]
    fn dev_service_kind_and_evidence_use_stable_wire_names() {
        assert_eq!(FindingKind::DevService.to_string(), "dev_service");
        assert_eq!(
            serde_json::to_string(&FindingKind::DevService).unwrap(),
            "\"dev_service\""
        );
        assert_eq!(
            serde_json::from_str::<FindingKind>("\"dev_service\"").unwrap(),
            FindingKind::DevService
        );
        assert!(!FindingKind::DevService.action_eligible());
        let id = FindingId {
            pid: 42,
            start_time_secs: 1_700_000_000,
            kind: FindingKind::DevService,
        };
        assert_eq!(id.reference(), "42-1700000000-dev_service");

        let mut found = finding(42, 1_700_000_000, FindingKind::DevService, 10);
        assert!(
            !serde_json::to_string(&found)
                .unwrap()
                .contains("\"service\":{")
        );
        found.evidence.service = Some(ServiceEvidence {
            observed: ServiceObserved {
                endpoint: EndpointEvidence {
                    state: EndpointState::Observed,
                    port: Some(3099),
                    bind: Some(BindScope::Loopback),
                    observed_age_secs: Some(432_000),
                },
                age_secs: 432_000,
                detached_scans: 7,
                terminal: TerminalEvidence::Absent,
                parent: ParentSignal::Changed,
            },
            inferred: ServiceInferred {
                role: ServiceRole::PythonHttpServer,
                port_hint: Some(3099),
            },
        });
        let serialized = serde_json::to_string(&found).unwrap();
        assert_eq!(
            serialized,
            r#"{"id":{"pid":42,"start_time_secs":1700000000,"kind":"dev_service"},"confidence":"medium","observed_at_ms":10,"explanation":"pid 42 (worker) used CPU continuously over the retained window","evidence":{"sample_count":0,"span_ms":0,"cpu":null,"memory":null,"service":{"observed":{"endpoint":{"state":"observed","port":3099,"bind":"loopback","observed_age_secs":432000},"age_secs":432000,"detached_scans":7,"terminal":"absent","parent":"changed"},"inferred":{"role":"python_http_server","port_hint":3099}}}}"#
        );
        assert_eq!(
            serde_json::from_str::<AdvisoryFinding>(&serialized).unwrap(),
            found
        );
        let block = serialized.split("\"service\":").nth(1).unwrap();
        for forbidden in [
            "/usr/bin/",
            "svc-agent",
            "--flag",
            "peer",
            "inode",
            "session_id",
            "argv",
        ] {
            assert!(!block.contains(forbidden), "{forbidden} leaked");
        }
    }

    #[test]
    fn pid_reuse_keeps_evidence_separate() {
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(42, 1, 50.0, 10)]);
        history.record_scan(200, &[process(42, 2, 75.0, 20)]);
        let old = history.get((42, 1)).unwrap();
        let new = history.get((42, 2)).unwrap();

        assert_eq!(
            FindingEvidence::from_record(old)
                .memory
                .unwrap()
                .latest_bytes,
            10
        );
        assert_eq!(
            FindingEvidence::from_record(new)
                .memory
                .unwrap()
                .latest_bytes,
            20
        );
        assert_ne!(old.identity(), new.identity());
    }
}
