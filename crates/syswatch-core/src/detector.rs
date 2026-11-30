//! History-only candidates are not findings or eligibility decisions.
//! They do not establish that a process is idle, abandoned, or safe to terminate.
//! A zero start time is unverifiable, so it is never a candidate. This is advisory
//! only; ordinary telemetry still displays such a process. A detached run counts
//! only scans that history marked as non-interactive shell-wrapper scans.

use std::collections::{BTreeMap, BTreeSet};

use crate::advisory::{self, AttachmentVerdict, ReportReason, ReportState};
use crate::eligibility::AncestryOutcome;
use crate::evaluation::{
    Detector, EvaluationOutcome, EvaluationRecord, EvaluationView, RejectionReason,
};
use crate::exe_family::{ExeVersion, ExecutableRole};
use crate::findings::{
    self, AbandonmentEvidence, AbandonmentSignal, AdvisoryFinding, Confidence, CpuActivity,
    DetachmentCorroborator, DetachmentEvidence, EndpointEvidence, EndpointState, FindingEvidence,
    FindingId, FindingKind, GenerationEvidence, MemoryActivity, ParentSignal, ServiceEvidence,
    ServiceInferred, ServiceObserved, TreeEvidence, WorkerEvidence, WorkerRole,
};
use crate::history::{ProcessHistory, ProcessRecord};
use crate::listener::BindScope;
use crate::provenance::{ParentContext, ProcessProvenance};
use crate::service_role::ServiceRole;
use crate::session::{SessionEvidence, TerminalEvidence};
use crate::tree;

/// Default minimum memory, in bytes (256 MiB).
pub const DEFAULT_MIN_MEMORY_BYTES: u64 = 268_435_456;
/// Default maximum CPU usage percentage across valid samples.
pub const DEFAULT_MAX_IDLE_CPU_PERCENT: f32 = 1.0;
/// Default minimum count of valid observations.
pub const DEFAULT_MIN_VALID_OBSERVATIONS: usize = 6;
/// Default minimum span of valid observations, in milliseconds.
pub const DEFAULT_MIN_SPAN_MS: u64 = 120_000;
/// Default maximum age of the latest scan, in milliseconds.
pub const DEFAULT_MAX_STALENESS_MS: u64 = 30_000;
/// Default minimum number of consecutive scans in a detached run.
pub const DEFAULT_MIN_DETACHED_SCANS: usize = 12;
/// Default interval between process scans, in milliseconds.
pub const DEFAULT_SCAN_INTERVAL_MS: u64 = 5_000;
/// Default minimum observed span of a detached run, in milliseconds.
pub const DEFAULT_MIN_DETACHED_SPAN_MS: u64 = 300_000;
/// Default minimum validated ancestry links that corroborate detachment.
pub const DEFAULT_MIN_CORROBORATING_ANCESTRY_HOPS: u32 = 3;
/// Default minimum summed tree memory, in bytes (128 MiB). A chosen floor proven by the acceptance fixture.
pub const DEFAULT_MIN_TREE_MEMORY_BYTES: u64 = 134_217_728;
/// Default minimum number of members in a reported tree.
pub const DEFAULT_MIN_TREE_MEMBERS: u32 = 3;
/// Default minimum count of complete tree observations.
pub const DEFAULT_MIN_TREE_VALID_OBSERVATIONS: usize = 6;
/// Default minimum span of tree observations, in milliseconds.
pub const DEFAULT_MIN_TREE_SPAN_MS: u64 = 120_000;
/// Default minimum wall-clock age for an abandonment candidate, in seconds.
pub const DEFAULT_MIN_ABANDONMENT_AGE_SECS: u64 = 3_600;
/// Default minimum retained ticks for an abandonment candidate.
pub const DEFAULT_MIN_ABANDONMENT_TICKS: usize = 3;
/// Default minimum retained span for an abandonment candidate, in milliseconds.
pub const DEFAULT_MIN_ABANDONMENT_SPAN_MS: u64 = 120_000;
/// Default minimum observed signals for an abandonment candidate.
pub const DEFAULT_MIN_ABANDONMENT_SIGNALS: usize = 2;
/// Provisional: minimum wall-clock age of an older generation, in seconds.
pub const DEFAULT_MIN_GENERATION_AGE_SECS: u64 = 3_600;
/// Provisional: minimum count of valid idle observations of an older generation.
pub const DEFAULT_MIN_GENERATION_OBSERVATIONS: usize = 6;
/// Provisional: minimum span of valid idle observations, in milliseconds.
pub const DEFAULT_MIN_GENERATION_SPAN_MS: u64 = 120_000;
/// Provisional: maximum CPU percentage on every retained tick of an older generation.
pub const DEFAULT_MAX_GENERATION_IDLE_CPU_PERCENT: f32 = 1.0;
/// Provisional: maximum age of the newest supporting observation, in milliseconds.
pub const DEFAULT_MAX_GENERATION_STALENESS_MS: u64 = 30_000;
/// Provisional: minimum identities in a duplicate worker group.
pub const DEFAULT_MIN_WORKER_PEERS: u32 = 3;
/// Provisional: minimum idle identities in a duplicate worker group.
pub const DEFAULT_MIN_IDLE_WORKER_PEERS: u32 = 2;
/// Provisional: maximum CPU percentage on every retained tick of a worker peer.
pub const DEFAULT_MAX_WORKER_IDLE_CPU_PERCENT: f32 = 1.0;
/// Provisional: minimum valid idle observations of a worker peer.
pub const DEFAULT_MIN_WORKER_OBSERVATIONS: usize = 6;
/// Provisional: minimum span of valid idle observations, in milliseconds.
pub const DEFAULT_MIN_WORKER_SPAN_MS: u64 = 120_000;
/// Provisional: maximum age of the newest supporting observation, in milliseconds.
pub const DEFAULT_MAX_WORKER_STALENESS_MS: u64 = 30_000;
/// Provisional: minimum wall-clock age of a development service, in seconds.
pub const DEFAULT_MIN_SERVICE_AGE_SECS: u64 = 86_400;
/// Provisional: minimum count of valid observations of a development service.
pub const DEFAULT_MIN_SERVICE_OBSERVATIONS: usize = 6;
/// Provisional: minimum span of valid service observations, in milliseconds.
pub const DEFAULT_MIN_SERVICE_SPAN_MS: u64 = 120_000;
/// Provisional: maximum age of the newest supporting service observation, in milliseconds.
pub const DEFAULT_MAX_SERVICE_STALENESS_MS: u64 = 30_000;

/// Thresholds for history-only candidate evaluation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DetectorConfig {
    /// Minimum latest memory in bytes.
    pub min_memory_bytes: u64,
    /// Maximum allowed CPU usage percentage in every valid sample.
    pub max_idle_cpu_percent: f32,
    /// Minimum count of valid CPU observations.
    pub min_valid_observations: usize,
    /// Minimum span of valid CPU observations in milliseconds.
    pub min_span_ms: u64,
    /// Maximum age of the latest scan in milliseconds.
    pub max_staleness_ms: u64,
    /// Minimum number of consecutive scans in a detached run.
    pub min_detached_scans: usize,
    /// Nominal interval between process scans, in milliseconds.
    pub scan_interval_ms: u64,
    /// Minimum observed span of a detached run, in milliseconds.
    pub min_detached_span_ms: u64,
    /// Minimum validated ancestry links that corroborate detachment.
    pub min_corroborating_ancestry_hops: u32,
    /// Minimum summed resident bytes across the subtree.
    pub min_tree_memory_bytes: u64,
    /// Minimum number of members, including the root.
    pub min_tree_members: u32,
    /// Minimum count of tree ticks with a complete summed CPU sample.
    pub min_tree_valid_observations: usize,
    /// Minimum span of tree observations in milliseconds.
    pub min_tree_span_ms: u64,
    /// Minimum wall-clock age from the root's start time, in seconds.
    pub min_abandonment_age_secs: u64,
    /// Minimum retained ticks contributing to an abandonment candidate.
    pub min_abandonment_ticks: usize,
    /// Minimum retained span of an abandonment candidate, in milliseconds.
    pub min_abandonment_span_ms: u64,
    /// Minimum observed signals corroborating an abandonment candidate.
    pub min_abandonment_signals: usize,
    /// Provisional: minimum wall-clock age of an older generation, in seconds.
    pub min_generation_age_secs: u64,
    /// Provisional: minimum count of valid idle observations of an older generation.
    pub min_generation_observations: usize,
    /// Provisional: minimum span of valid idle observations, in milliseconds.
    pub min_generation_span_ms: u64,
    /// Provisional: maximum CPU percentage on every retained tick of an older generation.
    pub max_generation_idle_cpu_percent: f32,
    /// Provisional: maximum age of the newest supporting observation, in milliseconds.
    pub max_generation_staleness_ms: u64,
    /// Provisional: minimum identities in a duplicate worker group.
    pub min_worker_peers: u32,
    /// Provisional: minimum idle identities in a duplicate worker group.
    pub min_idle_worker_peers: u32,
    /// Provisional: maximum CPU percentage on every retained tick of a worker peer.
    pub max_worker_idle_cpu_percent: f32,
    /// Provisional: minimum valid idle observations of a worker peer.
    pub min_worker_observations: usize,
    /// Provisional: minimum span of valid idle observations, in milliseconds.
    pub min_worker_span_ms: u64,
    /// Provisional: maximum age of the newest supporting observation, in milliseconds.
    pub max_worker_staleness_ms: u64,
    /// Provisional: minimum wall-clock age of a development service, in seconds.
    pub min_service_age_secs: u64,
    /// Provisional: minimum count of valid observations of a development service.
    pub min_service_observations: usize,
    /// Provisional: minimum span of valid service observations, in milliseconds.
    pub min_service_span_ms: u64,
    /// Provisional: maximum age of the newest supporting service observation, in milliseconds.
    pub max_service_staleness_ms: u64,
}
impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            min_memory_bytes: DEFAULT_MIN_MEMORY_BYTES,
            max_idle_cpu_percent: DEFAULT_MAX_IDLE_CPU_PERCENT,
            min_valid_observations: DEFAULT_MIN_VALID_OBSERVATIONS,
            min_span_ms: DEFAULT_MIN_SPAN_MS,
            max_staleness_ms: DEFAULT_MAX_STALENESS_MS,
            min_detached_scans: DEFAULT_MIN_DETACHED_SCANS,
            scan_interval_ms: DEFAULT_SCAN_INTERVAL_MS,
            min_detached_span_ms: DEFAULT_MIN_DETACHED_SPAN_MS,
            min_corroborating_ancestry_hops: DEFAULT_MIN_CORROBORATING_ANCESTRY_HOPS,
            min_tree_memory_bytes: DEFAULT_MIN_TREE_MEMORY_BYTES,
            min_tree_members: DEFAULT_MIN_TREE_MEMBERS,
            min_tree_valid_observations: DEFAULT_MIN_TREE_VALID_OBSERVATIONS,
            min_tree_span_ms: DEFAULT_MIN_TREE_SPAN_MS,
            min_abandonment_age_secs: DEFAULT_MIN_ABANDONMENT_AGE_SECS,
            min_abandonment_ticks: DEFAULT_MIN_ABANDONMENT_TICKS,
            min_abandonment_span_ms: DEFAULT_MIN_ABANDONMENT_SPAN_MS,
            min_abandonment_signals: DEFAULT_MIN_ABANDONMENT_SIGNALS,
            min_generation_age_secs: DEFAULT_MIN_GENERATION_AGE_SECS,
            min_generation_observations: DEFAULT_MIN_GENERATION_OBSERVATIONS,
            min_generation_span_ms: DEFAULT_MIN_GENERATION_SPAN_MS,
            max_generation_idle_cpu_percent: DEFAULT_MAX_GENERATION_IDLE_CPU_PERCENT,
            max_generation_staleness_ms: DEFAULT_MAX_GENERATION_STALENESS_MS,
            min_worker_peers: DEFAULT_MIN_WORKER_PEERS,
            min_idle_worker_peers: DEFAULT_MIN_IDLE_WORKER_PEERS,
            max_worker_idle_cpu_percent: DEFAULT_MAX_WORKER_IDLE_CPU_PERCENT,
            min_worker_observations: DEFAULT_MIN_WORKER_OBSERVATIONS,
            min_worker_span_ms: DEFAULT_MIN_WORKER_SPAN_MS,
            max_worker_staleness_ms: DEFAULT_MAX_WORKER_STALENESS_MS,
            min_service_age_secs: DEFAULT_MIN_SERVICE_AGE_SECS,
            min_service_observations: DEFAULT_MIN_SERVICE_OBSERVATIONS,
            min_service_span_ms: DEFAULT_MIN_SERVICE_SPAN_MS,
            max_service_staleness_ms: DEFAULT_MAX_SERVICE_STALENESS_MS,
        }
    }
}
/// A history-only candidate, without any protection or eligibility assessment.
#[derive(Debug, Clone, PartialEq)]
pub struct IdleMemoryCandidate {
    /// Process identity, including start time.
    pub identity: (u32, u64),
    /// Newest valid CPU observation timestamp in milliseconds.
    pub observed_at_ms: u64,
    /// Memory bytes in the newest supporting observation.
    pub latest_memory_bytes: u64,
    /// Maximum CPU percentage across valid samples.
    pub max_idle_cpu_percent: f32,
    /// Number of valid CPU samples.
    pub valid_samples: usize,
    /// Span of valid CPU samples in milliseconds.
    pub span_ms: u64,
}
/// Evaluates one history row and names the check that rejected it.
fn candidate_from_record(
    record: &ProcessRecord,
    now_ms: u64,
    config: &DetectorConfig,
) -> Result<IdleMemoryCandidate, RejectionReason> {
    if config.min_valid_observations < 2 {
        return Err(RejectionReason::TooFewValidSamples);
    }
    if config.min_span_ms == 0 {
        return Err(RejectionReason::SpanTooShort);
    }
    if record.disappeared_at_ms.is_some() {
        return Err(RejectionReason::Disappeared);
    }
    if record.start_time_secs == 0 {
        return Err(RejectionReason::UnverifiableIdentity);
    }
    if now_ms.saturating_sub(record.last_seen_ms) > config.max_staleness_ms {
        return Err(RejectionReason::StaleObservation);
    }
    let observations: Vec<_> = record
        .observations()
        .iter()
        .filter(|o| o.timestamp_ms <= now_ms)
        .collect();
    let latest = observations
        .iter()
        .max_by_key(|o| o.timestamp_ms)
        .ok_or(RejectionReason::MissingOrFutureObservation)?;
    if now_ms.saturating_sub(latest.timestamp_ms) > config.max_staleness_ms {
        return Err(RejectionReason::StaleObservation);
    }
    let latest_memory = latest.memory_bytes;
    let mut idle = Vec::new();
    for observation in observations {
        if let Some(cpu) = observation.cpu_usage_percent {
            if !cpu.is_finite()
                || cpu
                    .partial_cmp(&config.max_idle_cpu_percent)
                    .is_none_or(|order| order.is_gt())
            {
                return Err(RejectionReason::CpuAboveIdleCeiling);
            }
            idle.push((observation.timestamp_ms, cpu));
        }
    }
    if idle.len() < config.min_valid_observations {
        return Err(RejectionReason::TooFewValidSamples);
    }
    if latest_memory < config.min_memory_bytes {
        return Err(RejectionReason::MemoryBelowFloor);
    }
    idle.sort_by_key(|sample| sample.0);
    let newest = idle.last().expect("sample count checked");
    if now_ms.saturating_sub(newest.0) > config.max_staleness_ms {
        return Err(RejectionReason::StaleObservation);
    }
    let span_ms = newest.0.saturating_sub(idle[0].0);
    if span_ms < config.min_span_ms {
        return Err(RejectionReason::SpanTooShort);
    }
    Ok(IdleMemoryCandidate {
        identity: record.identity(),
        observed_at_ms: newest.0,
        latest_memory_bytes: latest_memory,
        max_idle_cpu_percent: idle
            .iter()
            .map(|sample| sample.1)
            .fold(f32::NEG_INFINITY, f32::max),
        valid_samples: idle.len(),
        span_ms,
    })
}

/// Returns candidates based only on retained observations and thresholds.
///
/// Records with a zero start time are skipped: that identity is unverifiable.
pub fn idle_memory_candidates(
    history: &ProcessHistory,
    now_ms: u64,
    config: &DetectorConfig,
) -> Vec<IdleMemoryCandidate> {
    history
        .iter()
        .filter_map(|record| candidate_from_record(record, now_ms, config).ok())
        .collect()
}

/// The idle-memory advisory detector.
#[derive(Debug, Clone, Copy, Default)]
pub struct IdleMemoryDetector;

impl Detector for IdleMemoryDetector {
    fn kind(&self) -> FindingKind {
        FindingKind::Memory
    }

    fn evaluate(
        &self,
        view: &EvaluationView<'_>,
        config: &DetectorConfig,
    ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
        let identities: BTreeSet<_> = view
            .history
            .iter()
            .map(ProcessRecord::identity)
            .chain(view.provenance.keys().copied())
            .collect();
        let mut findings = Vec::new();
        let mut records = Vec::with_capacity(identities.len());

        for identity in identities {
            let Some(record) = view.history.get(identity) else {
                records.push(EvaluationRecord {
                    identity,
                    kind: self.kind(),
                    observed_at_ms: None,
                    outcome: EvaluationOutcome::Rejected(RejectionReason::NoHistoryRow),
                });
                continue;
            };
            let candidate = match candidate_from_record(record, view.now_ms, config) {
                Ok(candidate) => candidate,
                Err(reason) => {
                    let observed_at_ms = record
                        .observations()
                        .iter()
                        .filter(|observation| observation.timestamp_ms <= view.now_ms)
                        .map(|observation| observation.timestamp_ms)
                        .max();
                    records.push(EvaluationRecord {
                        identity,
                        kind: self.kind(),
                        observed_at_ms,
                        outcome: EvaluationOutcome::Rejected(reason),
                    });
                    continue;
                }
            };
            let report = advisory::assess(identity, view.provenance, view.session, view.monitor);
            if report.state != ReportState::Reportable {
                records.push(EvaluationRecord {
                    identity,
                    kind: self.kind(),
                    observed_at_ms: Some(candidate.observed_at_ms),
                    outcome: EvaluationOutcome::Rejected(RejectionReason::NotReportable(
                        report.reasons,
                    )),
                });
                continue;
            }
            let evidence = FindingEvidence::from_record(record);
            let mut confidence = if evidence
                .cpu
                .as_ref()
                .is_some_and(|cpu| cpu.valid_samples == evidence.sample_count)
            {
                Confidence::High
            } else {
                Confidence::Medium
            };
            if report.reasons.iter().any(|reason| {
                matches!(
                    reason,
                    ReportReason::MissingSessionEvidence
                        | ReportReason::AncestryIncomplete
                        | ReportReason::AncestryCycle
                        | ReportReason::AncestryTooDeep
                )
            }) {
                confidence = Confidence::Medium;
            }
            findings.push(AdvisoryFinding {
                id: FindingId {
                    pid: identity.0,
                    start_time_secs: identity.1,
                    kind: self.kind(),
                },
                confidence,
                observed_at_ms: candidate.observed_at_ms,
                explanation: format!(
                    "pid {} held {} MiB of memory while using at most {:.1}% CPU across {} samples over {} s; review this process",
                    identity.0,
                    candidate.latest_memory_bytes / 1_048_576,
                    candidate.max_idle_cpu_percent,
                    candidate.valid_samples,
                    candidate.span_ms / 1000,
                ),
                evidence,
            });
            records.push(EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms: Some(candidate.observed_at_ms),
                outcome: EvaluationOutcome::Reported { confidence },
            });
        }
        findings::sort(&mut findings);
        records.sort_by_key(|record| (record.identity, record.kind));
        (findings, records)
    }
}

/// The sustained idle-process-tree advisory detector.
#[derive(Debug, Clone, Copy, Default)]
pub struct IdleProcessTreeDetector;

impl Detector for IdleProcessTreeDetector {
    fn kind(&self) -> FindingKind {
        FindingKind::MemoryTree
    }

    fn evaluate(
        &self,
        view: &EvaluationView<'_>,
        config: &DetectorConfig,
    ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
        let roots: BTreeSet<_> = tree::select_roots(view.provenance, view.session, view.monitor)
            .into_iter()
            .collect();
        let forest = tree::build_forest(view.provenance, view.session, view.monitor);

        let identities: BTreeSet<_> = view
            .history
            .iter()
            .map(ProcessRecord::identity)
            .chain(view.provenance.keys().copied())
            .collect();
        let mut findings = Vec::new();
        let mut records = Vec::with_capacity(identities.len());

        for identity in identities {
            let Some(record) = view.history.get(identity) else {
                records.push(EvaluationRecord {
                    identity,
                    kind: self.kind(),
                    observed_at_ms: None,
                    outcome: EvaluationOutcome::Rejected(RejectionReason::NoHistoryRow),
                });
                continue;
            };
            let observed_at_ms = record
                .observations()
                .iter()
                .filter(|observation| observation.timestamp_ms <= view.now_ms)
                .map(|observation| observation.timestamp_ms)
                .max();
            let reject = |reason: RejectionReason, at: Option<u64>| EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms: at,
                outcome: EvaluationOutcome::Rejected(reason),
            };

            if record.disappeared_at_ms.is_some() {
                records.push(reject(RejectionReason::Disappeared, observed_at_ms));
                continue;
            }
            if record.start_time_secs == 0 {
                records.push(reject(
                    RejectionReason::UnverifiableIdentity,
                    observed_at_ms,
                ));
                continue;
            }
            if view.now_ms.saturating_sub(record.last_seen_ms) > config.max_staleness_ms {
                records.push(reject(RejectionReason::StaleObservation, observed_at_ms));
                continue;
            }
            let Some(newest_ms) = observed_at_ms else {
                records.push(reject(RejectionReason::MissingOrFutureObservation, None));
                continue;
            };
            if view.now_ms.saturating_sub(newest_ms) > config.max_staleness_ms {
                records.push(reject(RejectionReason::StaleObservation, Some(newest_ms)));
                continue;
            }
            if !roots.contains(&identity) {
                records.push(reject(RejectionReason::NotARoot, Some(newest_ms)));
                continue;
            }

            let report = advisory::assess(identity, view.provenance, view.session, view.monitor);
            if report.state != ReportState::Reportable {
                records.push(reject(
                    RejectionReason::NotReportable(report.reasons),
                    Some(newest_ms),
                ));
                continue;
            }
            let Some(members) =
                tree::traverse(&forest, identity, &BTreeMap::new(), &BTreeSet::new())
            else {
                records.push(reject(RejectionReason::NotARoot, Some(newest_ms)));
                continue;
            };
            if members.member_count < config.min_tree_members {
                records.push(reject(RejectionReason::TreeTooSmall, Some(newest_ms)));
                continue;
            }
            let Some(coverage) =
                tree::coverage_since_parent_change(view.history, &members.identities, view.now_ms)
            else {
                records.push(reject(RejectionReason::TreeCpuIncomplete, Some(newest_ms)));
                continue;
            };
            let last_tick = coverage.ticks.last().expect("coverage has two ticks");
            if last_tick.summed_rss_bytes < config.min_tree_memory_bytes {
                records.push(reject(
                    RejectionReason::MemoryBelowFloor,
                    Some(coverage.latest_ms),
                ));
                continue;
            }
            // Span and staleness rest on ticks that carried a complete CPU
            // sample: a missing or non-finite sample must not refresh evidence.
            let mut first_cpu_ms = None;
            let mut last_cpu_ms = None;
            let mut cpu_sum = 0.0_f64;
            let mut cpu_max = 0.0_f32;
            let mut cpu_ticks = 0;
            let mut busy_at = None;
            for tick in &coverage.ticks {
                let Some(cpu) = tick.summed_cpu_percent else {
                    continue;
                };
                first_cpu_ms.get_or_insert(tick.timestamp_ms);
                last_cpu_ms = Some(tick.timestamp_ms);
                if cpu > config.max_idle_cpu_percent {
                    busy_at = Some(tick.timestamp_ms);
                    continue;
                }
                cpu_sum += f64::from(cpu);
                cpu_max = cpu_max.max(cpu);
                cpu_ticks += 1;
            }
            let (Some(first_cpu_ms), Some(last_cpu_ms)) = (first_cpu_ms, last_cpu_ms) else {
                records.push(reject(
                    RejectionReason::TreeCpuIncomplete,
                    Some(coverage.latest_ms),
                ));
                continue;
            };
            if last_cpu_ms.saturating_sub(first_cpu_ms) < config.min_tree_span_ms {
                records.push(reject(RejectionReason::TreeSpanTooShort, Some(last_cpu_ms)));
                continue;
            }
            if view.now_ms.saturating_sub(last_cpu_ms) > config.max_staleness_ms {
                records.push(reject(RejectionReason::StaleObservation, Some(last_cpu_ms)));
                continue;
            }
            if let Some(at) = busy_at {
                records.push(reject(RejectionReason::CpuAboveIdleCeiling, Some(at)));
                continue;
            }
            let cpu = (cpu_ticks > 0).then(|| CpuActivity {
                max_percent: cpu_max,
                mean_percent: (cpu_sum / cpu_ticks as f64) as f32,
                valid_samples: coverage.valid_cpu_ticks,
            });
            if cpu
                .as_ref()
                .is_none_or(|cpu| cpu.valid_samples < config.min_tree_valid_observations)
            {
                records.push(reject(
                    RejectionReason::TreeCpuIncomplete,
                    Some(coverage.latest_ms),
                ));
                continue;
            }
            let cpu = cpu.expect("valid_samples checked");
            let memory = MemoryActivity {
                latest_bytes: last_tick.summed_rss_bytes,
                max_bytes: coverage
                    .ticks
                    .iter()
                    .map(|tick| tick.summed_rss_bytes)
                    .max()
                    .expect("coverage has two ticks"),
            };

            let missing_evidence = report.reasons.iter().any(|reason| {
                matches!(
                    reason,
                    ReportReason::MissingSessionEvidence
                        | ReportReason::AncestryIncomplete
                        | ReportReason::AncestryCycle
                        | ReportReason::AncestryTooDeep
                )
            });
            let mut confidence = if coverage.ticks.len() < 2 {
                Confidence::Low
            } else if cpu_ticks != coverage.ticks.len() {
                Confidence::Medium
            } else {
                Confidence::High
            };
            if missing_evidence {
                confidence = Confidence::Medium;
            }

            findings.push(AdvisoryFinding {
                id: FindingId {
                    pid: identity.0,
                    start_time_secs: identity.1,
                    kind: self.kind(),
                },
                confidence,
                observed_at_ms: coverage.latest_ms,
                explanation: format!(
                    "tree of {} members held {} MiB of summed memory while idle across {} ticks over {} s; review this tree",
                    members.member_count,
                    memory.latest_bytes / 1_048_576,
                    coverage.ticks.len(),
                    coverage.span_ms / 1000,
                ),
                evidence: FindingEvidence {
                    sample_count: coverage.ticks.len(),
                    span_ms: coverage.span_ms,
                    cpu: Some(cpu),
                    memory: Some(memory),
                    detachment: None,
                    tree: Some(TreeEvidence {
                        member_count: members.member_count,
                        root_children: members.root_children,
                    }),
                    abandonment: None,
                    generation: None,
                    worker: None,
                    service: None,
                },
            });
            records.push(EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms: Some(coverage.latest_ms),
                outcome: EvaluationOutcome::Reported { confidence },
            });
        }

        findings::sort(&mut findings);
        records.sort_by_key(|record| (record.identity, record.kind));
        (findings, records)
    }
}

/// The corroborated long-lived tree advisory detector.
#[derive(Debug, Clone, Copy, Default)]
pub struct IdleAbandonmentDetector;

impl Detector for IdleAbandonmentDetector {
    fn kind(&self) -> FindingKind {
        FindingKind::Abandoned
    }

    fn evaluate(
        &self,
        view: &EvaluationView<'_>,
        config: &DetectorConfig,
    ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
        let roots: BTreeSet<_> = tree::select_roots(view.provenance, view.session, view.monitor)
            .into_iter()
            .collect();
        let forest = tree::build_forest(view.provenance, view.session, view.monitor);
        let active_ancestors: BTreeSet<_> = view
            .session
            .iter()
            .filter(|(_, evidence)| evidence.terminal() == TerminalEvidence::Present)
            .flat_map(|(&member, _)| {
                std::iter::once(member).chain(tree::full_ancestry(view.provenance, member))
            })
            .collect();
        let identities: BTreeSet<_> = view
            .history
            .iter()
            .map(ProcessRecord::identity)
            .chain(view.provenance.keys().copied())
            .collect();
        let mut findings = Vec::new();
        let mut records = Vec::with_capacity(identities.len());

        for identity in identities {
            let Some(record) = view.history.get(identity) else {
                records.push(EvaluationRecord {
                    identity,
                    kind: self.kind(),
                    observed_at_ms: None,
                    outcome: EvaluationOutcome::Rejected(RejectionReason::NoHistoryRow),
                });
                continue;
            };
            let observed_at_ms = record
                .observations()
                .iter()
                .filter(|observation| observation.timestamp_ms <= view.now_ms)
                .map(|observation| observation.timestamp_ms)
                .max();
            let reject = |reason: RejectionReason, at: Option<u64>| EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms: at,
                outcome: EvaluationOutcome::Rejected(reason),
            };

            if record.disappeared_at_ms.is_some() {
                records.push(reject(RejectionReason::Disappeared, observed_at_ms));
                continue;
            }
            if record.start_time_secs == 0 {
                records.push(reject(
                    RejectionReason::UnverifiableIdentity,
                    observed_at_ms,
                ));
                continue;
            }
            if view.now_ms.saturating_sub(record.last_seen_ms) > config.max_staleness_ms {
                records.push(reject(RejectionReason::StaleObservation, observed_at_ms));
                continue;
            }
            let Some(newest_ms) = observed_at_ms else {
                records.push(reject(RejectionReason::MissingOrFutureObservation, None));
                continue;
            };
            if view.now_ms.saturating_sub(newest_ms) > config.max_staleness_ms {
                records.push(reject(RejectionReason::StaleObservation, Some(newest_ms)));
                continue;
            }
            if !roots.contains(&identity) {
                records.push(reject(RejectionReason::NotARoot, Some(newest_ms)));
                continue;
            }
            let report = advisory::assess(identity, view.provenance, view.session, view.monitor);
            if report.state != ReportState::Reportable {
                records.push(reject(
                    RejectionReason::NotReportable(report.reasons),
                    Some(newest_ms),
                ));
                continue;
            }
            let Some(members) =
                tree::traverse(&forest, identity, &BTreeMap::new(), &BTreeSet::new())
            else {
                records.push(reject(RejectionReason::NotARoot, Some(newest_ms)));
                continue;
            };
            let Some(coverage) = tree::coverage(view.history, &members.identities, view.now_ms)
            else {
                records.push(reject(RejectionReason::HistoryTooShort, Some(newest_ms)));
                continue;
            };
            if view.now_ms.saturating_sub(coverage.latest_ms) > config.max_staleness_ms {
                records.push(reject(
                    RejectionReason::StaleObservation,
                    Some(coverage.latest_ms),
                ));
                continue;
            }
            if coverage.ticks.len() < config.min_abandonment_ticks
                || coverage.span_ms < config.min_abandonment_span_ms
            {
                records.push(reject(RejectionReason::HistoryTooShort, Some(newest_ms)));
                continue;
            }
            let age_secs = (view.now_ms / 1_000).saturating_sub(identity.1);
            if age_secs < config.min_abandonment_age_secs {
                records.push(reject(
                    RejectionReason::RootYoungerThanFloor,
                    Some(newest_ms),
                ));
                continue;
            }
            let (previous_parent_pid, parent_changed_at_ms) = record.parent_transition();
            // No transition plus a first parent PID of 1 means launchd supervised
            // this root from its first observation; it was not adopted.
            if record.parent_pid == Some(1) && parent_changed_at_ms.is_none() {
                records.push(reject(RejectionReason::SupervisedRoot, Some(newest_ms)));
                continue;
            }
            let active = report.attachment.verdict == AttachmentVerdict::Interactive
                || report.attachment.terminal == TerminalEvidence::Present
                || active_ancestors.contains(&identity);
            if active {
                records.push(reject(RejectionReason::ActiveContext, Some(newest_ms)));
                continue;
            }
            let complete_ticks: Vec<u64> = coverage
                .ticks
                .iter()
                .filter(|tick| tick.summed_cpu_percent.is_some())
                .map(|tick| tick.timestamp_ms)
                .collect();
            if !complete_ticks
                .last()
                .is_some_and(|&at| view.now_ms.saturating_sub(at) <= config.max_staleness_ms)
            {
                records.push(reject(
                    RejectionReason::StaleObservation,
                    complete_ticks.last().copied(),
                ));
                continue;
            }
            let tick_times: BTreeSet<_> = coverage
                .ticks
                .iter()
                .map(|tick| tick.timestamp_ms)
                .collect();
            let busy_at = members
                .identities
                .iter()
                .filter_map(|member| view.history.get(*member))
                .flat_map(|record| {
                    let samples: BTreeMap<_, _> = record
                        .observations()
                        .iter()
                        .map(|sample| (sample.timestamp_ms, sample.cpu_usage_percent))
                        .collect();
                    samples.into_iter()
                })
                .filter(|(at, cpu)| {
                    tick_times.contains(at)
                        && cpu
                            .is_some_and(|cpu| cpu.is_finite() && cpu > config.max_idle_cpu_percent)
                })
                .map(|(at, _)| at)
                .max();
            if let Some(at) = busy_at {
                records.push(reject(RejectionReason::BusyDescendant, Some(at)));
                continue;
            }

            let row = &view.provenance[&identity];
            let current_parent = match row.parent {
                ParentContext::Resolved {
                    pid,
                    start_time_secs,
                } if start_time_secs != 0 => Some((pid, start_time_secs)),
                _ => None,
            };
            let previous_identity = record.previous_parent_identity;
            let changed = parent_changed_at_ms.is_some()
                && previous_identity.is_some_and(|parent| match row.parent {
                    ParentContext::Resolved {
                        pid,
                        start_time_secs,
                    } if start_time_secs != 0 => (pid, start_time_secs) != parent,
                    ParentContext::PidOnly(pid) => pid != parent.0,
                    _ => false,
                });
            // A PID-only or absent parent cannot prove that an identity vanished.
            let disappeared = record.previous_parent_disappeared
                && previous_identity.is_some_and(|parent| !view.provenance.contains_key(&parent))
                && current_parent.is_some();
            let low_activity = complete_ticks.len() >= config.min_abandonment_ticks;

            let mut observed = Vec::new();
            if changed {
                observed.push(AbandonmentSignal::ParentIdentityChanged);
            }
            if disappeared {
                observed.push(AbandonmentSignal::ParentIdentityDisappeared);
            }
            if low_activity {
                observed.push(AbandonmentSignal::ProlongedLowActivity);
            }
            let unresolved = parent_changed_at_ms.is_some() && current_parent.is_none();
            let mut inferred = Vec::new();
            if age_secs > coverage.span_ms / 1_000 {
                inferred.push(AbandonmentSignal::RootOlderThanHistory);
            }
            if matches!(
                report.attachment.verdict,
                AttachmentVerdict::Detached | AttachmentVerdict::NonInteractiveWrapper
            ) || view
                .session
                .get(&identity)
                .is_some_and(|evidence| evidence.terminal() == TerminalEvidence::Absent)
            {
                inferred.push(AbandonmentSignal::DetachedContext);
            }
            if coverage
                .ticks
                .last()
                .is_some_and(|tick| tick.member_count > 1)
            {
                inferred.push(AbandonmentSignal::LingeringDescendants);
            }
            if unresolved {
                inferred.push(AbandonmentSignal::AncestryUnresolved);
            }
            let contradictory = if unresolved {
                vec![AbandonmentSignal::AncestryUnresolved]
            } else {
                Vec::new()
            };

            let lifecycle = |signal: &AbandonmentSignal| {
                matches!(
                    signal,
                    AbandonmentSignal::ParentIdentityChanged
                        | AbandonmentSignal::ParentIdentityDisappeared
                )
            };
            if !observed.iter().any(lifecycle) {
                records.push(reject(
                    RejectionReason::LifecycleEvidenceMissing,
                    Some(newest_ms),
                ));
                continue;
            }
            if observed.len() < config.min_abandonment_signals
                || !observed.iter().any(|signal| !lifecycle(signal))
            {
                records.push(reject(
                    RejectionReason::CorroborationMissing,
                    Some(newest_ms),
                ));
                continue;
            }

            // The first CPU sample is a warm-up; one incomplete tick is allowed.
            let mut confidence = if (coverage.valid_cpu_ticks == coverage.ticks.len()
                || (coverage.valid_cpu_ticks == coverage.ticks.len().saturating_sub(1)
                    && coverage
                        .ticks
                        .first()
                        .is_some_and(|tick| tick.summed_cpu_percent.is_none())))
                && low_activity
                && !unresolved
            {
                Confidence::High
            } else {
                Confidence::Medium
            };
            if report.reasons.iter().any(|reason| {
                matches!(
                    reason,
                    ReportReason::MissingSessionEvidence
                        | ReportReason::AncestryIncomplete
                        | ReportReason::AncestryCycle
                        | ReportReason::AncestryTooDeep
                )
            }) {
                confidence = Confidence::Medium;
            }
            let subtree_rss_bytes = coverage
                .ticks
                .last()
                .map_or(0, |tick| tick.summed_rss_bytes);
            let mut evidence = FindingEvidence::from_record(record);
            evidence.abandonment = Some(AbandonmentEvidence {
                observed,
                inferred,
                contradictory,
                member_count: members.member_count as usize,
                subtree_rss_bytes,
                age_secs,
                observed_ticks: coverage.ticks.len() as u32,
                observation_span_ms: coverage.span_ms,
                previous_parent_pid,
                parent_changed_at_ms,
            });
            let signals = evidence
                .abandonment
                .as_ref()
                .map_or(0, |abandonment| abandonment.observed.len());
            findings.push(AdvisoryFinding {
                id: FindingId {
                    pid: identity.0,
                    start_time_secs: identity.1,
                    kind: self.kind(),
                },
                confidence,
                observed_at_ms: coverage.latest_ms,
                explanation: format!(
                    "tree of {} members showed {} corroborating signals across {} ticks over {} s with {} MiB summed memory; review this tree",
                    members.member_count,
                    signals,
                    coverage.ticks.len(),
                    coverage.span_ms / 1_000,
                    subtree_rss_bytes / 1_048_576,
                ),
                evidence,
            });
            records.push(EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms: Some(coverage.latest_ms),
                outcome: EvaluationOutcome::Reported { confidence },
            });
        }

        findings::sort(&mut findings);
        records.sort_by_key(|record| (record.identity, record.kind));
        (findings, records)
    }
}

/// Numeric parts of a recognized `X.Y.Z` version, for comparing generations.
fn generation_version_numbers(version: &ExeVersion) -> Option<(u64, u64, u64)> {
    let mut parts = version.0.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    parts.next().is_none().then_some((major, minor, patch))
}

/// Keeps only digits and dots, capped at 32 bytes. No path or name.
fn sanitize_generation_version(version: &ExeVersion) -> Option<String> {
    let sanitized: String = version
        .0
        .chars()
        .filter(|character| character.is_ascii_digit() || *character == '.')
        .take(32)
        .collect();
    (!sanitized.is_empty()).then_some(sanitized)
}

#[derive(Default)]
struct GenerationGroup {
    versions: BTreeMap<(u64, u64, u64), String>,
}

/// The older-observed-executable-generation advisory detector.
///
/// Groups current-scan identities by family and owner, then reports members
/// numerically below the newest version observed in their group. Every reported
/// identity must also clear the age, idle and history gates. An observed version
/// gap is evidence for review, never proof that a process is stale or safe to
/// terminate.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExecutableGenerationDetector;

impl Detector for ExecutableGenerationDetector {
    fn kind(&self) -> FindingKind {
        FindingKind::ExecutableGeneration
    }

    fn evaluate(
        &self,
        view: &EvaluationView<'_>,
        config: &DetectorConfig,
    ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
        let identities: BTreeSet<_> = view.provenance.keys().copied().collect();
        // A floor below two samples cannot span a min/max pair.
        if config.min_generation_observations < 2 {
            return (
                Vec::new(),
                identities
                    .iter()
                    .map(|&identity| EvaluationRecord {
                        identity,
                        kind: self.kind(),
                        observed_at_ms: None,
                        outcome: EvaluationOutcome::Rejected(RejectionReason::InsufficientHistory),
                    })
                    .collect(),
            );
        }
        let mut groups: BTreeMap<(String, u32), GenerationGroup> = BTreeMap::new();
        let mut assessments = BTreeMap::new();
        for &identity in &identities {
            let Some(record) = view.history.get(identity) else {
                continue;
            };
            let newest = record
                .observations()
                .iter()
                .filter(|observation| observation.timestamp_ms <= view.now_ms)
                .map(|observation| observation.timestamp_ms)
                .max();
            if record.disappeared_at_ms.is_some()
                || record.start_time_secs == 0
                || view.now_ms.saturating_sub(record.last_seen_ms)
                    > config.max_generation_staleness_ms
                || newest.is_none_or(|at| {
                    view.now_ms.saturating_sub(at) > config.max_generation_staleness_ms
                })
            {
                continue;
            }
            let report = advisory::assess(identity, view.provenance, view.session, view.monitor);
            let reportable = report.state == ReportState::Reportable;
            assessments.insert(identity, report);
            if !reportable {
                continue;
            }
            let Some(executable) = record.executable() else {
                continue;
            };
            let Some(version) = executable.version.as_ref() else {
                continue;
            };
            let Some(numbers) = generation_version_numbers(version) else {
                continue;
            };
            let Some(owner_uid) = view.provenance[&identity].owner_uid else {
                continue;
            };
            let label = sanitize_generation_version(version).unwrap_or_default();
            groups
                .entry((executable.family_key.clone(), owner_uid))
                .or_default()
                .versions
                .entry(numbers)
                .or_insert(label);
        }

        let mut findings = Vec::new();
        let mut records = Vec::with_capacity(identities.len());

        for identity in identities {
            let Some(record) = view.history.get(identity) else {
                records.push(EvaluationRecord {
                    identity,
                    kind: self.kind(),
                    observed_at_ms: None,
                    outcome: EvaluationOutcome::Rejected(RejectionReason::NoHistoryRow),
                });
                continue;
            };
            let observed_at_ms = record
                .observations()
                .iter()
                .filter(|observation| observation.timestamp_ms <= view.now_ms)
                .map(|observation| observation.timestamp_ms)
                .max();
            let reject = |reason: RejectionReason, at: Option<u64>| EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms: at,
                outcome: EvaluationOutcome::Rejected(reason),
            };

            if record.disappeared_at_ms.is_some() {
                records.push(reject(RejectionReason::Disappeared, observed_at_ms));
                continue;
            }
            if record.start_time_secs == 0 {
                records.push(reject(
                    RejectionReason::UnverifiableIdentity,
                    observed_at_ms,
                ));
                continue;
            }
            if view.now_ms.saturating_sub(record.last_seen_ms) > config.max_generation_staleness_ms
            {
                records.push(reject(RejectionReason::StaleObservation, observed_at_ms));
                continue;
            }
            let Some(newest_ms) = observed_at_ms else {
                records.push(reject(RejectionReason::MissingOrFutureObservation, None));
                continue;
            };
            if view.now_ms.saturating_sub(newest_ms) > config.max_generation_staleness_ms {
                records.push(reject(RejectionReason::StaleObservation, Some(newest_ms)));
                continue;
            }
            let Some(executable) = record.executable() else {
                records.push(reject(
                    RejectionReason::VersionUnrecognized,
                    Some(newest_ms),
                ));
                continue;
            };
            let Some(version) = executable.version.as_ref() else {
                records.push(reject(
                    RejectionReason::VersionUnrecognized,
                    Some(newest_ms),
                ));
                continue;
            };
            let Some(numbers) = generation_version_numbers(version) else {
                records.push(reject(
                    RejectionReason::VersionUnrecognized,
                    Some(newest_ms),
                ));
                continue;
            };
            let report = assessments
                .remove(&identity)
                .expect("fresh identity assessed");
            if report.state != ReportState::Reportable {
                records.push(reject(
                    RejectionReason::NotReportable(report.reasons),
                    Some(newest_ms),
                ));
                continue;
            }
            let Some(owner_uid) = view.provenance[&identity].owner_uid else {
                records.push(reject(RejectionReason::FamilyUnresolved, Some(newest_ms)));
                continue;
            };
            let group = groups.get(&(executable.family_key.clone(), owner_uid));
            let Some((newest_numbers, newer_version)) =
                group.and_then(|group| group.versions.last_key_value())
            else {
                records.push(reject(
                    RejectionReason::NoNewerGenerationObserved,
                    Some(newest_ms),
                ));
                continue;
            };
            if group.is_none_or(|group| group.versions.len() < 2) || *newest_numbers <= numbers {
                records.push(reject(
                    RejectionReason::NoNewerGenerationObserved,
                    Some(newest_ms),
                ));
                continue;
            }
            let age_secs = (view.now_ms / 1_000).saturating_sub(identity.1);
            if age_secs < config.min_generation_age_secs {
                records.push(reject(
                    RejectionReason::InsufficientHistory,
                    Some(newest_ms),
                ));
                continue;
            }
            let observations: Vec<_> = record
                .observations()
                .iter()
                .filter(|observation| observation.timestamp_ms <= view.now_ms)
                .collect();
            let busy_at = observations
                .iter()
                .filter_map(|observation| {
                    observation
                        .cpu_usage_percent
                        .map(|cpu| (observation.timestamp_ms, cpu))
                })
                .find(|(_, cpu)| {
                    cpu.partial_cmp(&config.max_generation_idle_cpu_percent)
                        .is_none_or(|order| order.is_gt())
                })
                .map(|(at, _)| at);
            if let Some(at) = busy_at {
                records.push(reject(RejectionReason::GenerationNotIdle, Some(at)));
                continue;
            }
            let idle: Vec<_> = observations
                .iter()
                .filter(|observation| observation.cpu_usage_percent.is_some())
                .collect();
            if idle.len() < config.min_generation_observations {
                records.push(reject(
                    RejectionReason::InsufficientHistory,
                    Some(newest_ms),
                ));
                continue;
            }
            let first_idle_ms = idle
                .iter()
                .map(|observation| observation.timestamp_ms)
                .min()
                .expect("idle observations are present");
            let last_idle_ms = idle
                .iter()
                .map(|observation| observation.timestamp_ms)
                .max()
                .expect("idle observations are present");
            if last_idle_ms.saturating_sub(first_idle_ms) < config.min_generation_span_ms {
                records.push(reject(
                    RejectionReason::InsufficientHistory,
                    Some(last_idle_ms),
                ));
                continue;
            }
            if view.now_ms.saturating_sub(last_idle_ms) > config.max_generation_staleness_ms {
                records.push(reject(
                    RejectionReason::StaleObservation,
                    Some(last_idle_ms),
                ));
                continue;
            }

            let older_version = sanitize_generation_version(version);
            let mut evidence = FindingEvidence::from_record(record);
            // The first CPU sample is a warm-up, so one missing sample is allowed.
            let complete_history = evidence.cpu.as_ref().is_some_and(|cpu| {
                cpu.valid_samples == evidence.sample_count
                    || (cpu.valid_samples + 1 == evidence.sample_count
                        && record
                            .observations()
                            .front()
                            .is_some_and(|first| first.cpu_usage_percent.is_none()))
            });
            evidence.generation = Some(GenerationEvidence {
                older_version: older_version.clone(),
                newer_version: Some(newer_version.clone()),
                version_recognized: true,
                observed_versions: group.map_or(0, |group| group.versions.len() as u32),
                newer_generation_seen: true,
                executable_missing: executable.missing,
                executable_replaced: executable.changed_at_ms.is_some(),
                age_secs,
                idle_ticks: idle.len() as u32,
            });
            let confidence =
                capped_confidence(complete_history, reasons_cap_confidence(&report.reasons));
            findings.push(AdvisoryFinding {
                id: FindingId {
                    pid: identity.0,
                    start_time_secs: identity.1,
                    kind: self.kind(),
                },
                confidence,
                observed_at_ms: last_idle_ms,
                explanation: format!(
                    "pid {} observed version {} while version {} was observed in the same scan; idle across {} observations over {} s at age {} s; review this older generation",
                    identity.0,
                    older_version.as_deref().unwrap_or("unknown"),
                    newer_version,
                    idle.len(),
                    last_idle_ms.saturating_sub(first_idle_ms) / 1_000,
                    age_secs,
                ),
                evidence,
            });
            records.push(EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms: Some(last_idle_ms),
                outcome: EvaluationOutcome::Reported { confidence },
            });
        }

        findings::sort(&mut findings);
        records.sort_by_key(|record| (record.identity, record.kind));
        (findings, records)
    }
}

/// Supervisor bucket used to group comparable background processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum WorkerSupervisor {
    /// Same-scan resolved parent identity.
    Parent((u32, u64)),
    /// Session id, used when the parent is unresolved.
    Session(i64),
    /// Process-group id, used when neither parent nor session is available.
    ProcessGroup(i64),
}

type WorkerSupervisorContext = (
    WorkerSupervisor,
    Option<(u32, u64)>,
    Option<i64>,
    Option<i64>,
);

/// A current-scan identity that can join a duplicate worker group.
#[derive(Debug, Clone, Copy)]
struct WorkerCandidate {
    identity: (u32, u64),
    first_seen_ms: u64,
    observed_at_ms: u64,
    idle_span_ms: u64,
    parent: Option<(u32, u64)>,
    session: Option<i64>,
    pgrp: Option<i64>,
    interactive: bool,
    idle: bool,
    confidence_capped: bool,
}

/// Report reasons that cap any reported confidence at medium.
fn reasons_cap_confidence(reasons: &[ReportReason]) -> bool {
    reasons.iter().any(|reason| {
        matches!(
            reason,
            ReportReason::MissingSessionEvidence
                | ReportReason::AncestryIncomplete
                | ReportReason::AncestryCycle
                | ReportReason::AncestryTooDeep
        )
    })
}

fn capped_confidence(complete_history: bool, capped: bool) -> Confidence {
    if complete_history && !capped {
        Confidence::High
    } else {
        Confidence::Medium
    }
}

fn worker_role(role: ExecutableRole) -> WorkerRole {
    match role {
        ExecutableRole::Daemon => WorkerRole::Daemon,
        ExecutableRole::Worker => WorkerRole::Worker,
        ExecutableRole::Helper => WorkerRole::Helper,
        ExecutableRole::Spare => WorkerRole::Spare,
        ExecutableRole::Unknown => WorkerRole::Unknown,
    }
}

fn supervisor_bucket(
    provenance: &ProcessProvenance,
    session: Option<&SessionEvidence>,
) -> Option<WorkerSupervisorContext> {
    let parent = match provenance.parent {
        ParentContext::Resolved {
            pid,
            start_time_secs,
        } if start_time_secs != 0 => Some((pid, start_time_secs)),
        _ => None,
    };
    let session_id = session.and_then(|evidence| evidence.session);
    let pgrp_id = session.and_then(|evidence| evidence.pgrp);
    if let Some(parent) = parent {
        Some((
            WorkerSupervisor::Parent(parent),
            Some(parent),
            session_id,
            pgrp_id,
        ))
    } else if let Some(session_id) = session_id {
        Some((
            WorkerSupervisor::Session(session_id),
            None,
            Some(session_id),
            pgrp_id,
        ))
    } else {
        pgrp_id.map(|pgrp_id| {
            (
                WorkerSupervisor::ProcessGroup(pgrp_id),
                None,
                None,
                Some(pgrp_id),
            )
        })
    }
}

/// The redundant-background-worker advisory detector.
///
/// Groups current-scan identities by program, install directory, role, owner and
/// supervisor bucket. One group is reported only when it holds at least three
/// members, at least two idle members, no interactive terminal, and a shared
/// supervisor or session. Redundancy is evidence for review, never proof that a
/// process can be stopped.
#[derive(Debug, Clone, Copy, Default)]
pub struct DuplicateWorkerDetector;

impl Detector for DuplicateWorkerDetector {
    fn kind(&self) -> FindingKind {
        FindingKind::DuplicateWorker
    }

    fn evaluate(
        &self,
        view: &EvaluationView<'_>,
        config: &DetectorConfig,
    ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
        // family_key is the program_key/install_key pair.
        type GroupKey = (String, WorkerRole, u32, WorkerSupervisor);

        let identities: BTreeSet<_> = view.provenance.keys().copied().collect();
        let invalid_floor = if config.min_worker_observations < 2 {
            Some(RejectionReason::InsufficientHistory)
        } else if config.min_idle_worker_peers == 0 {
            Some(RejectionReason::RedundancyUncorroborated)
        } else {
            None
        };
        if let Some(reason) = invalid_floor {
            return (
                Vec::new(),
                identities
                    .iter()
                    .map(|&identity| EvaluationRecord {
                        identity,
                        kind: self.kind(),
                        observed_at_ms: None,
                        outcome: EvaluationOutcome::Rejected(reason.clone()),
                    })
                    .collect(),
            );
        }
        let mut groups: BTreeMap<GroupKey, Vec<WorkerCandidate>> = BTreeMap::new();
        let mut rejections: BTreeMap<(u32, u64), (Option<u64>, RejectionReason)> = BTreeMap::new();

        for &identity in &identities {
            let row = &view.provenance[&identity];
            let Some(record) = view.history.get(identity) else {
                rejections.insert(identity, (None, RejectionReason::NoHistoryRow));
                continue;
            };
            let observed_at_ms = record
                .observations()
                .iter()
                .filter(|observation| observation.timestamp_ms <= view.now_ms)
                .map(|observation| observation.timestamp_ms)
                .max();
            if record.disappeared_at_ms.is_some() {
                rejections.insert(identity, (observed_at_ms, RejectionReason::Disappeared));
                continue;
            }
            if record.start_time_secs == 0 {
                rejections.insert(
                    identity,
                    (observed_at_ms, RejectionReason::UnverifiableIdentity),
                );
                continue;
            }
            if view.now_ms.saturating_sub(record.last_seen_ms) > config.max_worker_staleness_ms {
                rejections.insert(
                    identity,
                    (observed_at_ms, RejectionReason::StaleObservation),
                );
                continue;
            }
            let Some(newest_ms) = observed_at_ms else {
                rejections.insert(
                    identity,
                    (None, RejectionReason::MissingOrFutureObservation),
                );
                continue;
            };
            if view.now_ms.saturating_sub(newest_ms) > config.max_worker_staleness_ms {
                rejections.insert(
                    identity,
                    (Some(newest_ms), RejectionReason::StaleObservation),
                );
                continue;
            }
            let Some(executable) = record.executable() else {
                rejections.insert(
                    identity,
                    (Some(newest_ms), RejectionReason::RoleUnrecognized),
                );
                continue;
            };
            let role = worker_role(executable.role);
            if role == WorkerRole::Unknown {
                rejections.insert(
                    identity,
                    (Some(newest_ms), RejectionReason::RoleUnrecognized),
                );
                continue;
            }
            let Some(owner_uid) = row.owner_uid else {
                rejections.insert(
                    identity,
                    (Some(newest_ms), RejectionReason::FamilyUnresolved),
                );
                continue;
            };
            let report = advisory::assess(identity, view.provenance, view.session, view.monitor);
            let confidence_capped = reasons_cap_confidence(&report.reasons);
            let interactive = report.attachment.verdict == AttachmentVerdict::Interactive;
            if report.state != ReportState::Reportable {
                rejections.insert(
                    identity,
                    (
                        Some(newest_ms),
                        RejectionReason::NotReportable(report.reasons),
                    ),
                );
                // An interactive member still joins its group so the whole group
                // can be rejected as intentional concurrent sessions.
                if !interactive {
                    continue;
                }
            }
            let Some((bucket, parent, session, pgrp)) =
                supervisor_bucket(row, view.session.get(&identity))
            else {
                rejections
                    .entry(identity)
                    .or_insert((Some(newest_ms), RejectionReason::FamilyUnresolved));
                continue;
            };

            let observations: Vec<_> = record
                .observations()
                .iter()
                .filter(|observation| observation.timestamp_ms <= view.now_ms)
                .collect();
            let busy_at = observations
                .iter()
                .filter_map(|observation| {
                    observation
                        .cpu_usage_percent
                        .map(|cpu| (observation.timestamp_ms, cpu))
                })
                .find(|(_, cpu)| {
                    cpu.partial_cmp(&config.max_worker_idle_cpu_percent)
                        .is_none_or(|order| order.is_gt())
                })
                .map(|(at, _)| at);
            let mut idle = false;
            let mut idle_span_ms = 0;
            let mut candidate_observed_at_ms = newest_ms;
            if let Some(at) = busy_at {
                rejections
                    .entry(identity)
                    .or_insert((Some(at), RejectionReason::CpuAboveIdleCeiling));
            } else {
                let valid: Vec<_> = observations
                    .iter()
                    .filter(|observation| observation.cpu_usage_percent.is_some())
                    .collect();
                if valid.len() < config.min_worker_observations {
                    rejections
                        .entry(identity)
                        .or_insert((Some(newest_ms), RejectionReason::InsufficientHistory));
                } else {
                    let first_ms = valid
                        .iter()
                        .map(|observation| observation.timestamp_ms)
                        .min()
                        .expect("valid observations are present");
                    let last_ms = valid
                        .iter()
                        .map(|observation| observation.timestamp_ms)
                        .max()
                        .expect("valid observations are present");
                    candidate_observed_at_ms = last_ms;
                    idle_span_ms = last_ms.saturating_sub(first_ms);
                    if view.now_ms.saturating_sub(last_ms) > config.max_worker_staleness_ms {
                        rejections
                            .entry(identity)
                            .or_insert((Some(last_ms), RejectionReason::StaleObservation));
                    } else if idle_span_ms < config.min_worker_span_ms {
                        rejections
                            .entry(identity)
                            .or_insert((Some(last_ms), RejectionReason::InsufficientHistory));
                    } else {
                        idle = true;
                    }
                }
            }

            let candidate = WorkerCandidate {
                identity,
                first_seen_ms: record.first_seen_ms,
                observed_at_ms: candidate_observed_at_ms,
                idle_span_ms,
                parent,
                session,
                pgrp,
                interactive,
                idle,
                confidence_capped,
            };
            groups
                .entry((
                    // family_key already joins program_key and install_key.
                    executable.family_key.clone(),
                    role,
                    owner_uid,
                    bucket,
                ))
                .or_default()
                .push(candidate);
        }

        let mut findings = Vec::new();
        let mut reported: BTreeMap<(u32, u64), (u64, Confidence)> = BTreeMap::new();
        for ((_, role, _, _), members) in &groups {
            let idle_members: Vec<_> = members.iter().filter(|member| member.idle).collect();
            let shared_supervisor = members
                .iter()
                .all(|member| member.parent == members[0].parent && member.parent.is_some());
            let session_ids: BTreeSet<_> = members.iter().map(|member| member.session).collect();
            let pgrp_ids: BTreeSet<_> = members.iter().map(|member| member.pgrp).collect();
            let shared_session = (session_ids.len() == 1 && !session_ids.contains(&None))
                || (pgrp_ids.len() == 1 && !pgrp_ids.contains(&None));
            let group_rejection = if members.iter().any(|member| member.interactive) {
                Some(RejectionReason::MultipleSessions)
            } else if members.len() < config.min_worker_peers as usize
                || idle_members.len() < config.min_idle_worker_peers as usize
                || !(shared_supervisor || shared_session)
            {
                Some(RejectionReason::RedundancyUncorroborated)
            } else {
                None
            };
            if let Some(reason) = group_rejection {
                for member in members {
                    rejections
                        .entry(member.identity)
                        .or_insert((Some(member.observed_at_ms), reason.clone()));
                }
                continue;
            }

            // shortcut: the anchor must be idle so the finding describes an idle peer;
            // it is the earliest first-seen idle identity, not merely the earliest member.
            let anchor = idle_members
                .iter()
                .min_by_key(|member| (member.first_seen_ms, member.identity.0, member.identity.1))
                .expect("idle members are present");
            let record = view
                .history
                .get(anchor.identity)
                .expect("candidate came from history");
            let mut evidence = FindingEvidence::from_record(record);
            // The first CPU sample is a warm-up, so one missing sample is allowed.
            let complete_history = evidence.cpu.as_ref().is_some_and(|cpu| {
                cpu.valid_samples == evidence.sample_count
                    || (cpu.valid_samples + 1 == evidence.sample_count
                        && record
                            .observations()
                            .front()
                            .is_some_and(|first| first.cpu_usage_percent.is_none()))
            });
            evidence.worker = Some(WorkerEvidence {
                peer_count: members.len() as u32,
                idle_peers: idle_members.len() as u32,
                shared_supervisor,
                shared_session,
                role: *role,
                observed_span_ms: anchor.idle_span_ms,
            });
            let confidence = capped_confidence(complete_history, anchor.confidence_capped);
            findings.push(AdvisoryFinding {
                id: FindingId {
                    pid: anchor.identity.0,
                    start_time_secs: anchor.identity.1,
                    kind: self.kind(),
                },
                confidence,
                observed_at_ms: anchor.observed_at_ms,
                explanation: format!(
                    "comparable idle background processes: {} peer{}, {} idle, shared supervisor {}, shared session {}, span {} s; review this group",
                    members.len(),
                    if members.len() == 1 { "" } else { "s" },
                    idle_members.len(),
                    shared_supervisor,
                    shared_session,
                    anchor.idle_span_ms / 1_000,
                ),
                evidence,
            });
            for member in &idle_members {
                if member.identity == anchor.identity {
                    reported.insert(member.identity, (member.observed_at_ms, confidence));
                } else {
                    rejections.insert(
                        member.identity,
                        (
                            Some(member.observed_at_ms),
                            RejectionReason::GroupPeerReported,
                        ),
                    );
                }
            }
        }

        let mut records = Vec::with_capacity(identities.len());
        for identity in identities {
            let (observed_at_ms, outcome) = if let Some((at, confidence)) = reported.get(&identity)
            {
                (
                    Some(*at),
                    EvaluationOutcome::Reported {
                        confidence: *confidence,
                    },
                )
            } else {
                let (at, reason) = rejections
                    .get(&identity)
                    .expect("every candidate has an outcome");
                (*at, EvaluationOutcome::Rejected(reason.clone()))
            };
            records.push(EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms,
                outcome,
            });
        }

        findings::sort(&mut findings);
        records.sort_by_key(|record| (record.identity, record.kind));
        (findings, records)
    }
}

/// Consecutive wrapper-marked scans at the process interval, ending at the
/// newest observation. An unmarked newest observation is an empty run.
struct DetachedRun {
    scans: usize,
    span_ms: u64,
    started_at_ms: u64,
}

fn detached_run(record: &ProcessRecord, now_ms: u64, config: &DetectorConfig) -> DetachedRun {
    let mut scans: Vec<(u64, bool)> = record
        .observations()
        .iter()
        .filter(|observation| observation.timestamp_ms <= now_ms)
        .map(|observation| {
            (
                observation.timestamp_ms,
                observation.non_interactive_wrapper,
            )
        })
        .collect();
    // An unmarked duplicate sorts first and wins, so a timestamp counts only
    // when every observation at it was a wrapper scan.
    scans.sort_unstable();
    scans.dedup_by_key(|scan| scan.0);
    let Some(&(newest_ms, true)) = scans.last() else {
        let newest_ms = scans.last().map_or(0, |scan| scan.0);
        return DetachedRun {
            scans: 0,
            span_ms: 0,
            started_at_ms: newest_ms,
        };
    };
    let mut start = scans.len() - 1;
    // Accept scheduler jitter, but not a missed tick: a gap of two intervals
    // means one scan is missing, so the run cannot be called consecutive. An
    // interactive, unknown or plain detached scan is unmarked and ends the run.
    while start > 0
        && scans[start - 1].1
        && scans[start].0 - scans[start - 1].0 < 2 * config.scan_interval_ms
    {
        start -= 1;
    }
    DetachedRun {
        scans: scans.len() - start,
        span_ms: newest_ms - scans[start].0,
        started_at_ms: scans[start].0,
    }
}

/// The sustained, corroborated detached-context advisory detector.
#[derive(Debug, Clone, Copy, Default)]
pub struct DetachedContextDetector;

impl Detector for DetachedContextDetector {
    fn kind(&self) -> FindingKind {
        FindingKind::Detached
    }

    fn evaluate(
        &self,
        view: &EvaluationView<'_>,
        config: &DetectorConfig,
    ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
        let identities: BTreeSet<_> = view
            .history
            .iter()
            .map(ProcessRecord::identity)
            .chain(view.provenance.keys().copied())
            .collect();
        let mut findings = Vec::new();
        let mut records = Vec::with_capacity(identities.len());

        for identity in identities {
            let Some(record) = view.history.get(identity) else {
                records.push(EvaluationRecord {
                    identity,
                    kind: self.kind(),
                    observed_at_ms: None,
                    outcome: EvaluationOutcome::Rejected(RejectionReason::NoHistoryRow),
                });
                continue;
            };
            let observed_at_ms = record
                .observations()
                .iter()
                .filter(|observation| observation.timestamp_ms <= view.now_ms)
                .map(|observation| observation.timestamp_ms)
                .max();
            let reject = |reason| EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms,
                outcome: EvaluationOutcome::Rejected(reason),
            };

            if record.disappeared_at_ms.is_some() {
                records.push(reject(RejectionReason::Disappeared));
                continue;
            }
            if record.start_time_secs == 0 {
                records.push(reject(RejectionReason::UnverifiableIdentity));
                continue;
            }
            if view.now_ms.saturating_sub(record.last_seen_ms) > config.max_staleness_ms {
                records.push(reject(RejectionReason::StaleObservation));
                continue;
            }
            let Some(newest_ms) = observed_at_ms else {
                records.push(reject(RejectionReason::MissingOrFutureObservation));
                continue;
            };
            if view.now_ms.saturating_sub(newest_ms) > config.max_staleness_ms {
                records.push(reject(RejectionReason::StaleObservation));
                continue;
            }

            let report = advisory::assess(identity, view.provenance, view.session, view.monitor);
            if report.state != ReportState::Reportable {
                records.push(reject(RejectionReason::NotReportable(report.reasons)));
                continue;
            }
            match &report.attachment.verdict {
                AttachmentVerdict::NonInteractiveWrapper => {}
                AttachmentVerdict::Detached => {
                    // A launchd agent with no shell in its chain is normal.
                    records.push(reject(RejectionReason::NoShellWrapper));
                    continue;
                }
                AttachmentVerdict::Unknown(gap) => {
                    records.push(reject(RejectionReason::AttachmentUnknown(*gap)));
                    continue;
                }
                AttachmentVerdict::Interactive => {
                    records.push(reject(RejectionReason::AttachmentNotDetached));
                    continue;
                }
            }

            let run = detached_run(record, view.now_ms, config);
            if run.scans < config.min_detached_scans {
                records.push(reject(RejectionReason::DetachedRunTooShort));
                continue;
            }
            if run.span_ms < config.min_detached_span_ms {
                records.push(reject(RejectionReason::DetachedSpanTooShort));
                continue;
            }

            let in_run = |observation: &crate::history::ProcessObservation| {
                observation.timestamp_ms >= run.started_at_ms
                    && observation.timestamp_ms <= view.now_ms
            };
            let corroborator = if record.observations().iter().any(|observation| {
                in_run(observation)
                    && observation
                        .cpu_usage_percent
                        .is_some_and(|cpu| cpu.is_finite() && cpu > config.max_idle_cpu_percent)
            }) {
                DetachmentCorroborator::Cpu
            } else if record.observations().iter().any(|observation| {
                in_run(observation) && observation.memory_bytes >= config.min_memory_bytes
            }) {
                DetachmentCorroborator::Memory
            } else if report.attachment.ancestry.as_ref().is_some_and(|ancestry| {
                ancestry.hops >= config.min_corroborating_ancestry_hops
                    && ancestry.outcome == AncestryOutcome::ReachedRoot
            }) {
                DetachmentCorroborator::AncestryChain
            } else {
                records.push(reject(RejectionReason::NoDetachedCorroborator));
                continue;
            };

            let mut confidence = if corroborator == DetachmentCorroborator::AncestryChain {
                Confidence::High
            } else {
                Confidence::Medium
            };
            if report.reasons.iter().any(|reason| {
                matches!(
                    reason,
                    ReportReason::MissingSessionEvidence
                        | ReportReason::AncestryIncomplete
                        | ReportReason::AncestryCycle
                        | ReportReason::AncestryTooDeep
                )
            }) {
                confidence = Confidence::Medium;
            }

            let mut evidence = FindingEvidence::from_record(record);
            evidence.detachment = Some(DetachmentEvidence {
                run_scans: run.scans,
                corroborator,
            });
            let signal = match corroborator {
                DetachmentCorroborator::Cpu => "sampled CPU above the idle ceiling",
                DetachmentCorroborator::Memory => "sampled memory at the idle floor",
                DetachmentCorroborator::AncestryChain => {
                    "a validated ancestry chain with no controlling terminal"
                }
            };
            findings.push(AdvisoryFinding {
                id: FindingId {
                    pid: identity.0,
                    start_time_secs: identity.1,
                    kind: self.kind(),
                },
                confidence,
                observed_at_ms: newest_ms,
                explanation: format!(
                    "pid {} ran without an interactive session for {} consecutive scans over {} s, corroborated by {}; review this process",
                    identity.0,
                    run.scans,
                    run.span_ms / 1000,
                    signal,
                ),
                evidence,
            });
            records.push(EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms: Some(newest_ms),
                outcome: EvaluationOutcome::Reported { confidence },
            });
        }

        findings::sort(&mut findings);
        records.sort_by_key(|record| (record.identity, record.kind));
        (findings, records)
    }
}

/// Wire label for an observed bind scope. Scope is context, not a verdict.
fn bind_scope_label(scope: BindScope) -> &'static str {
    match scope {
        BindScope::Loopback => "loopback",
        BindScope::Wildcard => "wildcard",
        BindScope::Specific => "specific",
        BindScope::Unknown => "unknown",
    }
}

/// Evaluates recognized development servers left in a detached context.
///
/// No memory or CPU gate applies: a small, busy service is still a candidate.
pub struct ServiceDetector;

impl Detector for ServiceDetector {
    fn kind(&self) -> FindingKind {
        FindingKind::DevService
    }

    fn evaluate(
        &self,
        view: &EvaluationView<'_>,
        config: &DetectorConfig,
    ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
        let identities: BTreeSet<_> = view
            .history
            .iter()
            .map(ProcessRecord::identity)
            .chain(view.provenance.keys().copied())
            .collect();
        let mut findings = Vec::new();
        let mut records = Vec::with_capacity(identities.len());

        for identity in identities {
            let reject = |reason: RejectionReason, at: Option<u64>| EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms: at,
                outcome: EvaluationOutcome::Rejected(reason),
            };
            if identity.1 == 0 {
                records.push(reject(RejectionReason::UnverifiableIdentity, None));
                continue;
            }
            let Some(record) = view.history.get(identity) else {
                records.push(reject(RejectionReason::NoHistoryRow, None));
                continue;
            };
            let observed_at_ms = record
                .observations()
                .iter()
                .filter(|observation| observation.timestamp_ms <= view.now_ms)
                .map(|observation| observation.timestamp_ms)
                .max();
            if record.disappeared_at_ms.is_some() {
                records.push(reject(RejectionReason::Disappeared, observed_at_ms));
                continue;
            }
            let Some(newest_ms) = observed_at_ms else {
                records.push(reject(RejectionReason::MissingOrFutureObservation, None));
                continue;
            };
            if view.now_ms.saturating_sub(record.last_seen_ms) > config.max_service_staleness_ms
                || view.now_ms.saturating_sub(newest_ms) > config.max_service_staleness_ms
            {
                records.push(reject(RejectionReason::StaleObservation, Some(newest_ms)));
                continue;
            }

            let row = view.provenance.get(&identity);
            let hint = row.and_then(|row| row.service);
            let listener = row.and_then(|row| row.listeners.as_ref());
            let (state, port, bind, observed_age_secs) = match listener {
                Some(observation) if !observation.endpoints.is_empty() => {
                    let endpoint = observation
                        .endpoints
                        .iter()
                        .min()
                        .expect("endpoints checked");
                    (
                        EndpointState::Observed,
                        Some(endpoint.port),
                        Some(endpoint.bind),
                        Some(view.now_ms.saturating_sub(observation.observed_at_ms) / 1_000),
                    )
                }
                Some(_) => (EndpointState::Absent, None, None, None),
                None => (EndpointState::Unknown, None, None, None),
            };
            let endpoint_observed = state == EndpointState::Observed;
            let role_recognized = hint.is_some_and(|hint| hint.role != ServiceRole::Unknown);
            if !role_recognized && !endpoint_observed {
                records.push(reject(
                    RejectionReason::NoRecognizedServiceRole,
                    Some(newest_ms),
                ));
                continue;
            }

            let age_secs = (view.now_ms / 1_000).saturating_sub(identity.1);
            if age_secs < config.min_service_age_secs {
                records.push(reject(RejectionReason::ServiceTooYoung, Some(newest_ms)));
                continue;
            }

            let report = advisory::assess(identity, view.provenance, view.session, view.monitor);
            let terminal = report.attachment.terminal;
            // Name the active terminal rather than the weaker attachment verdict.
            let active = view.session.get(&identity).is_some_and(|session| {
                session.terminal() == TerminalEvidence::Present
                    && session
                        .tpgid
                        .zip(session.pgrp)
                        .is_some_and(|(tpgid, pgrp)| tpgid == pgrp)
            });
            if active {
                records.push(reject(RejectionReason::ActiveContext, Some(newest_ms)));
                continue;
            }
            let detached = matches!(
                report.attachment.verdict,
                AttachmentVerdict::Detached | AttachmentVerdict::NonInteractiveWrapper
            );
            if !detached {
                records.push(reject(
                    RejectionReason::AttachmentNotDetached,
                    Some(newest_ms),
                ));
                continue;
            }

            let (_, parent_changed_at_ms) = record.parent_transition();
            let parent = row.and_then(|row| match row.parent {
                ParentContext::Resolved {
                    pid,
                    start_time_secs,
                } if start_time_secs != 0 => Some((pid, start_time_secs)),
                _ => None,
            });
            let supervised = parent.is_some_and(|parent| {
                parent_changed_at_ms.is_none()
                    && (parent.0 == 1
                        || view
                            .provenance
                            .get(&parent)
                            .and_then(|row| row.program.as_deref())
                            .is_some_and(|label| {
                                matches!(
                                    label.to_ascii_lowercase().as_str(),
                                    "launchd" | "systemd" | "init"
                                )
                            }))
            });
            if supervised {
                records.push(reject(RejectionReason::ServiceSupervised, Some(newest_ms)));
                continue;
            }
            if report.state != ReportState::Reportable {
                records.push(reject(
                    RejectionReason::NotReportable(report.reasons.clone()),
                    Some(newest_ms),
                ));
                continue;
            }

            let observations: Vec<_> = record
                .observations()
                .iter()
                .filter(|observation| observation.timestamp_ms <= view.now_ms)
                .collect();
            let span_ms = observations
                .iter()
                .map(|observation| observation.timestamp_ms)
                .max()
                .zip(
                    observations
                        .iter()
                        .map(|observation| observation.timestamp_ms)
                        .min(),
                )
                .map_or(0, |(max, min)| max - min);
            if observations.len() < config.min_service_observations {
                records.push(reject(RejectionReason::TooFewValidSamples, Some(newest_ms)));
                continue;
            }
            if span_ms < config.min_service_span_ms {
                records.push(reject(RejectionReason::SpanTooShort, Some(newest_ms)));
                continue;
            }

            let previous = record.previous_parent_identity;
            let changed = parent_changed_at_ms.is_some()
                && previous.is_some_and(|before| parent.is_some_and(|now| now != before));
            let lost = previous.is_some_and(|before| {
                parent != Some(before) && !view.provenance.contains_key(&before)
            });
            let parent_signal = if lost {
                ParentSignal::Lost
            } else if changed {
                ParentSignal::Changed
            } else if parent.is_some() && parent_changed_at_ms.is_none() {
                ParentSignal::Unchanged
            } else {
                ParentSignal::Unknown
            };
            let complete = endpoint_observed
                && role_recognized
                && (changed || lost)
                && terminal == TerminalEvidence::Absent;
            let confidence = capped_confidence(complete, reasons_cap_confidence(&report.reasons));
            let detached_scans = observations
                .iter()
                .filter(|observation| observation.detached)
                .count() as u32;

            let mut evidence = FindingEvidence::from_record(record);
            evidence.service = Some(ServiceEvidence {
                observed: ServiceObserved {
                    endpoint: EndpointEvidence {
                        state,
                        port,
                        bind,
                        observed_age_secs,
                    },
                    age_secs,
                    detached_scans,
                    terminal,
                    parent: parent_signal,
                },
                inferred: ServiceInferred {
                    role: hint.map_or(ServiceRole::Unknown, |hint| hint.role),
                    port_hint: hint.and_then(|hint| hint.port_hint),
                },
            });
            let role = hint.map_or(ServiceRole::Unknown, |hint| hint.role);
            let explanation = if endpoint_observed {
                format!(
                    "ran a {} server for {} s while detached with no terminal and a {} parent; listening on {}:{}; review this service",
                    role,
                    age_secs,
                    parent_signal,
                    bind.map_or("unknown", bind_scope_label),
                    port.expect("observed endpoint has a port"),
                )
            } else {
                format!(
                    "ran a {} server for {} s while detached with no terminal and a {} parent; no listening endpoint observed; review this service",
                    role, age_secs, parent_signal,
                )
            };
            findings.push(AdvisoryFinding {
                id: FindingId {
                    pid: identity.0,
                    start_time_secs: identity.1,
                    kind: self.kind(),
                },
                confidence,
                observed_at_ms: newest_ms,
                explanation,
                evidence,
            });
            records.push(EvaluationRecord {
                identity,
                kind: self.kind(),
                observed_at_ms: Some(newest_ms),
                outcome: EvaluationOutcome::Reported { confidence },
            });
        }

        findings::sort(&mut findings);
        records.sort_by_key(|record| (record.identity, record.kind));
        (findings, records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eligibility;
    use crate::provenance::ProcessProvenance;
    use crate::snapshot::ProcessSnapshot;
    use std::collections::BTreeMap;
    fn process(cpu: f32, memory: u64) -> ProcessSnapshot {
        ProcessSnapshot {
            pid: 42,
            parent_pid: None,
            name: "worker".into(),
            cpu_usage_percent: cpu,
            memory_bytes: memory,
            start_time_secs: 1,
        }
    }
    fn history(samples: &[(u64, f32, u64)]) -> ProcessHistory {
        let mut h = ProcessHistory::new();
        for &(time, cpu, memory) in samples {
            h.record_scan(time, &[process(cpu, memory)]);
        }
        h
    }
    fn samples(cpu: f32, memory: u64) -> Vec<(u64, f32, u64)> {
        vec![
            (0, cpu, memory),
            (1, cpu, memory),
            (24_001, cpu, memory),
            (48_001, cpu, memory),
            (72_001, cpu, memory),
            (96_001, cpu, memory),
            (120_001, cpu, memory),
        ]
    }
    fn candidates(h: &ProcessHistory, now: u64) -> Vec<IdleMemoryCandidate> {
        idle_memory_candidates(h, now, &DetectorConfig::default())
    }
    #[test]
    fn memory_threshold_is_inclusive() {
        let c = DetectorConfig::default();
        assert_eq!(
            candidates(&history(&samples(0.0, c.min_memory_bytes)), 120_001).len(),
            1
        );
        assert!(candidates(&history(&samples(0.0, c.min_memory_bytes - 1)), 120_001).is_empty());
    }

    #[test]
    fn idle_cpu_threshold_is_inclusive() {
        let mut s = samples(1.0, DEFAULT_MIN_MEMORY_BYTES);
        assert_eq!(candidates(&history(&s), 120_001).len(), 1);
        s[3].1 = 1.01;
        assert!(candidates(&history(&s), 120_001).is_empty());
    }
    #[test]
    fn span_floor_is_inclusive() {
        let mut s = samples(0.0, DEFAULT_MIN_MEMORY_BYTES);
        assert_eq!(candidates(&history(&s), 120_001).len(), 1);
        s[6].0 -= 1;
        assert!(candidates(&history(&s), 120_001).is_empty());
    }
    #[test]
    fn observation_floor_is_inclusive() {
        let mut s = samples(0.0, DEFAULT_MIN_MEMORY_BYTES);
        assert_eq!(candidates(&history(&s), 120_001).len(), 1);
        s.remove(2);
        assert!(candidates(&history(&s), 120_001).is_empty());
    }
    #[test]
    fn varying_idle_cpu_still_qualifies() {
        let mut s = samples(0.0, DEFAULT_MIN_MEMORY_BYTES);
        for (sample, cpu) in s[1..].iter_mut().zip([0.0, 0.4, 0.9, 0.2, 0.0, 0.6]) {
            sample.1 = cpu;
        }
        assert_eq!(
            candidates(&history(&s), 120_001)[0].max_idle_cpu_percent,
            0.9
        );
    }
    #[test]
    fn high_memory_active_process_is_not_idle() {
        let mut s = samples(0.0, DEFAULT_MIN_MEMORY_BYTES + 1);
        s[3].1 = 12.5;
        assert!(candidates(&history(&s), 120_001).is_empty());
    }
    #[test]
    fn old_process_with_insufficient_observations_is_rejected() {
        let s = [
            (0, 0.0, DEFAULT_MIN_MEMORY_BYTES),
            (120_000, 0.0, DEFAULT_MIN_MEMORY_BYTES),
            (240_000, 0.0, DEFAULT_MIN_MEMORY_BYTES),
        ];
        assert!(candidates(&history(&s), 240_000).is_empty());
    }
    #[test]
    fn warm_up_samples_are_ignored() {
        let s = samples(0.0, DEFAULT_MIN_MEMORY_BYTES);
        assert_eq!(candidates(&history(&s), 120_001)[0].valid_samples, 6);
        let s = samples(f32::NAN, DEFAULT_MIN_MEMORY_BYTES);
        assert!(candidates(&history(&s), 120_001).is_empty());
    }
    #[test]
    fn outdated_observations_are_rejected() {
        let h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        assert_eq!(candidates(&h, 150_001).len(), 1);
        assert!(candidates(&h, 150_002).is_empty());
    }
    #[test]
    fn invalid_cpu_samples_do_not_refresh_idle_evidence() {
        let mut h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        h.record_scan(150_001, &[process(f32::NAN, DEFAULT_MIN_MEMORY_BYTES)]);
        assert_eq!(candidates(&h, 150_001).len(), 1);
        h.record_scan(150_002, &[process(f32::NAN, DEFAULT_MIN_MEMORY_BYTES)]);
        assert!(candidates(&h, 150_002).is_empty());
    }
    #[test]
    fn disappeared_record_is_rejected() {
        let mut h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        h.record_scan(120_002, &[]);
        assert!(candidates(&h, 120_002).is_empty());
    }
    #[test]
    fn future_dated_observation_is_ignored() {
        let h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        assert!(candidates(&h, 120_000).is_empty());
    }
    #[test]
    fn future_scan_cannot_make_old_supporting_observations_fresh() {
        let mut h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        h.record_scan(200_000, &[process(0.0, DEFAULT_MIN_MEMORY_BYTES)]);
        assert!(candidates(&h, 160_002).is_empty());
    }

    #[test]
    fn non_monotonic_history_is_evaluated_by_timestamp() {
        let mut s = samples(0.0, DEFAULT_MIN_MEMORY_BYTES);
        s.swap(2, 6);
        let result = candidates(&history(&s), 120_001);
        assert_eq!(result[0].span_ms, 120_000);
    }
    #[test]
    fn degenerate_config_produces_nothing() {
        let h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        for n in [0, 1] {
            let c = DetectorConfig {
                min_valid_observations: n,
                ..Default::default()
            };
            assert!(idle_memory_candidates(&h, 120_001, &c).is_empty());
        }
        let c = DetectorConfig {
            min_span_ms: 0,
            ..Default::default()
        };
        assert!(idle_memory_candidates(&h, 120_001, &c).is_empty());
    }
    #[test]
    fn repeated_evaluation_is_deterministic() {
        let h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        assert_eq!(candidates(&h, 120_001), candidates(&h, 120_001));
    }
    use crate::history::HistoryLimits;
    use crate::provenance::ParentContext;

    fn provenance(
        pid: u32,
        start: u64,
        owner: Option<u32>,
        parent: ParentContext,
        program: &str,
    ) -> ProcessProvenance {
        ProcessProvenance {
            pid,
            start_time_secs: start,
            executable: None,
            program: Some(program.into()),
            owner_uid: owner,
            service: None,
            listeners: None,
            parent,
        }
    }

    fn scan(rows: Vec<ProcessProvenance>) -> BTreeMap<(u32, u64), ProcessProvenance> {
        rows.into_iter().map(|row| (row.identity(), row)).collect()
    }

    fn eligible(pid: u32, start: u64) -> ProcessProvenance {
        provenance(pid, start, Some(501), ParentContext::NoParent, "worker")
    }

    fn detect(
        h: &ProcessHistory,
        rows: &BTreeMap<(u32, u64), ProcessProvenance>,
    ) -> Vec<AdvisoryFinding> {
        detect_at(h, 120_001, rows)
    }

    fn detect_at(
        h: &ProcessHistory,
        now_ms: u64,
        rows: &BTreeMap<(u32, u64), ProcessProvenance>,
    ) -> Vec<AdvisoryFinding> {
        let session = BTreeMap::new();
        let view = EvaluationView {
            history: h,
            provenance: rows,
            session: &session,
            monitor: eligibility::monitor_identity(rows),
            now_ms,
        };
        IdleMemoryDetector
            .evaluate(&view, &DetectorConfig::default())
            .0
    }

    #[test]
    fn eligible_idle_consumer_yields_one_finding() {
        let h = history(&samples(0.8, DEFAULT_MIN_MEMORY_BYTES));
        let rows = scan(vec![eligible(42, 1)]);
        let result = detect(&h, &rows);
        assert_eq!(result.len(), 1);
        let finding = &result[0];
        assert_eq!(finding.id.identity(), (42, 1));
        assert_eq!(finding.id.kind, FindingKind::Memory);
        assert_eq!(finding.observed_at_ms, 120_001);
        assert_eq!(
            finding.explanation,
            "pid 42 held 256 MiB of memory while using at most 0.8% CPU across 6 samples over 120 s; review this process"
        );
        assert_eq!(finding.evidence.sample_count, 7);
        assert_eq!(finding.evidence.span_ms, 120_001);
    }

    #[test]
    fn protected_owner_is_excluded() {
        let h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        for uid in [0, 499] {
            let rows = scan(vec![provenance(
                42,
                1,
                Some(uid),
                ParentContext::NoParent,
                "worker",
            )]);
            assert!(detect(&h, &rows).is_empty());
        }
    }

    #[test]
    fn missing_provenance_is_excluded() {
        let h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        assert!(detect(&h, &BTreeMap::new()).is_empty());
    }

    #[test]
    fn monitor_process_is_excluded() {
        let pid = std::process::id();
        let mut h = ProcessHistory::new();
        for (time, cpu, memory) in samples(0.0, DEFAULT_MIN_MEMORY_BYTES) {
            let mut p = process(cpu, memory);
            p.pid = pid;
            h.record_scan(time, &[p]);
        }
        assert!(detect(&h, &scan(vec![eligible(pid, 1)])).is_empty());
    }

    #[test]
    fn shell_ancestor_without_terminal_evidence_is_reported() {
        let h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        let rows = scan(vec![
            provenance(
                42,
                1,
                Some(501),
                ParentContext::Resolved {
                    pid: 50,
                    start_time_secs: 1,
                },
                "worker",
            ),
            provenance(50, 1, Some(501), ParentContext::NoParent, "zsh"),
        ]);
        let findings = detect(&h, &rows);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].confidence, Confidence::Medium);
    }

    #[test]
    fn terminal_program_label_without_terminal_evidence_is_reported() {
        let h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        for label in ["zsh", "bash", "kitty", "tmux"] {
            let rows = scan(vec![provenance(
                42,
                1,
                Some(501),
                ParentContext::NoParent,
                label,
            )]);
            let findings = detect(&h, &rows);
            assert_eq!(findings.len(), 1, "{label}");
            assert_eq!(findings[0].confidence, Confidence::Medium, "{label}");
        }
    }

    fn zero_start_history(samples: &[(u64, f32, u64)]) -> ProcessHistory {
        let mut h = ProcessHistory::new();
        for &(time, cpu, memory) in samples {
            let mut p = process(cpu, memory);
            p.start_time_secs = 0;
            h.record_scan(time, &[p]);
        }
        h
    }

    #[test]
    fn zero_start_identity_is_not_a_candidate() {
        let h = zero_start_history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        assert!(candidates(&h, 120_001).is_empty());
    }

    #[test]
    fn zero_start_identity_yields_no_finding() {
        let h = zero_start_history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        assert!(detect(&h, &scan(vec![eligible(42, 0)])).is_empty());
    }

    #[test]
    fn zero_start_does_not_hide_a_valid_identity() {
        let mut h = ProcessHistory::new();
        for (time, cpu, memory) in samples(0.0, DEFAULT_MIN_MEMORY_BYTES) {
            let mut zero = process(cpu, memory);
            zero.start_time_secs = 0;
            let mut valid = process(cpu, memory);
            valid.pid = 43;
            valid.start_time_secs = 7;
            h.record_scan(time, &[zero, valid]);
        }
        let found = detect(&h, &scan(vec![eligible(42, 0), eligible(43, 7)]));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id.identity(), (43, 7));
    }

    #[test]
    fn unknown_ancestry_is_reported_with_capped_confidence() {
        let h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        let rows = scan(vec![provenance(
            42,
            1,
            Some(501),
            ParentContext::PidOnly(50),
            "worker",
        )]);
        let findings = detect(&h, &rows);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].confidence, Confidence::Medium);
    }

    #[test]
    fn pid_reuse_does_not_inherit_a_finding() {
        let mut h = ProcessHistory::new();
        for (time, cpu, memory) in samples(0.0, DEFAULT_MIN_MEMORY_BYTES) {
            let mut p = process(cpu, memory);
            p.start_time_secs = 1000;
            h.record_scan(time, &[p]);
        }
        let old = detect(&h, &scan(vec![eligible(42, 1000)]));
        assert_eq!(old[0].id.start_time_secs, 1000);
        let mut p = process(12.5, DEFAULT_MIN_MEMORY_BYTES);
        p.start_time_secs = 2000;
        h.record_scan(120_002, &[p.clone()]);
        h.record_scan(120_003, &[p]);
        let new = detect_at(&h, 120_003, &scan(vec![eligible(42, 2000)]));
        assert!(new.is_empty());
        assert_ne!(
            old[0].id,
            FindingId {
                pid: 42,
                start_time_secs: 2000,
                kind: FindingKind::Memory
            }
        );
    }

    #[test]
    fn high_memory_active_process_yields_no_finding() {
        let mut s = samples(0.0, DEFAULT_MIN_MEMORY_BYTES + 1);
        s[3].1 = 12.5;
        assert!(detect(&history(&s), &scan(vec![eligible(42, 1)])).is_empty());
    }

    #[test]
    fn missing_session_evidence_caps_confidence_at_medium() {
        let h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        let rows = scan(vec![eligible(42, 1)]);
        assert_eq!(detect(&h, &rows)[0].confidence, Confidence::Medium);
        let mut h = ProcessHistory::with_limits(HistoryLimits {
            max_observations_per_process: 6,
            ..Default::default()
        });
        for i in 0..7 {
            h.record_scan(i * 24_000, &[process(0.0, DEFAULT_MIN_MEMORY_BYTES)]);
        }
        assert_eq!(
            detect_at(&h, 144_000, &rows)[0].confidence,
            Confidence::Medium
        );
    }

    #[test]
    fn explanation_never_claims_safety() {
        let h = history(&samples(0.8, DEFAULT_MIN_MEMORY_BYTES));
        let finding = &detect(&h, &scan(vec![eligible(42, 1)]))[0];
        assert!(finding.explanation.contains("review this process"));
        for word in ["safe", "stale", "orphan", "kill"] {
            assert!(!finding.explanation.contains(word));
        }
        assert!(finding.explanation.contains("256 MiB"));
        assert!(
            finding
                .explanation
                .contains("0.8% CPU across 6 samples over 120 s")
        );
    }

    #[test]
    fn findings_are_ordered_by_identity() {
        let mut h = ProcessHistory::new();
        for (time, cpu, memory) in samples(0.0, DEFAULT_MIN_MEMORY_BYTES) {
            let p = process(cpu, memory);
            let mut other = p.clone();
            other.pid = 43;
            h.record_scan(time, &[other, p]);
        }
        let result = detect(&h, &scan(vec![eligible(43, 1), eligible(42, 1)]));
        assert_eq!(
            result.iter().map(|f| f.id.pid).collect::<Vec<_>>(),
            [42, 43]
        );
    }

    #[test]
    fn findings_repeated_evaluation_is_deterministic() {
        let h = history(&samples(0.0, DEFAULT_MIN_MEMORY_BYTES));
        let rows = scan(vec![eligible(42, 1)]);
        assert_eq!(detect(&h, &rows), detect(&h, &rows));
    }

    #[test]
    fn empty_history_yields_no_findings() {
        assert!(detect(&ProcessHistory::new(), &scan(vec![eligible(42, 1)])).is_empty());
    }

    use crate::advisory::AttachmentGap;
    use crate::session::SessionEvidence;

    /// 61 scans spaced 5,040 ms apart, as the scheduler produces them: a
    /// 302.4 s span. The gap is above the nominal 5 s interval and below two
    /// intervals, so a jittered run counts and a missed tick does not.
    fn detached_samples(cpu: f32, memory: u64) -> Vec<(u64, f32, u64)> {
        const SAMPLE_GAP_MS: u64 = DEFAULT_SCAN_INTERVAL_MS + 40;
        (0..=60).map(|i| (i * SAMPLE_GAP_MS, cpu, memory)).collect()
    }

    fn detached_history(samples: &[(u64, f32, u64)]) -> ProcessHistory {
        let mut history = ProcessHistory::with_limits(HistoryLimits {
            max_observations_per_process: 100,
            ..Default::default()
        });
        for &(time, cpu, memory) in samples {
            history.record_scan(time, &[process(cpu, memory)]);
            history.mark_non_interactive_wrapper((42, 1), time);
        }
        history
    }

    /// Worker (42) below a chain of `hops` validated non-terminal ancestors.
    fn detached_rows(hops: usize) -> BTreeMap<(u32, u64), ProcessProvenance> {
        let mut rows = Vec::new();
        for i in 0..hops {
            let pid = 50 + i as u32;
            let parent = if i + 1 == hops {
                ParentContext::NoParent
            } else {
                ParentContext::Resolved {
                    pid: pid + 1,
                    start_time_secs: 1,
                }
            };
            let program = if i == 0 {
                "zsh"
            } else if i + 1 == hops {
                "launchd"
            } else {
                "helper"
            };
            rows.push(provenance(pid, 1, Some(501), parent, program));
        }
        rows.push(provenance(
            42,
            1,
            Some(501),
            ParentContext::Resolved {
                pid: 50,
                start_time_secs: 1,
            },
            "worker",
        ));
        scan(rows)
    }

    fn detached_session(pids: &[u32], tty: Option<i64>) -> BTreeMap<(u32, u64), SessionEvidence> {
        pids.iter()
            .map(|pid| {
                (
                    (*pid, 1),
                    SessionEvidence {
                        pid: *pid,
                        start_time_secs: 1,
                        pgrp: None,
                        session: None,
                        tty,
                        tpgid: None,
                    },
                )
            })
            .collect()
    }

    fn run_detached(
        history: &ProcessHistory,
        rows: &BTreeMap<(u32, u64), ProcessProvenance>,
        session: &BTreeMap<(u32, u64), SessionEvidence>,
        now: u64,
    ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
        let view = EvaluationView {
            history,
            provenance: rows,
            session,
            monitor: None,
            now_ms: now,
        };
        DetachedContextDetector.evaluate(&view, &DetectorConfig::default())
    }

    fn rejection_for(
        history: &ProcessHistory,
        rows: &BTreeMap<(u32, u64), ProcessProvenance>,
        session: &BTreeMap<(u32, u64), SessionEvidence>,
        now: u64,
    ) -> RejectionReason {
        let (findings, records) = run_detached(history, rows, session, now);
        assert!(findings.is_empty(), "{findings:?}");
        let record = records
            .iter()
            .find(|record| record.identity == (42, 1))
            .expect("worker record");
        match &record.outcome {
            EvaluationOutcome::Rejected(reason) => reason.clone(),
            other => panic!("expected rejection, got {other:?}"),
        }
    }

    #[test]
    fn sustained_corroborated_detached_context_yields_one_finding() {
        let mut samples = detached_samples(0.0, 1_024);
        samples[30].1 = 2.5;
        let history = detached_history(&samples);
        let rows = detached_rows(1);
        let session = detached_session(&[42, 50], Some(0));
        let (findings, records) = run_detached(&history, &rows, &session, 302_400);

        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.id.reference(), "42-1-detached");
        assert_eq!(finding.id.kind, FindingKind::Detached);
        assert_eq!(finding.confidence, Confidence::Medium);
        assert_eq!(finding.observed_at_ms, 302_400);
        let evidence = finding.evidence.detachment.as_ref().unwrap();
        assert_eq!(evidence.run_scans, 61);
        assert_eq!(evidence.corroborator, DetachmentCorroborator::Cpu);
        assert!(
            finding
                .explanation
                .contains("61 consecutive scans over 302 s")
        );
        assert!(finding.explanation.contains("sampled CPU"));
        for word in ["abandoned", "stale", "orphan", "kill", "SIGTERM", "safe"] {
            assert!(!finding.explanation.contains(word), "{word}");
        }
        assert_eq!(records.len(), 2);
        assert_eq!(
            records
                .iter()
                .filter(|record| matches!(record.outcome, EvaluationOutcome::Reported { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn ancestry_chain_corroboration_yields_high_confidence() {
        let history = detached_history(&detached_samples(0.0, 1_024));
        let rows = detached_rows(3);
        let session = detached_session(&[42, 50, 51, 52], Some(0));
        let (findings, _) = run_detached(&history, &rows, &session, 302_400);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].confidence, Confidence::High);
        assert_eq!(
            findings[0]
                .evidence
                .detachment
                .as_ref()
                .unwrap()
                .corroborator,
            DetachmentCorroborator::AncestryChain
        );
        assert!(findings[0].explanation.contains("validated ancestry chain"));
    }

    #[test]
    fn memory_corroboration_yields_medium_confidence() {
        let mut samples = detached_samples(0.0, 1_024);
        samples[10].2 = DEFAULT_MIN_MEMORY_BYTES;
        let history = detached_history(&samples);
        let rows = detached_rows(1);
        let session = detached_session(&[42, 50], Some(0));
        let (findings, _) = run_detached(&history, &rows, &session, 302_400);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].confidence, Confidence::Medium);
        assert_eq!(
            findings[0]
                .evidence
                .detachment
                .as_ref()
                .unwrap()
                .corroborator,
            DetachmentCorroborator::Memory
        );
    }

    #[test]
    fn sub_threshold_runs_produce_named_rejections() {
        let rows = detached_rows(1);
        let session = detached_session(&[42, 50], Some(0));

        let single = detached_history(&[(300_000, 0.0, 1_024)]);
        assert_eq!(
            rejection_for(&single, &rows, &session, 302_400),
            RejectionReason::DetachedRunTooShort
        );

        let short_run = detached_history(&detached_samples(0.0, 1_024)[..12]);
        assert_eq!(
            rejection_for(&short_run, &rows, &session, 55_440),
            RejectionReason::DetachedSpanTooShort
        );

        let sparse: Vec<(u64, f32, u64)> = (0..12).map(|i| (i * 30_000, 0.0, 1_024)).collect();
        assert_eq!(
            rejection_for(&detached_history(&sparse), &rows, &session, 330_000),
            RejectionReason::DetachedRunTooShort
        );
    }

    #[test]
    fn a_run_counts_only_wrapper_scans_ending_at_the_newest() {
        let rows = detached_rows(1);
        let session = detached_session(&[42, 50], Some(0));
        // Sixty interactive scans with busy CPU, then one wrapper scan.
        let mut history = ProcessHistory::with_limits(HistoryLimits {
            max_observations_per_process: 100,
            ..Default::default()
        });
        for (time, _, memory) in detached_samples(0.0, 1_024) {
            history.record_scan(time, &[process(2.5, memory)]);
        }
        history.mark_non_interactive_wrapper((42, 1), 302_400);
        assert_eq!(
            rejection_for(&history, &rows, &session, 302_400),
            RejectionReason::DetachedRunTooShort
        );

        // An unmarked scan in the middle resets the run to the scans after it.
        let mut history = ProcessHistory::with_limits(HistoryLimits {
            max_observations_per_process: 100,
            ..Default::default()
        });
        for (index, (time, _, memory)) in detached_samples(0.0, 1_024).into_iter().enumerate() {
            history.record_scan(time, &[process(2.5, memory)]);
            if index != 30 {
                history.mark_non_interactive_wrapper((42, 1), time);
            }
        }
        assert_eq!(
            rejection_for(&history, &rows, &session, 302_400),
            RejectionReason::DetachedSpanTooShort
        );

        // A newest scan that is not a wrapper scan leaves no run at all.
        let mut history = detached_history(&detached_samples(0.0, 1_024));
        history.record_scan(307_440, &[process(0.0, 1_024)]);
        assert_eq!(
            rejection_for(&history, &rows, &session, 307_440),
            RejectionReason::DetachedRunTooShort
        );
    }

    #[test]
    fn detached_without_corroboration_is_rejected() {
        let history = detached_history(&detached_samples(0.0, 1_024));
        let rows = detached_rows(1);
        let session = detached_session(&[42, 50], Some(0));
        assert_eq!(
            rejection_for(&history, &rows, &session, 302_400),
            RejectionReason::NoDetachedCorroborator
        );
    }

    #[test]
    fn unknown_attachment_is_never_detached() {
        let history = detached_history(&detached_samples(2.5, DEFAULT_MIN_MEMORY_BYTES));
        let rows = detached_rows(1);

        let no_session = BTreeMap::new();
        assert_eq!(
            rejection_for(&history, &rows, &no_session, 302_400),
            RejectionReason::AttachmentUnknown(AttachmentGap::MissingSessionEvidence)
        );

        let mut incomplete_rows = rows.clone();
        incomplete_rows.insert(
            (42, 1),
            provenance(42, 1, Some(501), ParentContext::PidOnly(50), "worker"),
        );
        assert_eq!(
            rejection_for(
                &history,
                &incomplete_rows,
                &detached_session(&[42], Some(0)),
                300_000
            ),
            RejectionReason::AttachmentUnknown(AttachmentGap::AncestryIncomplete)
        );

        let mut cycle_rows = BTreeMap::new();
        cycle_rows.insert(
            (42, 1),
            provenance(
                42,
                1,
                Some(501),
                ParentContext::Resolved {
                    pid: 50,
                    start_time_secs: 1,
                },
                "worker",
            ),
        );
        cycle_rows.insert(
            (50, 1),
            provenance(
                50,
                1,
                Some(501),
                ParentContext::Resolved {
                    pid: 42,
                    start_time_secs: 1,
                },
                "helper",
            ),
        );
        assert_eq!(
            rejection_for(
                &history,
                &cycle_rows,
                &detached_session(&[42, 50], Some(0)),
                300_000
            ),
            RejectionReason::AttachmentUnknown(AttachmentGap::AncestryCycle)
        );
    }

    #[test]
    fn deep_ancestry_is_rejected_not_reported() {
        let history = detached_history(&detached_samples(2.5, DEFAULT_MIN_MEMORY_BYTES));
        let mut rows = Vec::new();
        let depth = crate::eligibility::MAX_ANCESTRY_DEPTH + 1;
        for i in 0..depth {
            let pid = 50 + i;
            rows.push(provenance(
                pid,
                1,
                Some(501),
                ParentContext::Resolved {
                    pid: pid + 1,
                    start_time_secs: 1,
                },
                "helper",
            ));
        }
        rows.push(provenance(
            42,
            1,
            Some(501),
            ParentContext::Resolved {
                pid: 50,
                start_time_secs: 1,
            },
            "worker",
        ));
        let session: BTreeMap<_, _> = rows
            .iter()
            .map(|row| {
                (
                    row.identity(),
                    SessionEvidence {
                        pid: row.pid,
                        start_time_secs: 1,
                        pgrp: None,
                        session: None,
                        tty: Some(0),
                        tpgid: None,
                    },
                )
            })
            .collect();
        assert_eq!(
            rejection_for(&history, &scan(rows), &session, 302_400),
            RejectionReason::AttachmentUnknown(AttachmentGap::AncestryTooDeep)
        );
    }

    #[test]
    fn interactive_processes_are_not_detached_but_shell_wrappers_are() {
        let samples = detached_samples(2.5, DEFAULT_MIN_MEMORY_BYTES);
        let history = detached_history(&samples);
        let rows = detached_rows(1);

        assert_eq!(
            rejection_for(
                &history,
                &rows,
                &detached_session(&[42, 50], Some(1)),
                300_000
            ),
            RejectionReason::NotReportable(vec![
                ReportReason::InteractiveTerminal,
                ReportReason::InteractiveAncestorTerminal,
                ReportReason::AncestorTerminalProgram,
            ])
        );

        // launchd -> zsh -> worker, no terminal anywhere: the shell marks the
        // chain as suspicious rather than excusing it.
        let mut wrapped = BTreeMap::new();
        wrapped.insert(
            (42, 1),
            provenance(
                42,
                1,
                Some(501),
                ParentContext::Resolved {
                    pid: 50,
                    start_time_secs: 1,
                },
                "worker",
            ),
        );
        wrapped.insert(
            (50, 1),
            provenance(50, 1, Some(501), ParentContext::NoParent, "zsh"),
        );
        let (findings, _) = run_detached(
            &history,
            &wrapped,
            &detached_session(&[42, 50], Some(0)),
            302_400,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id.reference(), "42-1-detached");
    }

    #[test]
    fn regression_fixture_yields_one_detached_finding() {
        // launchd -> Claude host -> Claude worker -> zsh -> Python server,
        // with no controlling terminal anywhere in the chain.
        let mut rows = BTreeMap::new();
        rows.insert(
            (42, 1),
            provenance(
                42,
                1,
                Some(501),
                ParentContext::Resolved {
                    pid: 53,
                    start_time_secs: 1,
                },
                "python3",
            ),
        );
        for (pid, parent, program) in [
            (53, 52, "zsh"),
            (52, 51, "claude"),
            (51, 50, "claude"),
            (50, 0, "launchd"),
        ] {
            let parent = if parent == 0 {
                ParentContext::NoParent
            } else {
                ParentContext::Resolved {
                    pid: parent,
                    start_time_secs: 1,
                }
            };
            rows.insert((pid, 1), provenance(pid, 1, Some(501), parent, program));
        }
        let history = detached_history(&detached_samples(2.5, DEFAULT_MIN_MEMORY_BYTES));
        let session = detached_session(&[42, 50, 51, 52, 53], Some(0));

        let (findings, _) = run_detached(&history, &rows, &session, 302_400);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id.reference(), "42-1-detached");
    }

    #[test]
    fn normal_launchd_service_stays_silent() {
        let history = detached_history(&detached_samples(2.5, DEFAULT_MIN_MEMORY_BYTES));
        // A launchd agent with no shell anywhere in its chain is normal.
        let rows = scan(vec![
            provenance(
                42,
                1,
                Some(501),
                ParentContext::Resolved {
                    pid: 50,
                    start_time_secs: 1,
                },
                "agent",
            ),
            provenance(50, 1, Some(501), ParentContext::NoParent, "launchd"),
        ]);
        let session = detached_session(&[42, 50], Some(0));
        assert_eq!(
            rejection_for(&history, &rows, &session, 302_400),
            RejectionReason::NoShellWrapper
        );
        assert_eq!(
            rejection_for(&history, &rows, &BTreeMap::new(), 302_400),
            RejectionReason::AttachmentUnknown(AttachmentGap::MissingSessionEvidence)
        );
    }

    #[test]
    fn privileged_owner_is_not_reportable_as_detached() {
        let history = detached_history(&detached_samples(2.5, DEFAULT_MIN_MEMORY_BYTES));
        let mut rows = detached_rows(1);
        rows.insert(
            (42, 1),
            provenance(42, 1, Some(0), ParentContext::NoParent, "worker"),
        );
        let session = detached_session(&[42], Some(0));
        assert_eq!(
            rejection_for(&history, &rows, &session, 302_400),
            RejectionReason::NotReportable(vec![
                ReportReason::PrivilegedOwner,
                ReportReason::SystemOwner,
            ])
        );
    }

    #[test]
    fn reused_pid_cannot_inherit_a_detached_run() {
        let mut history = ProcessHistory::with_limits(HistoryLimits {
            max_observations_per_process: 100,
            ..Default::default()
        });
        for &(time, cpu, memory) in &detached_samples(0.0, 1_024) {
            let mut old = process(cpu, memory);
            old.start_time_secs = 1_000;
            history.record_scan(time, &[old]);
        }
        let mut rows = BTreeMap::new();
        rows.insert(
            (42, 1_000),
            provenance(
                42,
                1_000,
                Some(501),
                ParentContext::Resolved {
                    pid: 50,
                    start_time_secs: 1,
                },
                "worker",
            ),
        );
        rows.insert(
            (50, 1),
            provenance(50, 1, Some(501), ParentContext::NoParent, "zsh"),
        );
        let mut reuse = process(0.0, 1_024);
        reuse.start_time_secs = 2_000;
        history.record_scan(302_405, &[reuse.clone()]);
        history.record_scan(302_410, &[reuse]);
        rows.insert(
            (42, 2_000),
            provenance(
                42,
                2_000,
                Some(501),
                ParentContext::Resolved {
                    pid: 50,
                    start_time_secs: 1,
                },
                "worker",
            ),
        );
        let session: BTreeMap<_, _> = rows
            .keys()
            .map(|identity| {
                (
                    *identity,
                    SessionEvidence {
                        pid: identity.0,
                        start_time_secs: identity.1,
                        pgrp: None,
                        session: None,
                        tty: Some(0),
                        tpgid: None,
                    },
                )
            })
            .collect();
        let (findings, records) = run_detached(&history, &rows, &session, 302_410);
        assert!(findings.is_empty(), "{findings:?}");
        let reused = records
            .iter()
            .find(|record| record.identity == (42, 2_000))
            .unwrap();
        assert_eq!(
            reused.outcome,
            EvaluationOutcome::Rejected(RejectionReason::DetachedRunTooShort)
        );
    }

    #[test]
    fn detached_evaluation_is_deterministic_and_bounded() {
        let history = detached_history(&detached_samples(2.5, DEFAULT_MIN_MEMORY_BYTES));
        let rows = detached_rows(3);
        let session = detached_session(&[42, 50, 51, 52], Some(0));
        let first = run_detached(&history, &rows, &session, 302_400);
        assert_eq!(first, run_detached(&history, &rows, &session, 302_400));
        assert_eq!(first.1.len(), rows.len());
        assert!(
            first
                .1
                .iter()
                .all(|record| record.kind == FindingKind::Detached)
        );
    }

    mod tree_detector {
        use super::*;
        use crate::provenance::ParentContext;
        use crate::session::SessionEvidence;
        use std::collections::BTreeMap;

        pub(super) const HOST: (u32, u64) = (100, 10);
        pub(super) const LAUNCHD: (u32, u64) = (1, 1);
        // Stage-02 coverage times: seven ticks spanning 120 s, the tree span floor.
        pub(super) const TIMES: [u64; 7] = [0, 1, 24_001, 48_001, 72_001, 96_001, 120_001];
        pub(super) const HOST_BYTES: u64 = 14 * 1_048_576 + 512 * 1024;
        pub(super) const WORKER_BYTES: u64 = 199 * 1_048_576 + 512 * 1024;
        pub(super) const CHILD_BYTES: u64 = 1_048_576;

        pub(super) fn parent_of(identity: (u32, u64)) -> ParentContext {
            ParentContext::Resolved {
                pid: identity.0,
                start_time_secs: identity.1,
            }
        }

        pub(super) fn row(
            pid: u32,
            start: u64,
            owner_uid: u32,
            parent: ParentContext,
            program: &str,
        ) -> ProcessProvenance {
            ProcessProvenance {
                pid,
                start_time_secs: start,
                executable: None,
                program: Some(program.into()),
                owner_uid: Some(owner_uid),
                service: None,
                listeners: None,
                parent,
            }
        }

        pub(super) fn scan(
            rows: Vec<ProcessProvenance>,
        ) -> BTreeMap<(u32, u64), ProcessProvenance> {
            rows.into_iter().map(|row| (row.identity(), row)).collect()
        }

        pub(super) fn no_terminal(identity: (u32, u64)) -> SessionEvidence {
            SessionEvidence {
                pid: identity.0,
                start_time_secs: identity.1,
                pgrp: Some(1),
                session: Some(1),
                tty: Some(0),
                tpgid: Some(1),
            }
        }

        pub(super) fn session(rows: Vec<SessionEvidence>) -> BTreeMap<(u32, u64), SessionEvidence> {
            rows.into_iter().map(|row| (row.identity(), row)).collect()
        }

        pub(super) fn snapshot(identity: (u32, u64), cpu: f32, memory: u64) -> ProcessSnapshot {
            ProcessSnapshot {
                pid: identity.0,
                parent_pid: None,
                name: "worker".into(),
                cpu_usage_percent: cpu,
                memory_bytes: memory,
                start_time_secs: identity.1,
            }
        }

        pub(super) fn history(
            members: &[(u32, u64)],
            ticks: &[(u64, Vec<(f32, u64)>)],
        ) -> ProcessHistory {
            let mut h = ProcessHistory::new();
            for &(time, ref values) in ticks {
                let processes: Vec<_> = members
                    .iter()
                    .zip(values)
                    .map(|(&(pid, start), &(cpu, memory))| snapshot((pid, start), cpu, memory))
                    .collect();
                h.record_scan(time, &processes);
            }
            h
        }

        pub(super) fn idle_ticks(memories: &[u64]) -> Vec<(u64, Vec<(f32, u64)>)> {
            TIMES
                .iter()
                .map(|&time| (time, memories.iter().map(|&bytes| (0.1, bytes)).collect()))
                .collect()
        }

        fn evaluate_at(
            h: &ProcessHistory,
            rows: &BTreeMap<(u32, u64), ProcessProvenance>,
            s: &BTreeMap<(u32, u64), SessionEvidence>,
            now_ms: u64,
        ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
            let view = EvaluationView {
                history: h,
                provenance: rows,
                session: s,
                monitor: None,
                now_ms,
            };
            IdleProcessTreeDetector.evaluate(&view, &DetectorConfig::default())
        }

        fn evaluate(
            h: &ProcessHistory,
            rows: &BTreeMap<(u32, u64), ProcessProvenance>,
            s: &BTreeMap<(u32, u64), SessionEvidence>,
        ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
            evaluate_at(h, rows, s, 120_001)
        }

        pub(super) fn rejection(
            records: &[EvaluationRecord],
            identity: (u32, u64),
        ) -> Option<&RejectionReason> {
            records
                .iter()
                .find(|record| record.identity == identity)
                .and_then(|record| match &record.outcome {
                    EvaluationOutcome::Rejected(reason) => Some(reason),
                    EvaluationOutcome::Reported { .. } => None,
                })
        }

        fn acceptance_members() -> Vec<(u32, u64)> {
            let mut members = vec![HOST, (101, 11)];
            members.extend((102..=106).map(|pid| (pid, 12)));
            members
        }

        fn acceptance_rows() -> Vec<ProcessProvenance> {
            let mut rows = vec![
                row(1, 1, 0, ParentContext::NoParent, "launchd"),
                row(100, 10, 501, parent_of(LAUNCHD), "claude"),
                row(101, 11, 501, parent_of(HOST), "worker"),
            ];
            rows.extend((102..=106).map(|pid| row(pid, 12, 501, parent_of((101, 11)), "mcp")));
            rows
        }

        #[test]
        fn acceptance_fixture_reports_one_tree_and_no_individual_memory() {
            let members = acceptance_members();
            let memories = [
                HOST_BYTES,
                WORKER_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
            ];
            let h = history(&members, &idle_ticks(&memories));
            let rows = scan(acceptance_rows());
            let s = session(vec![no_terminal(LAUNCHD), no_terminal(HOST)]);
            let (findings, records) = evaluate(&h, &rows, &s);

            assert_eq!(findings.len(), 1, "{findings:?}");
            let finding = &findings[0];
            assert_eq!(
                finding.id,
                FindingId {
                    pid: 100,
                    start_time_secs: 10,
                    kind: FindingKind::MemoryTree
                }
            );
            // The first sample is cold, so one of the seven ticks lacks CPU.
            assert_eq!(finding.confidence, Confidence::Medium);
            assert_eq!(finding.evidence.sample_count, 7);
            assert_eq!(finding.evidence.span_ms, 120_001);
            assert_eq!(finding.evidence.tree.as_ref().unwrap().member_count, 7);
            assert_eq!(finding.evidence.tree.as_ref().unwrap().root_children, 1);
            let summed: u64 = memories.iter().sum();
            assert_eq!(
                finding.evidence.memory.as_ref().unwrap().latest_bytes,
                summed
            );
            assert!(summed >= DEFAULT_MIN_TREE_MEMORY_BYTES);
            assert!(
                memories
                    .iter()
                    .all(|&bytes| bytes < DEFAULT_MIN_MEMORY_BYTES)
            );
            assert!(finding.explanation.len() < 160);
            assert!(!finding.explanation.contains("worker"));
            assert!(rejection(&records, HOST).is_none());

            let view = EvaluationView {
                history: &h,
                provenance: &rows,
                session: &s,
                monitor: None,
                now_ms: 120_001,
            };
            let (individual, _) = IdleMemoryDetector.evaluate(&view, &DetectorConfig::default());
            assert!(individual.is_empty(), "{individual:?}");
        }

        #[test]
        fn reparented_member_shortens_the_reported_tree() {
            let members = acceptance_members();
            let memories = [
                HOST_BYTES,
                WORKER_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
            ];
            // The shared helper leaves `parent_pid` unset; build scans with real
            // parent pids so coverage can observe one member being reparented.
            let build = |reparent: bool| {
                let mut h = ProcessHistory::new();
                for (index, &time) in TIMES.iter().enumerate() {
                    let processes: Vec<_> = members
                        .iter()
                        .zip(memories)
                        .enumerate()
                        .map(|(member_index, (&identity, bytes))| ProcessSnapshot {
                            pid: identity.0,
                            parent_pid: if reparent
                                && member_index == members.len() - 1
                                && index >= 4
                            {
                                Some(999)
                            } else {
                                Some(101)
                            },
                            name: "worker".into(),
                            cpu_usage_percent: 0.1,
                            memory_bytes: bytes,
                            start_time_secs: identity.1,
                        })
                        .collect();
                    h.record_scan(time, &processes);
                }
                h
            };
            let rows = scan(acceptance_rows());
            let s = session(vec![no_terminal(LAUNCHD), no_terminal(HOST)]);

            let (stable, _) = evaluate(&build(false), &rows, &s);
            assert_eq!(stable.len(), 1, "{stable:?}");

            let (findings, records) = evaluate(&build(true), &rows, &s);
            assert!(
                findings.is_empty() || findings[0].evidence.span_ms < stable[0].evidence.span_ms,
                "{findings:?}"
            );
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::TreeSpanTooShort)
            );
        }

        #[test]
        fn invalid_cpu_sample_does_not_refresh_staleness() {
            let members = acceptance_members();
            let memories = [
                HOST_BYTES,
                WORKER_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
            ];
            let mut ticks = idle_ticks(&memories);
            // Past the staleness bound, one member's CPU is not finite: the tick
            // must not refresh the idle evidence.
            ticks.push((
                200_000,
                memories.iter().map(|&bytes| (0.1, bytes)).collect(),
            ));
            ticks.last_mut().expect("pushed").1[3].0 = f32::NAN;
            let h = history(&members, &ticks);
            let rows = scan(acceptance_rows());
            let s = session(vec![no_terminal(LAUNCHD), no_terminal(HOST)]);

            let (findings, records) = evaluate_at(&h, &rows, &s, 200_000);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::StaleObservation)
            );
        }

        #[test]
        fn cold_first_tick_does_not_lengthen_cpu_span() {
            let members = acceptance_members();
            let memories = [
                HOST_BYTES,
                WORKER_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
            ];
            let times = [0, 119_995, 119_996, 119_997, 119_998, 119_999, 120_000];
            let ticks: Vec<_> = times
                .iter()
                .map(|&time| (time, memories.iter().map(|&bytes| (0.1, bytes)).collect()))
                .collect();
            let h = history(&members, &ticks);
            let rows = scan(acceptance_rows());
            let s = session(vec![no_terminal(LAUNCHD), no_terminal(HOST)]);

            let (findings, records) = evaluate_at(&h, &rows, &s, 120_000);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::TreeSpanTooShort)
            );
        }

        #[test]
        fn root_with_six_children_is_reported_once() {
            let members: Vec<_> = (200..=206).map(|pid| (pid, 20)).collect();
            let mut rows = vec![row(200, 20, 501, ParentContext::NoParent, "worker")];
            rows.extend((201..=206).map(|pid| row(pid, 20, 501, parent_of((200, 20)), "worker")));
            let rows = scan(rows);
            let s = BTreeMap::new();
            let h = history(&members, &idle_ticks(&[24 * 1_048_576; 7]));
            let (findings, records) = evaluate(&h, &rows, &s);

            assert_eq!(findings.len(), 1, "{findings:?}");
            let evidence = &findings[0].evidence;
            assert_eq!(evidence.tree.as_ref().unwrap().member_count, 7);
            assert_eq!(evidence.tree.as_ref().unwrap().root_children, 6);
            assert_eq!(
                evidence.memory.as_ref().unwrap().latest_bytes,
                168 * 1_048_576
            );
            assert!(
                records
                    .iter()
                    .filter(|record| matches!(record.outcome, EvaluationOutcome::Reported { .. }))
                    .count()
                    == 1
            );
        }

        #[test]
        fn busy_tree_is_rejected_by_cpu() {
            let members = acceptance_members();
            let mut ticks = idle_ticks(&[
                HOST_BYTES,
                WORKER_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
            ]);
            ticks[3].1[1].0 = 5.0;
            let h = history(&members, &ticks);
            let rows = scan(acceptance_rows());
            let (findings, records) = evaluate(&h, &rows, &BTreeMap::new());

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::CpuAboveIdleCeiling)
            );
        }

        #[test]
        fn launchd_own_uid_zero_children_produce_no_root() {
            let members = [(10, 20), (11, 21)];
            let rows = scan(vec![
                row(1, 1, 0, ParentContext::NoParent, "launchd"),
                row(10, 20, 0, parent_of(LAUNCHD), "daemon"),
                row(11, 21, 0, parent_of(LAUNCHD), "daemon"),
            ]);
            let h = history(&members, &idle_ticks(&[100 * 1_048_576; 2]));
            let (findings, records) = evaluate(&h, &rows, &BTreeMap::new());

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, (10, 20)),
                Some(&RejectionReason::NotARoot)
            );
            assert_eq!(
                rejection(&records, (11, 21)),
                Some(&RejectionReason::NotARoot)
            );
        }

        #[test]
        fn pid_only_parent_truncates_the_subtree() {
            let members = [HOST, (101, 11)];
            let rows = scan(vec![
                row(100, 10, 501, ParentContext::NoParent, "worker"),
                row(101, 11, 501, ParentContext::PidOnly(100), "worker"),
            ]);
            let h = history(&members, &idle_ticks(&[100 * 1_048_576; 2]));
            let (findings, records) = evaluate(&h, &rows, &BTreeMap::new());

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::TreeTooSmall)
            );
        }

        #[test]
        fn reused_pid_is_a_distinct_node() {
            let members = [HOST, (101, 20), (101, 21), (102, 30), (103, 31)];
            let rows = scan(vec![
                row(100, 10, 501, ParentContext::NoParent, "worker"),
                row(101, 20, 501, parent_of(HOST), "worker"),
                row(101, 21, 501, parent_of(HOST), "worker"),
                row(102, 30, 501, parent_of((101, 20)), "worker"),
                row(103, 31, 501, parent_of((101, 21)), "worker"),
            ]);
            let h = history(&members, &idle_ticks(&[40 * 1_048_576; 5]));
            let (findings, records) = evaluate(&h, &rows, &BTreeMap::new());

            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].evidence.tree.as_ref().unwrap().member_count, 5);
            assert_eq!(
                rejection(&records, (101, 20)),
                Some(&RejectionReason::NotARoot)
            );
            assert_eq!(
                rejection(&records, (101, 21)),
                Some(&RejectionReason::NotARoot)
            );
        }

        #[test]
        fn undersized_tree_has_no_finding() {
            let members = [HOST, (101, 11)];
            let rows = scan(vec![
                row(100, 10, 501, ParentContext::NoParent, "worker"),
                row(101, 11, 501, parent_of(HOST), "worker"),
            ]);
            let h = history(&members, &idle_ticks(&[200 * 1_048_576; 2]));
            let (findings, records) = evaluate(&h, &rows, &BTreeMap::new());

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::TreeTooSmall)
            );
        }

        #[test]
        fn short_tree_span_has_no_finding() {
            let members = acceptance_members();
            let ticks = idle_ticks(&[
                HOST_BYTES,
                WORKER_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
            ])[..3]
                .to_vec();
            let h = history(&members, &ticks);
            let rows = scan(acceptance_rows());
            let (findings, records) = evaluate_at(&h, &rows, &BTreeMap::new(), 24_001);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::TreeSpanTooShort)
            );
        }

        #[test]
        fn missing_tree_cpu_has_no_finding() {
            let members = acceptance_members();
            let times = [0_u64, 24_001, 48_001, 72_001, 96_001, 120_001, 144_001];
            let memories = [
                HOST_BYTES,
                WORKER_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
            ];
            // The valid CPU ticks still span the floor; too few of them is the
            // reason this tree has no finding.
            let mut ticks: Vec<(u64, Vec<(f32, u64)>)> = times
                .iter()
                .map(|&time| (time, memories.iter().map(|&bytes| (0.1, bytes)).collect()))
                .collect();
            ticks[2].1[1].0 = f32::NAN;
            ticks[3].1[1].0 = f32::NAN;
            let h = history(&members, &ticks);
            let rows = scan(acceptance_rows());
            let (findings, records) = evaluate_at(&h, &rows, &BTreeMap::new(), 144_001);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::TreeCpuIncomplete)
            );
        }

        #[test]
        fn one_incomplete_cpu_tick_caps_confidence() {
            let members = acceptance_members();
            let memories = [
                HOST_BYTES,
                WORKER_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
            ];
            let mut ticks = idle_ticks(&memories);
            ticks.push((
                144_001,
                memories.iter().map(|&bytes| (0.1, bytes)).collect(),
            ));
            ticks[2].1[1].0 = f32::NAN;
            let h = history(&members, &ticks);
            let rows = scan(acceptance_rows());
            let s = session(vec![no_terminal(LAUNCHD), no_terminal(HOST)]);
            let (findings, _) = evaluate_at(&h, &rows, &s, 144_001);

            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].confidence, Confidence::Medium);
            assert_eq!(findings[0].evidence.cpu.as_ref().unwrap().valid_samples, 6);
        }

        #[test]
        fn tree_kind_is_not_action_eligible() {
            assert!(!FindingKind::MemoryTree.action_eligible());
        }
    }

    mod abandonment_detector {
        use super::tree_detector::{
            CHILD_BYTES, HOST, HOST_BYTES, LAUNCHD, TIMES, idle_ticks, no_terminal, parent_of,
            rejection, row, scan, session, snapshot,
        };
        use super::*;
        use crate::provenance::ParentContext;
        use crate::session::SessionEvidence;
        use crate::tree::OverlapDecision;
        use std::collections::BTreeMap;

        // Start times are seconds; observation timestamps are milliseconds. A
        // shift keeps the seven-tick window fresh while making the root old.
        const SHIFT_MS: u64 = 4_000_000;
        const OLD_PARENT: (u32, u64) = (50, 5);
        const CHANGE_AT: usize = 3;

        // (identity, parent PID before, parent PID after, first and last tick present)
        type SampleRow = ((u32, u64), Option<u32>, Option<u32>, usize, usize);

        fn memories() -> [u64; 4] {
            // Row order: the exited parent first, then the subtree root.
            [CHILD_BYTES, HOST_BYTES, CHILD_BYTES, CHILD_BYTES]
        }

        fn shifted(ticks: Vec<(u64, Vec<(f32, u64)>)>) -> Vec<(u64, Vec<(f32, u64)>)> {
            ticks
                .into_iter()
                .map(|(time, values)| (time + SHIFT_MS, values))
                .collect()
        }

        fn now_ms() -> u64 {
            TIMES[TIMES.len() - 1] + SHIFT_MS
        }

        fn samples(change_at: usize) -> Vec<SampleRow> {
            let last = TIMES.len() - 1;
            vec![
                (OLD_PARENT, None, None, 0, change_at - 1),
                (HOST, Some(50), Some(1), 0, last),
                ((101, 11), Some(100), Some(100), 0, last),
                ((102, 12), Some(100), Some(100), 0, last),
            ]
        }

        fn history(
            rows: &[SampleRow],
            ticks: &[(u64, Vec<(f32, u64)>)],
            change_at: usize,
        ) -> ProcessHistory {
            let mut h = ProcessHistory::new();
            for (index, &(time, ref values)) in ticks.iter().enumerate() {
                let processes: Vec<_> = rows
                    .iter()
                    .zip(values)
                    .filter(|&(&(_, _, _, first, last), _)| (first..=last).contains(&index))
                    .map(
                        |(&(identity, before, after, _, _), &(cpu, memory))| ProcessSnapshot {
                            parent_pid: if index >= change_at { after } else { before },
                            ..snapshot(identity, cpu, memory)
                        },
                    )
                    .collect();
                h.record_scan(time, &processes);
            }
            h
        }

        fn provenance_rows() -> BTreeMap<(u32, u64), ProcessProvenance> {
            scan(vec![
                row(1, 1, 0, ParentContext::NoParent, "launchd"),
                row(100, 10, 501, parent_of(LAUNCHD), "claude"),
                row(101, 11, 501, parent_of(HOST), "worker"),
                row(102, 12, 501, parent_of(HOST), "worker"),
            ])
        }

        fn sessions() -> BTreeMap<(u32, u64), SessionEvidence> {
            session(vec![
                no_terminal(LAUNCHD),
                no_terminal(HOST),
                no_terminal((101, 11)),
                no_terminal((102, 12)),
            ])
        }

        fn evaluate_at(
            h: &ProcessHistory,
            rows: &BTreeMap<(u32, u64), ProcessProvenance>,
            s: &BTreeMap<(u32, u64), SessionEvidence>,
            now: u64,
        ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
            let view = EvaluationView {
                history: h,
                provenance: rows,
                session: s,
                monitor: None,
                now_ms: now,
            };
            IdleAbandonmentDetector.evaluate(&view, &DetectorConfig::default())
        }

        fn evaluate(
            h: &ProcessHistory,
            rows: &BTreeMap<(u32, u64), ProcessProvenance>,
            s: &BTreeMap<(u32, u64), SessionEvidence>,
        ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
            evaluate_at(h, rows, s, now_ms())
        }

        #[test]
        fn duplicate_tick_uses_latest_member_sample() {
            let mut ticks = shifted(idle_ticks(&memories()));
            let mut duplicate = ticks[4].clone();
            ticks[4].1[2].0 = 85.0;
            duplicate.1[2].0 = 0.1;
            ticks.insert(5, duplicate);
            let mut rows = samples(CHANGE_AT);
            for row in &mut rows[1..] {
                row.4 += 1;
            }
            let h = history(&rows, &ticks, CHANGE_AT);
            let (findings, _) = evaluate(&h, &provenance_rows(), &sessions());
            assert_eq!(findings.len(), 1, "{findings:?}");
        }

        #[test]
        fn stale_complete_cpu_ticks_reject_tree() {
            let mut ticks = shifted(idle_ticks(&memories()));
            for tick in &mut ticks[5..] {
                tick.1[2].0 = f32::NAN;
            }
            let h = history(&samples(CHANGE_AT), &ticks, CHANGE_AT);
            let (findings, records) = evaluate(&h, &provenance_rows(), &sessions());
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::StaleObservation)
            );
        }

        #[test]
        fn interactive_descendant_rejects_tree() {
            let h = history(
                &samples(CHANGE_AT),
                &shifted(idle_ticks(&memories())),
                CHANGE_AT,
            );
            let mut s = sessions();
            s.get_mut(&(101, 11)).unwrap().tty = Some(3);
            let (findings, records) = evaluate(&h, &provenance_rows(), &s);
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::ActiveContext)
            );
        }

        #[test]
        fn busy_member_on_incomplete_tick_rejects_tree() {
            let mut ticks = shifted(idle_ticks(&memories()));
            let last = ticks.last_mut().unwrap();
            last.1[2].0 = 85.0;
            last.1[3].0 = f32::NAN;
            let h = history(&samples(CHANGE_AT), &ticks, CHANGE_AT);
            let (findings, records) = evaluate(&h, &provenance_rows(), &sessions());
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::BusyDescendant)
            );
        }

        #[test]
        fn unresolved_same_parent_does_not_prove_change() {
            let h = history(
                &samples(CHANGE_AT),
                &shifted(idle_ticks(&memories())),
                CHANGE_AT,
            );
            let mut rows = provenance_rows();
            rows.get_mut(&HOST).unwrap().parent = ParentContext::PidOnly(50);
            let (findings, _) = evaluate(&h, &rows, &sessions());
            assert!(findings.is_empty(), "{findings:?}");
        }

        #[test]
        fn confidence_uses_cpu_coverage_after_history_wraps() {
            let rows = samples(CHANGE_AT)
                .into_iter()
                .map(|(id, before, after, first, _)| {
                    (
                        id,
                        before,
                        after,
                        first,
                        if id == OLD_PARENT { CHANGE_AT - 1 } else { 64 },
                    )
                })
                .collect::<Vec<_>>();
            let mut ticks = (0..65)
                .map(|i| {
                    (
                        SHIFT_MS + i * 5_000,
                        memories()
                            .iter()
                            .map(|&bytes| (0.1, bytes))
                            .collect::<Vec<_>>(),
                    )
                })
                .collect::<Vec<_>>();
            let now = ticks.last().unwrap().0;
            let (findings, _) = evaluate_at(
                &history(&rows, &ticks, CHANGE_AT),
                &provenance_rows(),
                &sessions(),
                now,
            );
            assert_eq!(findings[0].confidence, Confidence::High);
            ticks[32].1[2].0 = f32::NAN;
            let (findings, _) = evaluate_at(
                &history(&rows, &ticks, CHANGE_AT),
                &provenance_rows(),
                &sessions(),
                now,
            );
            assert_eq!(findings[0].confidence, Confidence::Medium);
        }

        #[test]
        fn parent_eviction_preserves_lifecycle_evidence() {
            let mut h = history(
                &samples(CHANGE_AT),
                &shifted(idle_ticks(&memories())),
                CHANGE_AT,
            );
            for (time, values) in shifted(idle_ticks(&memories())) {
                let processes: Vec<_> = samples(CHANGE_AT)
                    .iter()
                    .zip(values)
                    .skip(1)
                    .map(
                        |(&(identity, _, parent, _, _), (cpu, memory))| ProcessSnapshot {
                            parent_pid: parent,
                            ..snapshot(identity, cpu, memory)
                        },
                    )
                    .collect();
                h.record_scan(time + 700_000, &processes);
            }
            assert!(h.get(OLD_PARENT).is_none());
            let (findings, _) =
                evaluate_at(&h, &provenance_rows(), &sessions(), now_ms() + 700_000);
            assert_eq!(findings.len(), 1, "{findings:?}");
        }

        #[test]
        fn stale_reparented_tree_is_reported() {
            let h = history(
                &samples(CHANGE_AT),
                &shifted(idle_ticks(&memories())),
                CHANGE_AT,
            );
            let rows = provenance_rows();
            let (findings, records) = evaluate(&h, &rows, &sessions());

            assert_eq!(findings.len(), 1, "{findings:?}");
            let finding = &findings[0];
            assert_eq!(
                finding.id,
                FindingId {
                    pid: 100,
                    start_time_secs: 10,
                    kind: FindingKind::Abandoned
                }
            );
            assert_eq!(finding.confidence, Confidence::High);
            let evidence = finding.evidence.abandonment.as_ref().unwrap();
            for signal in [
                AbandonmentSignal::ParentIdentityChanged,
                AbandonmentSignal::ParentIdentityDisappeared,
                AbandonmentSignal::ProlongedLowActivity,
            ] {
                assert!(evidence.observed.contains(&signal), "{signal:?}");
            }
            assert_eq!(evidence.member_count, 3);
            assert_eq!(evidence.subtree_rss_bytes, HOST_BYTES + 2 * CHILD_BYTES);
            assert_eq!(evidence.observed_ticks, 7);
            assert_eq!(evidence.previous_parent_pid, Some(50));
            assert_eq!(
                evidence.parent_changed_at_ms,
                Some(TIMES[CHANGE_AT] + SHIFT_MS)
            );
            assert!(rejection(&records, HOST).is_none());
            for word in ["abandoned", "orphan", "kill", "SIGTERM", "safe"] {
                assert!(!finding.explanation.contains(word), "{word}");
            }
        }

        #[test]
        fn fresh_daemon_with_spare_worker_is_not_reported() {
            let young: (u32, u64) = (100, now_ms() / 1_000 - 10);
            let rows = scan(vec![
                row(1, 1, 0, ParentContext::NoParent, "launchd"),
                row(young.0, young.1, 501, parent_of(LAUNCHD), "claude"),
                row(101, 11, 501, parent_of(young), "worker"),
            ]);
            let samples = [
                (young, Some(1), Some(1), 0, 6),
                ((101, 11), Some(100), Some(100), 0, 6),
            ];
            let h = history(
                &samples,
                &shifted(idle_ticks(&[HOST_BYTES, CHILD_BYTES])),
                3,
            );
            let s = session(vec![no_terminal(LAUNCHD), no_terminal(young)]);
            let (findings, records) = evaluate(&h, &rows, &s);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, young),
                Some(&RejectionReason::RootYoungerThanFloor)
            );
        }

        #[test]
        fn launchd_supervised_service_is_not_reported() {
            let mut samples = samples(CHANGE_AT);
            samples[1].1 = Some(1);
            samples[1].2 = Some(1);
            let h = history(&samples, &shifted(idle_ticks(&memories())), CHANGE_AT);
            let (findings, records) = evaluate(&h, &provenance_rows(), &sessions());

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::SupervisedRoot)
            );
        }

        #[test]
        fn active_detached_session_is_not_reported() {
            let h = history(
                &samples(CHANGE_AT),
                &shifted(idle_ticks(&memories())),
                CHANGE_AT,
            );
            let rows = provenance_rows();
            let mut active = no_terminal(LAUNCHD);
            active.tty = Some(3);
            let s = session(vec![
                active,
                no_terminal(HOST),
                no_terminal((101, 11)),
                no_terminal((102, 12)),
            ]);
            let (findings, records) = evaluate(&h, &rows, &s);

            assert!(findings.is_empty(), "{findings:?}");
            // Positive terminal evidence suppresses report eligibility before
            // the detector's ActiveContext step can see it.
            assert!(matches!(
                rejection(&records, HOST),
                Some(RejectionReason::NotReportable(reasons))
                    if reasons.contains(&crate::advisory::ReportReason::InteractiveAncestorTerminal)
            ));
            // Only this tick is consulted: a detached current tick restores the finding.
            assert_eq!(evaluate(&h, &rows, &sessions()).0.len(), 1);
        }

        #[test]
        fn unknown_parent_caps_confidence() {
            let h = history(
                &samples(CHANGE_AT),
                &shifted(idle_ticks(&memories())),
                CHANGE_AT,
            );
            let mut rows = provenance_rows();
            rows.insert(HOST, row(100, 10, 501, ParentContext::PidOnly(1), "claude"));
            let (findings, _) = evaluate(&h, &rows, &sessions());

            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].confidence, Confidence::Medium);
            let evidence = findings[0].evidence.abandonment.as_ref().unwrap();
            assert!(
                evidence
                    .observed
                    .contains(&AbandonmentSignal::ParentIdentityChanged)
            );
            assert!(
                evidence
                    .observed
                    .contains(&AbandonmentSignal::ProlongedLowActivity)
            );
            assert!(
                !evidence
                    .observed
                    .contains(&AbandonmentSignal::ParentIdentityDisappeared)
            );
            assert!(
                evidence
                    .inferred
                    .contains(&AbandonmentSignal::AncestryUnresolved)
            );
            assert_eq!(
                evidence.contradictory,
                vec![AbandonmentSignal::AncestryUnresolved]
            );
        }

        #[test]
        fn incomplete_history_caps_confidence() {
            let mut ticks = shifted(idle_ticks(&memories()));
            ticks[4].1[2].0 = f32::NAN;
            let h = history(&samples(CHANGE_AT), &ticks, CHANGE_AT);
            let (findings, records) = evaluate(&h, &provenance_rows(), &sessions());

            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].confidence, Confidence::Medium);
            assert!(rejection(&records, HOST).is_none());
        }

        #[test]
        fn pid_reuse_does_not_inherit_a_parent_transition() {
            let mut samples = samples(CHANGE_AT);
            samples.push(((50, 6), None, None, CHANGE_AT, 6));
            samples[1].1 = Some(50);
            samples[1].2 = Some(50);
            let memories = [
                CHILD_BYTES,
                HOST_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
                CHILD_BYTES,
            ];
            let h = history(&samples, &shifted(idle_ticks(&memories)), CHANGE_AT);
            let mut rows = provenance_rows();
            rows.get_mut(&HOST).unwrap().parent = parent_of((50, 6));
            rows.insert((50, 6), row(50, 6, 0, parent_of(LAUNCHD), "parent"));
            let (findings, records) = evaluate(&h, &rows, &sessions());

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::LifecycleEvidenceMissing)
            );
            assert_eq!(h.get((50, 6)).unwrap().parent_transition(), (None, None));
        }

        #[test]
        fn daemon_restart_starts_without_lifecycle_evidence() {
            let rows = provenance_rows();
            let s = sessions();
            let empty = ProcessHistory::new();
            assert_eq!(
                rejection(&evaluate(&empty, &rows, &s).1, HOST),
                Some(&RejectionReason::NoHistoryRow)
            );
            let mut samples = samples(CHANGE_AT);
            samples[1].1 = Some(50);
            samples[1].2 = Some(50);
            let h = history(&samples, &shifted(idle_ticks(&memories())), CHANGE_AT);
            let (findings, records) = evaluate(&h, &rows, &s);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::LifecycleEvidenceMissing)
            );
        }

        #[test]
        fn observed_parent_exit_is_reported() {
            let change_at = 5;
            let h = history(
                &samples(change_at),
                &shifted(idle_ticks(&memories())),
                change_at,
            );
            let rows = provenance_rows();
            let (findings, _) = evaluate(&h, &rows, &sessions());

            assert_eq!(findings.len(), 1, "{findings:?}");
            let evidence = findings[0].evidence.abandonment.as_ref().unwrap();
            assert!(
                evidence
                    .observed
                    .contains(&AbandonmentSignal::ParentIdentityDisappeared)
            );
            assert_eq!(
                evidence.parent_changed_at_ms,
                Some(TIMES[change_at] + SHIFT_MS)
            );
            assert!(h.get(OLD_PARENT).unwrap().disappeared_at_ms.is_some());
            assert!(!rows.contains_key(&OLD_PARENT));
        }

        #[test]
        fn age_without_history_is_not_corroboration() {
            let memories = memories();
            let ticks: Vec<_> = [0, 60_000, 120_001]
                .iter()
                .map(|&time| {
                    (
                        time + SHIFT_MS,
                        memories.iter().map(|&bytes| (0.1, bytes)).collect(),
                    )
                })
                .collect();
            let mut samples = samples(CHANGE_AT);
            samples[1].1 = Some(50);
            samples[1].2 = Some(50);
            let h = history(&samples, &ticks, CHANGE_AT);
            let (findings, records) = evaluate(&h, &provenance_rows(), &sessions());

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::LifecycleEvidenceMissing)
            );
        }

        #[test]
        fn busy_descendant_is_rejected() {
            let mut ticks = shifted(idle_ticks(&memories()));
            ticks[6].1[2].0 = 5.0;
            let h = history(&samples(CHANGE_AT), &ticks, CHANGE_AT);
            let (findings, records) = evaluate(&h, &provenance_rows(), &sessions());

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, HOST),
                Some(&RejectionReason::BusyDescendant)
            );
        }

        #[test]
        fn nested_roots_collapse_to_the_outermost() {
            let samples = [
                (OLD_PARENT, None, None, 0, CHANGE_AT - 1),
                (HOST, Some(50), Some(1), 0, 6),
                ((101, 11), Some(50), Some(103), 0, 6),
                ((102, 12), Some(101), Some(101), 0, 6),
            ];
            let memories = [CHILD_BYTES, HOST_BYTES, CHILD_BYTES, CHILD_BYTES];
            let h = history(&samples, &shifted(idle_ticks(&memories)), CHANGE_AT);
            assert_eq!(
                h.get((101, 11)).unwrap().parent_transition(),
                (Some(50), Some(TIMES[CHANGE_AT] + SHIFT_MS))
            );
            let rows = scan(vec![
                row(1, 1, 0, ParentContext::NoParent, "launchd"),
                row(100, 10, 501, parent_of(LAUNCHD), "claude"),
                row(103, 13, 0, parent_of(HOST), "system"),
                row(101, 11, 501, parent_of((103, 13)), "worker"),
                row(102, 12, 501, parent_of((101, 11)), "worker"),
            ]);
            let s = session(vec![
                no_terminal(LAUNCHD),
                no_terminal(HOST),
                no_terminal((101, 11)),
            ]);
            let mut without_outer = rows.clone();
            without_outer.remove(&HOST);
            assert!(tree::select_roots(&without_outer, &s, None).contains(&(101, 11)));
            let (findings, records) = evaluate(&h, &rows, &s);

            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].id.identity(), HOST);
            assert_eq!(
                rejection(&records, (101, 11)),
                Some(&RejectionReason::NotARoot)
            );
        }

        #[test]
        fn abandonment_suppresses_tree_for_the_same_root() {
            let bare = || AdvisoryFinding {
                id: FindingId {
                    pid: 100,
                    start_time_secs: 10,
                    kind: FindingKind::MemoryTree,
                },
                confidence: Confidence::High,
                observed_at_ms: now_ms(),
                explanation: String::new(),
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
            };
            let tree = bare();
            let mut abandonment = bare();
            abandonment.id.kind = FindingKind::Abandoned;
            let mut findings = vec![tree.clone(), abandonment.clone()];
            let decisions = tree::suppress_overlaps(&mut findings, &provenance_rows());

            assert_eq!(findings, vec![abandonment.clone()]);
            assert_eq!(
                decisions,
                vec![OverlapDecision {
                    removed: tree.id,
                    kept: abandonment.id,
                }]
            );
        }

        #[test]
        fn abandonment_kind_is_not_action_eligible() {
            assert!(!FindingKind::Abandoned.action_eligible());
        }
    }

    mod generation_detector {
        use super::tree_detector::{TIMES, snapshot};
        use super::*;
        use crate::exe_family::{
            ExeVersion, ExecutableFamily, ExecutableObservation, ExecutableRole, LinkState,
        };
        use crate::provenance::ParentContext;
        use crate::session::SessionEvidence;

        const BASE_MS: u64 = 1_700_000_000_000;
        const NOW_MS: u64 = BASE_MS + 120_001;
        const START: u64 = 1_700_000_000 - 3_600;
        const OLDER: (u32, u64) = (100, START);
        const NEWER: (u32, u64) = (101, START);

        type Tick = (
            u64,
            Vec<(f32, u64)>,
            Vec<Option<ExecutableFamily>>,
            Vec<bool>,
        );

        fn family(version: &str) -> ExecutableFamily {
            ExecutableFamily {
                program_key: "claude".into(),
                install_key: Some("apps".into()),
                version: Some(ExeVersion(version.into())),
                role: ExecutableRole::Daemon,
                link_state: LinkState::Direct,
            }
        }

        fn families() -> Vec<Option<ExecutableFamily>> {
            vec![Some(family("2.1.330")), Some(family("2.1.332"))]
        }

        fn idle_ticks(families: Vec<Option<ExecutableFamily>>) -> Vec<Tick> {
            let count = families.len();
            TIMES
                .iter()
                .map(|&offset| {
                    (
                        offset,
                        vec![(0.1, 20); count],
                        families.clone(),
                        vec![false; count],
                    )
                })
                .collect()
        }

        fn history(members: &[(u32, u64)], ticks: &[Tick]) -> ProcessHistory {
            let mut h = ProcessHistory::new();
            for &(offset, ref values, ref families, ref missing) in ticks {
                let time = BASE_MS + offset;
                let processes: Vec<_> = members
                    .iter()
                    .zip(values)
                    .map(|(&identity, &(cpu, memory))| snapshot(identity, cpu, memory))
                    .collect();
                h.record_scan(time, &processes);
                let observations: BTreeMap<_, _> = members
                    .iter()
                    .zip(families)
                    .zip(missing)
                    .filter_map(|((&identity, family), &missing)| {
                        family.as_ref().map(|family| {
                            (
                                identity,
                                ExecutableObservation {
                                    family: family.clone(),
                                    missing,
                                },
                            )
                        })
                    })
                    .collect();
                h.observe_executables(time, &observations);
            }
            h
        }

        fn row(identity: (u32, u64)) -> ProcessProvenance {
            ProcessProvenance {
                pid: identity.0,
                start_time_secs: identity.1,
                executable: None,
                program: Some("claude".into()),
                owner_uid: Some(501),
                service: None,
                listeners: None,
                parent: ParentContext::NoParent,
            }
        }

        fn scan(rows: Vec<ProcessProvenance>) -> BTreeMap<(u32, u64), ProcessProvenance> {
            rows.into_iter().map(|row| (row.identity(), row)).collect()
        }

        fn session(members: &[(u32, u64)]) -> BTreeMap<(u32, u64), SessionEvidence> {
            members
                .iter()
                .map(|&identity| {
                    (
                        identity,
                        SessionEvidence {
                            pid: identity.0,
                            start_time_secs: identity.1,
                            pgrp: Some(1),
                            session: Some(1),
                            tty: Some(0),
                            tpgid: Some(1),
                        },
                    )
                })
                .collect()
        }

        fn evaluate(
            h: &ProcessHistory,
            rows: &BTreeMap<(u32, u64), ProcessProvenance>,
            s: &BTreeMap<(u32, u64), SessionEvidence>,
            now_ms: u64,
        ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
            let view = EvaluationView {
                history: h,
                provenance: rows,
                session: s,
                monitor: None,
                now_ms,
            };
            ExecutableGenerationDetector.evaluate(&view, &DetectorConfig::default())
        }

        type Fixture = (
            ProcessHistory,
            BTreeMap<(u32, u64), ProcessProvenance>,
            BTreeMap<(u32, u64), SessionEvidence>,
        );

        fn fixture() -> Fixture {
            let members = [OLDER, NEWER];
            let h = history(&members, &idle_ticks(families()));
            let rows = scan(vec![row(OLDER), row(NEWER)]);
            (h, rows, session(&members))
        }

        #[test]
        fn degenerate_floors_reject_without_panicking() {
            let (h, rows, s) = fixture();
            let view = EvaluationView {
                history: &h,
                provenance: &rows,
                session: &s,
                monitor: None,
                now_ms: NOW_MS,
            };
            for min_generation_observations in [0, 1] {
                let config = DetectorConfig {
                    min_generation_observations,
                    ..Default::default()
                };
                let (findings, records) = ExecutableGenerationDetector.evaluate(&view, &config);
                assert!(findings.is_empty());
                assert!(!records.is_empty());
                assert!(records.iter().all(|record| matches!(
                    record.outcome,
                    EvaluationOutcome::Rejected(RejectionReason::InsufficientHistory)
                )));
            }

            let config = DetectorConfig {
                max_generation_idle_cpu_percent: f32::NAN,
                ..Default::default()
            };
            let (findings, _) = ExecutableGenerationDetector.evaluate(&view, &config);
            assert!(findings.is_empty(), "{findings:?}");
        }

        #[test]
        fn versions_are_ordered_numerically() {
            let members = [OLDER, NEWER];
            let h = history(
                &members,
                &idle_ticks(vec![Some(family("2.1.9")), Some(family("2.1.10"))]),
            );
            let rows = scan(vec![row(OLDER), row(NEWER)]);
            let (findings, _) = evaluate(&h, &rows, &session(&members), NOW_MS);
            assert_eq!(findings.len(), 1, "{findings:?}");
            let generation = findings[0].evidence.generation.as_ref().unwrap();
            assert_eq!(generation.older_version.as_deref(), Some("2.1.9"));
            assert_eq!(generation.newer_version.as_deref(), Some("2.1.10"));
        }

        fn rejection(
            records: &[EvaluationRecord],
            identity: (u32, u64),
        ) -> Option<&RejectionReason> {
            records
                .iter()
                .find(|record| record.identity == identity)
                .and_then(|record| match &record.outcome {
                    EvaluationOutcome::Rejected(reason) => Some(reason),
                    EvaluationOutcome::Reported { .. } => None,
                })
        }

        #[test]
        fn unknown_owners_cannot_trigger_generation() {
            let (h, mut rows, s) = fixture();
            for row in rows.values_mut() {
                row.owner_uid = None;
            }
            let (findings, records) = evaluate(&h, &rows, &s, NOW_MS);
            assert!(findings.is_empty());
            assert_eq!(
                rejection(&records, OLDER),
                Some(&RejectionReason::FamilyUnresolved)
            );
        }

        #[test]
        fn unverifiable_newer_identity_cannot_trigger_generation() {
            let members = [OLDER, (NEWER.0, 0)];
            let h = history(&members, &idle_ticks(families()));
            let rows = scan(members.iter().copied().map(row).collect());
            let (findings, _) = evaluate(&h, &rows, &session(&members), NOW_MS);
            assert!(findings.is_empty());
        }

        #[test]
        fn generation_fixture_flags_the_older_version() {
            let (h, rows, s) = fixture();
            let (findings, records) = evaluate(&h, &rows, &s, NOW_MS);
            assert_eq!(findings.len(), 1, "{findings:?}");
            let finding = &findings[0];
            assert_eq!(finding.id.identity(), OLDER);
            assert_eq!(finding.id.kind, FindingKind::ExecutableGeneration);
            assert_eq!(finding.confidence, Confidence::High);
            let generation = finding.evidence.generation.as_ref().unwrap();
            assert_eq!(generation.older_version.as_deref(), Some("2.1.330"));
            assert_eq!(generation.newer_version.as_deref(), Some("2.1.332"));
            assert!(generation.version_recognized);
            assert_eq!(generation.observed_versions, 2);
            assert!(generation.newer_generation_seen);
            assert!(!generation.executable_missing);
            assert!(!generation.executable_replaced);
            assert_eq!(generation.age_secs, 3_720);
            assert_eq!(generation.idle_ticks, 6);
            assert!(finding.explanation.contains("observed"));
            assert!(!finding.explanation.contains("claude"));
            assert_eq!(records.len(), 2);
            assert_eq!(
                rejection(&records, NEWER),
                Some(&RejectionReason::NoNewerGenerationObserved)
            );
        }

        #[test]
        fn fresh_daemon_and_spare_produce_no_worker_or_generation_finding() {
            let members = [(100, 1_700_000_000), (101, 1_700_000_000)];
            let h = history(&members, &idle_ticks(families()));
            let rows = scan(vec![row(members[0]), row(members[1])]);
            let (findings, records) = evaluate(&h, &rows, &session(&members), NOW_MS);
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, members[0]),
                Some(&RejectionReason::InsufficientHistory)
            );
        }

        #[test]
        fn side_by_side_versions_are_not_reported_when_missing_the_newest() {
            let members = [OLDER, NEWER];
            let h = history(&members, &idle_ticks(families()));
            let rows = scan(vec![row(OLDER)]);
            let (findings, records) = evaluate(&h, &rows, &session(&[OLDER]), NOW_MS);
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, OLDER),
                Some(&RejectionReason::NoNewerGenerationObserved)
            );
        }

        #[test]
        fn busy_older_generation_is_rejected() {
            let members = [OLDER, NEWER];
            let mut ticks = idle_ticks(families());
            ticks[3].1[0] = (1.01, 20);
            let h = history(&members, &ticks);
            let rows = scan(vec![row(OLDER), row(NEWER)]);
            let (findings, records) = evaluate(&h, &rows, &session(&members), NOW_MS);
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, OLDER),
                Some(&RejectionReason::GenerationNotIdle)
            );
        }

        #[test]
        fn unrecognized_version_is_rejected() {
            let members = [OLDER, NEWER];
            let mut versions = families();
            versions[0] = Some({
                let mut unrecognized = family("2.1.330");
                unrecognized.version = None;
                unrecognized
            });
            let h = history(&members, &idle_ticks(versions));
            let rows = scan(vec![row(OLDER), row(NEWER)]);
            let (findings, records) = evaluate(&h, &rows, &session(&members), NOW_MS);
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, OLDER),
                Some(&RejectionReason::VersionUnrecognized)
            );

            let mut malformed = families();
            malformed[0] = Some(family("v2.1.330-beta"));
            let h = history(&members, &idle_ticks(malformed));
            let rows = scan(vec![row(OLDER), row(NEWER)]);
            let (findings, records) = evaluate(&h, &rows, &session(&members), NOW_MS);
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, OLDER),
                Some(&RejectionReason::VersionUnrecognized)
            );
        }

        #[test]
        fn missing_executable_flag_is_evidence_only() {
            let members = [OLDER, NEWER];
            let mut ticks = idle_ticks(families());
            for tick in &mut ticks {
                tick.3[0] = true;
            }
            let h = history(&members, &ticks);
            let rows = scan(vec![row(OLDER), row(NEWER)]);
            let (findings, _) = evaluate(&h, &rows, &session(&members), NOW_MS);
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert!(
                findings[0]
                    .evidence
                    .generation
                    .as_ref()
                    .unwrap()
                    .executable_missing
            );

            let alone = scan(vec![row(OLDER)]);
            let (findings, _) = evaluate(&h, &alone, &session(&[OLDER]), NOW_MS);
            assert!(
                findings.is_empty(),
                "a missing executable alone is no finding"
            );

            let mut replaced_ticks = idle_ticks(families());
            let mut changed = family("2.1.330");
            changed.install_key = Some("other".into());
            replaced_ticks[1].2[0] = Some(changed);
            replaced_ticks[2].2[0] = Some(family("2.1.330"));
            let h = history(&members, &replaced_ticks);
            let (findings, _) = evaluate(&h, &rows, &session(&members), NOW_MS);
            assert_eq!(findings.len(), 1, "{findings:?}");
            let generation = findings[0].evidence.generation.as_ref().unwrap();
            assert!(generation.executable_replaced);
            assert_eq!(generation.older_version.as_deref(), Some("2.1.330"));
        }

        #[test]
        fn pid_reuse_does_not_inherit_a_generation() {
            let reused = (100, START + 1);
            let members = [OLDER, reused];
            let h = history(
                &members,
                &idle_ticks(vec![Some(family("2.1.330")), Some(family("2.1.332"))]),
            );
            let rows = scan(vec![row(OLDER), row(reused)]);
            let (findings, records) = evaluate(&h, &rows, &session(&members), NOW_MS);
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].id.identity(), OLDER);
            assert_eq!(records.len(), 2);
            assert_eq!(
                rejection(&records, reused),
                Some(&RejectionReason::NoNewerGenerationObserved)
            );
        }

        #[test]
        fn generation_rejection_reasons_are_named() {
            let (h, rows, s) = fixture();
            let (_, records) = evaluate(&h, &rows, &s, NOW_MS);
            assert_eq!(
                rejection(&records, NEWER),
                Some(&RejectionReason::NoNewerGenerationObserved)
            );

            let (h, _, _) = fixture();
            let (_, records) = evaluate(&h, &rows, &s, NOW_MS - 3_600_000);
            assert_eq!(
                rejection(&records, OLDER),
                Some(&RejectionReason::MissingOrFutureObservation)
            );

            let young = [(100, 1_700_000_000), NEWER];
            let h = history(&young, &idle_ticks(families()));
            let rows = scan(vec![row(young[0]), row(NEWER)]);
            let (_, records) = evaluate(&h, &rows, &session(&young), NOW_MS);
            assert_eq!(
                rejection(&records, young[0]),
                Some(&RejectionReason::InsufficientHistory)
            );
        }
    }

    mod worker_detector {
        use super::tree_detector::{TIMES, rejection, row, scan, session, snapshot};
        use super::*;
        use crate::exe_family::{
            ExecutableFamily, ExecutableObservation, ExecutableRole, LinkState,
        };
        use crate::provenance::ParentContext;
        use crate::session::SessionEvidence;

        const BASE_MS: u64 = 1_700_000_000_000;
        const NOW_MS: u64 = BASE_MS + 120_001;
        const START: u64 = 1_700_000_000 - 3_600;
        const SUPERVISOR: (u32, u64) = (200, START - 10);
        const MEMBERS: [(u32, u64); 3] = [(100, START), (101, START), (102, START)];

        fn family_with_version(
            version: &str,
            role: ExecutableRole,
            install: &str,
        ) -> ExecutableFamily {
            ExecutableFamily {
                program_key: "claude".into(),
                install_key: Some(install.into()),
                version: Some(ExeVersion(version.into())),
                role,
                link_state: LinkState::Direct,
            }
        }

        fn family(role: ExecutableRole, install: &str) -> ExecutableFamily {
            ExecutableFamily {
                version: None,
                ..family_with_version("0.0.0", role, install)
            }
        }

        fn parent_of(identity: (u32, u64)) -> ParentContext {
            ParentContext::Resolved {
                pid: identity.0,
                start_time_secs: identity.1,
            }
        }

        fn history(
            members: &[(u32, u64)],
            families: &[ExecutableFamily],
            busy: &[usize],
        ) -> ProcessHistory {
            let mut h = ProcessHistory::new();
            for offset in TIMES {
                let time = BASE_MS + offset;
                let processes: Vec<_> = members
                    .iter()
                    .enumerate()
                    .map(|(index, &identity)| {
                        let cpu = if busy.contains(&index) { 5.0 } else { 0.1 };
                        snapshot(identity, cpu, 20)
                    })
                    .collect();
                h.record_scan(time, &processes);
                let observations: BTreeMap<_, _> = members
                    .iter()
                    .zip(families)
                    .map(|(&identity, family)| {
                        (
                            identity,
                            ExecutableObservation {
                                family: family.clone(),
                                missing: false,
                            },
                        )
                    })
                    .collect();
                h.observe_executables(time, &observations);
            }
            h
        }

        fn rows(
            members: &[(u32, u64)],
            owners: &[u32],
            parent: ParentContext,
        ) -> BTreeMap<(u32, u64), ProcessProvenance> {
            scan(
                members
                    .iter()
                    .zip(owners)
                    .map(|(&identity, &owner)| {
                        row(identity.0, identity.1, owner, parent.clone(), "claude")
                    })
                    .collect(),
            )
        }

        fn sessions(
            members: &[(u32, u64)],
            session_ids: &[Option<i64>],
            ttys: &[Option<i64>],
        ) -> BTreeMap<(u32, u64), SessionEvidence> {
            session(
                members
                    .iter()
                    .zip(session_ids)
                    .zip(ttys)
                    .map(|((&identity, &session_id), &tty)| SessionEvidence {
                        pid: identity.0,
                        start_time_secs: identity.1,
                        pgrp: session_id,
                        session: session_id,
                        tty,
                        tpgid: session_id,
                    })
                    .collect(),
            )
        }

        fn evaluate_worker(
            h: &ProcessHistory,
            rows: &BTreeMap<(u32, u64), ProcessProvenance>,
            s: &BTreeMap<(u32, u64), SessionEvidence>,
        ) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
            let view = EvaluationView {
                history: h,
                provenance: rows,
                session: s,
                monitor: None,
                now_ms: NOW_MS,
            };
            DuplicateWorkerDetector.evaluate(&view, &DetectorConfig::default())
        }

        type Fixture = (
            ProcessHistory,
            BTreeMap<(u32, u64), ProcessProvenance>,
            BTreeMap<(u32, u64), SessionEvidence>,
        );

        fn fixture() -> Fixture {
            let families: Vec<_> = MEMBERS
                .iter()
                .map(|_| family(ExecutableRole::Daemon, "apps"))
                .collect();
            (
                history(&MEMBERS, &families, &[]),
                rows(&MEMBERS, &[501; 3], parent_of(SUPERVISOR)),
                sessions(&MEMBERS, &[Some(1); 3], &[Some(0); 3]),
            )
        }

        #[test]
        fn degenerate_floors_reject_without_panicking() {
            let (h, rows, s) = fixture();
            let view = EvaluationView {
                history: &h,
                provenance: &rows,
                session: &s,
                monitor: None,
                now_ms: NOW_MS,
            };
            let cases = [
                DetectorConfig {
                    min_worker_observations: 0,
                    ..Default::default()
                },
                DetectorConfig {
                    min_worker_observations: 1,
                    ..Default::default()
                },
                DetectorConfig {
                    min_idle_worker_peers: 0,
                    ..Default::default()
                },
                DetectorConfig {
                    max_worker_idle_cpu_percent: f32::NAN,
                    ..Default::default()
                },
            ];
            for config in cases {
                let (findings, records) = DuplicateWorkerDetector.evaluate(&view, &config);
                assert!(findings.is_empty(), "{findings:?}");
                assert_eq!(records.len(), MEMBERS.len());
            }
        }

        #[test]
        fn unknown_owners_cannot_form_worker_group() {
            let (h, mut rows, s) = fixture();
            for row in rows.values_mut() {
                row.owner_uid = None;
            }
            let (findings, records) = evaluate_worker(&h, &rows, &s);
            assert!(findings.is_empty());
            assert_eq!(
                rejection(&records, MEMBERS[0]),
                Some(&RejectionReason::FamilyUnresolved)
            );
        }

        #[test]
        fn stale_cpu_samples_cannot_report_workers() {
            let (mut h, rows, s) = fixture();
            let now = NOW_MS + 80_000;
            let processes: Vec<_> = MEMBERS
                .iter()
                .map(|&id| snapshot(id, f32::NAN, 20))
                .collect();
            h.record_scan(now, &processes);
            let view = EvaluationView {
                history: &h,
                provenance: &rows,
                session: &s,
                monitor: None,
                now_ms: now,
            };
            let (findings, records) =
                DuplicateWorkerDetector.evaluate(&view, &DetectorConfig::default());
            assert!(findings.is_empty());
            assert_eq!(
                rejection(&records, MEMBERS[0]),
                Some(&RejectionReason::StaleObservation)
            );
        }

        #[test]
        fn three_idle_peers_under_one_supervisor_are_reported() {
            let (h, rows, s) = fixture();
            let (findings, records) = evaluate_worker(&h, &rows, &s);

            assert_eq!(findings.len(), 1, "{findings:?}");
            let finding = &findings[0];
            assert_eq!(finding.id.identity(), MEMBERS[0]);
            assert_eq!(finding.id.kind, FindingKind::DuplicateWorker);
            let worker = finding.evidence.worker.as_ref().unwrap();
            assert_eq!(worker.peer_count, 3);
            assert_eq!(worker.idle_peers, 3);
            assert!(worker.shared_supervisor);
            assert!(worker.shared_session);
            assert_eq!(worker.role, WorkerRole::Daemon);
            assert_eq!(worker.observed_span_ms, 120_000);
            assert!(finding.explanation.contains("3 peers"));
            for forbidden in ["claude", "pid ", "apps", "--flag"] {
                assert!(!finding.explanation.contains(forbidden), "{forbidden}");
            }
            assert_eq!(records.len(), 3);
            assert!(matches!(
                records[0].outcome,
                EvaluationOutcome::Reported { .. }
            ));
            assert!(records[1..].iter().all(|record| matches!(
                record.outcome,
                EvaluationOutcome::Rejected(RejectionReason::GroupPeerReported)
            )));
        }

        #[test]
        fn daemon_and_one_spare_are_not_reported() {
            let members = [MEMBERS[0], MEMBERS[1]];
            let families: Vec<_> = members
                .iter()
                .map(|_| family(ExecutableRole::Daemon, "apps"))
                .collect();
            let h = history(&members, &families, &[]);
            let rows = rows(&members, &[501; 2], parent_of(SUPERVISOR));
            let s = sessions(&members, &[Some(1); 2], &[Some(0); 2]);
            let (findings, records) = evaluate_worker(&h, &rows, &s);

            assert!(findings.is_empty(), "{findings:?}");
            for &identity in &members {
                assert_eq!(
                    rejection(&records, identity),
                    Some(&RejectionReason::RedundancyUncorroborated)
                );
            }
        }

        #[test]
        fn two_idle_peers_and_one_busy_are_reported() {
            let families: Vec<_> = MEMBERS
                .iter()
                .map(|_| family(ExecutableRole::Daemon, "apps"))
                .collect();
            let h = history(&MEMBERS, &families, &[2]);
            let rows = rows(&MEMBERS, &[501; 3], parent_of(SUPERVISOR));
            let s = sessions(&MEMBERS, &[Some(1); 3], &[Some(0); 3]);
            let (findings, records) = evaluate_worker(&h, &rows, &s);

            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].id.identity(), MEMBERS[0]);
            let worker = findings[0].evidence.worker.as_ref().unwrap();
            assert_eq!(worker.peer_count, 3);
            assert_eq!(worker.idle_peers, 2);
            assert_eq!(
                rejection(&records, MEMBERS[2]),
                Some(&RejectionReason::CpuAboveIdleCeiling)
            );
        }

        #[test]
        fn one_idle_peer_is_not_reported() {
            let families: Vec<_> = MEMBERS
                .iter()
                .map(|_| family(ExecutableRole::Daemon, "apps"))
                .collect();
            let h = history(&MEMBERS, &families, &[1, 2]);
            let rows = rows(&MEMBERS, &[501; 3], parent_of(SUPERVISOR));
            let s = sessions(&MEMBERS, &[Some(1); 3], &[Some(0); 3]);
            let (findings, records) = evaluate_worker(&h, &rows, &s);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, MEMBERS[0]),
                Some(&RejectionReason::RedundancyUncorroborated)
            );
        }

        #[test]
        fn same_program_in_different_install_directories_is_not_one_group() {
            let families = vec![
                family(ExecutableRole::Daemon, "apps"),
                family(ExecutableRole::Daemon, "apps"),
                family(ExecutableRole::Daemon, "other"),
            ];
            let h = history(&MEMBERS, &families, &[]);
            let rows = rows(&MEMBERS, &[501; 3], parent_of(SUPERVISOR));
            let s = sessions(&MEMBERS, &[Some(1); 3], &[Some(0); 3]);
            let (findings, records) = evaluate_worker(&h, &rows, &s);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(records.len(), 3);
            assert!(records.iter().all(|record| matches!(
                record.outcome,
                EvaluationOutcome::Rejected(RejectionReason::RedundancyUncorroborated)
            )));
        }

        #[test]
        fn different_owner_uid_is_not_one_group() {
            let families: Vec<_> = MEMBERS
                .iter()
                .map(|_| family(ExecutableRole::Daemon, "apps"))
                .collect();
            let h = history(&MEMBERS, &families, &[]);
            let rows = rows(&MEMBERS, &[501, 501, 502], parent_of(SUPERVISOR));
            let s = sessions(&MEMBERS, &[Some(1); 3], &[Some(0); 3]);
            let (findings, records) = evaluate_worker(&h, &rows, &s);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, MEMBERS[2]),
                Some(&RejectionReason::RedundancyUncorroborated)
            );
        }

        #[test]
        fn busy_interactive_peer_keeps_report_rejection() {
            let families: Vec<_> = MEMBERS
                .iter()
                .map(|_| family(ExecutableRole::Daemon, "apps"))
                .collect();
            let h = history(&MEMBERS, &families, &[2]);
            let rows = rows(&MEMBERS, &[501; 3], parent_of(SUPERVISOR));
            let s = sessions(&MEMBERS, &[Some(1); 3], &[Some(0), Some(0), Some(3)]);
            let (findings, records) = evaluate_worker(&h, &rows, &s);
            assert!(findings.is_empty());
            assert!(matches!(
                rejection(&records, MEMBERS[2]),
                Some(RejectionReason::NotReportable(_))
            ));
        }

        #[test]
        fn interactive_ancestor_blocks_worker_group() {
            let members = [MEMBERS[0], MEMBERS[1], MEMBERS[2], (103, START)];
            let families: Vec<_> = members
                .iter()
                .map(|_| family(ExecutableRole::Daemon, "apps"))
                .collect();
            let h = history(&members, &families, &[]);
            let mut rows = rows(&members, &[501; 4], parent_of(SUPERVISOR));
            rows.insert(
                SUPERVISOR,
                row(
                    SUPERVISOR.0,
                    SUPERVISOR.1,
                    501,
                    ParentContext::NoParent,
                    "zsh",
                ),
            );
            let mut s = sessions(&members, &[Some(1); 4], &[Some(0); 4]);
            s.extend(sessions(&[SUPERVISOR], &[Some(1)], &[Some(3)]));
            let (findings, _) = evaluate_worker(&h, &rows, &s);
            assert!(findings.is_empty());
        }

        #[test]
        fn distinct_sessions_are_treated_as_intentional() {
            let families: Vec<_> = MEMBERS
                .iter()
                .map(|_| family(ExecutableRole::Daemon, "apps"))
                .collect();
            let h = history(&MEMBERS, &families, &[]);
            let rows = rows(&MEMBERS, &[501; 3], parent_of(SUPERVISOR));
            let s = sessions(
                &MEMBERS,
                &[Some(1), Some(2), Some(3)],
                &[Some(0), Some(0), Some(3)],
            );
            let (findings, records) = evaluate_worker(&h, &rows, &s);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, MEMBERS[0]),
                Some(&RejectionReason::MultipleSessions)
            );
            assert!(matches!(
                rejection(&records, MEMBERS[2]),
                Some(RejectionReason::NotReportable(_))
            ));
        }

        #[test]
        fn missing_supervisor_is_rejected() {
            let members = [MEMBERS[0]];
            let families = vec![family(ExecutableRole::Daemon, "apps")];
            let h = history(&members, &families, &[]);
            let rows = rows(&members, &[501], ParentContext::NoParent);
            let s = sessions(&members, &[None], &[Some(0)]);
            let (findings, records) = evaluate_worker(&h, &rows, &s);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(
                rejection(&records, members[0]),
                Some(&RejectionReason::FamilyUnresolved)
            );
        }

        #[test]
        fn unknown_role_is_rejected() {
            let families: Vec<_> = MEMBERS
                .iter()
                .map(|_| family(ExecutableRole::Unknown, "apps"))
                .collect();
            let h = history(&MEMBERS, &families, &[]);
            let rows = rows(&MEMBERS, &[501; 3], parent_of(SUPERVISOR));
            let s = sessions(&MEMBERS, &[Some(1); 3], &[Some(0); 3]);
            let (findings, records) = evaluate_worker(&h, &rows, &s);

            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(records.len(), 3);
            assert!(records.iter().all(|record| matches!(
                record.outcome,
                EvaluationOutcome::Rejected(RejectionReason::RoleUnrecognized)
            )));
        }

        #[test]
        fn pid_reuse_does_not_join_an_existing_group() {
            let reused = (100, START + 1);
            let mut members = MEMBERS.to_vec();
            members.push(reused);
            let families: Vec<_> = members
                .iter()
                .map(|_| family(ExecutableRole::Daemon, "apps"))
                .collect();
            let h = history(&MEMBERS, &families[..MEMBERS.len()], &[]);
            let rows = rows(&members, &[501; 4], parent_of(SUPERVISOR));
            let s = sessions(&members, &[Some(1); 4], &[Some(0); 4]);
            let (findings, records) = evaluate_worker(&h, &rows, &s);

            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].id.identity(), MEMBERS[0]);
            assert!(records.iter().any(|record| {
                record.identity == reused
                    && matches!(
                        record.outcome,
                        EvaluationOutcome::Rejected(RejectionReason::NoHistoryRow)
                    )
            }));
        }

        #[test]
        fn fresh_daemon_and_spare_produce_no_worker_or_generation_finding() {
            // Worker half of the negative case; both kinds are checked.
            let members = [(100, 1_700_000_000), (101, 1_700_000_000)];
            let families = vec![
                family_with_version("2.1.330", ExecutableRole::Daemon, "apps"),
                family_with_version("2.1.332", ExecutableRole::Daemon, "apps"),
            ];
            let h = history(&members, &families, &[]);
            let rows = rows(&members, &[501; 2], parent_of(SUPERVISOR));
            let s = sessions(&members, &[Some(1); 2], &[Some(0); 2]);
            let view = EvaluationView {
                history: &h,
                provenance: &rows,
                session: &s,
                monitor: None,
                now_ms: NOW_MS,
            };
            let (generation_findings, _) =
                ExecutableGenerationDetector.evaluate(&view, &DetectorConfig::default());
            let (worker_findings, _) = evaluate_worker(&h, &rows, &s);

            assert!(generation_findings.is_empty(), "{generation_findings:?}");
            assert!(worker_findings.is_empty(), "{worker_findings:?}");
        }

        #[test]
        fn worker_kind_is_not_action_eligible() {
            assert!(!FindingKind::DuplicateWorker.action_eligible());
        }
    }

    mod service_tests {
        use super::*;
        use crate::listener::{ListenerEvidence, ListenerObservation};
        use crate::service_role::ServiceRoleHint;
        use std::collections::BTreeMap;

        const START: u64 = 1_700_000_000;
        const NOW_MS: u64 = 1_700_432_000_000; // five days after START
        const MEMORY: u64 = 2 * 1024 * 1024; // 2 MiB: no memory floor applies

        struct Fixture {
            identity: (u32, u64),
            history: ProcessHistory,
            provenance: BTreeMap<(u32, u64), ProcessProvenance>,
            session: BTreeMap<(u32, u64), SessionEvidence>,
            now: u64,
        }

        fn stamps(now: u64) -> Vec<u64> {
            (0..7).map(|index| now - 144_000 + index * 24_000).collect()
        }

        fn snapshot(pid: u32, start: u64, parent_pid: Option<u32>) -> ProcessSnapshot {
            snapshot_with_cpu(pid, start, parent_pid, 0.0)
        }

        fn snapshot_with_cpu(
            pid: u32,
            start: u64,
            parent_pid: Option<u32>,
            cpu: f32,
        ) -> ProcessSnapshot {
            ProcessSnapshot {
                pid,
                parent_pid,
                name: "python3".into(),
                cpu_usage_percent: cpu,
                memory_bytes: MEMORY,
                start_time_secs: start,
            }
        }

        fn history_of(
            stamps: &[u64],
            pid: u32,
            start: u64,
            before: u32,
            change: Option<(usize, u32)>,
        ) -> ProcessHistory {
            let mut history = ProcessHistory::new();
            for (index, &at) in stamps.iter().enumerate() {
                let parent = match change {
                    Some((from, to)) if index >= from => to,
                    _ => before,
                };
                history.record_scan(
                    at,
                    &[
                        snapshot(pid, start, Some(parent)),
                        snapshot(10, start, None),
                        snapshot(20, start, None),
                        snapshot(1, start, None),
                    ],
                );
                history.mark_detached((pid, start), at);
            }
            history
        }

        fn history_with_cpu(stamps: &[u64], pid: u32, start: u64, cpu: f32) -> ProcessHistory {
            let mut history = ProcessHistory::new();
            for (index, &at) in stamps.iter().enumerate() {
                let parent = if index >= 3 { 20 } else { 10 };
                history.record_scan(
                    at,
                    &[
                        snapshot_with_cpu(pid, start, Some(parent), cpu),
                        snapshot(10, start, None),
                        snapshot(20, start, None),
                        snapshot(1, start, None),
                    ],
                );
                history.mark_detached((pid, start), at);
            }
            history
        }

        fn hint(port: u16) -> Option<ServiceRoleHint> {
            Some(ServiceRoleHint {
                role: ServiceRole::PythonHttpServer,
                port_hint: Some(port),
            })
        }

        fn listener(now: u64, port: u16, bind: BindScope) -> Option<ListenerObservation> {
            Some(ListenerObservation {
                observed_at_ms: now - 5_000,
                endpoints: vec![ListenerEvidence { port, bind }],
            })
        }

        fn provenance_of(
            pid: u32,
            start: u64,
            service: Option<ServiceRoleHint>,
            listeners: Option<ListenerObservation>,
            parent_pid: u32,
            supervisor_label: &str,
        ) -> BTreeMap<(u32, u64), ProcessProvenance> {
            let other = |id: u32, program: &str, parent: ParentContext| ProcessProvenance {
                pid: id,
                start_time_secs: start,
                executable: None,
                program: Some(program.into()),
                owner_uid: Some(501),
                service: None,
                listeners: None,
                parent,
            };
            vec![
                ProcessProvenance {
                    pid,
                    start_time_secs: start,
                    executable: None,
                    program: Some("python3".into()),
                    owner_uid: Some(501),
                    service,
                    listeners,
                    parent: ParentContext::Resolved {
                        pid: parent_pid,
                        start_time_secs: start,
                    },
                },
                other(10, "claude", ParentContext::NoParent),
                other(
                    20,
                    "zsh",
                    ParentContext::Resolved {
                        pid: 10,
                        start_time_secs: start,
                    },
                ),
                other(1, supervisor_label, ParentContext::NoParent),
            ]
            .into_iter()
            .map(|row| (row.identity(), row))
            .collect()
        }

        fn sessions_of(
            pid: u32,
            start: u64,
            own: Option<(i64, i64, i64)>,
        ) -> BTreeMap<(u32, u64), SessionEvidence> {
            [42, 10, 20, 1]
                .into_iter()
                .map(|id| {
                    let (tty, pgrp, tpgid) = if id == pid {
                        own.unwrap_or((-1, 0, -1))
                    } else {
                        (-1, 0, -1)
                    };
                    let evidence = SessionEvidence {
                        pid: id,
                        start_time_secs: start,
                        pgrp: Some(pgrp),
                        session: None,
                        tty: Some(tty),
                        tpgid: Some(tpgid),
                    };
                    (evidence.identity(), evidence)
                })
                .collect()
        }

        fn fixture_at(pid: u32, start: u64, now: u64) -> Fixture {
            Fixture {
                identity: (pid, start),
                history: history_of(&stamps(now), pid, start, 10, Some((3, 20))),
                provenance: provenance_of(
                    pid,
                    start,
                    hint(3099),
                    listener(now, 3099, BindScope::Loopback),
                    20,
                    "launchd",
                ),
                session: sessions_of(pid, start, None),
                now,
            }
        }

        impl Fixture {
            fn evaluate(&self) -> (Vec<AdvisoryFinding>, Vec<EvaluationRecord>) {
                let view = EvaluationView {
                    history: &self.history,
                    provenance: &self.provenance,
                    session: &self.session,
                    monitor: None,
                    now_ms: self.now,
                };
                ServiceDetector.evaluate(&view, &DetectorConfig::default())
            }

            fn outcome(&self) -> EvaluationOutcome {
                self.evaluate()
                    .1
                    .into_iter()
                    .find(|record| record.identity == self.identity)
                    .expect("service identity has a record")
                    .outcome
            }

            fn report(&self) -> AdvisoryFinding {
                self.evaluate()
                    .0
                    .into_iter()
                    .find(|finding| finding.id.identity() == self.identity)
                    .expect("service identity is reported")
            }
        }

        #[test]
        fn positive_service_reports_observed_and_inferred_groups() {
            let fixture = fixture_at(42, START, NOW_MS);
            let found = fixture.report();

            assert_eq!(found.confidence, Confidence::High);
            assert_eq!(found.id.reference(), "42-1700000000-dev_service");
            let service = found.evidence.service.as_ref().expect("service evidence");
            assert_eq!(service.observed.endpoint.state, EndpointState::Observed);
            assert_eq!(service.observed.endpoint.port, Some(3099));
            assert_eq!(service.observed.endpoint.bind, Some(BindScope::Loopback));
            assert_eq!(service.observed.endpoint.observed_age_secs, Some(5));
            assert_eq!(service.observed.age_secs, 432_000);
            assert_eq!(service.observed.terminal, TerminalEvidence::Absent);
            assert_eq!(service.observed.parent, ParentSignal::Changed);
            assert!(service.observed.detached_scans > 0);
            assert_eq!(service.inferred.role, ServiceRole::PythonHttpServer);
            assert_eq!(service.inferred.port_hint, Some(3099));
            assert!(found.explanation.contains("listening on loopback:3099"));
            assert!(found.explanation.len() < 150, "{}", found.explanation);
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
        }

        #[test]
        fn exited_previous_parent_reports_lost_at_high() {
            let fixture = {
                let mut fixture = fixture_at(42, START, NOW_MS);
                fixture.provenance.remove(&(10, START));
                fixture
                    .provenance
                    .get_mut(&fixture.identity)
                    .unwrap()
                    .parent = ParentContext::Resolved {
                    pid: 1,
                    start_time_secs: START,
                };
                fixture
            };

            let found = fixture.report();
            assert_eq!(found.confidence, Confidence::High);
            assert_eq!(
                found.evidence.service.as_ref().unwrap().observed.parent,
                ParentSignal::Lost
            );
        }

        #[test]
        fn unresolved_previous_parent_reports_unknown_at_medium() {
            let mut history = ProcessHistory::new();
            for (index, at) in stamps(NOW_MS).iter().enumerate() {
                let parent = if index >= 3 { 1 } else { 10 };
                history.record_scan(
                    *at,
                    &[
                        snapshot(42, START, Some(parent)),
                        snapshot(10, 0, None),
                        snapshot(1, START, None),
                    ],
                );
                history.mark_detached((42, START), *at);
            }
            let mut fixture = fixture_at(42, START, NOW_MS);
            fixture.history = history;

            let found = fixture.report();
            assert_eq!(found.confidence, Confidence::Medium);
            assert_eq!(
                found.evidence.service.as_ref().unwrap().observed.parent,
                ParentSignal::Unknown
            );
        }

        #[test]
        fn two_mib_service_is_reported_without_a_memory_floor() {
            let fixture = fixture_at(42, START, NOW_MS);
            assert_eq!(MEMORY, 2 * 1024 * 1024);
            assert_eq!(
                fixture.outcome(),
                EvaluationOutcome::Reported {
                    confidence: Confidence::High
                }
            );
        }

        #[test]
        fn every_rule_table_rejection_is_reachable() {
            let mut missing = fixture_at(42, START, NOW_MS);
            missing.history = ProcessHistory::new();
            assert_eq!(
                missing.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::NoHistoryRow)
            );

            let zero = fixture_at(42, 0, NOW_MS);
            assert_eq!(
                zero.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::UnverifiableIdentity)
            );

            let mut disappeared = fixture_at(42, START, NOW_MS);
            disappeared
                .history
                .record_scan(disappeared.now + 1_000, &[]);
            disappeared.now += 1_000;
            assert_eq!(
                disappeared.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::Disappeared)
            );

            let mut future = fixture_at(42, START, NOW_MS);
            future.now = 0;
            assert_eq!(
                future.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::MissingOrFutureObservation)
            );

            let mut stale = fixture_at(42, START, NOW_MS);
            stale.now += 60_000;
            assert_eq!(
                stale.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::StaleObservation)
            );

            let mut no_role = fixture_at(42, START, NOW_MS);
            let row = no_role.provenance.get_mut(&no_role.identity).unwrap();
            row.service = None;
            row.listeners = None;
            assert_eq!(
                no_role.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::NoRecognizedServiceRole)
            );

            let young = fixture_at(42, START, START * 1_000 + 3_600_000);
            assert_eq!(
                young.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::ServiceTooYoung)
            );

            let mut active = fixture_at(42, START, NOW_MS);
            active.session.get_mut(&active.identity).unwrap().tty = Some(3);
            active.session.get_mut(&active.identity).unwrap().pgrp = Some(7);
            active.session.get_mut(&active.identity).unwrap().tpgid = Some(7);
            assert_eq!(
                active.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::ActiveContext)
            );

            let mut detached = fixture_at(42, START, NOW_MS);
            detached.session.clear();
            assert_eq!(
                detached.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::AttachmentNotDetached)
            );

            let mut supervised = fixture_at(42, START, NOW_MS);
            supervised.history = history_of(&stamps(NOW_MS), 42, START, 1, None);
            supervised
                .provenance
                .get_mut(&supervised.identity)
                .unwrap()
                .parent = ParentContext::Resolved {
                pid: 1,
                start_time_secs: START,
            };
            assert_eq!(
                supervised.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::ServiceSupervised)
            );

            let few_stamps: Vec<u64> = (0..4)
                .map(|index| NOW_MS - 20_000 + index * 6_000)
                .collect();
            let mut few = fixture_at(42, START, NOW_MS);
            few.history = history_of(&few_stamps, 42, START, 10, Some((3, 20)));
            assert_eq!(
                few.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::TooFewValidSamples)
            );

            let short_stamps: Vec<u64> = (0..7)
                .map(|index| NOW_MS - 20_000 + index * 2_000)
                .collect();
            let mut short = fixture_at(42, START, NOW_MS);
            short.history = history_of(&short_stamps, 42, START, 10, Some((3, 20)));
            assert_eq!(
                short.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::SpanTooShort)
            );
        }

        #[test]
        fn unreadable_pid_one_program_still_reads_as_supervised() {
            let mut fixture = fixture_at(42, START, NOW_MS);
            fixture.history = history_of(&stamps(NOW_MS), 42, START, 1, None);
            fixture
                .provenance
                .get_mut(&fixture.identity)
                .unwrap()
                .parent = ParentContext::Resolved {
                pid: 1,
                start_time_secs: START,
            };
            fixture.provenance.get_mut(&(1, START)).unwrap().program = None;
            assert_eq!(
                fixture.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::ServiceSupervised)
            );
        }

        #[test]
        fn unknown_role_with_an_observed_endpoint_reports_at_medium() {
            let mut fixture = fixture_at(42, START, NOW_MS);
            fixture
                .provenance
                .get_mut(&fixture.identity)
                .unwrap()
                .service = Some(ServiceRoleHint {
                role: ServiceRole::Unknown,
                port_hint: None,
            });
            let found = fixture.report();
            assert_eq!(found.confidence, Confidence::Medium);
            assert_eq!(
                found.evidence.service.as_ref().unwrap().inferred.role,
                ServiceRole::Unknown
            );
        }

        #[test]
        fn busy_cpu_does_not_change_confidence() {
            let mut fixture = fixture_at(42, START, NOW_MS);
            fixture.history = history_with_cpu(&stamps(NOW_MS), 42, START, 250.0);
            assert_eq!(
                fixture.outcome(),
                EvaluationOutcome::Reported {
                    confidence: Confidence::High
                }
            );
        }

        #[test]
        fn unchanged_parent_reports_at_medium() {
            let mut fixture = fixture_at(42, START, NOW_MS);
            fixture.history = history_of(&stamps(NOW_MS), 42, START, 10, None);
            let found = fixture.report();
            assert_eq!(found.confidence, Confidence::Medium);
            assert_eq!(
                found.evidence.service.as_ref().unwrap().observed.parent,
                ParentSignal::Unchanged
            );
        }

        #[test]
        fn root_owned_service_is_not_reportable() {
            let mut fixture = fixture_at(42, START, NOW_MS);
            fixture
                .provenance
                .get_mut(&fixture.identity)
                .unwrap()
                .owner_uid = Some(0);
            assert!(matches!(
                fixture.outcome(),
                EvaluationOutcome::Rejected(RejectionReason::NotReportable(_))
            ));
        }

        #[test]
        fn missing_or_absent_listener_reports_at_medium() {
            let mut unknown = fixture_at(42, START, NOW_MS);
            unknown
                .provenance
                .get_mut(&unknown.identity)
                .unwrap()
                .listeners = None;
            let found = unknown.report();
            assert_eq!(found.confidence, Confidence::Medium);
            assert_eq!(
                found
                    .evidence
                    .service
                    .as_ref()
                    .unwrap()
                    .observed
                    .endpoint
                    .state,
                EndpointState::Unknown
            );
            assert!(!found.explanation.contains("listening on"));
            assert!(found.explanation.contains("no listening endpoint observed"));

            let mut absent = fixture_at(42, START, NOW_MS);
            absent
                .provenance
                .get_mut(&absent.identity)
                .unwrap()
                .listeners = Some(ListenerObservation {
                observed_at_ms: NOW_MS - 5_000,
                endpoints: vec![],
            });
            let found = absent.report();
            assert_eq!(found.confidence, Confidence::Medium);
            assert_eq!(
                found
                    .evidence
                    .service
                    .as_ref()
                    .unwrap()
                    .observed
                    .endpoint
                    .state,
                EndpointState::Absent
            );
        }

        #[test]
        fn bind_scope_is_evidence_not_a_confidence_change() {
            let mut wildcard = fixture_at(42, START, NOW_MS);
            wildcard
                .provenance
                .get_mut(&wildcard.identity)
                .unwrap()
                .listeners = listener(NOW_MS, 3099, BindScope::Wildcard);
            let loopback = fixture_at(42, START, NOW_MS).report();
            let found = wildcard.report();
            assert_eq!(found.confidence, loopback.confidence);
            assert_eq!(found.confidence, Confidence::High);
            assert_eq!(
                found
                    .evidence
                    .service
                    .as_ref()
                    .unwrap()
                    .observed
                    .endpoint
                    .bind,
                Some(BindScope::Wildcard)
            );
            assert_eq!(
                loopback
                    .evidence
                    .service
                    .as_ref()
                    .unwrap()
                    .observed
                    .endpoint
                    .bind,
                Some(BindScope::Loopback)
            );
            assert!(found.explanation.contains("listening on wildcard:3099"));
        }

        #[test]
        fn same_port_with_a_different_start_time_is_a_different_finding() {
            let old = fixture_at(42, START, NOW_MS).report();
            let new = fixture_at(42, START + 1, NOW_MS).report();
            assert_eq!(
                old.evidence
                    .service
                    .as_ref()
                    .unwrap()
                    .observed
                    .endpoint
                    .port,
                new.evidence
                    .service
                    .as_ref()
                    .unwrap()
                    .observed
                    .endpoint
                    .port
            );
            assert_ne!(old.id.identity(), new.id.identity());
            assert_ne!(old.id.reference(), new.id.reference());
        }

        #[test]
        fn no_service_finding_is_ever_low_confidence() {
            let mut unknown = fixture_at(42, START, NOW_MS);
            unknown
                .provenance
                .get_mut(&unknown.identity)
                .unwrap()
                .listeners = None;
            for found in [fixture_at(42, START, NOW_MS).report(), unknown.report()] {
                assert_ne!(found.confidence, Confidence::Low);
                assert!(!FindingKind::DevService.action_eligible());
            }
        }
    }
}
