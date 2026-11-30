use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use sysinfo::{MemoryRefreshKind, Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::eligibility::walk_ancestry;
use crate::history::HistoryLimits;
use crate::listener::{ListenerObservation, ListenerProbe, SystemListenerProbe, cap_endpoints};
use crate::provenance::{ParentContext, ProcessProvenance};
use crate::service_role::{
    MAX_INSPECTED_ARGS, MAX_INSPECTED_BYTES, ServiceRole, ServiceRoleHint, classify,
    is_known_runtime,
};
use crate::session::{SessionEvidence, collect_session_evidence};
use crate::snapshot::{AggregateSnapshot, MemorySnapshot, ProcessSnapshot, SystemSnapshot};

/// At most this many candidate identities are probed in one listener pass.
pub const MAX_LISTENER_CANDIDATES: usize = 64;

/// Stateful collector for aggregate CPU and physical-memory usage.
pub struct Collector {
    system: System,
    last_cpu_refresh: Option<Instant>,
    last_cpu_usage_percent: f32,
    last_cpu_sample_ms: Option<u64>,
    last_processes_updated_ms: Option<u64>,
    cached_processes: Vec<ProcessSnapshot>,
    provenance: BTreeMap<(u32, u64), ProcessProvenance>,
    session_evidence: BTreeMap<(u32, u64), SessionEvidence>,
    probe: Box<dyn ListenerProbe>,
    listener_observations: BTreeMap<(u32, u64), ListenerObservation>,
    #[cfg(test)]
    process_refresh_calls: usize,
}

impl Collector {
    /// Creates a collector without taking a CPU sample.
    pub fn new() -> Result<Self, sysinfo::Error> {
        Ok(Self {
            system: System::new()?,
            last_cpu_refresh: None,
            last_cpu_usage_percent: 0.0,
            last_cpu_sample_ms: None,
            last_processes_updated_ms: None,
            cached_processes: Vec::new(),
            provenance: BTreeMap::new(),
            session_evidence: BTreeMap::new(),
            probe: Box::new(SystemListenerProbe),
            listener_observations: BTreeMap::new(),
            #[cfg(test)]
            process_refresh_calls: 0,
        })
    }

    /// Refreshes memory every call and CPU after the minimum interval, without enumerating processes.
    ///
    /// The first call primes CPU counters and reports `0.0`; a later call at
    /// least `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL` later reports CPU usage.
    /// Calls inside that interval reuse the prior CPU value. On macOS,
    /// occupied RAM does not equal memory pressure.
    pub fn refresh_aggregate(&mut self) -> AggregateSnapshot {
        let observed_at_ms = timestamp_ms();
        let now = Instant::now();
        let cpu_refresh_due = cpu_refresh_due(self.last_cpu_refresh, now);

        self.system
            .refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());

        if cpu_refresh_due {
            self.system.refresh_cpu_usage();
            if self.last_cpu_refresh.is_some() {
                self.last_cpu_usage_percent = self.system.global_cpu_usage();
                self.last_cpu_sample_ms = Some(observed_at_ms);
            }
            self.last_cpu_refresh = Some(Instant::now());
        }

        AggregateSnapshot {
            timestamp_ms: observed_at_ms,
            cpu_usage_percent: self.last_cpu_usage_percent,
            cpu_updated_at_ms: self.last_cpu_sample_ms,
            memory: MemorySnapshot {
                total_bytes: self.system.total_memory(),
                used_bytes: self.system.used_memory(),
            },
        }
    }

    /// Refreshes process observations and returns the cached slice.
    pub fn refresh_processes(&mut self) -> &[ProcessSnapshot] {
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_user(UpdateKind::Always)
                .with_exe(UpdateKind::Always)
                .with_cmd(UpdateKind::Always)
                .without_tasks(),
        );
        #[cfg(test)]
        {
            self.process_refresh_calls += 1;
        }

        let (processes, provenance_rows): (Vec<_>, Vec<_>) = self
            .system
            .processes()
            .values()
            .map(|process| {
                let pid = process.pid().as_u32();
                let start_time_secs = process.start_time();
                let cmd = process.cmd();
                let program =
                    crate::provenance::program_label(cmd.first().map(|arg| arg.as_os_str()));
                let service = service_hint(program.as_deref(), cmd);
                (
                    process_snapshot(
                        pid,
                        process.parent().map(Pid::as_u32),
                        process.name(),
                        process.cpu_usage(),
                        process.memory(),
                        start_time_secs,
                    ),
                    RawProvenance {
                        pid,
                        start_time_secs,
                        executable: process.exe().map(Path::to_path_buf),
                        program,
                        owner_uid: process.user_id().map(|uid| **uid),
                        service,
                        parent_pid: process.parent().map(Pid::as_u32),
                    },
                )
            })
            .unzip();
        self.apply_process_rows(processes, provenance_rows);
        &self.cached_processes
    }

    fn apply_process_rows(&mut self, processes: Vec<ProcessSnapshot>, rows: Vec<RawProvenance>) {
        self.cached_processes = processes;
        self.provenance = build_provenance(rows);
        let limit = HistoryLimits::default().max_processes;
        self.session_evidence =
            collect_session_evidence(session_identities(&self.provenance, limit), limit);
        self.attach_listeners();
        self.last_processes_updated_ms = Some(timestamp_ms());
    }

    fn attach_listeners(&mut self) {
        for (identity, provenance) in &mut self.provenance {
            provenance.listeners = self.listener_observations.get(identity).cloned();
        }
        let identities: BTreeSet<_> = self.provenance.keys().copied().collect();
        self.listener_observations
            .retain(|identity, _| identities.contains(identity));
    }

    /// Probes the bounded candidate set and replaces the retained observations.
    ///
    /// Candidates come from the latest scan's provenance. A probe that cannot
    /// read a process stores nothing, leaving that identity unobserved.
    pub fn refresh_listeners(&mut self) {
        let candidates = listener_candidates(&self.provenance);
        let observed_at_ms = timestamp_ms();
        let mut observations = BTreeMap::new();
        for identity in candidates {
            if let Some(endpoints) = self.probe.probe(identity) {
                observations.insert(
                    identity,
                    ListenerObservation {
                        observed_at_ms,
                        endpoints: cap_endpoints(endpoints),
                    },
                );
            }
        }
        self.listener_observations = observations;
    }

    #[cfg(test)]
    fn set_probe(&mut self, probe: Box<dyn ListenerProbe>) {
        self.probe = probe;
    }

    /// Returns the latest process observations without refreshing them.
    pub fn cached_processes(&self) -> &[ProcessSnapshot] {
        &self.cached_processes
    }

    /// Returns when the cached process observations were collected.
    pub fn processes_updated_at_ms(&self) -> Option<u64> {
        self.last_processes_updated_ms
    }

    /// Returns provenance from the latest completed process scan.
    ///
    /// The map is empty before the first refresh. An absent identity means the
    /// process exited or was never observed.
    pub fn provenance(&self) -> &BTreeMap<(u32, u64), ProcessProvenance> {
        &self.provenance
    }

    /// Returns provenance for one process identity from the latest scan.
    pub fn provenance_for(&self, identity: (u32, u64)) -> Option<&ProcessProvenance> {
        self.provenance.get(&identity)
    }

    /// Returns terminal and session evidence from the latest completed scan.
    ///
    /// The map is bounded by `HistoryLimits::max_processes` and is empty before
    /// the first refresh. It is daemon-local and never sent over the socket.
    pub fn session_evidence(&self) -> &BTreeMap<(u32, u64), SessionEvidence> {
        &self.session_evidence
    }

    /// Refreshes aggregate metrics and processes in one call.
    ///
    /// CPU warm-up and interval behavior match [`Self::refresh_aggregate`]. The
    /// first per-process CPU sample may not be representative.
    pub fn refresh(&mut self) -> SystemSnapshot {
        let aggregate = self.refresh_aggregate();
        let processes = self.refresh_processes().to_vec();
        snapshot_at(
            aggregate.timestamp_ms,
            aggregate.cpu_usage_percent,
            aggregate.cpu_updated_at_ms,
            aggregate.memory,
            processes,
            self.last_processes_updated_ms,
        )
    }

    #[cfg(test)]
    fn process_refresh_calls(&self) -> usize {
        self.process_refresh_calls
    }
}

/// Inspects a bounded argument prefix only for runtime programs.
///
/// No argument string is retained beyond this call; only the classification
/// survives.
fn service_hint(program: Option<&str>, cmd: &[OsString]) -> Option<ServiceRoleHint> {
    let program = program?;
    if !is_known_runtime(program) {
        return None;
    }
    let mut args = Vec::with_capacity(MAX_INSPECTED_ARGS.min(cmd.len().saturating_sub(1)));
    let mut bytes = 0usize;
    for arg in cmd.iter().skip(1) {
        if args.len() >= MAX_INSPECTED_ARGS || bytes.saturating_add(arg.len()) > MAX_INSPECTED_BYTES
        {
            break;
        }
        bytes += arg.len();
        args.push(arg.to_string_lossy().into_owned());
    }
    Some(classify(program, &args))
}
struct RawProvenance {
    pid: u32,
    start_time_secs: u64,
    executable: Option<PathBuf>,
    program: Option<String>,
    owner_uid: Option<u32>,
    service: Option<ServiceRoleHint>,
    parent_pid: Option<u32>,
}

fn build_provenance(rows: Vec<RawProvenance>) -> BTreeMap<(u32, u64), ProcessProvenance> {
    let identities: BTreeMap<_, _> = rows
        .iter()
        .map(|row| (row.pid, (row.pid, row.start_time_secs)))
        .collect();

    rows.into_iter()
        .map(|row| {
            let parent = match row.parent_pid {
                Some(pid) => identities
                    .get(&pid)
                    .map(|identity| ParentContext::Resolved {
                        pid: identity.0,
                        start_time_secs: identity.1,
                    })
                    .unwrap_or(ParentContext::PidOnly(pid)),
                None => ParentContext::NoParent,
            };
            let process = ProcessProvenance {
                pid: row.pid,
                start_time_secs: row.start_time_secs,
                executable: row.executable,
                program: row.program,
                owner_uid: row.owner_uid,
                service: row.service,
                listeners: None,
                parent,
            };
            (process.identity(), process)
        })
        .collect()
}

/// Chooses identities with a recognized service role, capped at
/// [`MAX_LISTENER_CANDIDATES`]. An `Unknown` role is not a candidate.
fn listener_candidates(provenance: &BTreeMap<(u32, u64), ProcessProvenance>) -> Vec<(u32, u64)> {
    provenance
        .iter()
        .filter(|(_, row)| {
            row.service
                .is_some_and(|hint| hint.role != ServiceRole::Unknown)
        })
        .take(MAX_LISTENER_CANDIDATES)
        .map(|(identity, _)| *identity)
        .collect()
}

/// Chooses at most `limit` identities for session reads so that every chosen
/// identity's validated ancestors are chosen too. A process whose chain does
/// not fit is skipped whole, since partial ancestry can never prove detachment.
fn session_identities(
    provenance: &BTreeMap<(u32, u64), ProcessProvenance>,
    limit: usize,
) -> BTreeSet<(u32, u64)> {
    let mut selected = BTreeSet::new();
    for identity in provenance.keys() {
        if selected.contains(identity) {
            continue;
        }
        let chain: Vec<_> = walk_ancestry(*identity, provenance)
            .map(|walk| walk.ancestors)
            .unwrap_or_default()
            .into_iter()
            .chain([*identity])
            .filter(|member| !selected.contains(member))
            .collect();
        if selected.len() + chain.len() <= limit {
            selected.extend(chain);
        }
    }
    selected
}

fn cpu_refresh_due(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|last| {
        now.saturating_duration_since(last) >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL
    })
}

/// Wall-clock milliseconds since the Unix epoch, the clock used by every snapshot.
pub fn timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn process_snapshot(
    pid: u32,
    parent_pid: Option<u32>,
    name: &OsStr,
    cpu_usage_percent: f32,
    memory_bytes: u64,
    start_time_secs: u64,
) -> ProcessSnapshot {
    ProcessSnapshot {
        pid,
        parent_pid,
        name: name.to_string_lossy().into_owned(),
        cpu_usage_percent,
        memory_bytes,
        start_time_secs,
    }
}

fn snapshot_at(
    timestamp_ms: u64,
    cpu_usage_percent: f32,
    cpu_updated_at_ms: Option<u64>,
    memory: MemorySnapshot,
    processes: Vec<ProcessSnapshot>,
    processes_updated_at_ms: Option<u64>,
) -> SystemSnapshot {
    SystemSnapshot {
        timestamp_ms,
        cpu_usage_percent,
        cpu_updated_at_ms,
        memory,
        processes,
        processes_updated_at_ms,
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::io::Write;
    #[cfg(unix)]
    use std::process::Command;
    use std::{
        collections::BTreeMap,
        ffi::OsStr,
        time::{Duration, Instant},
    };

    use super::{Collector, cpu_refresh_due, process_snapshot, service_hint, snapshot_at};
    use crate::service_role::{ServiceRole, ServiceRoleHint};
    use crate::snapshot::{MemorySnapshot, ProcessSnapshot};

    fn raw_provenance(
        pid: u32,
        start_time_secs: u64,
        parent_pid: Option<u32>,
        cmd: &[&str],
    ) -> super::RawProvenance {
        let program = crate::provenance::program_label(cmd.first().map(OsStr::new));
        let cmd: Vec<std::ffi::OsString> = cmd.iter().map(std::ffi::OsString::from).collect();
        let service = service_hint(program.as_deref(), &cmd);
        super::RawProvenance {
            pid,
            start_time_secs,
            executable: None,
            program,
            owner_uid: None,
            service,
            parent_pid,
        }
    }

    #[test]
    fn provenance_is_empty_before_the_first_process_refresh() {
        let collector = Collector::new().unwrap();
        assert!(collector.provenance().is_empty());
    }

    #[test]
    fn aggregate_refresh_does_not_change_provenance() {
        let mut collector = Collector::new().unwrap();
        collector.refresh_processes();
        let provenance = collector.provenance().clone();

        collector.refresh_aggregate();

        assert_eq!(collector.provenance(), &provenance);
    }

    #[test]
    fn parent_identity_resolves_within_one_scan() {
        use crate::provenance::ParentContext;

        let provenance = super::build_provenance(vec![
            raw_provenance(10, 100, None, &["parent"]),
            raw_provenance(11, 101, Some(10), &["child"]),
        ]);

        assert_eq!(
            provenance[&(11, 101)].parent,
            ParentContext::Resolved {
                pid: 10,
                start_time_secs: 100
            }
        );
    }

    #[test]
    fn missing_parent_is_pid_only() {
        use crate::provenance::ParentContext;

        let provenance =
            super::build_provenance(vec![raw_provenance(11, 101, Some(10), &["child"])]);

        assert_eq!(provenance[&(11, 101)].parent, ParentContext::PidOnly(10));
    }

    #[test]
    fn no_parent_is_distinct_from_pid_only() {
        use crate::provenance::ParentContext;

        let provenance = super::build_provenance(vec![raw_provenance(11, 101, None, &["child"])]);

        assert_eq!(provenance[&(11, 101)].parent, ParentContext::NoParent);
    }

    #[test]
    fn pid_reuse_creates_separate_provenance_entries() {
        let provenance = super::build_provenance(vec![
            raw_provenance(11, 101, None, &["old"]),
            raw_provenance(11, 202, None, &["new"]),
        ]);

        assert_eq!(provenance.len(), 2);
        assert!(provenance.contains_key(&(11, 101)));
        assert!(provenance.contains_key(&(11, 202)));
    }

    #[test]
    fn unavailable_fields_remain_none() {
        let provenance = super::build_provenance(vec![raw_provenance(11, 101, None, &[])]);
        let process = &provenance[&(11, 101)];

        assert_eq!(process.executable, None);
        assert_eq!(process.owner_uid, None);
        assert_eq!(process.program, None);
        assert_eq!(process.service, None);
    }

    #[test]
    fn command_arguments_are_not_stored() {
        let provenance = super::build_provenance(vec![raw_provenance(
            11,
            101,
            None,
            &["worker", "--token", "hunter2"],
        )]);
        let debug = format!("{provenance:?}");

        assert_eq!(provenance[&(11, 101)].program.as_deref(), Some("worker"));
        assert!(!debug.contains("--token"));
        assert!(!debug.contains("hunter2"));
    }

    #[test]
    fn recognized_role_and_port_are_retained_without_arguments() {
        let provenance = super::build_provenance(vec![raw_provenance(
            11,
            101,
            None,
            &["python3", "-m", "http.server", "3099"],
        )]);
        let process = &provenance[&(11, 101)];
        assert_eq!(
            process.service,
            Some(ServiceRoleHint {
                role: ServiceRole::PythonHttpServer,
                port_hint: Some(3099),
            })
        );
        let debug = format!("{process:?}");
        assert!(!debug.contains("http.server"));
        assert!(!debug.contains("-m"));
    }

    #[test]
    fn arguments_beyond_the_inspection_caps_are_never_inspected() {
        let count_capped = super::build_provenance(vec![raw_provenance(
            11,
            101,
            None,
            &[
                "python3",
                "-m",
                "a",
                "b",
                "c",
                "d",
                "e",
                "f",
                "g",
                "http.server",
                "3099",
            ],
        )]);
        assert_eq!(
            count_capped[&(11, 101)].service,
            Some(ServiceRoleHint {
                role: ServiceRole::Unknown,
                port_hint: None,
            })
        );
        let long = "x".repeat(511);
        let byte_capped = super::build_provenance(vec![raw_provenance(
            11,
            101,
            None,
            &["python3", "-m", long.as_str(), "http.server", "3099"],
        )]);
        assert_eq!(
            byte_capped[&(11, 101)].service,
            Some(ServiceRoleHint {
                role: ServiceRole::Unknown,
                port_hint: None,
            })
        );
        let not_runtime = super::build_provenance(vec![raw_provenance(
            11,
            101,
            None,
            &["zsh", "-m", "http.server", "3099"],
        )]);
        assert_eq!(not_runtime[&(11, 101)].service, None);
    }

    #[test]
    fn session_identities_keep_complete_ancestry_above_the_cap() {
        // Root 1 holds a high-PID helper 9000, whose children 2..=6 sort
        // before it. A plain prefix of 4 identities would omit 9000.
        let mut rows = vec![
            raw_provenance(1, 1, None, &["launchd"]),
            raw_provenance(9000, 1, Some(1), &["zsh"]),
        ];
        rows.extend((2..=6).map(|pid| raw_provenance(pid, 1, Some(9000), &["worker"])));
        let provenance = super::build_provenance(rows);
        let selected = super::session_identities(&provenance, 4);
        assert_eq!(selected.len(), 4);
        assert!(selected.contains(&(9000, 1)));
        for identity in &selected {
            let walk = crate::eligibility::walk_ancestry(*identity, &provenance).unwrap();
            assert!(
                walk.ancestors
                    .iter()
                    .all(|ancestor| selected.contains(ancestor)),
                "{identity:?}"
            );
        }
    }

    #[test]
    fn build_provenance_is_deterministic() {
        let rows = || {
            vec![
                raw_provenance(11, 101, Some(10), &["child"]),
                raw_provenance(10, 100, None, &["parent"]),
            ]
        };

        assert_eq!(
            super::build_provenance(rows()),
            super::build_provenance(rows())
        );
    }

    #[cfg(unix)]
    #[test]
    fn live_scan_enriches_the_current_process() {
        let mut collector = Collector::new().unwrap();
        let current = std::process::id();
        let start_time_secs = collector
            .refresh_processes()
            .iter()
            .find(|process| process.pid == current)
            .map(|process| process.start_time_secs)
            .unwrap();

        assert!(
            collector
                .provenance_for((current, start_time_secs))
                .is_some()
        );
    }

    #[test]
    fn session_evidence_is_empty_before_the_first_process_refresh() {
        let collector = Collector::new().unwrap();
        assert!(collector.session_evidence().is_empty());
    }

    #[test]
    fn aggregate_refresh_does_not_change_session_evidence() {
        let mut collector = Collector::new().unwrap();
        collector.refresh_processes();
        let evidence = collector.session_evidence().clone();

        collector.refresh_aggregate();

        assert_eq!(collector.session_evidence(), &evidence);
    }

    #[test]
    fn live_scan_collects_session_evidence_for_every_process() {
        let mut collector = Collector::new().unwrap();
        let pid = std::process::id();
        let (process_count, start_time_secs) = {
            let processes = collector.refresh_processes();
            let start_time_secs = processes
                .iter()
                .find(|process| process.pid == pid)
                .map(|process| process.start_time_secs)
                .unwrap();
            (processes.len(), start_time_secs)
        };
        let limit = crate::HistoryLimits::default().max_processes;
        assert_eq!(collector.session_evidence().len(), process_count.min(limit));
        assert!(
            collector
                .session_evidence()
                .get(&(pid, start_time_secs))
                .is_some()
        );
    }

    #[test]
    fn cpu_refresh_is_due_without_a_previous_sample() {
        assert!(cpu_refresh_due(None, Instant::now()));
    }

    #[test]
    fn cpu_refresh_waits_for_minimum_interval() {
        let last = Instant::now();
        let interval = sysinfo::MINIMUM_CPU_UPDATE_INTERVAL;

        assert!(!cpu_refresh_due(Some(last), last));
        assert!(!cpu_refresh_due(
            Some(last),
            last + interval - Duration::from_nanos(1)
        ));
        assert!(cpu_refresh_due(Some(last), last + interval));
    }

    #[test]
    fn cpu_refresh_rejects_time_before_previous_sample() {
        let last = Instant::now();

        assert!(!cpu_refresh_due(
            Some(last),
            last - sysinfo::MINIMUM_CPU_UPDATE_INTERVAL
        ));
    }

    #[test]
    fn snapshot_mapping_copies_values_and_processes() {
        let memory = MemorySnapshot {
            total_bytes: 16_000,
            used_bytes: 8_000,
        };
        let processes = vec![ProcessSnapshot {
            pid: 42,
            parent_pid: Some(1),
            name: "worker".into(),
            cpu_usage_percent: 125.5,
            memory_bytes: 4096,
            start_time_secs: 1_700_000_000,
        }];
        let snapshot = snapshot_at(
            123,
            42.5,
            Some(123),
            memory.clone(),
            processes.clone(),
            Some(124),
        );

        assert_eq!(snapshot.timestamp_ms, 123);
        assert_eq!(snapshot.cpu_usage_percent, 42.5);
        assert_eq!(snapshot.cpu_updated_at_ms, Some(123));
        assert_eq!(snapshot.memory, memory);
        assert_eq!(snapshot.processes, processes);
        assert_eq!(snapshot.processes_updated_at_ms, Some(124));
    }

    #[test]
    fn collector_refresh_returns_snapshot_with_processes() {
        let mut collector = Collector::new().unwrap();

        let first = collector.refresh();
        assert_eq!(first.cpu_usage_percent, 0.0);
        assert_eq!(first.cpu_updated_at_ms, None);
        assert!(first.processes_updated_at_ms.is_some());
        assert!(
            first
                .processes
                .iter()
                .any(|process| process.pid == std::process::id())
        );
        assert_eq!(collector.process_refresh_calls(), 1);
        assert!(
            collector
                .refresh()
                .processes
                .iter()
                .any(|process| process.pid == std::process::id())
        );
        assert_eq!(collector.process_refresh_calls(), 2);
    }

    #[test]
    fn aggregate_refresh_does_not_enumerate_processes() {
        let mut collector = Collector::new().unwrap();

        collector.refresh_aggregate();
        collector.refresh_aggregate();

        assert_eq!(collector.process_refresh_calls(), 0);
        assert!(collector.cached_processes().is_empty());
        assert_eq!(collector.processes_updated_at_ms(), None);
    }

    #[test]
    fn aggregate_refresh_preserves_cached_processes() {
        let mut collector = Collector::new().unwrap();
        collector.refresh();
        let identities: Vec<_> = collector
            .cached_processes()
            .iter()
            .map(ProcessSnapshot::identity)
            .collect();
        let updated_at = collector.processes_updated_at_ms();
        let calls = collector.process_refresh_calls();

        collector.refresh_aggregate();

        assert_eq!(
            collector
                .cached_processes()
                .iter()
                .map(ProcessSnapshot::identity)
                .collect::<Vec<_>>(),
            identities
        );
        assert_eq!(collector.processes_updated_at_ms(), updated_at);
        assert_eq!(collector.process_refresh_calls(), calls);
    }

    #[test]
    fn aggregate_refresh_preserves_cpu_warm_up() {
        let mut collector = Collector::new().unwrap();
        assert_eq!(collector.refresh_aggregate().cpu_updated_at_ms, None);
        assert_eq!(collector.refresh_aggregate().cpu_updated_at_ms, None);

        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL + Duration::from_millis(1));
        let sample = collector.refresh_aggregate();
        assert!(sample.cpu_updated_at_ms.is_some());
        assert_eq!(sample.cpu_updated_at_ms, Some(sample.timestamp_ms));
        assert!(sample.cpu_usage_percent.is_finite());
    }

    #[test]
    fn process_timestamp_changes_only_on_process_refresh() {
        let mut collector = Collector::new().unwrap();
        assert_eq!(collector.processes_updated_at_ms(), None);
        collector.refresh_aggregate();
        assert_eq!(collector.processes_updated_at_ms(), None);

        collector.refresh_processes();
        let updated_at = collector.processes_updated_at_ms();
        assert!(updated_at.is_some());
        collector.refresh_aggregate();
        assert_eq!(collector.processes_updated_at_ms(), updated_at);
    }

    #[test]
    fn process_snapshot_copies_fields() {
        let process = process_snapshot(
            42,
            Some(1),
            OsStr::new("worker"),
            125.5,
            4096,
            1_700_000_000,
        );

        assert_eq!(process.pid, 42);
        assert_eq!(process.parent_pid, Some(1));
        assert_eq!(process.name, "worker");
        assert_eq!(process.cpu_usage_percent, 125.5);
        assert_eq!(process.memory_bytes, 4096);
        assert_eq!(process.start_time_secs, 1_700_000_000);
    }

    #[test]
    fn process_snapshot_preserves_missing_parent() {
        let process = process_snapshot(42, None, OsStr::new("worker"), 0.0, 0, 1_700_000_000);

        assert_eq!(process.parent_pid, None);
    }

    #[cfg(unix)]
    #[test]
    fn process_snapshot_lossy_decodes_non_utf8_name() {
        use std::os::unix::ffi::OsStrExt;

        let process = process_snapshot(
            42,
            None,
            OsStr::from_bytes(b"\xffworker"),
            0.0,
            0,
            1_700_000_000,
        );

        assert!(process.name.contains('\u{fffd}'));
    }

    #[cfg(unix)]
    #[test]
    fn collector_refresh_tolerates_process_exit() {
        let mut collector = Collector::new().unwrap();
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id();

        assert!(
            collector
                .refresh_processes()
                .iter()
                .any(|process| process.pid == pid)
        );
        child.kill().unwrap();
        child.wait().unwrap();

        assert!(
            !collector
                .refresh_processes()
                .iter()
                .any(|process| process.pid == pid)
        );
    }

    #[cfg(unix)]
    #[test]
    fn provenance_refreshes_metadata_after_exec_with_same_identity() {
        let mut collector = Collector::new().unwrap();
        let mut child = Command::new("/bin/sh")
            .args(["-c", "read x; exec /bin/sleep 30"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut initial = None;
        while Instant::now() < deadline {
            collector.refresh_processes();
            initial = collector
                .provenance()
                .values()
                .find(|provenance| provenance.pid == pid)
                .cloned();
            if initial.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let mut refreshed = None;
        if let Some(initial) = &initial {
            child.stdin.take().unwrap().write_all(b"\n").unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                collector.refresh_processes();
                if let Some(provenance) = collector.provenance_for(initial.identity())
                    && provenance.program.as_deref() == Some("sleep")
                {
                    refreshed = Some(provenance.clone());
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        child.kill().unwrap();
        child.wait().unwrap();

        let initial = initial.expect("child process not observed");
        let refreshed = refreshed.expect("exec metadata not refreshed");
        assert_ne!(initial.program.as_deref(), Some("sleep"));
        assert_eq!(refreshed.identity(), initial.identity());
        assert_eq!(
            refreshed
                .executable
                .as_deref()
                .and_then(std::path::Path::file_name),
            Some(OsStr::new("sleep"))
        );
    }

    struct FakeListenerProbe {
        calls: std::rc::Rc<std::cell::RefCell<Vec<(u32, u64)>>>,
        replies: BTreeMap<(u32, u64), Option<Vec<crate::listener::ListenerEvidence>>>,
    }

    impl FakeListenerProbe {
        fn with_replies(
            replies: BTreeMap<(u32, u64), Option<Vec<crate::listener::ListenerEvidence>>>,
        ) -> Self {
            Self {
                calls: std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
                replies,
            }
        }
    }

    impl crate::listener::ListenerProbe for FakeListenerProbe {
        fn probe(&self, identity: (u32, u64)) -> Option<Vec<crate::listener::ListenerEvidence>> {
            self.calls.borrow_mut().push(identity);
            self.replies
                .get(&identity)
                .cloned()
                .unwrap_or(Some(Vec::new()))
        }
    }

    fn endpoint(port: u16) -> crate::listener::ListenerEvidence {
        crate::listener::ListenerEvidence {
            port,
            bind: crate::listener::BindScope::Loopback,
        }
    }

    #[test]
    fn listener_observations_attach_only_to_candidates_in_the_scan() {
        let mut collector = Collector::new().unwrap();
        let replies = BTreeMap::from([
            ((10, 100), Some(vec![endpoint(3099)])),
            ((11, 101), Some(vec![endpoint(8080)])),
        ]);
        collector.set_probe(Box::new(FakeListenerProbe::with_replies(replies)));
        let rows = || {
            vec![
                raw_provenance(10, 100, None, &["python3", "-m", "http.server", "3099"]),
                raw_provenance(11, 101, None, &["python3", "-m", "http.server", "8080"]),
            ]
        };
        collector.apply_process_rows(Vec::new(), rows());
        assert!(collector.provenance[&(10, 100)].listeners.is_none());

        collector.refresh_listeners();
        collector.apply_process_rows(Vec::new(), rows());
        assert_eq!(
            collector.provenance[&(10, 100)]
                .listeners
                .as_ref()
                .unwrap()
                .endpoints,
            vec![endpoint(3099)]
        );
        assert_eq!(
            collector.provenance[&(11, 101)]
                .listeners
                .as_ref()
                .unwrap()
                .endpoints,
            vec![endpoint(8080)]
        );
    }

    #[test]
    fn listener_observations_are_pruned_when_an_identity_leaves_the_scan() {
        let mut collector = Collector::new().unwrap();
        let replies = BTreeMap::from([
            ((10, 100), Some(vec![endpoint(3099)])),
            ((11, 101), Some(vec![endpoint(8080)])),
        ]);
        collector.set_probe(Box::new(FakeListenerProbe::with_replies(replies)));
        let tenant = raw_provenance(10, 100, None, &["python3", "-m", "http.server", "3099"]);
        let other = raw_provenance(11, 101, None, &["python3", "-m", "http.server", "8080"]);
        collector.apply_process_rows(Vec::new(), vec![tenant, other]);
        collector.refresh_listeners();
        collector.apply_process_rows(
            Vec::new(),
            vec![raw_provenance(
                10,
                100,
                None,
                &["python3", "-m", "http.server", "3099"],
            )],
        );
        assert!(collector.provenance[&(10, 100)].listeners.is_some());
        assert!(!collector.provenance.contains_key(&(11, 101)));

        collector.apply_process_rows(
            Vec::new(),
            vec![
                raw_provenance(10, 100, None, &["python3", "-m", "http.server", "3099"]),
                raw_provenance(11, 101, None, &["python3", "-m", "http.server", "8080"]),
            ],
        );
        assert!(collector.provenance[&(11, 101)].listeners.is_none());
    }

    #[test]
    fn unreadable_and_empty_probes_stay_distinguishable() {
        let mut collector = Collector::new().unwrap();
        let replies = BTreeMap::from([((10, 100), None), ((11, 101), Some(Vec::new()))]);
        collector.set_probe(Box::new(FakeListenerProbe::with_replies(replies)));
        collector.apply_process_rows(
            Vec::new(),
            vec![
                raw_provenance(10, 100, None, &["python3", "-m", "http.server", "3099"]),
                raw_provenance(11, 101, None, &["python3", "-m", "http.server", "8080"]),
            ],
        );
        collector.refresh_listeners();
        collector.apply_process_rows(
            Vec::new(),
            vec![
                raw_provenance(10, 100, None, &["python3", "-m", "http.server", "3099"]),
                raw_provenance(11, 101, None, &["python3", "-m", "http.server", "8080"]),
            ],
        );
        assert!(collector.provenance[&(10, 100)].listeners.is_none());
        assert_eq!(
            collector.provenance[&(11, 101)]
                .listeners
                .as_ref()
                .unwrap()
                .endpoints,
            Vec::new()
        );
    }

    #[test]
    fn unknown_role_and_no_role_are_never_probed() {
        let mut collector = Collector::new().unwrap();
        let probe = Box::new(FakeListenerProbe::with_replies(BTreeMap::new()));
        let calls = std::rc::Rc::clone(&probe.calls);
        collector.set_probe(probe);
        collector.apply_process_rows(
            Vec::new(),
            vec![
                raw_provenance(10, 100, None, &["python3", "script.py"]),
                raw_provenance(11, 101, None, &["worker"]),
            ],
        );
        collector.refresh_listeners();
        assert!(calls.borrow().is_empty());
    }

    #[test]
    fn listener_pass_is_capped_at_sixty_four_identities() {
        let mut collector = Collector::new().unwrap();
        let probe = Box::new(FakeListenerProbe::with_replies(BTreeMap::new()));
        let calls = std::rc::Rc::clone(&probe.calls);
        collector.set_probe(probe);
        let rows = (1..=65)
            .map(|pid| raw_provenance(pid, 100, None, &["python3", "-m", "http.server", "3099"]))
            .collect();
        collector.apply_process_rows(Vec::new(), rows);
        collector.refresh_listeners();
        assert_eq!(calls.borrow().len(), super::MAX_LISTENER_CANDIDATES);
    }
}
