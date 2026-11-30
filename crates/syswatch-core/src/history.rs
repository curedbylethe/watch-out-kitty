//! Bounded per-identity process history. An observed parentage change is recorded as one
//! transition, which the abandonment detector reads; each observation also carries the raw
//! parent pid seen in its scan for later coverage checks. The transition is kept across the
//! identity's absence and return because it describes the observed lifetime. Tree membership
//! is not recomputed here.

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::exe_family::ResolveCache;
    use crate::snapshot::ProcessSnapshot;

    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

    struct TempTree {
        root: PathBuf,
    }

    impl TempTree {
        fn new() -> Self {
            let base =
                fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
            let root = base.join(format!(
                "wok-history-{}-{}",
                std::process::id(),
                NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.root.join(relative)
        }

        fn file(&self, relative: &str) -> PathBuf {
            let path = self.path(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"exe").unwrap();
            path
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn observed(
        identity: (u32, u64),
        observation: ExecutableObservation,
    ) -> BTreeMap<(u32, u64), ExecutableObservation> {
        BTreeMap::from([(identity, observation)])
    }

    fn process(
        pid: u32,
        start_time_secs: u64,
        name: &str,
        cpu: f32,
        memory: u64,
    ) -> ProcessSnapshot {
        ProcessSnapshot {
            pid,
            parent_pid: Some(1),
            name: name.to_owned(),
            cpu_usage_percent: cpu,
            memory_bytes: memory,
            start_time_secs,
        }
    }

    #[test]
    fn repeated_observations_keep_identity_and_samples() {
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(7, 10, "first", 4.0, 20)]);
        history.record_scan(200, &[process(7, 10, "second", 0.0, 40)]);

        let record = history.get((7, 10)).unwrap();
        assert_eq!((record.first_seen_ms, record.last_seen_ms), (100, 200));
        assert_eq!(record.name, "second");
        assert_eq!(record.observations().len(), 2);
        assert_eq!(record.observations()[0].memory_bytes, 20);
        assert_eq!(record.observations()[1].memory_bytes, 40);
        assert_eq!(record.observations()[0].cpu_usage_percent, None);
        assert_eq!(record.observations()[1].cpu_usage_percent, Some(0.0));
    }

    #[test]
    fn pid_reuse_creates_a_separate_record() {
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(7, 10, "old", 1.0, 20)]);
        history.record_scan(200, &[process(7, 11, "new", 2.0, 30)]);

        assert_eq!(history.len(), 2);
        assert_eq!(history.get((7, 10)).unwrap().name, "old");
        assert_eq!(history.get((7, 11)).unwrap().name, "new");
    }

    #[test]
    fn repeated_scans_update_process_metadata() {
        let mut history = ProcessHistory::new();
        let mut first = process(7, 10, "first", 1.0, 20);
        first.parent_pid = Some(2);
        history.record_scan(100, &[first]);
        let mut latest = process(7, 10, "latest", 2.0, 30);
        latest.parent_pid = Some(3);
        history.record_scan(200, &[latest]);

        let record = history.get((7, 10)).unwrap();
        assert_eq!(record.name, "latest");
        assert_eq!(record.parent_pid, Some(3));
    }

    #[test]
    fn transition_does_not_use_unverified_or_stale_parent_identity() {
        for parent_start in [0, 1] {
            let mut history = ProcessHistory::new();
            history.record_scan(100, &[process(50, parent_start, "parent", 0.0, 20)]);
            history.record_scan(200, &[]);
            let mut child = process(7, 10, "child", 0.0, 20);
            child.parent_pid = Some(50);
            let mut scan = vec![child.clone()];
            if parent_start == 0 {
                scan.push(process(50, parent_start, "parent", 0.0, 20));
            }
            history.record_scan(300, &scan);
            child.parent_pid = Some(1);
            history.record_scan(400, &[child]);
            assert_eq!(history.get((7, 10)).unwrap().previous_parent_identity, None);
        }
    }

    #[test]
    fn missing_parent_does_not_record_transition() {
        let mut history = ProcessHistory::new();
        let mut worker = process(7, 10, "worker", 0.0, 20);
        history.record_scan(100, &[worker.clone()]);
        worker.parent_pid = None;
        history.record_scan(200, &[worker.clone()]);
        worker.parent_pid = Some(1);
        history.record_scan(300, &[worker]);
        assert_eq!(
            history.get((7, 10)).unwrap().parent_transition(),
            (None, None)
        );
    }

    #[test]
    fn parent_change_is_recorded_with_the_tick_that_observed_it() {
        let mut history = ProcessHistory::new();
        let mut first = process(7, 10, "worker", 1.0, 20);
        first.parent_pid = Some(1);
        history.record_scan(100, &[first]);
        let mut changed = process(7, 10, "worker", 1.0, 20);
        changed.parent_pid = Some(2);
        history.record_scan(200, &[changed]);

        let record = history.get((7, 10)).unwrap();
        assert_eq!(record.parent_pid, Some(2));
        assert_eq!(record.parent_transition(), (Some(1), Some(200)));
    }

    #[test]
    fn observation_carries_each_tick_parent_pid() {
        let mut history = ProcessHistory::new();
        let mut first = process(7, 10, "worker", 0.0, 20);
        first.parent_pid = Some(1);
        history.record_scan(100, &[first]);
        let mut second = process(7, 10, "worker", 0.0, 20);
        second.parent_pid = Some(1);
        history.record_scan(200, &[second]);
        let mut third = process(7, 10, "worker", 0.0, 20);
        third.parent_pid = Some(5);
        history.record_scan(300, &[third]);

        let record = history.get((7, 10)).unwrap();
        let parent_pids: Vec<_> = record
            .observations()
            .iter()
            .map(|observation| observation.parent_pid)
            .collect();
        assert_eq!(parent_pids, vec![Some(1), Some(1), Some(5)]);
        assert_eq!(record.parent_transition(), (Some(1), Some(300)));
    }

    #[test]
    fn observation_parent_pid_is_none_when_unavailable() {
        let mut history = ProcessHistory::new();
        let mut worker = process(7, 10, "worker", 0.0, 20);
        worker.parent_pid = None;
        history.record_scan(100, &[worker]);

        let record = history.get((7, 10)).unwrap();
        assert_eq!(record.observations()[0].parent_pid, None);
        assert_eq!(record.parent_transition(), (None, None));
    }

    #[test]
    fn first_observation_records_no_transition() {
        let mut history = ProcessHistory::new();
        let mut first = process(7, 10, "worker", 1.0, 20);
        first.parent_pid = Some(1);
        history.record_scan(100, &[first.clone()]);

        let record = history.get((7, 10)).unwrap();
        assert_eq!(record.parent_pid, Some(1));
        assert_eq!(record.parent_transition(), (None, None));

        let mut created = process(7, 10, "worker", 1.0, 20);
        created.parent_pid = Some(1);
        let mut duplicate = process(7, 10, "worker", 1.0, 20);
        duplicate.parent_pid = Some(2);
        let mut same_scan = ProcessHistory::new();
        same_scan.record_scan(100, &[created, duplicate]);
        assert_eq!(
            same_scan.get((7, 10)).unwrap().parent_transition(),
            (None, None)
        );
    }

    #[test]
    fn repeated_equal_parent_records_no_transition() {
        let mut history = ProcessHistory::new();
        let mut first = process(7, 10, "worker", 1.0, 20);
        first.parent_pid = Some(1);
        history.record_scan(100, &[first.clone()]);
        history.record_scan(200, &[first.clone()]);
        history.record_scan(300, &[first]);

        let record = history.get((7, 10)).unwrap();
        assert_eq!(record.parent_pid, Some(1));
        assert_eq!(record.parent_transition(), (None, None));
    }

    #[test]
    fn transition_survives_a_disappearance_and_return() {
        let mut history = ProcessHistory::new();
        let mut first = process(7, 10, "worker", 1.0, 20);
        first.parent_pid = Some(1);
        history.record_scan(100, &[first]);
        let mut changed = process(7, 10, "worker", 1.0, 20);
        changed.parent_pid = Some(2);
        history.record_scan(200, &[changed]);
        history.record_scan(300, &[]);
        let mut returning = process(7, 10, "worker", 1.0, 20);
        returning.parent_pid = Some(2);
        history.record_scan(400, &[returning]);

        let record = history.get((7, 10)).unwrap();
        assert_eq!(record.disappeared_at_ms, None);
        assert_eq!(record.parent_pid, Some(2));
        assert_eq!(record.parent_transition(), (Some(1), Some(200)));
    }

    #[test]
    fn evicted_identity_carries_no_transition() {
        let mut history = ProcessHistory::with_limits(limits(1, 10, 10_000));
        let mut first = process(7, 10, "worker", 1.0, 20);
        first.parent_pid = Some(1);
        history.record_scan(100, &[first]);
        let mut changed = process(7, 10, "worker", 1.0, 20);
        changed.parent_pid = Some(2);
        history.record_scan(200, &[changed]);
        assert_eq!(
            history.get((7, 10)).unwrap().parent_transition(),
            (Some(1), Some(200))
        );

        history.record_scan(300, &[process(8, 10, "other", 1.0, 30)]);
        assert!(history.get((7, 10)).is_none());
        history.record_scan(400, &[process(7, 10, "worker", 1.0, 20)]);
        assert_eq!(
            history.get((7, 10)).unwrap().parent_transition(),
            (None, None)
        );
    }

    #[test]
    fn pid_reuse_produces_a_separate_record_without_a_transition() {
        let mut history = ProcessHistory::new();
        let mut old = process(7, 10, "old", 1.0, 20);
        old.parent_pid = Some(1);
        history.record_scan(100, &[old]);
        let mut reused = process(7, 11, "new", 1.0, 30);
        reused.parent_pid = Some(2);
        history.record_scan(200, &[reused]);

        assert_eq!(history.len(), 2);
        let old_record = history.get((7, 10)).unwrap();
        assert_eq!(old_record.parent_pid, Some(1));
        assert_eq!(old_record.parent_transition(), (None, None));
        let new_record = history.get((7, 11)).unwrap();
        assert_eq!(new_record.parent_pid, Some(2));
        assert_eq!(new_record.parent_transition(), (None, None));
    }

    #[test]
    fn non_monotonic_timestamps_keep_ordered_bounds() {
        let mut history = ProcessHistory::new();
        history.record_scan(1_000, &[process(7, 10, "worker", 1.0, 20)]);
        history.record_scan(500, &[process(7, 10, "worker", 2.0, 30)]);

        let record = history.get((7, 10)).unwrap();
        assert_eq!(record.first_seen_ms, 500);
        assert_eq!(record.last_seen_ms, 1_000);
        assert_eq!(record.observed_span_ms(), 500);
    }

    #[test]
    fn invalid_cpu_samples_stay_invalid() {
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(7, 10, "worker", 9.0, 20)]);
        history.record_scan(200, &[process(7, 10, "worker", f32::NAN, 30)]);

        let record = history.get((7, 10)).unwrap();
        assert_eq!(record.observations()[0].cpu_usage_percent, None);
        assert_eq!(record.observations()[1].cpu_usage_percent, None);
    }

    #[test]
    fn empty_scan_on_empty_history_is_safe() {
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[]);

        assert!(history.is_empty());
        assert_eq!(history.iter().count(), 0);
    }

    #[test]
    fn absent_process_is_marked_at_next_scan() {
        let mut history = ProcessHistory::new();
        history.record_scan(
            100,
            &[
                process(7, 10, "worker", 1.0, 20),
                process(8, 10, "other", 1.0, 30),
            ],
        );
        history.record_scan(200, &[process(8, 10, "other", 1.0, 30)]);

        assert_eq!(history.get((7, 10)).unwrap().disappeared_at_ms, Some(200));
        assert_eq!(history.get((8, 10)).unwrap().disappeared_at_ms, None);
    }

    #[test]
    fn no_scan_does_not_mark_disappearance() {
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(7, 10, "worker", 1.0, 20)]);

        assert_eq!(history.last_scan_ms(), Some(100));
        assert_eq!(history.get((7, 10)).unwrap().disappeared_at_ms, None);
    }

    #[test]
    fn returning_process_clears_disappearance() {
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(7, 10, "worker", 1.0, 20)]);
        history.record_scan(200, &[]);
        history.record_scan(300, &[process(7, 10, "worker", 2.0, 40)]);

        let record = history.get((7, 10)).unwrap();
        assert_eq!(record.disappeared_at_ms, None);
        assert_eq!(record.last_seen_ms, 300);
        assert_eq!(record.observations().len(), 2);
    }

    #[test]
    fn empty_scan_marks_prior_processes_disappeared() {
        let mut history = ProcessHistory::new();
        history.record_scan(
            100,
            &[
                process(7, 10, "worker", 1.0, 20),
                process(8, 10, "other", 1.0, 30),
            ],
        );
        history.record_scan(200, &[]);

        assert_eq!(history.get((7, 10)).unwrap().disappeared_at_ms, Some(200));
        assert_eq!(history.get((8, 10)).unwrap().disappeared_at_ms, Some(200));
    }

    #[test]
    fn first_empty_scan_marks_nothing() {
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[]);

        assert!(history.is_empty());
        assert_eq!(history.last_scan_ms(), Some(100));
    }

    #[test]
    fn stale_scan_does_not_mark_later_sighting_disappeared() {
        let mut history = ProcessHistory::new();
        history.record_scan(1_000, &[process(7, 10, "worker", 1.0, 20)]);
        history.record_scan(500, &[]);

        let record = history.get((7, 10)).unwrap();
        assert_eq!(record.disappeared_at_ms, None);
        assert_eq!(history.last_scan_ms(), Some(1_000));
    }

    #[test]
    fn returning_process_identity_is_unchanged() {
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(7, 10, "old", 1.0, 20)]);
        history.record_scan(200, &[process(7, 11, "new", 1.0, 30)]);

        assert_eq!(history.len(), 2);
        assert_eq!(history.get((7, 10)).unwrap().disappeared_at_ms, Some(200));
        assert_eq!(history.get((7, 11)).unwrap().disappeared_at_ms, None);
    }

    fn limits(
        max_processes: usize,
        max_observations_per_process: usize,
        max_age_ms: u64,
    ) -> HistoryLimits {
        HistoryLimits {
            max_processes,
            max_observations_per_process,
            max_age_ms,
        }
    }

    #[test]
    fn default_observations_span_the_detached_span_floor() {
        let limits = HistoryLimits::default();
        let span_ms = (limits.max_observations_per_process.saturating_sub(1) as u64)
            * crate::detector::DEFAULT_SCAN_INTERVAL_MS;
        assert!(span_ms >= crate::detector::DEFAULT_MIN_DETACHED_SPAN_MS);
    }

    #[test]
    fn observation_count_is_capped() {
        let mut history = ProcessHistory::with_limits(limits(10, 3, 10_000));
        for timestamp in 1..=5 {
            history.record_scan(timestamp, &[process(7, 10, "worker", 1.0, timestamp)]);
        }

        let observations = history.get((7, 10)).unwrap().observations();
        assert_eq!(
            observations
                .iter()
                .map(|o| o.memory_bytes)
                .collect::<Vec<_>>(),
            [3, 4, 5]
        );
        assert_eq!(
            observations
                .iter()
                .map(|o| o.timestamp_ms)
                .collect::<Vec<_>>(),
            [3, 4, 5]
        );
    }

    #[test]
    fn observation_age_is_capped() {
        let mut history = ProcessHistory::with_limits(limits(10, 10, 100));
        for timestamp in [0, 50, 200] {
            history.record_scan(timestamp, &[process(7, 10, "worker", 1.0, timestamp)]);
        }

        let observations = history.get((7, 10)).unwrap().observations();
        assert_eq!(
            observations
                .iter()
                .map(|o| o.timestamp_ms)
                .collect::<Vec<_>>(),
            [200]
        );
    }

    #[test]
    fn process_count_evicts_oldest_last_seen() {
        let mut history = ProcessHistory::with_limits(limits(2, 10, 10_000));
        history.record_scan(100, &[process(1, 1, "one", 1.0, 1)]);
        history.record_scan(200, &[process(2, 2, "two", 1.0, 2)]);
        history.record_scan(300, &[process(3, 3, "three", 1.0, 3)]);

        let identities = history
            .iter()
            .map(ProcessRecord::identity)
            .collect::<Vec<_>>();
        assert_eq!(identities, [(2, 2), (3, 3)]);
    }

    #[test]
    fn process_count_evicts_absent_before_live() {
        let mut history = ProcessHistory::with_limits(limits(2, 10, 10_000));
        history.record_scan(
            1_000,
            &[
                process(3, 1, "absent", 1.0, 30),
                process(1, 1, "live", 1.0, 10),
            ],
        );
        history.record_scan(
            1_000,
            &[
                process(1, 1, "live", 1.0, 10),
                process(2, 1, "new", 1.0, 20),
            ],
        );

        assert!(history.get((3, 1)).is_none());
        assert!(history.get((1, 1)).is_some());
        assert!(history.get((2, 1)).is_some());
    }

    #[test]
    fn process_count_tie_breaks_on_identity() {
        let mut history = ProcessHistory::with_limits(limits(2, 10, 10_000));
        history.record_scan(
            100,
            &[
                process(3, 1, "three", 1.0, 3),
                process(1, 1, "one", 1.0, 1),
                process(2, 1, "two", 1.0, 2),
            ],
        );

        let identities = history
            .iter()
            .map(ProcessRecord::identity)
            .collect::<Vec<_>>();
        assert_eq!(identities, [(2, 1), (3, 1)]);
    }

    #[test]
    fn process_age_evicts_stale_entry() {
        let mut history = ProcessHistory::with_limits(limits(10, 10, 100));
        history.record_scan(0, &[process(1, 1, "old", 1.0, 1)]);
        history.record_scan(200, &[process(2, 2, "new", 1.0, 2)]);

        assert_eq!(
            history
                .iter()
                .map(ProcessRecord::identity)
                .collect::<Vec<_>>(),
            [(2, 2)]
        );
    }

    #[test]
    fn zero_max_processes_retains_nothing() {
        let mut history = ProcessHistory::with_limits(limits(0, 10, 10_000));
        history.record_scan(100, &[process(1, 1, "worker", 1.0, 1)]);

        assert!(history.is_empty());
    }

    #[test]
    fn zero_max_observations_keeps_metadata() {
        let mut history = ProcessHistory::with_limits(limits(10, 0, 10_000));
        history.record_scan(100, &[process(1, 1, "worker", 1.0, 1)]);

        let record = history.get((1, 1)).unwrap();
        assert_eq!(record.name, "worker");
        assert!(record.observations().is_empty());
    }

    #[test]
    fn eviction_does_not_mark_disappearance() {
        let mut history = ProcessHistory::with_limits(limits(1, 10, 10_000));
        history.record_scan(100, &[process(1, 1, "old", 1.0, 1)]);
        history.record_scan(200, &[process(2, 2, "new", 1.0, 2)]);

        assert!(history.get((1, 1)).is_none());
        assert_eq!(history.get((2, 2)).unwrap().disappeared_at_ms, None);
    }

    #[test]
    fn retention_is_deterministic_across_repeated_runs() {
        let run = || {
            let mut history = ProcessHistory::with_limits(limits(2, 2, 10_000));
            history.record_scan(
                100,
                &[
                    process(3, 1, "three", 1.0, 3),
                    process(1, 1, "one", 1.0, 1),
                    process(2, 1, "two", 1.0, 2),
                ],
            );
            history
                .iter()
                .map(ProcessRecord::identity)
                .collect::<Vec<_>>()
        };

        assert_eq!(run(), run());
    }

    #[test]
    fn deleted_executable_is_marked_missing() {
        let tree = TempTree::new();
        let path = tree.file("workerd/1.2.3/workerd");
        let identity = (7, 10);
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(7, 10, "worker", 0.0, 20)]);
        history.observe_executables(100, &observed(identity, ResolveCache::new().observe(&path)));

        assert!(!history.get(identity).unwrap().executable().unwrap().missing);

        fs::remove_file(&path).unwrap();
        history.record_scan(200, &[process(7, 10, "worker", 0.0, 20)]);
        history.observe_executables(200, &observed(identity, ResolveCache::new().observe(&path)));

        let executable = history.get(identity).unwrap().executable().unwrap();
        assert!(executable.missing);
        assert_eq!(executable.first_observed_ms, 100);
        assert_eq!(executable.changed_at_ms, None);
    }

    #[test]
    fn unresolved_executable_does_not_replace_history() {
        let identity = (7, 10);
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(7, 10, "worker", 0.0, 20)]);
        history.observe_executables(
            100,
            &observed(
                identity,
                ResolveCache::new().observe(std::path::Path::new("/opt/workerd/1.2.3/workerd")),
            ),
        );
        let before = history.get(identity).unwrap().executable().unwrap().clone();
        history.observe_executables(
            200,
            &observed(
                identity,
                ResolveCache::new().observe(std::path::Path::new("/")),
            ),
        );
        let after = history.get(identity).unwrap().executable().unwrap();
        assert_eq!(after.family_key, before.family_key);
        assert_eq!(after.changed_at_ms, None);
        assert_eq!(after.missing, before.missing);
    }

    #[test]
    fn executable_change_under_one_identity_is_marked_replaced() {
        let tree = TempTree::new();
        let cache = ResolveCache::new();
        let first = cache.observe(&tree.file("workerd/1.2.3/workerd"));
        let second = cache.observe(&tree.file("workerd/2.0.0/workerd"));
        let identity = (7, 10);
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(7, 10, "worker", 0.0, 20)]);
        history.observe_executables(100, &observed(identity, first.clone()));
        history.record_scan(200, &[process(7, 10, "worker", 0.0, 20)]);
        history.observe_executables(200, &observed(identity, second.clone()));

        let executable = history.get(identity).unwrap().executable().unwrap();
        assert_eq!(executable.version, Some(ExeVersion("2.0.0".into())));
        assert_eq!(executable.changed_at_ms, Some(200));
        assert_eq!(
            executable.previous_version,
            Some(ExeVersion("1.2.3".into()))
        );
        assert_eq!(
            executable.previous_family_key.as_deref(),
            Some(first.family.family_key().as_str())
        );

        let install_change = cache.observe(&tree.file("beta/workerd/2.0.0/workerd"));
        history.record_scan(300, &[process(7, 10, "worker", 0.0, 20)]);
        history.observe_executables(300, &observed(identity, install_change));
        let executable = history.get(identity).unwrap().executable().unwrap();
        assert_eq!(executable.changed_at_ms, Some(300));
        assert_eq!(
            executable.previous_family_key.as_deref(),
            Some(second.family.family_key().as_str())
        );
    }

    #[test]
    fn pid_reuse_starts_a_fresh_executable_record() {
        let tree = TempTree::new();
        let path = tree.file("workerd/1.2.3/workerd");
        let observation = ResolveCache::new().observe(&path);
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(7, 10, "old", 0.0, 20)]);
        history.observe_executables(100, &observed((7, 10), observation.clone()));
        history.record_scan(300, &[process(7, 11, "new", 0.0, 30)]);
        history.observe_executables(300, &observed((7, 11), observation));

        let old = history.get((7, 10)).unwrap().executable().unwrap();
        let fresh = history.get((7, 11)).unwrap().executable().unwrap();
        assert_eq!(old.first_observed_ms, 100);
        assert_eq!(fresh.first_observed_ms, 300);
        assert_eq!(fresh.changed_at_ms, None);
        assert_eq!(fresh.previous_family_key, None);
        assert_eq!(fresh.previous_version, None);
        assert_eq!(fresh.family_key, old.family_key);
    }

    #[test]
    fn absent_provenance_is_not_reported_missing() {
        let mut history = ProcessHistory::new();
        history.record_scan(
            100,
            &[
                process(7, 10, "worker", 0.0, 20),
                process(8, 11, "other", 0.0, 30),
            ],
        );
        history.observe_executables(100, &BTreeMap::new());
        assert!(history.get((7, 10)).unwrap().executable().is_none());
        assert!(history.get((8, 11)).unwrap().executable().is_none());

        let tree = TempTree::new();
        let path = tree.file("wok/1.0.0/wok");
        history.observe_executables(200, &observed((7, 10), ResolveCache::new().observe(&path)));
        assert!(history.get((7, 10)).unwrap().executable().is_some());
        assert!(history.get((8, 11)).unwrap().executable().is_none());
    }

    #[test]
    fn unrecognized_layout_keeps_the_family_without_a_version() {
        let tree = TempTree::new();
        let path = tree.file("bin/wok");
        let mut history = ProcessHistory::new();
        history.record_scan(100, &[process(7, 10, "wok", 0.0, 20)]);
        history.observe_executables(100, &observed((7, 10), ResolveCache::new().observe(&path)));

        let executable = history.get((7, 10)).unwrap().executable().unwrap();
        assert_eq!(executable.version, None);
        assert!(!executable.missing);
        assert_eq!(executable.role, ExecutableRole::Unknown);
        assert!(executable.family_key.contains("wok"));
    }
}
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::exe_family::{ExeVersion, ExecutableObservation, ExecutableRole};
use crate::snapshot::ProcessSnapshot;

/// One process sample from a scan.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessObservation {
    /// Scan timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Parent pid observed in this scan, or `None` when unavailable. Raw data for
    /// coverage checks. Bounded retention cost: 1 024 processes × 64 observations ×
    /// 8 bytes = 512 KiB worst case.
    pub parent_pid: Option<u32>,
    /// CPU usage, or `None` for a cold or invalid sample.
    pub cpu_usage_percent: Option<f32>,
    /// Process memory in bytes.
    pub memory_bytes: u64,
    /// Whether this scan's attachment verdict was a non-interactive shell
    /// wrapper. Set by [`ProcessHistory::mark_non_interactive_wrapper`].
    pub non_interactive_wrapper: bool,
    /// Whether this scan's attachment verdict was detached or a non-interactive
    /// wrapper. Set by [`ProcessHistory::mark_detached`].
    pub detached: bool,
}

/// Retention limits for process history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryLimits {
    /// Maximum number of process identities retained; set above the live process count to retain all histories.
    pub max_processes: usize,
    /// Maximum observations retained for each process.
    pub max_observations_per_process: usize,
    /// Maximum age of retained records and observations in milliseconds.
    pub max_age_ms: u64,
}

impl Default for HistoryLimits {
    fn default() -> Self {
        const MAX_PROCESSES: usize = 1_024;
        // Tied to detector::DEFAULT_MIN_DETACHED_SPAN_MS / DEFAULT_SCAN_INTERVAL_MS; 61 is the floor.
        const MAX_OBSERVATIONS_PER_PROCESS: usize = 64;
        const MAX_AGE_MS: u64 = 600_000;

        Self {
            max_processes: MAX_PROCESSES,
            max_observations_per_process: MAX_OBSERVATIONS_PER_PROCESS,
            max_age_ms: MAX_AGE_MS,
        }
    }
}

/// Latest executable observation for one process identity.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutableRecord {
    /// Sanitized family identity built from capped basenames only.
    pub family_key: String,
    /// Version recognized from the executable's layout, when present.
    pub version: Option<ExeVersion>,
    /// Role from the canonical executable's basename.
    pub role: ExecutableRole,
    /// Whether the canonical executable path was absent at observation time.
    pub missing: bool,
    /// Tick of the first executable observation for this identity.
    pub first_observed_ms: u64,
    /// Tick that observed the most recent family key or version change.
    pub changed_at_ms: Option<u64>,
    /// Family key from before the most recent change.
    pub previous_family_key: Option<String>,
    /// Version from before the most recent change.
    pub previous_version: Option<ExeVersion>,
}

/// Observations and metadata for one process identity.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessRecord {
    /// Operating system process identifier.
    pub pid: u32,
    /// Process start time in seconds since the Unix epoch.
    pub start_time_secs: u64,
    /// Latest observed process name.
    pub name: String,
    /// Latest observed parent process identifier.
    pub parent_pid: Option<u32>,
    /// Parent PID seen before the most recent change, or `None` if no change was observed.
    pub previous_parent_pid: Option<u32>,
    /// Tick that observed the most recent parent change, or `None` if none was observed.
    pub parent_changed_at_ms: Option<u64>,
    pub(crate) previous_parent_identity: Option<(u32, u64)>,
    pub(crate) previous_parent_disappeared: bool,
    executable: Option<ExecutableRecord>,
    /// Earliest scan timestamp for this identity.
    pub first_seen_ms: u64,
    /// Latest scan timestamp for this identity.
    pub last_seen_ms: u64,
    /// Latest scan timestamp that omitted this identity.
    pub disappeared_at_ms: Option<u64>,
    observations: VecDeque<ProcessObservation>,
}

impl ProcessRecord {
    /// Returns this process's stable identity.
    pub fn identity(&self) -> (u32, u64) {
        (self.pid, self.start_time_secs)
    }

    /// Returns the parent PID from before the latest change and the tick that observed it.
    pub fn parent_transition(&self) -> (Option<u32>, Option<u64>) {
        (self.previous_parent_pid, self.parent_changed_at_ms)
    }

    /// Returns the latest executable observation, when one was available.
    pub fn executable(&self) -> Option<&ExecutableRecord> {
        self.executable.as_ref()
    }

    /// Returns observations in scan ingestion order.
    pub fn observations(&self) -> &VecDeque<ProcessObservation> {
        &self.observations
    }

    /// Returns the non-negative span between first and last observation.
    pub fn observed_span_ms(&self) -> u64 {
        self.last_seen_ms.saturating_sub(self.first_seen_ms)
    }
}

/// In-memory process history keyed by process identity.
#[derive(Debug, Clone)]
pub struct ProcessHistory {
    records: BTreeMap<(u32, u64), ProcessRecord>,
    last_scan_ms: Option<u64>,
    limits: HistoryLimits,
}

impl ProcessHistory {
    /// Creates an empty process history.
    pub fn new() -> Self {
        Self::with_limits(HistoryLimits::default())
    }

    /// Creates an empty process history with explicit retention limits.
    pub fn with_limits(limits: HistoryLimits) -> Self {
        Self {
            records: BTreeMap::new(),
            last_scan_ms: None,
            limits,
        }
    }

    /// Records every process in one completed process scan.
    pub fn record_scan(&mut self, timestamp_ms: u64, processes: &[ProcessSnapshot]) {
        let identities: BTreeSet<_> = processes.iter().map(ProcessSnapshot::identity).collect();
        let mut created_this_scan = BTreeSet::new();
        if self.last_scan_ms.is_some() {
            for (identity, record) in &mut self.records {
                if timestamp_ms >= record.last_seen_ms
                    && !identities.contains(identity)
                    && record.disappeared_at_ms.is_none()
                {
                    record.disappeared_at_ms = Some(timestamp_ms);
                }
            }
        }

        for process in processes {
            let identity = process.identity();
            let previous = self
                .records
                .get(&identity)
                .filter(|child| {
                    !created_this_scan.contains(&identity)
                        && child.parent_pid.is_some()
                        && process.parent_pid.is_some()
                        && child.parent_pid != process.parent_pid
                })
                .and_then(|child| {
                    self.records
                        .values()
                        .filter(|parent| {
                            Some(parent.pid) == child.parent_pid
                                && parent.start_time_secs != 0
                                && parent.first_seen_ms < timestamp_ms
                                && parent.last_seen_ms >= child.first_seen_ms
                        })
                        .max_by_key(|parent| parent.first_seen_ms)
                        .map(|parent| (parent.identity(), parent.disappeared_at_ms.is_some()))
                });
            match self.records.entry(identity) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let mut observations = VecDeque::new();
                    observations.push_back(ProcessObservation {
                        timestamp_ms,
                        parent_pid: process.parent_pid,
                        cpu_usage_percent: None,
                        memory_bytes: process.memory_bytes,
                        non_interactive_wrapper: false,
                        detached: false,
                    });
                    created_this_scan.insert(identity);
                    entry.insert(ProcessRecord {
                        pid: process.pid,
                        start_time_secs: process.start_time_secs,
                        name: process.name.clone(),
                        parent_pid: process.parent_pid,
                        previous_parent_pid: None,
                        parent_changed_at_ms: None,
                        previous_parent_identity: None,
                        previous_parent_disappeared: false,
                        executable: None,
                        first_seen_ms: timestamp_ms,
                        last_seen_ms: timestamp_ms,
                        disappeared_at_ms: None,
                        observations,
                    });
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    let record = entry.get_mut();
                    record.first_seen_ms = record.first_seen_ms.min(timestamp_ms);
                    record.last_seen_ms = record.last_seen_ms.max(timestamp_ms);
                    record.name.clone_from(&process.name);
                    if !created_this_scan.contains(&identity)
                        && record.parent_pid.is_some()
                        && process.parent_pid.is_some()
                        && record.parent_pid != process.parent_pid
                    {
                        record.previous_parent_pid = record.parent_pid;
                        record.parent_changed_at_ms = Some(timestamp_ms);
                        record.previous_parent_identity = previous.map(|parent| parent.0);
                        record.previous_parent_disappeared =
                            previous.is_some_and(|parent| parent.1);
                    }
                    record.parent_pid = process.parent_pid;
                    record.disappeared_at_ms = None;
                    record.observations.push_back(ProcessObservation {
                        timestamp_ms,
                        parent_pid: process.parent_pid,
                        cpu_usage_percent: process
                            .cpu_usage_percent
                            .is_finite()
                            .then_some(process.cpu_usage_percent),
                        memory_bytes: process.memory_bytes,
                        non_interactive_wrapper: false,
                        detached: false,
                    });
                }
            }
        }

        let disappeared: BTreeSet<_> = self
            .records
            .values()
            .filter(|record| record.disappeared_at_ms.is_some())
            .map(ProcessRecord::identity)
            .collect();
        for record in self.records.values_mut() {
            if record
                .previous_parent_identity
                .is_some_and(|parent| disappeared.contains(&parent))
            {
                record.previous_parent_disappeared = true;
            }
        }

        self.last_scan_ms = Some(
            self.last_scan_ms
                .map_or(timestamp_ms, |last| last.max(timestamp_ms)),
        );

        for record in self.records.values_mut() {
            record.observations.retain(|observation| {
                timestamp_ms.saturating_sub(observation.timestamp_ms) <= self.limits.max_age_ms
            });
            while record.observations.len() > self.limits.max_observations_per_process {
                record.observations.pop_front();
            }
        }

        self.records.retain(|_, record| {
            timestamp_ms.saturating_sub(record.last_seen_ms) <= self.limits.max_age_ms
        });
        let excess = self.records.len().saturating_sub(self.limits.max_processes);
        if excess > 0 {
            let mut eviction_order = self
                .records
                .iter()
                .map(|(identity, record)| {
                    (
                        record.disappeared_at_ms.is_none(),
                        record.last_seen_ms,
                        *identity,
                    )
                })
                .collect::<Vec<_>>();
            eviction_order.sort_unstable();
            for (_, _, identity) in eviction_order.into_iter().take(excess) {
                self.records.remove(&identity);
            }
        }
    }

    /// Records executable observations for identities already in history.
    /// Identities absent from `observations` keep their existing record.
    pub fn observe_executables(
        &mut self,
        timestamp_ms: u64,
        observations: &BTreeMap<(u32, u64), ExecutableObservation>,
    ) {
        for (identity, observation) in observations {
            if observation.family.link_state == crate::exe_family::LinkState::Unresolved
                || observation.family.program_key.is_empty()
            {
                continue;
            }
            let Some(record) = self.records.get_mut(identity) else {
                continue;
            };
            let family_key = observation.family.family_key();
            let version = observation.family.version.clone();
            match &mut record.executable {
                None => {
                    record.executable = Some(ExecutableRecord {
                        family_key,
                        version,
                        role: observation.family.role,
                        missing: observation.missing,
                        first_observed_ms: timestamp_ms,
                        changed_at_ms: None,
                        previous_family_key: None,
                        previous_version: None,
                    });
                }
                Some(previous) => {
                    if previous.family_key != family_key || previous.version != version {
                        previous.previous_family_key =
                            Some(std::mem::replace(&mut previous.family_key, family_key));
                        previous.previous_version =
                            std::mem::replace(&mut previous.version, version);
                        previous.changed_at_ms = Some(timestamp_ms);
                    }
                    previous.role = observation.family.role;
                    previous.missing = observation.missing;
                }
            }
        }
    }

    /// Marks the identity's observation at `timestamp_ms` as a scan whose
    /// attachment verdict was a non-interactive shell wrapper. An unmarked
    /// observation ends a detached run.
    pub fn mark_non_interactive_wrapper(&mut self, identity: (u32, u64), timestamp_ms: u64) {
        if let Some(observation) = self.records.get_mut(&identity).and_then(|record| {
            record
                .observations
                .iter_mut()
                .rev()
                .find(|observation| observation.timestamp_ms == timestamp_ms)
        }) {
            observation.non_interactive_wrapper = true;
        }
    }

    /// Marks the identity's observation at `timestamp_ms` as a scan whose
    /// attachment verdict was detached or a non-interactive wrapper.
    pub fn mark_detached(&mut self, identity: (u32, u64), timestamp_ms: u64) {
        if let Some(observation) = self.records.get_mut(&identity).and_then(|record| {
            record
                .observations
                .iter_mut()
                .rev()
                .find(|observation| observation.timestamp_ms == timestamp_ms)
        }) {
            observation.detached = true;
        }
    }

    /// Returns a record by process identity.
    pub fn get(&self, identity: (u32, u64)) -> Option<&ProcessRecord> {
        self.records.get(&identity)
    }

    /// Iterates records in identity order.
    pub fn iter(&self) -> impl Iterator<Item = &ProcessRecord> + '_ {
        self.records.values()
    }

    /// Returns the number of process records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns whether the history has no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns the greatest timestamp of any ingested process scan.
    pub fn last_scan_ms(&self) -> Option<u64> {
        self.last_scan_ms
    }

    /// Returns the active retention limits.
    pub fn limits(&self) -> HistoryLimits {
        self.limits
    }
}

impl Default for ProcessHistory {
    fn default() -> Self {
        Self::new()
    }
}
