//! Tree evaluation harness, not a benchmark suite. Run with
//! `cargo run --release -p syswatch-core --example tree_bench`.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use syswatch_core::detector::{DetectorConfig, IdleProcessTreeDetector};
use syswatch_core::evaluation::{Detector, EvaluationView};
use syswatch_core::history::ProcessHistory;
use syswatch_core::provenance::{ParentContext, ProcessProvenance};
use syswatch_core::session::SessionEvidence;
use syswatch_core::snapshot::ProcessSnapshot;

const NODE_COUNT: u32 = 1_024;
const FIRST_PID: u32 = 100;
const START_TIME_SECS: u64 = 10;
const SCAN_INTERVAL_MS: u64 = 5_000;
const SCANS: u64 = 26;
const EVALUATIONS: u32 = 1_000;
const MEMORY_BYTES: u64 = 1_048_576;
const CPU_PERCENT: f32 = 0.0005;

fn identity(index: u32) -> (u32, u64) {
    (FIRST_PID + index, START_TIME_SECS)
}

fn provenance() -> BTreeMap<(u32, u64), ProcessProvenance> {
    (0..NODE_COUNT)
        .map(|index| {
            let parent = if index == 0 {
                ParentContext::NoParent
            } else {
                let parent = identity((index - 1) / 3);
                ParentContext::Resolved {
                    pid: parent.0,
                    start_time_secs: parent.1,
                }
            };
            let row = ProcessProvenance {
                pid: identity(index).0,
                start_time_secs: START_TIME_SECS,
                executable: None,
                program: Some("worker".into()),
                owner_uid: Some(501),
                service: None,
                listeners: None,
                parent,
            };
            (row.identity(), row)
        })
        .collect()
}

fn session(
    scan: &BTreeMap<(u32, u64), ProcessProvenance>,
) -> BTreeMap<(u32, u64), SessionEvidence> {
    scan.keys()
        .map(|&(pid, start_time_secs)| {
            (
                (pid, start_time_secs),
                SessionEvidence {
                    pid,
                    start_time_secs,
                    pgrp: Some(1),
                    session: Some(1),
                    tty: Some(0),
                    tpgid: Some(1),
                },
            )
        })
        .collect()
}

fn history() -> ProcessHistory {
    let mut history = ProcessHistory::new();
    for scan in 0..SCANS {
        let processes: Vec<_> = (0..NODE_COUNT)
            .map(|index| ProcessSnapshot {
                pid: identity(index).0,
                parent_pid: None,
                name: "worker".into(),
                cpu_usage_percent: CPU_PERCENT,
                memory_bytes: MEMORY_BYTES,
                start_time_secs: START_TIME_SECS,
            })
            .collect();
        history.record_scan(scan * SCAN_INTERVAL_MS, &processes);
    }
    history
}

fn main() {
    let provenance = provenance();
    let session = session(&provenance);
    let history = history();
    let view = EvaluationView {
        history: &history,
        provenance: &provenance,
        session: &session,
        monitor: None,
        now_ms: (SCANS - 1) * SCAN_INTERVAL_MS,
    };
    let config = DetectorConfig::default();
    let detector = IdleProcessTreeDetector;

    let (warmup, _) = detector.evaluate(&view, &config);
    assert_eq!(warmup.len(), 1, "synthetic forest must report one tree");
    assert_eq!(
        warmup[0]
            .evidence
            .tree
            .as_ref()
            .map(|tree| tree.member_count),
        Some(NODE_COUNT),
        "one traversal must cover the whole forest"
    );

    let mut findings = 0;
    let mut records = 0;
    let started = Instant::now();
    for _ in 0..EVALUATIONS {
        let (found, decisions) = black_box(detector.evaluate(&view, &config));
        findings += found.len();
        records += decisions.len();
    }
    let total_us = started.elapsed().as_micros();
    assert_eq!(records, EVALUATIONS as usize * NODE_COUNT as usize);

    println!(
        "scans={SCANS} nodes={NODE_COUNT} findings_per_eval={} evaluations={EVALUATIONS} total_us={total_us} per_eval_us={}",
        findings / EVALUATIONS as usize,
        total_us / EVALUATIONS as u128,
    );
}
