//! Executable grouping harness, not a benchmark suite. Run with
//! `cargo run --release -p syswatch-core --example exe_group_bench`.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use syswatch_core::detector::{
    DetectorConfig, DuplicateWorkerDetector, ExecutableGenerationDetector,
};
use syswatch_core::evaluation::{Detector, EvaluationView};
use syswatch_core::exe_family::{
    ExeVersion, ExecutableFamily, ExecutableObservation, ExecutableRole, LinkState,
};
use syswatch_core::history::ProcessHistory;
use syswatch_core::provenance::{ParentContext, ProcessProvenance};
use syswatch_core::session::SessionEvidence;
use syswatch_core::snapshot::ProcessSnapshot;

const NODE_COUNT: u32 = 1_024;
const FIRST_PID: u32 = 100;
const START_TIME_SECS: u64 = 100;
const TIMESTAMP_BASE_MS: u64 = 3_600_000;
const SCAN_INTERVAL_MS: u64 = 5_000;
const SCANS: u64 = 26;
const EVALUATIONS: u32 = 1_000;
const MEMORY_BYTES: u64 = 1_048_576;
const IDLE_CPU_PERCENT: f32 = 0.0005;
const BUSY_CPU_PERCENT: f32 = 5.0;

fn identity(index: u32) -> (u32, u64) {
    (FIRST_PID + index, START_TIME_SECS)
}

fn version(index: u32) -> &'static str {
    match index {
        0 => "2.1.330",
        1 => "2.1.331",
        _ => "2.1.332",
    }
}

fn cpu_percent(index: u32) -> f32 {
    if index == 0 {
        IDLE_CPU_PERCENT
    } else {
        BUSY_CPU_PERCENT
    }
}

fn family(index: u32) -> ExecutableFamily {
    ExecutableFamily {
        program_key: "claude".into(),
        install_key: Some("claude".into()),
        version: Some(ExeVersion(version(index).into())),
        role: ExecutableRole::Worker,
        link_state: LinkState::Direct,
    }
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
                program: Some("claude".into()),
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
                    tty: None,
                    tpgid: None,
                },
            )
        })
        .collect()
}

fn observations() -> BTreeMap<(u32, u64), ExecutableObservation> {
    (0..NODE_COUNT)
        .map(|index| {
            (
                identity(index),
                ExecutableObservation {
                    family: family(index),
                    missing: false,
                },
            )
        })
        .collect()
}

fn history() -> ProcessHistory {
    let mut history = ProcessHistory::new();
    let observations = observations();
    for scan in 0..SCANS {
        let timestamp_ms = TIMESTAMP_BASE_MS + scan * SCAN_INTERVAL_MS;
        let processes: Vec<_> = (0..NODE_COUNT)
            .map(|index| ProcessSnapshot {
                pid: identity(index).0,
                parent_pid: None,
                name: "claude".into(),
                cpu_usage_percent: cpu_percent(index),
                memory_bytes: MEMORY_BYTES,
                start_time_secs: START_TIME_SECS,
            })
            .collect();
        history.record_scan(timestamp_ms, &processes);
        history.observe_executables(timestamp_ms, &observations);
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
        now_ms: TIMESTAMP_BASE_MS + (SCANS - 1) * SCAN_INTERVAL_MS,
    };
    let config = DetectorConfig::default();
    let generation = ExecutableGenerationDetector;
    let worker = DuplicateWorkerDetector;

    let (warmup, _) = generation.evaluate(&view, &config);
    assert_eq!(warmup.len(), 1, "one idle older generation is reported");
    assert_eq!(
        warmup[0].evidence.generation.as_ref().map(|g| g.idle_ticks),
        Some(SCANS as u32 - 1),
        "every retained non-warm-up tick is idle"
    );

    let (worker_warmup, _) = worker.evaluate(&view, &config);
    assert!(
        worker_warmup.is_empty(),
        "a duplicate-worker group is not reported here"
    );

    let mut findings = 0;
    let mut records = 0;
    let started = Instant::now();
    for _ in 0..EVALUATIONS {
        let (found, decisions) = black_box(generation.evaluate(&view, &config));
        findings += found.len();
        records += decisions.len();
        let (found, decisions) = black_box(worker.evaluate(&view, &config));
        findings += found.len();
        records += decisions.len();
    }
    let total_us = started.elapsed().as_micros();
    assert_eq!(records, EVALUATIONS as usize * NODE_COUNT as usize * 2);
    assert_eq!(findings, EVALUATIONS as usize);

    println!(
        "scans={SCANS} nodes={NODE_COUNT} findings_per_eval={} evaluations={EVALUATIONS} total_us={total_us} per_eval_us={}",
        findings / EVALUATIONS as usize,
        total_us / EVALUATIONS as u128,
    );
}
