//! Service evaluation harness, not a benchmark suite. Run with
//! `cargo run --release -p syswatch-core --example service_bench`.
//!
//! Reports detector evaluation cost only. The macOS listener probe is not
//! called: its 64-candidate, one-pass-per-60-second, four-endpoint bound is a
//! constant in `listener.rs`, not a measured number.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use syswatch_core::detector::{DetectorConfig, ServiceDetector};
use syswatch_core::evaluation::{Detector, EvaluationView};
use syswatch_core::history::ProcessHistory;
use syswatch_core::listener::{BindScope, ListenerEvidence, ListenerObservation};
use syswatch_core::provenance::{ParentContext, ProcessProvenance};
use syswatch_core::service_role::{ServiceRole, ServiceRoleHint};
use syswatch_core::session::SessionEvidence;
use syswatch_core::snapshot::ProcessSnapshot;

const NODE_COUNT: u32 = 1_024;
const FIRST_PID: u32 = 100;
const START_TIME_SECS: u64 = 1_700_000_000;
const TIMESTAMP_BASE_MS: u64 = 1_700_432_000_000; // five days after start
const SCAN_INTERVAL_MS: u64 = 5_000;
const SCANS: u64 = 26;
const EVALUATIONS: u32 = 1_000;
const MEMORY_BYTES: u64 = 2 * 1024 * 1024;
const SERVICE_STRIDE: u32 = 32;

fn identity(index: u32) -> (u32, u64) {
    (FIRST_PID + index, START_TIME_SECS)
}

fn is_service(index: u32) -> bool {
    index.is_multiple_of(SERVICE_STRIDE)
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
                program: Some("python3".into()),
                owner_uid: Some(501),
                service: is_service(index).then_some(ServiceRoleHint {
                    role: ServiceRole::PythonHttpServer,
                    port_hint: Some(3099),
                }),
                listeners: is_service(index).then_some(ListenerObservation {
                    observed_at_ms: TIMESTAMP_BASE_MS + (SCANS - 1) * SCAN_INTERVAL_MS - 5_000,
                    endpoints: vec![ListenerEvidence {
                        port: 3099,
                        bind: BindScope::Loopback,
                    }],
                }),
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
                    session: None,
                    tty: Some(-1),
                    tpgid: Some(-1),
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
                name: "python3".into(),
                cpu_usage_percent: 0.0,
                memory_bytes: MEMORY_BYTES,
                start_time_secs: START_TIME_SECS,
            })
            .collect();
        history.record_scan(TIMESTAMP_BASE_MS + scan * SCAN_INTERVAL_MS, &processes);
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
    let detector = ServiceDetector;
    let services = (0..NODE_COUNT).filter(|&index| is_service(index)).count();

    let (warmup, warmup_records) = detector.evaluate(&view, &config);
    assert_eq!(warmup.len(), services, "one finding per seeded service");
    assert_eq!(warmup_records.len(), NODE_COUNT as usize);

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
    assert_eq!(findings, EVALUATIONS as usize * services);

    println!(
        "scans={SCANS} nodes={NODE_COUNT} services={services} findings_per_eval={} evaluations={EVALUATIONS} total_us={total_us} per_eval_us={}",
        findings / EVALUATIONS as usize,
        total_us / EVALUATIONS as u128,
    );
}
