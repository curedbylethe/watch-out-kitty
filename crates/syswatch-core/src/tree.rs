//! Validated parent/child forest derived from one provenance scan.
//!
//! Every edge comes from `ParentContext::Resolved` with a parent identity
//! present in the same scan. `PidOnly`, `NoParent`, missing parents, cycles and
//! zero start times are never linked: a subtree truncates at such a boundary
//! instead of inventing a member. The forest also truncates at interactive,
//! privileged and monitor children. Ancestry walking reuses the 32-link cap
//! from [`crate::eligibility::MAX_ANCESTRY_DEPTH`]; root subtrees are disjoint,
//! so each node belongs to at most one root's subtree. Subtree traversal uses
//! an explicit stack and a visited set.
//!
//! Memory from a traversal is a plain sum over member processes. It is never
//! de-duplicated and is not reclaimable memory.

use std::collections::{BTreeMap, BTreeSet};

use crate::eligibility::{MAX_ANCESTRY_DEPTH, SYSTEM_UID_THRESHOLD, is_terminal_program};
use crate::findings::{AdvisoryFinding, FindingId, FindingKind, sort};
use crate::history::{ProcessHistory, ProcessObservation, ProcessRecord};
use crate::provenance::{ParentContext, ProcessProvenance};
use crate::session::{SessionEvidence, TerminalEvidence};

/// One scan's validated parent/child forest, keyed by `(pid, start_time_secs)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeForest {
    /// Validated children of each parent, nearest child first by identity.
    pub children: BTreeMap<(u32, u64), Vec<(u32, u64)>>,
    /// Identities present in this scan with a verifiable start time.
    nodes: BTreeSet<(u32, u64)>,
}

/// One root's validated subtree summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeMembers {
    /// Root first, then descendants in deterministic depth-first order.
    pub identities: Vec<(u32, u64)>,
    /// Number of identities in this subtree, including the root.
    pub member_count: u32,
    /// Summed resident bytes of members with a reported value.
    pub subtree_rss_bytes: u64,
    /// Number of validated direct children of the root.
    pub root_children: u32,
    /// True when every member has a reported valid CPU sample.
    pub cpu_valid: bool,
}

/// One aligned tree observation from a single scan.
#[derive(Debug, Clone, PartialEq)]
pub struct TreeTick {
    /// Scan timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Number of covered members observed at this tick.
    pub member_count: u32,
    /// Summed resident bytes; never de-duplicated across members.
    pub summed_rss_bytes: u64,
    /// Summed CPU percentage, or `None` when any member lacks a finite sample.
    pub summed_cpu_percent: Option<f32>,
}

/// Stability-truncated tree observations derived from bounded history.
#[derive(Debug, Clone, PartialEq)]
pub struct TreeCoverage {
    /// Aligned ticks in ascending timestamp order.
    pub ticks: Vec<TreeTick>,
    /// Ticks where every covered member had a finite CPU sample.
    pub valid_cpu_ticks: usize,
    /// Span from the first to the last tick, in milliseconds.
    pub span_ms: u64,
    /// Timestamp of the last tick, in milliseconds.
    pub latest_ms: u64,
}

// Two coverage modes over one retained window. `coverage()` keeps the full
// window for abandonment, whose evidence needs the pre-change ticks. Tree
// findings use `coverage_since_parent_change()`, which starts no earlier than
// the latest in-window member parent change: membership is still one scan's
// validated forest, not recomputed per tick.
//
// A parent that leaves the sample already ends the window through `exit_ms`. A
// parent whose pid is reused keeps the same `parent_pid` value, so a reparent
// hidden by reuse remains a limit.

/// Where a coverage window may start.
#[derive(Clone, Copy)]
enum CoverageStart {
    /// The full retained window.
    Retained,
    /// No earlier than the latest member parent change observed in the window.
    AfterParentChange,
}

/// Joins retained observations of the current member set on `timestamp_ms`.
///
/// The window starts at the newest member's first scan and ends before the
/// earliest member exit. Any member absent from history makes coverage incomplete.
/// Returns `None` when fewer than two stable ticks survive.
pub fn coverage(
    history: &ProcessHistory,
    members: &[(u32, u64)],
    now_ms: u64,
) -> Option<TreeCoverage> {
    coverage_with(history, members, now_ms, CoverageStart::Retained)
}

/// Joins retained observations like [`coverage`], but starts no earlier than
/// the latest tick at which any member's parent pid changed.
pub(crate) fn coverage_since_parent_change(
    history: &ProcessHistory,
    members: &[(u32, u64)],
    now_ms: u64,
) -> Option<TreeCoverage> {
    coverage_with(history, members, now_ms, CoverageStart::AfterParentChange)
}

fn coverage_with(
    history: &ProcessHistory,
    members: &[(u32, u64)],
    now_ms: u64,
    start: CoverageStart,
) -> Option<TreeCoverage> {
    let mut records: BTreeMap<(u32, u64), &ProcessRecord> = BTreeMap::new();
    for &identity in members {
        records.insert(identity, history.get(identity)?);
    }
    let anchor = records
        .iter()
        .max_by(|(_, a), (_, b)| a.observations().len().cmp(&b.observations().len()))?;
    let anchor_id = *anchor.0;

    let join_ms = records.values().map(|record| record.first_seen_ms).max()?;
    let join_ms = match start {
        CoverageStart::Retained => join_ms,
        CoverageStart::AfterParentChange => match latest_parent_change_ms(&records) {
            Some(changed_ms) => join_ms.max(changed_ms),
            None => join_ms,
        },
    };
    let exit_ms = records
        .values()
        .filter_map(|record| record.disappeared_at_ms)
        .min();

    let samples: BTreeMap<(u32, u64), BTreeMap<u64, &ProcessObservation>> = records
        .iter()
        .map(|(&identity, record)| {
            let by_time = record
                .observations()
                .iter()
                .map(|observation| (observation.timestamp_ms, observation))
                .collect();
            (identity, by_time)
        })
        .collect();

    let mut ticks = Vec::new();
    let mut valid_cpu_ticks = 0;
    for timestamp_ms in samples[&anchor_id]
        .keys()
        .copied()
        .filter(|&timestamp_ms| timestamp_ms <= now_ms)
    {
        if timestamp_ms < join_ms || exit_ms.is_some_and(|end| timestamp_ms >= end) {
            continue;
        }

        let mut member_count = 0_u32;
        let mut summed_rss_bytes = 0_u64;
        let mut summed_cpu = Some(0.0_f32);
        for by_time in samples.values() {
            let Some(sample) = by_time.get(&timestamp_ms) else {
                // A member with no sample for this tick is not observed, so the
                // tick's CPU total is incomplete.
                summed_cpu = None;
                continue;
            };
            member_count += 1;
            summed_rss_bytes = summed_rss_bytes.saturating_add(sample.memory_bytes);
            match sample.cpu_usage_percent {
                Some(cpu) if cpu.is_finite() => {
                    if let Some(total) = summed_cpu.as_mut() {
                        *total += cpu;
                    }
                }
                _ => summed_cpu = None,
            }
        }
        let summed_cpu_percent = summed_cpu.filter(|total| total.is_finite());
        if summed_cpu_percent.is_some() {
            valid_cpu_ticks += 1;
        }
        ticks.push(TreeTick {
            timestamp_ms,
            member_count,
            summed_rss_bytes,
            summed_cpu_percent,
        });
    }

    if ticks.len() < 2 {
        return None;
    }
    let first_ms = ticks[0].timestamp_ms;
    let latest_ms = ticks.last().expect("at least two ticks").timestamp_ms;
    let span_ms = latest_ms.saturating_sub(first_ms);
    Some(TreeCoverage {
        ticks,
        valid_cpu_ticks,
        span_ms,
        latest_ms,
    })
}

/// Timestamp of the latest observation pair whose parent pid changed, across
/// members. `None` means denied or unavailable, not absent, so a pair counts
/// only when both sides are `Some`. Observations are in scan order, so the later
/// observation's timestamp is used; a member that changes twice binds at its
/// later change.
fn latest_parent_change_ms(records: &BTreeMap<(u32, u64), &ProcessRecord>) -> Option<u64> {
    let mut latest = None;
    for record in records.values() {
        let observations = record.observations();
        for (before, now) in observations.iter().zip(observations.iter().skip(1)) {
            if let (Some(before_pid), Some(now_pid)) = (before.parent_pid, now.parent_pid)
                && before_pid != now_pid
            {
                latest = Some(latest.map_or(now.timestamp_ms, |ms: u64| ms.max(now.timestamp_ms)));
            }
        }
    }
    latest
}

/// Returns validated ancestors, nearest first, without crossing an
/// unvalidated parent edge. A zero start time ends the walk, and so does
/// [`MAX_ANCESTRY_DEPTH`] links.
pub fn ancestry(
    scan: &BTreeMap<(u32, u64), ProcessProvenance>,
    identity: (u32, u64),
) -> Vec<(u32, u64)> {
    walk_ancestry(scan, identity, Some(MAX_ANCESTRY_DEPTH))
}

/// Validated ancestors without the 32-link cap; bounded only by scan size.
pub(crate) fn full_ancestry(
    provenance: &BTreeMap<(u32, u64), ProcessProvenance>,
    identity: (u32, u64),
) -> Vec<(u32, u64)> {
    walk_ancestry(provenance, identity, None)
}

fn walk_ancestry(
    scan: &BTreeMap<(u32, u64), ProcessProvenance>,
    identity: (u32, u64),
    max_hops: Option<u32>,
) -> Vec<(u32, u64)> {
    if identity.1 == 0 {
        return Vec::new();
    }
    let mut ancestors = Vec::new();
    let mut visited = BTreeSet::from([identity]);
    let mut current = identity;
    while let Some(row) = scan.get(&current) {
        let ParentContext::Resolved {
            pid,
            start_time_secs,
        } = row.parent
        else {
            break;
        };
        if start_time_secs == 0 {
            break;
        }
        let parent = (pid, start_time_secs);
        if visited.contains(&parent)
            || !scan.contains_key(&parent)
            || max_hops.is_some_and(|max| ancestors.len() as u32 >= max)
        {
            break;
        }
        ancestors.push(parent);
        visited.insert(parent);
        current = parent;
    }
    ancestors
}

/// A nested tree finding removed in favour of its outermost reported root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlapDecision {
    pub removed: FindingId,
    pub kept: FindingId,
}

/// Drops nested tree findings, trees covered by an abandonment finding,
/// individual findings covered by a reported tree, and worker or dev-service
/// findings whose identity lies in a reported tree or under an abandonment finding.
///
/// `Abandoned` roots suppress nested abandonment and covered `MemoryTree` roots.
/// Surviving `MemoryTree` roots suppress nested trees and individual memory findings.
/// Generation findings are unaffected. Ancestry uses validated edges without a
/// depth cap.
pub fn suppress_overlaps(
    findings: &mut Vec<AdvisoryFinding>,
    provenance: &BTreeMap<(u32, u64), ProcessProvenance>,
) -> Vec<OverlapDecision> {
    let mut tree_ids: BTreeMap<(u32, u64), FindingId> = BTreeMap::new();
    let mut abandonment_ids: BTreeMap<(u32, u64), FindingId> = BTreeMap::new();
    for finding in findings.iter() {
        match finding.id.kind {
            FindingKind::MemoryTree => {
                tree_ids.insert(finding.id.identity(), finding.id);
            }
            FindingKind::Abandoned => {
                abandonment_ids.insert(finding.id.identity(), finding.id);
            }
            _ => {}
        }
    }

    let surviving_tree_ids: BTreeSet<_> = tree_ids
        .keys()
        .copied()
        .filter(|identity| {
            !abandonment_ids.contains_key(identity)
                && !full_ancestry(provenance, *identity)
                    .iter()
                    .any(|ancestor| abandonment_ids.contains_key(ancestor))
        })
        .collect();

    let mut decisions = Vec::new();
    findings.retain(|finding| match finding.id.kind {
        FindingKind::MemoryTree => {
            let identity = finding.id.identity();
            let ancestors = full_ancestry(provenance, identity);
            // Nearest-first ancestry reversed: the outermost reported root wins.
            let kept = ancestors
                .iter()
                .rev()
                .chain(std::iter::once(&identity))
                .find_map(|node| abandonment_ids.get(node).copied())
                .or_else(|| {
                    ancestors
                        .iter()
                        .rev()
                        .find_map(|ancestor| tree_ids.get(ancestor).copied())
                });
            match kept {
                Some(kept) => {
                    decisions.push(OverlapDecision {
                        removed: finding.id,
                        kept,
                    });
                    false
                }
                None => true,
            }
        }
        FindingKind::Abandoned => {
            let kept = full_ancestry(provenance, finding.id.identity())
                .iter()
                .rev()
                .find_map(|ancestor| abandonment_ids.get(ancestor).copied());
            if let Some(kept) = kept {
                decisions.push(OverlapDecision {
                    removed: finding.id,
                    kept,
                });
                false
            } else {
                true
            }
        }
        FindingKind::Memory => {
            let identity = finding.id.identity();
            surviving_tree_ids.is_empty()
                || !full_ancestry(provenance, identity)
                    .into_iter()
                    .rev()
                    .chain(std::iter::once(identity))
                    .any(|node| surviving_tree_ids.contains(&node))
        }
        FindingKind::DuplicateWorker | FindingKind::DevService => {
            let identity = finding.id.identity();
            let kept = if tree_ids.is_empty() && abandonment_ids.is_empty() {
                None
            } else {
                let ancestors = full_ancestry(provenance, identity);
                ancestors
                    .iter()
                    .rev()
                    .chain(std::iter::once(&identity))
                    .find_map(|node| abandonment_ids.get(node).copied())
                    .or_else(|| {
                        ancestors
                            .iter()
                            .rev()
                            .chain(std::iter::once(&identity))
                            .find(|node| surviving_tree_ids.contains(node))
                            .map(|node| tree_ids[node])
                    })
            };
            if let Some(kept) = kept {
                decisions.push(OverlapDecision {
                    removed: finding.id,
                    kept,
                });
                false
            } else {
                true
            }
        }
        _ => true,
    });
    sort(findings);
    decisions
}

/// Builds the children index once from one scan's validated parent edges.
pub fn build_forest(
    scan: &BTreeMap<(u32, u64), ProcessProvenance>,
    session: &BTreeMap<(u32, u64), SessionEvidence>,
    monitor: Option<(u32, u64)>,
) -> TreeForest {
    let nodes: BTreeSet<(u32, u64)> = scan.keys().copied().filter(|id| id.1 != 0).collect();
    let mut edges: BTreeMap<(u32, u64), (u32, u64)> = BTreeMap::new();
    for (&child, row) in scan {
        if Some(child) == monitor
            || row.owner_uid.is_some_and(|uid| uid < SYSTEM_UID_THRESHOLD)
            || session
                .get(&child)
                .is_some_and(|evidence| evidence.terminal() == TerminalEvidence::Present)
        {
            continue;
        }
        let ParentContext::Resolved {
            pid,
            start_time_secs,
        } = row.parent
        else {
            continue;
        };
        if start_time_secs == 0 {
            continue;
        }
        let parent = (pid, start_time_secs);
        if parent != child && nodes.contains(&parent) {
            edges.insert(child, parent);
        }
    }

    let cyclic = cyclic_nodes(&edges);
    let mut children: BTreeMap<(u32, u64), Vec<(u32, u64)>> = BTreeMap::new();
    for (child, parent) in edges {
        if !cyclic.contains(&child) {
            children.entry(parent).or_default().push(child);
        }
    }
    TreeForest { children, nodes }
}

/// Returns user-owned, non-interactive roots under the root policy.
pub fn select_roots(
    scan: &BTreeMap<(u32, u64), ProcessProvenance>,
    session: &BTreeMap<(u32, u64), SessionEvidence>,
    monitor: Option<(u32, u64)>,
) -> Vec<(u32, u64)> {
    let candidates: BTreeSet<_> = scan
        .iter()
        .filter(|(identity, row)| is_root(scan, session, monitor, **identity, row))
        .map(|(identity, _)| *identity)
        .collect();
    // One memoized parent walk, not one per candidate: dropping inner candidates keeps root subtrees disjoint in linear work.
    let mut inherited: BTreeMap<(u32, u64), bool> = BTreeMap::new();
    for &identity in &candidates {
        if inherited.contains_key(&identity) {
            continue;
        }
        let mut path = Vec::new();
        let mut visiting = BTreeSet::new();
        let mut current = identity;
        let mut found = false;
        loop {
            if let Some(&known) = inherited.get(&current) {
                found = known;
                break;
            }
            if !visiting.insert(current) {
                break;
            }
            let Some(row) = scan.get(&current) else {
                break;
            };
            let Some(parent_row) = validated_parent(scan, row) else {
                break;
            };
            let parent = parent_row.identity();
            path.push(current);
            if candidates.contains(&parent) {
                found = true;
                break;
            }
            current = parent;
        }
        for node in path {
            inherited.insert(node, found);
        }
        inherited.insert(identity, found);
    }
    candidates
        .into_iter()
        .filter(|identity| !inherited[identity])
        .collect()
}

/// Walks one root's subtree once and summarizes its members.
///
/// Missing resident values contribute zero bytes; a member absent from
/// `cpu_valid` makes the member set's CPU validity false.
pub fn traverse(
    forest: &TreeForest,
    root: (u32, u64),
    rss_bytes: &BTreeMap<(u32, u64), u64>,
    cpu_valid: &BTreeSet<(u32, u64)>,
) -> Option<TreeMembers> {
    if !forest.nodes.contains(&root) {
        return None;
    }

    let mut identities = Vec::new();
    let mut visited = BTreeSet::new();
    let mut stack = vec![root];
    let mut subtree_rss_bytes: u64 = 0;
    let mut all_cpu_valid = true;
    while let Some(identity) = stack.pop() {
        if !visited.insert(identity) {
            continue;
        }
        identities.push(identity);
        subtree_rss_bytes =
            subtree_rss_bytes.saturating_add(rss_bytes.get(&identity).copied().unwrap_or_default());
        all_cpu_valid &= cpu_valid.contains(&identity);
        if let Some(children) = forest.children.get(&identity) {
            stack.extend(
                children
                    .iter()
                    .copied()
                    .filter(|child| !visited.contains(child)),
            );
        }
    }

    let root_children = forest.children.get(&root).map_or(0, Vec::len);
    Some(TreeMembers {
        member_count: identities.len() as u32,
        identities,
        subtree_rss_bytes,
        root_children: root_children as u32,
        cpu_valid: all_cpu_valid,
    })
}

/// Identities whose parent link takes part in a cycle.
fn cyclic_nodes(edges: &BTreeMap<(u32, u64), (u32, u64)>) -> BTreeSet<(u32, u64)> {
    let mut cyclic = BTreeSet::new();
    for &start in edges.keys() {
        if cyclic.contains(&start) {
            continue;
        }
        let mut walk = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = start;
        let mut hops = 0;
        loop {
            if seen.contains(&current) {
                let from = walk
                    .iter()
                    .position(|id| *id == current)
                    .unwrap_or_default();
                cyclic.extend(walk[from..].iter().copied());
                break;
            }
            seen.insert(current);
            walk.push(current);
            if hops == MAX_ANCESTRY_DEPTH {
                break;
            }
            let Some(parent) = edges.get(&current) else {
                break;
            };
            current = *parent;
            hops += 1;
        }
    }
    cyclic
}

/// Validated parent row of one process, when the edge is trustworthy.
fn validated_parent<'a>(
    scan: &'a BTreeMap<(u32, u64), ProcessProvenance>,
    row: &ProcessProvenance,
) -> Option<&'a ProcessProvenance> {
    let ParentContext::Resolved {
        pid,
        start_time_secs,
    } = row.parent
    else {
        return None;
    };
    if start_time_secs == 0 {
        return None;
    }
    scan.get(&(pid, start_time_secs))
        .filter(|parent| parent.start_time_secs != 0)
}

fn is_root(
    scan: &BTreeMap<(u32, u64), ProcessProvenance>,
    session: &BTreeMap<(u32, u64), SessionEvidence>,
    monitor: Option<(u32, u64)>,
    identity: (u32, u64),
    row: &ProcessProvenance,
) -> bool {
    if identity.1 == 0 || !row.owner_uid.is_some_and(|uid| uid >= SYSTEM_UID_THRESHOLD) {
        return false;
    }
    if monitor == Some(identity) {
        return false;
    }
    let terminal = session.get(&identity).map(SessionEvidence::terminal);
    if terminal == Some(TerminalEvidence::Present) {
        return false;
    }
    if row.program.as_deref().is_some_and(is_terminal_program) {
        return false;
    }
    if monitor.is_some()
        && ancestry(scan, identity)
            .iter()
            .any(|ancestor| Some(*ancestor) == monitor)
    {
        return false;
    }
    match validated_parent(scan, row) {
        None => true,
        Some(parent) => {
            parent
                .owner_uid
                .is_some_and(|uid| uid < SYSTEM_UID_THRESHOLD)
                || parent.program.as_deref().is_some_and(is_terminal_program)
                || session
                    .get(&parent.identity())
                    .is_some_and(|evidence| evidence.terminal() == TerminalEvidence::Present)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn evidence(pid: u32, start: u64, tty: Option<i64>) -> SessionEvidence {
        SessionEvidence {
            pid,
            start_time_secs: start,
            pgrp: Some(1),
            session: Some(1),
            tty,
            tpgid: Some(1),
        }
    }

    fn sessions(rows: Vec<SessionEvidence>) -> BTreeMap<(u32, u64), SessionEvidence> {
        rows.into_iter().map(|row| (row.identity(), row)).collect()
    }

    fn absent_session() -> SessionEvidence {
        evidence(0, 0, Some(0))
    }

    fn user(pid: u32, start: u64, parent: ParentContext) -> ProcessProvenance {
        provenance(pid, start, Some(501), parent, "worker")
    }

    use crate::history::{HistoryLimits, ProcessHistory};
    use crate::snapshot::ProcessSnapshot;

    fn snapshot(pid: u32, cpu: f32, memory: u64) -> ProcessSnapshot {
        ProcessSnapshot {
            pid,
            parent_pid: None,
            name: "worker".into(),
            cpu_usage_percent: cpu,
            memory_bytes: memory,
            start_time_secs: 1,
        }
    }

    fn record(
        history: &mut ProcessHistory,
        timestamp_ms: u64,
        pids: &[u32],
        cpu: f32,
        memory: u64,
    ) {
        let processes: Vec<_> = pids.iter().map(|&pid| snapshot(pid, cpu, memory)).collect();
        history.record_scan(timestamp_ms, &processes);
    }

    const COVERAGE_TIMES: [u64; 7] = [0, 1, 24_001, 48_001, 72_001, 96_001, 120_001];

    fn snapshot_with_parent(
        pid: u32,
        cpu: f32,
        memory: u64,
        parent_pid: Option<u32>,
    ) -> ProcessSnapshot {
        ProcessSnapshot {
            parent_pid,
            ..snapshot(pid, cpu, memory)
        }
    }

    fn record_with_parent(
        history: &mut ProcessHistory,
        timestamp_ms: u64,
        pids: &[u32],
        cpu: f32,
        memory: u64,
        parent_pid: Option<u32>,
    ) {
        let processes: Vec<_> = pids
            .iter()
            .map(|&pid| snapshot_with_parent(pid, cpu, memory, parent_pid))
            .collect();
        history.record_scan(timestamp_ms, &processes);
    }

    fn seven_members() -> Vec<(u32, u64)> {
        (10..=16).map(|pid| (pid, 1)).collect()
    }

    #[test]
    fn stable_tree_yields_full_coverage() {
        let members = seven_members();
        let mut history = ProcessHistory::new();
        for &time in &COVERAGE_TIMES {
            record(&mut history, time, &[10, 11, 12, 13, 14, 15, 16], 0.5, 100);
        }

        let covered = coverage(&history, &members, 120_001).expect("stable coverage");
        assert_eq!(covered.ticks.len(), 7);
        assert_eq!(covered.valid_cpu_ticks, 6);
        assert_eq!(covered.span_ms, 120_001);
        assert_eq!(covered.latest_ms, 120_001);
        for tick in &covered.ticks {
            assert_eq!(tick.member_count, 7);
            assert_eq!(tick.summed_rss_bytes, 700);
        }
        assert_eq!(covered.ticks[0].summed_cpu_percent, None);
        assert!(
            covered.ticks[1..]
                .iter()
                .all(|tick| tick.summed_cpu_percent == Some(3.5))
        );
    }

    #[test]
    fn parent_change_inside_the_window_starts_coverage_after_it() {
        let members = seven_members();
        let mut history = ProcessHistory::new();
        for (index, &time) in COVERAGE_TIMES.iter().enumerate() {
            let processes: Vec<_> = (10..=16)
                .map(|pid| {
                    let parent = if pid == 16 && index >= 3 {
                        Some(2)
                    } else {
                        Some(1)
                    };
                    snapshot_with_parent(pid, 0.5, 100, parent)
                })
                .collect();
            history.record_scan(time, &processes);
        }

        let covered = coverage_since_parent_change(&history, &members, 120_001)
            .expect("coverage after parent change");
        let times: Vec<_> = covered.ticks.iter().map(|tick| tick.timestamp_ms).collect();
        assert_eq!(times, vec![48_001, 72_001, 96_001, 120_001]);
        assert_eq!(covered.span_ms, 120_001 - 48_001);
    }

    #[test]
    fn parent_change_at_the_first_tick_leaves_the_rest_of_the_window() {
        let members = seven_members();
        let mut history = ProcessHistory::new();
        for (index, &time) in COVERAGE_TIMES.iter().enumerate() {
            let parent = if index == 0 { Some(1) } else { Some(2) };
            record_with_parent(
                &mut history,
                time,
                &[10, 11, 12, 13, 14, 15, 16],
                0.5,
                100,
                parent,
            );
        }

        let covered = coverage_since_parent_change(&history, &members, 120_001)
            .expect("coverage after first change");
        let times: Vec<_> = covered.ticks.iter().map(|tick| tick.timestamp_ms).collect();
        assert_eq!(times, vec![1, 24_001, 48_001, 72_001, 96_001, 120_001]);
    }

    #[test]
    fn parent_change_before_the_window_is_ignored() {
        let members = seven_members();
        // Member 16 joins at 48_001, so the ticks before that are outside the
        // window and their parent changes must not move its start.
        let build = |reparent: bool| {
            let mut history = ProcessHistory::new();
            for (index, &time) in COVERAGE_TIMES.iter().enumerate() {
                let parent = if reparent && index == 0 {
                    Some(1)
                } else {
                    Some(2)
                };
                let pids: &[u32] = if index < 3 {
                    &[10, 11, 12, 13, 14, 15]
                } else {
                    &[10, 11, 12, 13, 14, 15, 16]
                };
                record_with_parent(&mut history, time, pids, 0.5, 100, parent);
            }
            history
        };

        let changed = coverage_since_parent_change(&build(true), &members, 120_001)
            .expect("coverage with early change");
        let stable = coverage_since_parent_change(&build(false), &members, 120_001)
            .expect("stable coverage");
        assert_eq!(changed.ticks, stable.ticks);
        assert_eq!(changed.ticks.len(), 4);
        assert_eq!(changed.span_ms, 120_001 - 48_001);
    }

    #[test]
    fn unreadable_parent_does_not_truncate_the_window() {
        let members = seven_members();
        let mut history = ProcessHistory::new();
        for (index, &time) in COVERAGE_TIMES.iter().enumerate() {
            let processes: Vec<_> = (10..=16)
                .map(|pid| {
                    let parent = if pid == 16 && index == 2 {
                        None
                    } else {
                        Some(1)
                    };
                    snapshot_with_parent(pid, 0.5, 100, parent)
                })
                .collect();
            history.record_scan(time, &processes);
        }

        let covered = coverage_since_parent_change(&history, &members, 120_001)
            .expect("coverage with unreadable parent");
        let times: Vec<_> = covered.ticks.iter().map(|tick| tick.timestamp_ms).collect();
        assert_eq!(times, COVERAGE_TIMES.to_vec());
        assert_eq!(covered.span_ms, 120_001);
    }

    #[test]
    fn last_parent_change_binds_the_window() {
        let members = seven_members();
        let mut history = ProcessHistory::new();
        for (index, &time) in COVERAGE_TIMES.iter().enumerate() {
            let processes: Vec<_> = (10..=16)
                .map(|pid| {
                    let parent = if pid == 16 {
                        match index {
                            0..=2 => Some(1),
                            3..=4 => Some(2),
                            _ => Some(3),
                        }
                    } else {
                        Some(1)
                    };
                    snapshot_with_parent(pid, 0.5, 100, parent)
                })
                .collect();
            history.record_scan(time, &processes);
        }

        let covered = coverage_since_parent_change(&history, &members, 120_001)
            .expect("coverage after two changes");
        let times: Vec<_> = covered.ticks.iter().map(|tick| tick.timestamp_ms).collect();
        assert_eq!(times, vec![96_001, 120_001]);
        assert_eq!(covered.span_ms, 120_001 - 96_001);
    }

    #[test]
    fn retained_coverage_ignores_parent_changes() {
        let members = seven_members();
        let mut history = ProcessHistory::new();
        for (index, &time) in COVERAGE_TIMES.iter().enumerate() {
            let processes: Vec<_> = (10..=16)
                .map(|pid| {
                    let parent = if pid == 16 && index >= 3 {
                        Some(2)
                    } else {
                        Some(1)
                    };
                    snapshot_with_parent(pid, 0.5, 100, parent)
                })
                .collect();
            history.record_scan(time, &processes);
        }

        let covered = coverage(&history, &members, 120_001).expect("retained coverage");
        assert_eq!(covered.ticks.len(), 7);
        assert_eq!(covered.span_ms, 120_001);
    }

    #[test]
    fn child_joining_mid_window_truncates_coverage() {
        let members = seven_members();
        let mut history = ProcessHistory::new();
        for &time in &COVERAGE_TIMES {
            let pids = if time < 48_001 {
                vec![10, 11, 12, 13, 14, 15]
            } else {
                vec![10, 11, 12, 13, 14, 15, 16]
            };
            record(&mut history, time, &pids, 0.5, 100);
        }

        let covered = coverage(&history, &members, 120_001).expect("coverage after join");
        let times: Vec<_> = covered.ticks.iter().map(|tick| tick.timestamp_ms).collect();
        assert_eq!(times, vec![48_001, 72_001, 96_001, 120_001]);
        assert_eq!(covered.ticks[0].summed_cpu_percent, None);
        assert_eq!(covered.valid_cpu_ticks, 3);
    }

    #[test]
    fn child_exiting_mid_window_truncates_coverage() {
        let members = seven_members();
        let mut history = ProcessHistory::new();
        for &time in &COVERAGE_TIMES {
            let pids = if time <= 72_001 {
                vec![10, 11, 12, 13, 14, 15, 16]
            } else {
                vec![10, 11, 12, 13, 14, 15]
            };
            record(&mut history, time, &pids, 0.5, 100);
        }

        let covered = coverage(&history, &members, 120_001).expect("coverage after exit");
        let times: Vec<_> = covered.ticks.iter().map(|tick| tick.timestamp_ms).collect();
        assert_eq!(times, vec![0, 1, 24_001, 48_001, 72_001]);
        assert_eq!(covered.latest_ms, 72_001);
        assert_eq!(covered.span_ms, 72_001);
        assert_eq!(covered.valid_cpu_ticks, 4);
    }

    #[test]
    fn absent_member_history_makes_coverage_incomplete() {
        let members = vec![(10, 1), (11, 1), (12, 1)];
        let mut history = ProcessHistory::new();
        for &time in &COVERAGE_TIMES {
            record(&mut history, time, &[10, 11], 0.5, 100);
        }

        assert!(coverage(&history, &members, 120_001).is_none());
    }

    #[test]
    fn non_monotonic_timestamps_yield_sorted_deduplicated_ticks() {
        let members = vec![(10, 1), (11, 1)];
        let mut history = ProcessHistory::new();
        record(&mut history, 0, &[10, 11], 0.5, 100);
        record(&mut history, 120_000, &[10, 11], 2.0, 100);
        record(&mut history, 60_000, &[10, 11], 1.0, 100);

        let covered = coverage(&history, &members, 120_000).expect("stable coverage");
        let times: Vec<_> = covered.ticks.iter().map(|tick| tick.timestamp_ms).collect();
        assert_eq!(times, vec![0, 60_000, 120_000]);
        assert_eq!(covered.ticks.len(), 3);
        assert_eq!(covered.latest_ms, 120_000);
        assert_eq!(covered.span_ms, 120_000);
        assert_eq!(covered.valid_cpu_ticks, 2);
    }

    #[test]
    fn coverage_never_exceeds_history_observation_limit() {
        let members = vec![(10, 1), (11, 1)];
        let mut history = ProcessHistory::new();
        for index in 0..100_u64 {
            record(&mut history, index * 5_000, &[10, 11], 0.25, 100);
        }

        let covered = coverage(&history, &members, 99 * 5_000).expect("bounded coverage");
        assert!(covered.ticks.len() <= HistoryLimits::default().max_observations_per_process);
        assert_eq!(
            covered.ticks.len(),
            HistoryLimits::default().max_observations_per_process
        );
    }

    #[test]
    fn cold_first_sample_counts_tick_without_cpu() {
        let members = vec![(10, 1), (11, 1)];
        let mut history = ProcessHistory::new();
        record(&mut history, 0, &[10, 11], 2.0, 100);
        record(&mut history, 5_000, &[10, 11], 2.0, 100);

        let covered = coverage(&history, &members, 5_000).expect("coverage with cold sample");
        assert_eq!(covered.ticks.len(), 2);
        assert_eq!(covered.ticks[0].timestamp_ms, 0);
        assert_eq!(covered.ticks[0].summed_cpu_percent, None);
        assert_eq!(covered.ticks[1].summed_cpu_percent, Some(4.0));
        assert_eq!(covered.valid_cpu_ticks, 1);
    }

    #[test]
    fn plain_chain_yields_one_root_and_all_descendants() {
        let scan = scan(vec![
            user(10, 1, ParentContext::NoParent),
            user(
                11,
                2,
                ParentContext::Resolved {
                    pid: 10,
                    start_time_secs: 1,
                },
            ),
            user(
                12,
                3,
                ParentContext::Resolved {
                    pid: 11,
                    start_time_secs: 2,
                },
            ),
        ]);
        let session = sessions(vec![absent_session()]);
        let forest = build_forest(&scan, &session, None);
        let roots = select_roots(&scan, &session, None);
        assert_eq!(roots, vec![(10, 1)]);

        let rss = BTreeMap::from([((10, 1), 100), ((11, 2), 200), ((12, 3), 300)]);
        let cpu = BTreeSet::from([(10, 1), (11, 2), (12, 3)]);
        let members = traverse(&forest, (10, 1), &rss, &cpu).expect("root in forest");
        assert_eq!(members.identities, vec![(10, 1), (11, 2), (12, 3)]);
        assert_eq!(members.member_count, 3);
        assert_eq!(members.subtree_rss_bytes, 600);
        assert_eq!(members.root_children, 1);
        assert!(members.cpu_valid);

        let incomplete = BTreeSet::from([(10, 1), (11, 2)]);
        let members = traverse(&forest, (10, 1), &rss, &incomplete).expect("root in forest");
        assert!(!members.cpu_valid);
    }

    #[test]
    fn several_children_of_one_root_are_summed_once() {
        let parent = ParentContext::Resolved {
            pid: 10,
            start_time_secs: 1,
        };
        let scan = scan(vec![
            user(10, 1, ParentContext::NoParent),
            user(11, 2, parent.clone()),
            user(12, 2, parent.clone()),
            user(13, 2, parent),
        ]);
        let session = sessions(vec![absent_session()]);
        let forest = build_forest(&scan, &session, None);
        assert_eq!(select_roots(&scan, &session, None), vec![(10, 1)]);

        let members =
            traverse(&forest, (10, 1), &BTreeMap::new(), &BTreeSet::new()).expect("root in forest");
        assert_eq!(members.member_count, 4);
        assert_eq!(members.root_children, 3);
        let identities: BTreeSet<_> = members.identities.iter().copied().collect();
        assert_eq!(
            identities,
            BTreeSet::from([(10, 1), (11, 2), (12, 2), (13, 2)])
        );
    }

    #[test]
    fn pid_only_parent_is_not_crossed() {
        let scan = scan(vec![
            user(10, 1, ParentContext::NoParent),
            user(11, 2, ParentContext::PidOnly(10)),
        ]);
        let session = sessions(vec![absent_session()]);
        let forest = build_forest(&scan, &session, None);
        let roots = select_roots(&scan, &session, None);
        assert_eq!(roots, vec![(10, 1), (11, 2)]);

        let members = traverse(&forest, (11, 2), &BTreeMap::new(), &BTreeSet::new())
            .expect("child is its own root");
        assert_eq!(members.identities, vec![(11, 2)]);
        assert_eq!(members.member_count, 1);
        assert_eq!(members.root_children, 0);
    }

    #[test]
    fn no_parent_ends_a_subtree() {
        let scan = scan(vec![
            user(10, 1, ParentContext::NoParent),
            user(11, 2, ParentContext::NoParent),
        ]);
        let session = sessions(vec![absent_session()]);
        let forest = build_forest(&scan, &session, None);
        assert_eq!(select_roots(&scan, &session, None), vec![(10, 1), (11, 2)]);
        for root in [(10, 1), (11, 2)] {
            let members = traverse(&forest, root, &BTreeMap::new(), &BTreeSet::new())
                .expect("root in forest");
            assert_eq!(members.identities, vec![root]);
        }
    }

    #[test]
    fn cycle_terminates_and_drops_its_edges() {
        let scan = scan(vec![
            user(
                1,
                1,
                ParentContext::Resolved {
                    pid: 2,
                    start_time_secs: 1,
                },
            ),
            user(
                2,
                1,
                ParentContext::Resolved {
                    pid: 1,
                    start_time_secs: 1,
                },
            ),
        ]);
        let session = sessions(vec![absent_session()]);
        let forest = build_forest(&scan, &session, None);
        assert!(select_roots(&scan, &session, None).is_empty());
        assert!(forest.children.is_empty());
        for identity in [(1, 1), (2, 1)] {
            let members = traverse(&forest, identity, &BTreeMap::new(), &BTreeSet::new())
                .expect("node in forest");
            assert_eq!(members.identities, vec![identity]);
            assert!(ancestry(&scan, identity).len() <= MAX_ANCESTRY_DEPTH as usize);
        }
    }

    #[test]
    fn zero_start_identity_is_never_linked() {
        let scan = scan(vec![
            user(10, 0, ParentContext::NoParent),
            user(
                11,
                2,
                ParentContext::Resolved {
                    pid: 10,
                    start_time_secs: 0,
                },
            ),
        ]);
        let session = sessions(vec![absent_session()]);
        let forest = build_forest(&scan, &session, None);
        assert_eq!(select_roots(&scan, &session, None), vec![(11, 2)]);
        assert!(ancestry(&scan, (11, 2)).is_empty());
        assert!(traverse(&forest, (10, 0), &BTreeMap::new(), &BTreeSet::new()).is_none());
        let members = traverse(&forest, (11, 2), &BTreeMap::new(), &BTreeSet::new())
            .expect("child is its own root");
        assert_eq!(members.identities, vec![(11, 2)]);
    }

    #[test]
    fn reused_pid_is_a_distinct_node() {
        let scan = scan(vec![
            user(10, 1, ParentContext::NoParent),
            user(
                11,
                2,
                ParentContext::Resolved {
                    pid: 10,
                    start_time_secs: 1,
                },
            ),
            user(10, 9, ParentContext::NoParent),
            user(
                11,
                8,
                ParentContext::Resolved {
                    pid: 10,
                    start_time_secs: 9,
                },
            ),
        ]);
        let session = sessions(vec![absent_session()]);
        let forest = build_forest(&scan, &session, None);
        assert_eq!(select_roots(&scan, &session, None), vec![(10, 1), (10, 9)]);
        for (root, child) in [((10, 1), (11, 2)), ((10, 9), (11, 8))] {
            let members = traverse(&forest, root, &BTreeMap::new(), &BTreeSet::new())
                .expect("root in forest");
            assert_eq!(members.identities, vec![root, child]);
        }
    }

    #[test]
    fn interactive_roots_are_refused() {
        let scan = scan(vec![
            provenance(10, 1, Some(501), ParentContext::NoParent, "zsh"),
            user(20, 2, ParentContext::NoParent),
            user(30, 3, ParentContext::NoParent),
            provenance(40, 4, Some(501), ParentContext::NoParent, "kitty"),
        ]);
        let session = sessions(vec![
            absent_session(),
            evidence(20, 2, Some(1)),
            evidence(30, 3, Some(0)),
        ]);
        assert_eq!(select_roots(&scan, &session, None), vec![(30, 3)]);
    }

    #[test]
    fn forest_truncates_at_interactive_privileged_and_monitor_children() {
        let parent = ParentContext::Resolved {
            pid: 10,
            start_time_secs: 1,
        };
        let scan = scan(vec![
            user(10, 1, ParentContext::NoParent),
            user(20, 2, parent.clone()),
            user(30, 3, parent.clone()),
            provenance(40, 4, Some(0), parent.clone(), "worker"),
            user(50, 5, parent),
        ]);
        let session = sessions(vec![
            evidence(10, 1, Some(0)),
            evidence(20, 2, Some(1)),
            evidence(30, 3, Some(0)),
            evidence(50, 5, Some(0)),
        ]);
        let forest = build_forest(&scan, &session, Some((30, 3)));
        assert_eq!(select_roots(&scan, &session, Some((30, 3))), vec![(10, 1)]);
        let members =
            traverse(&forest, (10, 1), &BTreeMap::new(), &BTreeSet::new()).expect("root in forest");
        assert_eq!(members.identities, vec![(10, 1), (50, 5)]);
        assert_eq!(members.root_children, 1);
    }

    #[test]
    fn launchd_owned_child_is_promoted_to_root() {
        let scan = scan(vec![
            provenance(1, 1, Some(0), ParentContext::NoParent, "launchd"),
            provenance(
                100,
                2,
                Some(501),
                ParentContext::Resolved {
                    pid: 1,
                    start_time_secs: 1,
                },
                "claude",
            ),
            user(
                101,
                3,
                ParentContext::Resolved {
                    pid: 100,
                    start_time_secs: 2,
                },
            ),
        ]);
        let session = sessions(vec![absent_session()]);
        let forest = build_forest(&scan, &session, None);
        assert_eq!(select_roots(&scan, &session, None), vec![(100, 2)]);
        let members =
            traverse(&forest, (100, 2), &BTreeMap::new(), &BTreeSet::new()).expect("promoted root");
        assert_eq!(members.identities, vec![(100, 2), (101, 3)]);
    }

    #[test]
    fn monitor_identity_is_not_a_root() {
        let scan = scan(vec![
            user(10, 1, ParentContext::NoParent),
            user(
                11,
                2,
                ParentContext::Resolved {
                    pid: 10,
                    start_time_secs: 1,
                },
            ),
        ]);
        let session = sessions(vec![absent_session()]);
        assert!(select_roots(&scan, &session, Some((10, 1))).is_empty());
    }

    #[test]
    fn monitor_ancestor_prevents_root_promotion() {
        let scan = scan(vec![
            provenance(1, 1, Some(0), ParentContext::NoParent, "launchd"),
            provenance(
                10,
                2,
                Some(0),
                ParentContext::Resolved {
                    pid: 1,
                    start_time_secs: 1,
                },
                "wok",
            ),
            user(
                11,
                3,
                ParentContext::Resolved {
                    pid: 10,
                    start_time_secs: 2,
                },
            ),
        ]);
        let session = sessions(vec![absent_session()]);
        assert!(select_roots(&scan, &session, Some((10, 2))).is_empty());
    }

    #[test]
    fn thousand_node_scan_traverses_without_deep_recursion() {
        let mut rows = Vec::with_capacity(1000);
        for index in 0..1000_u32 {
            let pid = index + 1;
            let start = 1000 + u64::from(index);
            let parent = if index == 0 {
                ParentContext::NoParent
            } else {
                ParentContext::Resolved {
                    pid: pid - 1,
                    start_time_secs: start - 1,
                }
            };
            rows.push(user(pid, start, parent));
        }
        let scan = scan(rows);
        let session = sessions(vec![absent_session()]);
        let forest = build_forest(&scan, &session, None);
        assert_eq!(select_roots(&scan, &session, None), vec![(1, 1000)]);

        let members = traverse(&forest, (1, 1000), &BTreeMap::new(), &BTreeSet::new())
            .expect("root in forest");
        assert_eq!(members.member_count, 1000);
        assert_eq!(members.identities.len(), 1000);
    }

    #[test]
    fn alternating_wrapper_chain_keeps_one_root_and_disjoint_subtree() {
        let mut rows = Vec::with_capacity(1000);
        for index in 0..1000_u32 {
            let pid = index + 1;
            let start = 1000 + u64::from(index);
            let parent = if index == 0 {
                ParentContext::NoParent
            } else {
                ParentContext::Resolved {
                    pid: pid - 1,
                    start_time_secs: start - 1,
                }
            };
            if index % 2 == 0 {
                rows.push(user(pid, start, parent));
            } else {
                rows.push(provenance(pid, start, Some(501), parent, "zsh"));
            }
        }
        let scan = scan(rows);
        let session = sessions(
            (1..=1000_u32)
                .map(|pid| evidence(pid, 999 + u64::from(pid), Some(0)))
                .collect(),
        );
        let forest = build_forest(&scan, &session, None);
        let roots = select_roots(&scan, &session, None);
        assert_eq!(roots, vec![(1, 1000)]);

        let members = traverse(&forest, roots[0], &BTreeMap::new(), &BTreeSet::new())
            .expect("root in forest");
        assert_eq!(members.member_count, 1000);
        assert_eq!(
            members.identities.iter().copied().collect::<BTreeSet<_>>(),
            scan.keys().copied().collect::<BTreeSet<_>>()
        );
    }

    mod suppress_overlaps_tests {
        use super::*;
        use crate::findings::{Confidence, FindingEvidence};

        fn finding(pid: u32, start: u64, kind: FindingKind) -> AdvisoryFinding {
            AdvisoryFinding {
                id: FindingId {
                    pid,
                    start_time_secs: start,
                    kind,
                },
                confidence: Confidence::High,
                observed_at_ms: 1,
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
            }
        }

        fn fixture_scan() -> BTreeMap<(u32, u64), ProcessProvenance> {
            scan(vec![
                user(10, 1, ParentContext::NoParent),
                user(
                    20,
                    1,
                    ParentContext::Resolved {
                        pid: 10,
                        start_time_secs: 1,
                    },
                ),
                user(
                    30,
                    1,
                    ParentContext::Resolved {
                        pid: 20,
                        start_time_secs: 1,
                    },
                ),
                user(40, 1, ParentContext::NoParent),
                user(50, 1, ParentContext::NoParent),
            ])
        }

        fn ids(findings: &[AdvisoryFinding]) -> Vec<FindingId> {
            findings.iter().map(|finding| finding.id).collect()
        }

        #[test]
        fn abandoned_tree_does_not_hide_actionable_memory() {
            let abandoned = finding(10, 1, FindingKind::Abandoned);
            let tree = finding(10, 1, FindingKind::MemoryTree);
            let memory = finding(20, 1, FindingKind::Memory);
            let mut findings = vec![abandoned.clone(), tree, memory.clone()];
            suppress_overlaps(&mut findings, &fixture_scan());
            assert!(ids(&findings).contains(&memory.id));
        }

        #[test]
        fn abandonment_suppression_names_surviving_outer_finding() {
            let outer = finding(10, 1, FindingKind::Abandoned);
            let inner = finding(20, 1, FindingKind::Abandoned);
            let tree = finding(20, 1, FindingKind::MemoryTree);
            let mut findings = vec![
                outer.clone(),
                inner.clone(),
                tree.clone(),
                finding(10, 1, FindingKind::MemoryTree),
            ];
            let decisions = suppress_overlaps(&mut findings, &fixture_scan());
            assert_eq!(ids(&findings), vec![outer.id]);
            assert!(
                decisions
                    .iter()
                    .any(|d| d.removed == inner.id && d.kept == outer.id)
            );
            assert!(
                decisions
                    .iter()
                    .any(|d| d.removed == tree.id && d.kept == outer.id)
            );
        }

        #[test]
        fn nested_trees_keep_only_the_outer_root() {
            let provenance = fixture_scan();
            let outer = finding(10, 1, FindingKind::MemoryTree);
            let inner = finding(20, 1, FindingKind::MemoryTree);
            let mut findings = vec![outer.clone(), inner.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![outer.id]);
            assert_eq!(
                decisions,
                vec![OverlapDecision {
                    removed: inner.id,
                    kept: outer.id,
                }]
            );
        }

        #[test]
        fn member_memory_finding_is_removed() {
            let provenance = fixture_scan();
            let tree = finding(10, 1, FindingKind::MemoryTree);
            let member = finding(30, 1, FindingKind::Memory);
            let mut findings = vec![tree.clone(), member.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![tree.id]);
            assert!(decisions.is_empty());
        }

        #[test]
        fn deep_member_memory_is_suppressed_by_outer_tree() {
            let mut rows = Vec::with_capacity(40);
            for pid in 1..=40_u32 {
                let parent = if pid == 1 {
                    ParentContext::NoParent
                } else {
                    ParentContext::Resolved {
                        pid: pid - 1,
                        start_time_secs: 1,
                    }
                };
                rows.push(user(pid, 1, parent));
            }
            let provenance = scan(rows);
            let tree = finding(1, 1, FindingKind::MemoryTree);
            let deep = finding(40, 1, FindingKind::Memory);
            let mut findings = vec![tree.clone(), deep.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![tree.id]);
            assert!(decisions.is_empty());
        }

        #[test]
        fn tree_root_memory_finding_is_removed() {
            let provenance = fixture_scan();
            let tree = finding(10, 1, FindingKind::MemoryTree);
            let root_memory = finding(10, 1, FindingKind::Memory);
            let mut findings = vec![tree.clone(), root_memory.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![tree.id]);
            assert!(decisions.is_empty());
        }

        #[test]
        fn memory_finding_outside_any_tree_survives() {
            let provenance = fixture_scan();
            let tree = finding(10, 1, FindingKind::MemoryTree);
            let outside = finding(40, 1, FindingKind::Memory);
            let mut findings = vec![outside.clone(), tree.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![tree.id, outside.id]);
            assert!(decisions.is_empty());
        }

        #[test]
        fn detached_finding_inside_tree_survives() {
            let provenance = fixture_scan();
            let tree = finding(10, 1, FindingKind::MemoryTree);
            let detached = finding(30, 1, FindingKind::Detached);
            let mut findings = vec![tree.clone(), detached.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![tree.id, detached.id]);
            assert!(decisions.is_empty());
        }

        #[test]
        fn worker_overlap_names_outer_surviving_root() {
            for kind in [FindingKind::MemoryTree, FindingKind::Abandoned] {
                let outer = finding(10, 1, kind);
                let inner = finding(20, 1, kind);
                let worker = finding(20, 1, FindingKind::DuplicateWorker);
                let mut findings = vec![outer.clone(), inner, worker.clone()];
                let decisions = suppress_overlaps(&mut findings, &fixture_scan());
                assert!(
                    decisions
                        .iter()
                        .any(|d| d.removed == worker.id && d.kept == outer.id)
                );
            }
        }

        #[test]
        fn memory_at_tree_root_without_provenance_is_suppressed() {
            let tree = finding(10, 1, FindingKind::MemoryTree);
            let memory = finding(10, 1, FindingKind::Memory);
            let mut findings = vec![tree.clone(), memory];
            suppress_overlaps(&mut findings, &BTreeMap::new());
            assert_eq!(ids(&findings), vec![tree.id]);
        }

        #[test]
        fn worker_finding_is_dropped_inside_a_reported_tree() {
            let provenance = fixture_scan();
            let tree = finding(10, 1, FindingKind::MemoryTree);
            let worker = finding(30, 1, FindingKind::DuplicateWorker);
            let mut findings = vec![worker.clone(), tree.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![tree.id]);
            assert_eq!(
                decisions,
                vec![OverlapDecision {
                    removed: worker.id,
                    kept: tree.id,
                }]
            );
        }

        #[test]
        fn worker_finding_under_abandonment_is_dropped() {
            let provenance = fixture_scan();
            let abandoned = finding(10, 1, FindingKind::Abandoned);
            let worker = finding(30, 1, FindingKind::DuplicateWorker);
            let mut findings = vec![worker.clone(), abandoned.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![abandoned.id]);
            assert!(
                decisions
                    .iter()
                    .any(|d| d.removed == worker.id && d.kept == abandoned.id)
            );
        }

        #[test]
        fn dev_service_finding_is_dropped_inside_a_reported_tree() {
            let provenance = fixture_scan();
            let tree = finding(10, 1, FindingKind::MemoryTree);
            let service = finding(30, 1, FindingKind::DevService);
            let mut findings = vec![service.clone(), tree.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![tree.id]);
            assert_eq!(
                decisions,
                vec![OverlapDecision {
                    removed: service.id,
                    kept: tree.id,
                }]
            );
        }

        #[test]
        fn dev_service_finding_under_abandonment_is_dropped() {
            let provenance = fixture_scan();
            let abandoned = finding(10, 1, FindingKind::Abandoned);
            let service = finding(30, 1, FindingKind::DevService);
            let mut findings = vec![service.clone(), abandoned.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![abandoned.id]);
            assert!(
                decisions
                    .iter()
                    .any(|d| d.removed == service.id && d.kept == abandoned.id)
            );
        }

        #[test]
        fn dev_service_finding_outside_tree_and_abandonment_survives() {
            let provenance = fixture_scan();
            let tree = finding(10, 1, FindingKind::MemoryTree);
            let abandoned = finding(40, 1, FindingKind::Abandoned);
            let service = finding(50, 1, FindingKind::DevService);
            let mut findings = vec![service.clone(), tree.clone(), abandoned.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert!(ids(&findings).contains(&service.id));
            assert!(!decisions.iter().any(|d| d.removed == service.id));
        }

        #[test]
        fn generation_finding_inside_tree_survives() {
            let provenance = fixture_scan();
            let tree = finding(10, 1, FindingKind::MemoryTree);
            let generation = finding(30, 1, FindingKind::ExecutableGeneration);
            let mut findings = vec![tree.clone(), generation.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![tree.id, generation.id]);
            assert!(decisions.is_empty());
        }

        #[test]
        fn unrelated_cpu_finding_survives() {
            let provenance = fixture_scan();
            let tree = finding(10, 1, FindingKind::MemoryTree);
            let cpu = finding(40, 1, FindingKind::Cpu);
            let mut findings = vec![tree.clone(), cpu.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![tree.id, cpu.id]);
            assert!(decisions.is_empty());
        }

        #[test]
        fn unrelated_trees_both_survive() {
            let provenance = fixture_scan();
            let first = finding(10, 1, FindingKind::MemoryTree);
            let second = finding(50, 1, FindingKind::MemoryTree);
            let mut findings = vec![second.clone(), first.clone()];

            let decisions = suppress_overlaps(&mut findings, &provenance);

            assert_eq!(ids(&findings), vec![first.id, second.id]);
            assert!(decisions.is_empty());
        }

        #[test]
        fn repeated_calls_are_deterministic() {
            let provenance = fixture_scan();
            let input = vec![
                finding(40, 1, FindingKind::Cpu),
                finding(30, 1, FindingKind::Detached),
                finding(30, 1, FindingKind::Memory),
                finding(20, 1, FindingKind::MemoryTree),
                finding(10, 1, FindingKind::MemoryTree),
            ];
            let mut first = input.clone();
            let first_decisions = suppress_overlaps(&mut first, &provenance);
            let mut second = input;
            let second_decisions = suppress_overlaps(&mut second, &provenance);

            assert_eq!(first, second);
            assert_eq!(first_decisions, second_decisions);
            assert_eq!(
                ids(&first),
                vec![
                    finding(10, 1, FindingKind::MemoryTree).id,
                    finding(30, 1, FindingKind::Detached).id,
                    finding(40, 1, FindingKind::Cpu).id,
                ]
            );
        }
    }
}
