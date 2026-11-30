//! Read-only report eligibility from typed attachment evidence.
//!
//! The evidence comes from one scan's provenance and terminal rows. It stays
//! daemon-local, like provenance: it is not serialized, logged, or sent over
//! the socket. Program labels and identities are retained; raw terminal device
//! numbers are not.
//!
//! An identity with a zero start time is unverifiable and is never reported.
//! A background PTY has a controlling terminal exactly like one a person is
//! watching, so this evidence cannot tell an automated PTY from an interactive
//! terminal session. Missing terminal metadata is unknown, not absence: it
//! produces a named reason and a `Medium` confidence cap, never suppression
//! and never a `Detached` verdict. This assessment never authorizes an action;
//! [`crate::eligibility`] owns the action path.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::eligibility::{
    Ancestry, AncestryOutcome, SYSTEM_UID_THRESHOLD, is_terminal_program, walk_ancestry,
};
use crate::provenance::ProcessProvenance;
use crate::session::{SessionEvidence, TerminalEvidence};

/// Shell labels that make a terminal-less chain a wrapper. Terminal emulators
/// and multiplexers such as `tmux` are terminal labels, not shells.
const SHELL_PROGRAMS: &[&str] = &["zsh", "bash", "fish", "sh", "dash"];

fn is_shell_program(program: &str) -> bool {
    SHELL_PROGRAMS
        .iter()
        .any(|known| program.trim_start_matches('-').eq_ignore_ascii_case(known))
}

/// How a process appears to be attached to a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachmentVerdict {
    /// A controlling terminal was observed on the process or a validated ancestor.
    Interactive,
    /// A shell label was validated in the ancestry without a controlling terminal.
    NonInteractiveWrapper,
    /// A controlling terminal was positively absent across a validated chain.
    Detached,
    /// Evidence is insufficient; the named gap prevents a stronger verdict.
    Unknown(AttachmentGap),
}

/// Named gap behind an [`AttachmentVerdict::Unknown`] verdict.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentGap {
    /// The identity was absent from the provenance scan.
    ProvenanceUnavailable,
    /// The identity has a zero start time and cannot be verified.
    UnverifiableIdentity,
    /// Terminal metadata was absent from the scan.
    MissingSessionEvidence,
    /// A parent identity was not validated in the same scan.
    AncestryIncomplete,
    /// The validated ancestry contains a cycle.
    AncestryCycle,
    /// The ancestry exceeded the shared depth cap.
    AncestryTooDeep,
}

/// Terminal-program label found on a validated ancestor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentAncestor {
    /// Validated `(pid, start_time_secs)` identity of the ancestor.
    pub identity: (u32, u64),
    /// Capped, lossy-decoded program label from `argv[0]`.
    pub program: String,
}

/// Typed attachment evidence for one identity. No raw device numbers are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentEvidence {
    /// Assessed `(pid, start_time_secs)` identity.
    pub identity: (u32, u64),
    /// Attachment verdict derived from this evidence.
    pub verdict: AttachmentVerdict,
    /// The process's own program label, when available.
    pub own_program: Option<String>,
    /// What the process's own terminal metadata says.
    pub terminal: TerminalEvidence,
    /// Nearest validated ancestor with a terminal-program label.
    pub terminal_ancestor: Option<AttachmentAncestor>,
    /// Validated ancestry length and stopping condition.
    pub ancestry: Option<Ancestry>,
}

/// Whether an identity may be reported read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportState {
    /// No positive evidence of interaction was found.
    Reportable,
    /// Positive evidence of interaction, an unverifiable identity, or the monitor.
    Suppressed,
}

/// Reason recorded by [`assess`]. Only interaction and identity reasons suppress.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportReason {
    /// The assessed identity is the monitor process.
    MonitorProcess,
    /// A validated ancestor is the monitor process.
    MonitorAncestor,
    /// The process runs as UID zero.
    PrivilegedOwner,
    /// The process owner UID falls below [`SYSTEM_UID_THRESHOLD`].
    SystemOwner,
    /// The process itself has a controlling terminal.
    InteractiveTerminal,
    /// A validated ancestor has a controlling terminal.
    InteractiveAncestorTerminal,
    /// The process's own label names a terminal, shell, or multiplexer.
    OwnTerminalProgram,
    /// A validated ancestor's label names a terminal, shell, or multiplexer.
    AncestorTerminalProgram,
    /// The assessed identity was absent from the provenance scan.
    ProvenanceUnavailable,
    /// The assessed identity has a zero start time.
    UnverifiableIdentity,
    /// Terminal metadata for the process or an ancestor was unavailable.
    MissingSessionEvidence,
    /// A parent identity could not be validated in the scan.
    AncestryIncomplete,
    /// The validated ancestry contains a cycle.
    AncestryCycle,
    /// The ancestry exceeded the shared depth cap.
    AncestryTooDeep,
}

/// Report eligibility result for one identity and one scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportAssessment {
    /// Assessed `(pid, start_time_secs)` identity.
    pub identity: (u32, u64),
    /// Whether the identity may be reported.
    pub state: ReportState,
    /// Reasons in the shared check order.
    pub reasons: Vec<ReportReason>,
    /// Typed attachment evidence behind the verdict.
    pub attachment: AttachmentEvidence,
    /// Observed owner UID, when available.
    pub owner_uid: Option<u32>,
}

/// Assesses one identity for read-only reporting using only the supplied scan.
///
/// Suppression needs positive evidence of interaction. Missing metadata, an
/// unvalidated parent, a cycle, or excessive depth leave the identity
/// reportable with a named reason, so callers can cap their confidence.
pub fn assess(
    identity: (u32, u64),
    provenance: &BTreeMap<(u32, u64), ProcessProvenance>,
    session: &BTreeMap<(u32, u64), SessionEvidence>,
    monitor: Option<(u32, u64)>,
) -> ReportAssessment {
    let Some(process) = provenance.get(&identity) else {
        return ReportAssessment {
            identity,
            state: ReportState::Suppressed,
            reasons: vec![ReportReason::ProvenanceUnavailable],
            attachment: AttachmentEvidence {
                identity,
                verdict: AttachmentVerdict::Unknown(AttachmentGap::ProvenanceUnavailable),
                own_program: None,
                terminal: TerminalEvidence::Unknown,
                terminal_ancestor: None,
                ancestry: None,
            },
            owner_uid: None,
        };
    };
    if identity.1 == 0 {
        return ReportAssessment {
            identity,
            state: ReportState::Suppressed,
            reasons: vec![ReportReason::UnverifiableIdentity],
            attachment: AttachmentEvidence {
                identity,
                verdict: AttachmentVerdict::Unknown(AttachmentGap::UnverifiableIdentity),
                own_program: process.program.clone(),
                terminal: TerminalEvidence::Unknown,
                terminal_ancestor: None,
                ancestry: None,
            },
            owner_uid: None,
        };
    }

    let owner_uid = process.owner_uid;
    let Some(walk) = walk_ancestry(identity, provenance) else {
        return ReportAssessment {
            identity,
            state: ReportState::Suppressed,
            reasons: vec![ReportReason::ProvenanceUnavailable],
            attachment: AttachmentEvidence {
                identity,
                verdict: AttachmentVerdict::Unknown(AttachmentGap::ProvenanceUnavailable),
                own_program: process.program.clone(),
                terminal: TerminalEvidence::Unknown,
                terminal_ancestor: None,
                ancestry: None,
            },
            owner_uid,
        };
    };
    let ancestors = walk.ancestors;
    let ancestry = walk.ancestry;

    // A session row is used only when its full identity matches: a reused PID
    // cannot borrow another process's terminal evidence.
    let own_terminal = session
        .get(&identity)
        .map(SessionEvidence::terminal)
        .unwrap_or(TerminalEvidence::Unknown);
    let ancestor_terminals: Vec<TerminalEvidence> = ancestors
        .iter()
        .map(|ancestor| {
            session
                .get(ancestor)
                .map(SessionEvidence::terminal)
                .unwrap_or(TerminalEvidence::Unknown)
        })
        .collect();
    let interactive_self = own_terminal == TerminalEvidence::Present;
    let interactive_ancestor = ancestor_terminals.contains(&TerminalEvidence::Present);
    let own_program = process.program.clone();
    let own_terminal_program = own_program
        .as_ref()
        .is_some_and(|program| is_terminal_program(program));
    let terminal_ancestor = ancestors.iter().find_map(|ancestor| {
        let program = provenance.get(ancestor)?.program.as_ref()?;
        is_terminal_program(program).then(|| AttachmentAncestor {
            identity: *ancestor,
            program: program.clone(),
        })
    });

    let shell_ancestor = ancestors.iter().any(|ancestor| {
        provenance
            .get(ancestor)
            .and_then(|row| row.program.as_deref())
            .is_some_and(is_shell_program)
    });

    let gap = if own_terminal == TerminalEvidence::Unknown
        || ancestor_terminals.contains(&TerminalEvidence::Unknown)
    {
        Some(AttachmentGap::MissingSessionEvidence)
    } else {
        match ancestry.outcome {
            AncestryOutcome::MissingAncestor { .. } | AncestryOutcome::UnvalidatedParent { .. } => {
                Some(AttachmentGap::AncestryIncomplete)
            }
            AncestryOutcome::Cycle { .. } => Some(AttachmentGap::AncestryCycle),
            AncestryOutcome::DepthExceeded => Some(AttachmentGap::AncestryTooDeep),
            AncestryOutcome::ReachedRoot => None,
        }
    };
    let verdict = if interactive_self || interactive_ancestor {
        AttachmentVerdict::Interactive
    } else if let Some(gap) = gap {
        // A gap makes the wrapper verdict ambiguous: it must mean complete
        // evidence with no terminal anywhere.
        AttachmentVerdict::Unknown(gap)
    } else if shell_ancestor {
        AttachmentVerdict::NonInteractiveWrapper
    } else if own_terminal == TerminalEvidence::Absent
        && ancestor_terminals
            .iter()
            .all(|terminal| *terminal == TerminalEvidence::Absent)
        && ancestry.outcome == AncestryOutcome::ReachedRoot
    {
        AttachmentVerdict::Detached
    } else {
        AttachmentVerdict::Unknown(AttachmentGap::MissingSessionEvidence)
    };

    let mut reasons = Vec::new();
    if monitor == Some(identity) {
        reasons.push(ReportReason::MonitorProcess);
    }
    if monitor.is_some_and(|monitor| ancestors.contains(&monitor)) {
        reasons.push(ReportReason::MonitorAncestor);
    }
    if owner_uid == Some(0) {
        reasons.push(ReportReason::PrivilegedOwner);
    }
    if owner_uid.is_some_and(|uid| uid < SYSTEM_UID_THRESHOLD) {
        reasons.push(ReportReason::SystemOwner);
    }
    if interactive_self {
        reasons.push(ReportReason::InteractiveTerminal);
    }
    if interactive_ancestor {
        reasons.push(ReportReason::InteractiveAncestorTerminal);
    }
    if own_terminal_program {
        reasons.push(ReportReason::OwnTerminalProgram);
    }
    if terminal_ancestor.is_some() {
        reasons.push(ReportReason::AncestorTerminalProgram);
    }
    let suppressing = reasons.iter().any(|reason| {
        matches!(
            reason,
            ReportReason::MonitorProcess
                | ReportReason::MonitorAncestor
                | ReportReason::PrivilegedOwner
                | ReportReason::SystemOwner
                | ReportReason::InteractiveTerminal
                | ReportReason::InteractiveAncestorTerminal
        )
    });
    if !suppressing {
        match gap {
            Some(AttachmentGap::MissingSessionEvidence) => {
                reasons.push(ReportReason::MissingSessionEvidence)
            }
            Some(AttachmentGap::AncestryIncomplete) => {
                reasons.push(ReportReason::AncestryIncomplete)
            }
            Some(AttachmentGap::AncestryCycle) => reasons.push(ReportReason::AncestryCycle),
            Some(AttachmentGap::AncestryTooDeep) => reasons.push(ReportReason::AncestryTooDeep),
            Some(AttachmentGap::ProvenanceUnavailable)
            | Some(AttachmentGap::UnverifiableIdentity)
            | None => {}
        }
    }

    ReportAssessment {
        identity,
        state: if suppressing {
            ReportState::Suppressed
        } else {
            ReportState::Reportable
        },
        reasons,
        attachment: AttachmentEvidence {
            identity,
            verdict,
            own_program,
            terminal: own_terminal,
            terminal_ancestor,
            ancestry: Some(ancestry),
        },
        owner_uid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eligibility::{self, EligibilityReason, EligibilityState, MAX_ANCESTRY_DEPTH};
    use crate::provenance::ParentContext;

    type ProvenanceScan = BTreeMap<(u32, u64), ProcessProvenance>;
    type SessionScan = BTreeMap<(u32, u64), SessionEvidence>;

    fn process(
        pid: u32,
        start_time_secs: u64,
        parent: ParentContext,
        program: Option<&str>,
        owner_uid: Option<u32>,
    ) -> ProcessProvenance {
        ProcessProvenance {
            pid,
            start_time_secs,
            executable: None,
            program: program.map(str::to_owned),
            owner_uid,
            service: None,
            listeners: None,
            parent,
        }
    }

    fn session(pid: u32, start_time_secs: u64, tty: Option<i64>) -> SessionEvidence {
        SessionEvidence {
            pid,
            start_time_secs,
            pgrp: None,
            session: None,
            tty,
            tpgid: None,
        }
    }

    fn scan(rows: Vec<ProcessProvenance>) -> ProvenanceScan {
        rows.into_iter().map(|row| (row.identity(), row)).collect()
    }

    fn evidence(rows: Vec<SessionEvidence>) -> SessionScan {
        rows.into_iter().map(|row| (row.identity(), row)).collect()
    }

    fn resolved(pid: u32, start_time_secs: u64) -> ParentContext {
        ParentContext::Resolved {
            pid,
            start_time_secs,
        }
    }

    // launchd -> Claude host -> Claude worker -> noninteractive zsh -> Python server.
    fn regression_fixture() -> (ProvenanceScan, SessionScan) {
        let rows = vec![
            process(1, 1, ParentContext::NoParent, None, Some(0)),
            process(2, 1, resolved(1, 1), Some("claude"), Some(501)),
            process(3, 1, resolved(2, 1), Some("claude"), Some(501)),
            process(4, 1, resolved(3, 1), Some("zsh"), Some(501)),
            process(5, 1, resolved(4, 1), Some("python3"), Some(501)),
        ];
        let terminals = rows
            .iter()
            .map(|row| session(row.pid, row.start_time_secs, Some(0)))
            .collect();
        (scan(rows), evidence(terminals))
    }

    #[test]
    fn shell_wrapper_is_reportable_while_action_eligibility_stays_protected() {
        let (provenance, session) = regression_fixture();
        let report = assess((5, 1), &provenance, &session, None);
        assert_eq!(report.state, ReportState::Reportable);
        assert_eq!(
            report.attachment.verdict,
            AttachmentVerdict::NonInteractiveWrapper
        );
        assert_eq!(
            report.attachment.terminal_ancestor,
            Some(AttachmentAncestor {
                identity: (4, 1),
                program: "zsh".into(),
            })
        );
        assert!(
            !report
                .reasons
                .contains(&ReportReason::MissingSessionEvidence)
        );

        let action = eligibility::assess((5, 1), &provenance, None);
        assert_eq!(action.state, EligibilityState::Protected);
        assert!(action.reasons.contains(&EligibilityReason::ActiveTerminal));
    }

    #[test]
    fn interactive_kitty_and_zsh_suppress() {
        let rows = vec![
            process(1, 1, ParentContext::NoParent, None, Some(0)),
            process(2, 1, resolved(1, 1), Some("kitty"), Some(501)),
            process(3, 1, resolved(2, 1), Some("zsh"), Some(501)),
            process(4, 1, resolved(3, 1), Some("worker"), Some(501)),
        ];
        let session = evidence(vec![
            session(1, 1, Some(0)),
            session(2, 1, Some(1)),
            session(3, 1, Some(1)),
            session(4, 1, Some(0)),
        ]);
        let report = assess((4, 1), &scan(rows), &session, None);
        assert_eq!(report.state, ReportState::Suppressed);
        assert_eq!(report.attachment.verdict, AttachmentVerdict::Interactive);
        assert!(
            report
                .reasons
                .contains(&ReportReason::InteractiveAncestorTerminal)
        );
    }

    #[test]
    fn launchd_service_is_reportable_and_detached() {
        let rows = vec![
            process(1, 1, ParentContext::NoParent, None, Some(0)),
            process(2, 1, resolved(1, 1), Some("worker"), Some(501)),
        ];
        let session = evidence(vec![session(1, 1, Some(0)), session(2, 1, Some(0))]);
        let report = assess((2, 1), &scan(rows), &session, None);
        assert_eq!(report.state, ReportState::Reportable);
        assert_eq!(report.attachment.verdict, AttachmentVerdict::Detached);
        assert!(report.reasons.is_empty());
    }

    #[test]
    fn tmux_session_is_interactive_and_server_is_detached() {
        let rows = vec![
            process(1, 1, ParentContext::NoParent, None, Some(0)),
            process(2, 1, resolved(1, 1), Some("tmux"), Some(501)),
            process(3, 1, resolved(2, 1), Some("bash"), Some(501)),
            process(4, 1, resolved(3, 1), Some("worker"), Some(501)),
        ];
        let session = evidence(vec![
            session(1, 1, Some(0)),
            session(2, 1, Some(0)),
            session(3, 1, Some(7)),
            session(4, 1, Some(7)),
        ]);
        let rows = scan(rows);
        let report = assess((3, 1), &rows, &session, None);
        assert_eq!(report.state, ReportState::Suppressed);
        assert_eq!(report.attachment.verdict, AttachmentVerdict::Interactive);
        assert!(report.reasons.contains(&ReportReason::InteractiveTerminal));

        let server = assess((2, 1), &rows, &session, None);
        assert_eq!(server.state, ReportState::Reportable);
        assert_eq!(server.attachment.verdict, AttachmentVerdict::Detached);
    }

    #[test]
    fn terminal_and_multiplexer_labels_without_a_shell_are_not_wrappers() {
        for label in ["tmux", "kitty", "screen"] {
            let rows = vec![
                process(1, 1, ParentContext::NoParent, None, Some(0)),
                process(2, 1, resolved(1, 1), Some(label), Some(501)),
                process(3, 1, resolved(2, 1), Some("worker"), Some(501)),
            ];
            let session = evidence(vec![
                session(1, 1, Some(0)),
                session(2, 1, Some(0)),
                session(3, 1, Some(0)),
            ]);
            let report = assess((3, 1), &scan(rows), &session, None);
            assert_eq!(report.state, ReportState::Reportable, "{label}");
            assert_eq!(
                report.attachment.verdict,
                AttachmentVerdict::Detached,
                "{label}"
            );
        }
    }

    #[test]
    fn unknown_tty_metadata_is_reportable_with_a_named_gap() {
        let rows = scan(vec![process(
            42,
            1,
            ParentContext::NoParent,
            Some("worker"),
            Some(501),
        )]);
        let report = assess((42, 1), &rows, &evidence(vec![session(42, 1, None)]), None);
        assert_eq!(report.state, ReportState::Reportable);
        assert_eq!(report.attachment.terminal, TerminalEvidence::Unknown);
        assert_eq!(
            report.attachment.verdict,
            AttachmentVerdict::Unknown(AttachmentGap::MissingSessionEvidence)
        );
        assert!(
            report
                .reasons
                .contains(&ReportReason::MissingSessionEvidence)
        );
    }

    #[test]
    fn reused_pid_does_not_borrow_session_evidence() {
        let rows = scan(vec![process(
            42,
            9,
            ParentContext::NoParent,
            Some("worker"),
            Some(501),
        )]);
        let stale = evidence(vec![session(42, 7, Some(1))]);
        let report = assess((42, 9), &rows, &stale, None);
        assert_eq!(report.state, ReportState::Reportable);
        assert_eq!(report.attachment.terminal, TerminalEvidence::Unknown);
        assert_eq!(
            report.attachment.verdict,
            AttachmentVerdict::Unknown(AttachmentGap::MissingSessionEvidence)
        );
        assert!(
            report
                .reasons
                .contains(&ReportReason::MissingSessionEvidence)
        );
    }

    #[test]
    fn ancestry_cycle_is_reportable_but_never_detached() {
        let rows = scan(vec![
            process(42, 1, resolved(43, 1), Some("worker"), Some(501)),
            process(43, 1, resolved(42, 1), Some("worker"), Some(501)),
        ]);
        let session = evidence(vec![session(42, 1, Some(0)), session(43, 1, Some(0))]);
        let report = assess((42, 1), &rows, &session, None);
        assert_eq!(report.state, ReportState::Reportable);
        assert_eq!(
            report.attachment.verdict,
            AttachmentVerdict::Unknown(AttachmentGap::AncestryCycle)
        );
        assert!(report.reasons.contains(&ReportReason::AncestryCycle));
    }

    #[test]
    fn excessive_depth_is_reportable_but_never_detached() {
        let count = MAX_ANCESTRY_DEPTH + 2;
        let rows = (0..count)
            .map(|index| {
                let pid = 100 + index;
                let parent = if index + 1 < count {
                    resolved(pid + 1, 1)
                } else {
                    ParentContext::NoParent
                };
                process(pid, 1, parent, Some("worker"), Some(501))
            })
            .collect();
        let session = evidence(
            (0..count)
                .map(|index| session(100 + index, 1, Some(0)))
                .collect(),
        );
        let report = assess((100, 1), &scan(rows), &session, None);
        assert_eq!(report.state, ReportState::Reportable);
        assert_eq!(
            report.attachment.verdict,
            AttachmentVerdict::Unknown(AttachmentGap::AncestryTooDeep)
        );
        assert!(report.reasons.contains(&ReportReason::AncestryTooDeep));
    }

    #[test]
    fn terminal_program_itself_is_interactive_only_with_a_terminal() {
        let rows = scan(vec![process(
            42,
            1,
            ParentContext::NoParent,
            Some("zsh"),
            Some(501),
        )]);
        let interactive = assess(
            (42, 1),
            &rows,
            &evidence(vec![session(42, 1, Some(1))]),
            None,
        );
        assert_eq!(interactive.state, ReportState::Suppressed);
        assert_eq!(
            interactive.attachment.verdict,
            AttachmentVerdict::Interactive
        );
        assert!(
            interactive
                .reasons
                .contains(&ReportReason::InteractiveTerminal)
        );

        let detached = assess(
            (42, 1),
            &rows,
            &evidence(vec![session(42, 1, Some(0))]),
            None,
        );
        assert_eq!(detached.state, ReportState::Reportable);
        assert_eq!(detached.attachment.verdict, AttachmentVerdict::Detached);
        assert!(detached.reasons.contains(&ReportReason::OwnTerminalProgram));
    }

    #[test]
    fn zero_start_time_is_never_reported() {
        let rows = scan(vec![process(
            42,
            0,
            ParentContext::NoParent,
            Some("worker"),
            Some(501),
        )]);
        let report = assess(
            (42, 0),
            &rows,
            &evidence(vec![session(42, 0, Some(1))]),
            None,
        );
        assert_eq!(report.state, ReportState::Suppressed);
        assert_eq!(report.reasons, vec![ReportReason::UnverifiableIdentity]);
        assert_eq!(
            report.attachment.verdict,
            AttachmentVerdict::Unknown(AttachmentGap::UnverifiableIdentity)
        );
    }
}
