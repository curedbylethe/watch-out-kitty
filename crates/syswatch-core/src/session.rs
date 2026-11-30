//! Collector advisory terminal and session evidence for one process scan.
//!
//! The evidence map is daemon-local, like provenance. It is rebuilt on every
//! process refresh, never serialized, never logged, and never sent over the
//! socket. One file read or one `sysctl` call is made per scanned process, and
//! no subprocess is spawned.
//!
//! Platform fields:
//! - Linux: `/proc/<pid>/stat` process group (field 5), session (6),
//!   controlling terminal `tty_nr` (7), and terminal process group `tpgid`
//!   (8).
//! - macOS: `sysctl(CTL_KERN, KERN_PROC, KERN_PROC_PID)` returns the process
//!   group, `e_tdev` (controlling terminal device), and `e_tpgid` (terminal
//!   process group) of `struct kinfo_proc`. macOS exposes no session id here.
//!   `proc_pidinfo(PROC_PIDTBSDINFO)` cannot be used instead: it refuses
//!   processes owned by another user, so every root ancestor would be unknown.
//!
//! `None` means denied, malformed, or unavailable; the platform APIs do not
//! distinguish those cases, so this module does not invent a reason. A
//! background PTY has a controlling terminal exactly like one a person is
//! watching: this evidence alone cannot tell them apart. A zero
//! `start_time_secs` is an unverifiable identity; collection still records it,
//! and later advisory rules are responsible for excluding it.

use std::collections::BTreeMap;

/// Best-effort terminal and session metadata for one process identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionEvidence {
    /// Operating system process identifier.
    pub pid: u32,
    /// Process start time in seconds since the Unix epoch.
    pub start_time_secs: u64,
    /// Process group id when reported by the platform.
    pub pgrp: Option<i64>,
    /// Session id when reported; unavailable on macOS.
    pub session: Option<i64>,
    /// Controlling terminal device number: Linux `tty_nr` or macOS `e_tdev`.
    pub tty: Option<i64>,
    /// Terminal foreground process group: Linux `tpgid` or macOS `e_tpgid`.
    pub tpgid: Option<i64>,
}

impl SessionEvidence {
    /// Returns the process identity pair because operating systems reuse PIDs.
    pub fn identity(&self) -> (u32, u64) {
        (self.pid, self.start_time_secs)
    }

    /// Derives whether a controlling terminal is present from the raw fields.
    ///
    /// A missing terminal field is unknown, not evidence of detachment. Linux
    /// reports no terminal as `0`; macOS reports it as `-1`.
    pub fn terminal(&self) -> TerminalEvidence {
        match self.tty {
            Some(tty) if tty > 0 => TerminalEvidence::Present,
            Some(_) => TerminalEvidence::Absent,
            None => TerminalEvidence::Unknown,
        }
    }
}

/// What the collected fields say about a controlling terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalEvidence {
    /// A controlling terminal device was reported.
    Present,
    /// The platform reported no controlling terminal.
    Absent,
    /// Terminal metadata was unavailable; nothing can be concluded.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct RawSession {
    pgrp: Option<i64>,
    session: Option<i64>,
    tty: Option<i64>,
    tpgid: Option<i64>,
}

/// Collects one bounded evidence map for the supplied process identities.
///
/// Each identity causes at most one thin platform read. Identities beyond
/// `limit` are not read at all, so the map stays within the caller's bound.
pub fn collect_session_evidence<I>(
    identities: I,
    limit: usize,
) -> BTreeMap<(u32, u64), SessionEvidence>
where
    I: IntoIterator<Item = (u32, u64)>,
{
    identities
        .into_iter()
        .take(limit)
        .map(|(pid, start_time_secs)| {
            let raw = platform_read(pid).unwrap_or_default();
            let evidence = SessionEvidence {
                pid,
                start_time_secs,
                pgrp: raw.pgrp,
                session: raw.session,
                tty: raw.tty,
                tpgid: raw.tpgid,
            };
            (evidence.identity(), evidence)
        })
        .collect()
}

/// Parses the terminal fields of a Linux `/proc/<pid>/stat` row.
///
/// Field 2 (`comm`) is parenthesized and may contain spaces or parentheses,
/// so fields are counted after its last closing parenthesis.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_stat(contents: &str) -> Option<RawSession> {
    let comm_end = contents.rfind(')')?;
    let mut fields = contents[comm_end + 1..].split_whitespace();
    let _state = fields.next()?;
    let _ppid = fields.next()?;
    let pgrp: i64 = fields.next()?.parse().ok()?;
    let session: i64 = fields.next()?.parse().ok()?;
    let tty_nr: u64 = fields.next()?.parse().ok()?;
    let tpgid: i64 = fields.next()?.parse().ok()?;
    Some(RawSession {
        pgrp: Some(pgrp),
        session: Some(session),
        tty: Some(tty_nr as i64),
        tpgid: Some(tpgid),
    })
}

#[cfg(target_os = "linux")]
fn platform_read(pid: u32) -> Option<RawSession> {
    let contents = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat(&contents)
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct KinfoProc {
    // Everything before the process group stays opaque; mirroring the whole
    // `struct kinfo_proc` would add fields this module never reads.
    before_pgid: [u8; 564],
    e_pgid: i32,
    e_jobc: i16,
    _align: i16,
    e_tdev: i32,
    e_tpgid: i32,
    after_tpgid: [u8; 68],
}

#[cfg(target_os = "macos")]
fn platform_read(pid: u32) -> Option<RawSession> {
    let mut mib = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PID,
        pid as libc::c_int,
    ];
    // Every field is an integer or a byte array, so zeroed is a valid value.
    let mut info: KinfoProc = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of::<KinfoProc>();
    let mut size = expected;
    let status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::from_mut(&mut info).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (status == 0 && size == expected).then_some(RawSession {
        pgrp: Some(info.e_pgid as i64),
        session: None,
        tty: Some(info.e_tdev as i64),
        tpgid: Some(info.e_tpgid as i64),
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_read(_pid: u32) -> Option<RawSession> {
    None
}

#[cfg(test)]
mod tests {
    use super::{RawSession, SessionEvidence, TerminalEvidence, collect_session_evidence};

    fn evidence(tty: Option<i64>) -> SessionEvidence {
        SessionEvidence {
            pid: 42,
            start_time_secs: 1_700_000_000,
            pgrp: Some(100),
            session: Some(200),
            tty,
            tpgid: Some(300),
        }
    }

    #[test]
    fn proc_stat_parses_terminal_fields() {
        let parsed = super::parse_proc_stat("1234 (worker) S 1 100 200 34816 300 0 0 0 0")
            .expect("valid stat row");
        assert_eq!(
            parsed,
            RawSession {
                pgrp: Some(100),
                session: Some(200),
                tty: Some(34816),
                tpgid: Some(300),
            }
        );
    }

    #[test]
    fn proc_stat_handles_parentheses_and_spaces_in_comm() {
        let parsed = super::parse_proc_stat("9 (a b) (c) S 1 2 3 4 5 6").expect("valid stat row");
        assert_eq!(parsed.pgrp, Some(2));
        assert_eq!(parsed.session, Some(3));
        assert_eq!(parsed.tty, Some(4));
        assert_eq!(parsed.tpgid, Some(5));
    }

    #[test]
    fn proc_stat_without_controlling_terminal_is_absent() {
        let parsed = super::parse_proc_stat("1234 (worker) S 1 100 200 0 -1 0 0 0 0")
            .expect("valid stat row");
        assert_eq!(parsed.tty, Some(0));
        assert_eq!(parsed.tpgid, Some(-1));
        let row = SessionEvidence {
            pid: 1234,
            start_time_secs: 100,
            pgrp: parsed.pgrp,
            session: parsed.session,
            tty: parsed.tty,
            tpgid: parsed.tpgid,
        };
        assert_eq!(row.terminal(), TerminalEvidence::Absent);
    }

    #[test]
    fn malformed_proc_stat_row_is_unavailable() {
        assert_eq!(super::parse_proc_stat("1234 (worker) S 1"), None);
        assert_eq!(super::parse_proc_stat("1234 (worker) S 1 2 3 x 5"), None);
        assert_eq!(super::parse_proc_stat("1234 worker S 1 2 3 4 5"), None);
    }

    #[test]
    fn terminal_derivation_distinguishes_absent_from_unknown() {
        assert_eq!(evidence(Some(34816)).terminal(), TerminalEvidence::Present);
        assert_eq!(evidence(Some(0)).terminal(), TerminalEvidence::Absent);
        assert_eq!(evidence(Some(-1)).terminal(), TerminalEvidence::Absent);
        assert_eq!(evidence(None).terminal(), TerminalEvidence::Unknown);
    }

    #[test]
    fn collection_is_bounded_by_the_limit() {
        let identities = (0..50).map(|pid| (pid, 1_000 + u64::from(pid)));
        let map = collect_session_evidence(identities, 8);
        assert_eq!(map.len(), 8);
        assert!(map.contains_key(&(0, 1_000)));
        assert!(map.contains_key(&(7, 1_007)));
        assert!(!map.contains_key(&(8, 1_008)));
    }

    #[test]
    fn identity_matches_the_map_key() {
        let map = collect_session_evidence([(42, 99)], 4);
        let row = &map[&(42, 99)];
        assert_eq!(row.identity(), (42, 99));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn kinfo_proc_layout_matches_the_sdk() {
        assert_eq!(std::mem::size_of::<super::KinfoProc>(), 648);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn kinfo_proc_reads_a_root_process_without_extra_privilege() {
        // pid 1 belongs to root. `proc_pidinfo` refused it with EPERM, which
        // left every root ancestor's terminal unknown.
        let map = collect_session_evidence([(1, 0)], 1);
        assert_eq!(map[&(1, 0)].terminal(), TerminalEvidence::Absent);
    }
}
