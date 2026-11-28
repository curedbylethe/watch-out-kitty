//! Collector advisory terminal and session evidence for one process scan.
//!
//! The evidence map is daemon-local, like provenance. It is rebuilt on every
//! process refresh, never serialized, never logged, and never sent over the
//! socket. One file read or one `proc_pidinfo` call is made per scanned
//! process, and no subprocess is spawned.
//!
//! Platform fields:
//! - Linux: `/proc/<pid>/stat` process group (field 5), session (6),
//!   controlling terminal `tty_nr` (7), and terminal process group `tpgid`
//!   (8).
//! - macOS: `proc_pidinfo(pid, PROC_PIDTBSDINFO, ...)` provides `pbi_pgid`,
//!   `e_tdev` (controlling terminal device), and `e_tpgid` (terminal process
//!   group). macOS exposes no session id here.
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
struct ProcBsdInfo {
    pbi_flags: u32,
    pbi_status: u32,
    pbi_xstatus: u32,
    pbi_pid: u32,
    pbi_ppid: u32,
    pbi_uid: u32,
    pbi_gid: u32,
    pbi_ruid: u32,
    pbi_rgid: u32,
    pbi_svuid: u32,
    pbi_svgid: u32,
    rfu_1: u32,
    pbi_comm: [u8; 16],
    pbi_name: [u8; 32],
    pbi_nfiles: u32,
    pbi_pgid: u32,
    pbi_pjobc: u32,
    e_tdev: u32,
    e_tpgid: u32,
    pbi_nice: i32,
    pbi_start_tvsec: u64,
    pbi_start_tvusec: u64,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn proc_pidinfo(
        pid: i32,
        flavor: i32,
        arg: u64,
        buffer: *mut std::ffi::c_void,
        buffersize: i32,
    ) -> i32;
}

#[cfg(target_os = "macos")]
fn platform_read(pid: u32) -> Option<RawSession> {
    const PROC_PIDTBSDINFO: i32 = 3;
    // Every field is an integer or a byte array, so zeroed is a valid value.
    let mut info: ProcBsdInfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<ProcBsdInfo>() as i32;
    let written = unsafe {
        proc_pidinfo(
            pid as i32,
            PROC_PIDTBSDINFO,
            0,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    };
    (written == size).then_some(RawSession {
        pgrp: Some(info.pbi_pgid as i64),
        session: None,
        tty: Some(info.e_tdev as i32 as i64),
        tpgid: Some(info.e_tpgid as i32 as i64),
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_read(_pid: u32) -> Option<RawSession> {
    None
}
