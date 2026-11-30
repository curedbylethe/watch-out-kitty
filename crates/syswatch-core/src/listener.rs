//! Collector advisory listening-endpoint evidence for one process identity.
//!
//! The evidence is daemon-local: never serialized, never sent over the socket,
//! and never produced on a `suggestions` request. A probe reads only the local
//! listening endpoint (port and bind scope). It makes no connection, reads no
//! peer address, and retains no path, descriptor, or socket inode.
//!
//! Three states stay distinct: no observation means never probed or unreadable,
//! an observation with no endpoints means read and not listening, and an
//! observation with endpoints means an endpoint was observed.

/// Maximum endpoints retained for one identity. Smaller ports win.
pub const MAX_LISTENER_ENDPOINTS: usize = 4;

/// What a local address says about where a listener accepts connections.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BindScope {
    /// Loopback address: `127.0.0.0/8` or `::1`.
    Loopback,
    /// Unspecified address: `0.0.0.0` or `::`.
    Wildcard,
    /// Any other known address.
    Specific,
    /// Address family or address was unknown or unreadable.
    Unknown,
}

/// One observed local listening endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ListenerEvidence {
    /// Local TCP port in host byte order.
    pub port: u16,
    /// Scope of the local address.
    pub bind: BindScope,
}

/// A bounded observation attached to one process identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerObservation {
    /// Wall-clock milliseconds when the probe ran.
    pub observed_at_ms: u64,
    /// Up to [`MAX_LISTENER_ENDPOINTS`] endpoints, sorted by port.
    pub endpoints: Vec<ListenerEvidence>,
}

/// Reads listening endpoints for one process identity.
///
/// `None` means the process could not be read or the platform is unsupported;
/// `Some(vec![])` means the process was read and has no listening endpoint.
pub trait ListenerProbe {
    /// Probes one `(pid, start_time_secs)` identity.
    fn probe(&self, identity: (u32, u64)) -> Option<Vec<ListenerEvidence>>;
}

/// Sorts endpoints by `(port, bind)`, drops port zero, and keeps the smallest
/// [`MAX_LISTENER_ENDPOINTS`]. Dropped endpoints are not reported.
pub fn cap_endpoints(mut endpoints: Vec<ListenerEvidence>) -> Vec<ListenerEvidence> {
    endpoints.retain(|endpoint| endpoint.port != 0);
    endpoints.sort_unstable();
    endpoints.dedup();
    endpoints.truncate(MAX_LISTENER_ENDPOINTS);
    endpoints
}

/// Classifies one address known to be IPv4 or IPv6.
///
/// `family_known` false, or neither address present, yields [`BindScope::Unknown`].
pub fn classify_addr(family_known: bool, v4: Option<[u8; 4]>, v6: Option<[u8; 16]>) -> BindScope {
    if !family_known {
        return BindScope::Unknown;
    }
    if let Some(address) = v4 {
        return match address {
            [127, _, _, _] => BindScope::Loopback,
            [0, 0, 0, 0] => BindScope::Wildcard,
            _ => BindScope::Specific,
        };
    }
    if let Some(address) = v6 {
        if address == [0; 16] {
            return BindScope::Wildcard;
        }
        if address[..15] == [0; 15] && address[15] == 1 {
            return BindScope::Loopback;
        }
        return BindScope::Specific;
    }
    BindScope::Unknown
}

/// Classifies four IPv4 address bytes. A truncated buffer yields `Unknown`.
pub fn classify_v4(bytes: &[u8]) -> BindScope {
    match <[u8; 4]>::try_from(bytes) {
        Ok(address) => classify_addr(true, Some(address), None),
        Err(_) => BindScope::Unknown,
    }
}

/// Classifies sixteen IPv6 address bytes. A truncated buffer yields `Unknown`.
pub fn classify_v6(bytes: &[u8]) -> BindScope {
    match <[u8; 16]>::try_from(bytes) {
        Ok(address) => classify_addr(true, None, Some(address)),
        Err(_) => BindScope::Unknown,
    }
}

/// Platform probe. macOS reads libproc socket state; other platforms return `None`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemListenerProbe;

impl ListenerProbe for SystemListenerProbe {
    #[cfg(target_os = "macos")]
    fn probe(&self, identity: (u32, u64)) -> Option<Vec<ListenerEvidence>> {
        macos::probe(identity.0)
    }

    #[cfg(not(target_os = "macos"))]
    fn probe(&self, _identity: (u32, u64)) -> Option<Vec<ListenerEvidence>> {
        None
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::{ffi::c_int, mem::offset_of, mem::size_of};

    use libc::proc_fdinfo;

    use super::{BindScope, ListenerEvidence, cap_endpoints, classify_v4, classify_v6};

    const PROC_PIDFDSOCKETINFO: c_int = 3;
    const SOCKINFO_TCP: i32 = 2;
    const TSI_S_LISTEN: i32 = 1;
    const SOCKET_BUFFER_LEN: usize = 1024;

    #[repr(C)]
    struct ProcFileInfo {
        openflags: u32,
        status: u32,
        offset: i64,
        ty: i32,
        guardflags: u32,
    }
    const _: () = assert!(size_of::<ProcFileInfo>() == 24);

    #[repr(C)]
    struct VinfoStat {
        dev: u32,
        mode: u16,
        nlink: u16,
        ino: u64,
        uid: u32,
        gid: u32,
        atime: i64,
        atimensec: i64,
        mtime: i64,
        mtimensec: i64,
        ctime: i64,
        ctimensec: i64,
        birthtime: i64,
        birthtimensec: i64,
        size: i64,
        blocks: i64,
        blksize: i32,
        flags: u32,
        generation: u32,
        rdev: u32,
        qspare: [i64; 2],
    }
    const _: () = assert!(size_of::<VinfoStat>() == 136);

    #[repr(C)]
    struct InSockInfo {
        fport: i32,
        lport: i32,
        gencnt: u64,
        flags: u32,
        flow: u32,
        vflag: u8,
        ip_ttl: u8,
        rfu_1: u32,
        faddr: [u8; 16],
        laddr: [u8; 16],
        v4: u8,
        pad: [u8; 3],
        v6: [u8; 12],
    }
    const _: () = assert!(size_of::<InSockInfo>() == 80);

    #[repr(C)]
    struct TcpSockInfo {
        ini: InSockInfo,
        state: i32,
    }
    const _: () = assert!(offset_of!(TcpSockInfo, state) == 80);

    #[repr(C)]
    struct SocketInfo {
        stat: VinfoStat,
        so: u64,
        pcb: u64,
        ty: i32,
        protocol: i32,
        family: i32,
        options: i16,
        linger: i16,
        state: i16,
        qlen: i16,
        incqlen: i16,
        qlimit: i16,
        timeo: i16,
        error: u16,
        oobmark: u32,
        rcv: [u8; 24],
        snd: [u8; 24],
        kind: i32,
        rfu_1: u32,
        proto: TcpSockInfo,
    }

    #[repr(C)]
    struct SocketFdInfo {
        pfi: ProcFileInfo,
        psi: SocketInfo,
    }
    const _: () = assert!(offset_of!(SocketFdInfo, psi.family) == 184);
    const _: () = assert!(offset_of!(SocketFdInfo, psi.state) == 192);
    const _: () = assert!(offset_of!(SocketFdInfo, psi.kind) == 256);
    const _: () = assert!(offset_of!(SocketFdInfo, psi.proto.ini.lport) == 268);
    const _: () = assert!(offset_of!(SocketFdInfo, psi.proto.ini.laddr) == 312);
    const _: () = assert!(offset_of!(SocketFdInfo, psi.proto.state) == 344);

    unsafe fn read_at<T: Copy>(bytes: &[u8], offset: usize) -> Option<T> {
        let end = offset.checked_add(size_of::<T>())?;
        if end > bytes.len() {
            return None;
        }
        // SAFETY: bounds were checked and `T: Copy` has no invalid bit patterns here.
        Some(unsafe { bytes.as_ptr().add(offset).cast::<T>().read_unaligned() })
    }

    pub(super) fn probe(pid: u32) -> Option<Vec<ListenerEvidence>> {
        let needed = unsafe {
            libc::proc_pidinfo(
                pid as c_int,
                libc::PROC_PIDLISTFDS,
                0,
                std::ptr::null_mut(),
                0,
            )
        };
        if needed <= 0 {
            return None;
        }
        let mut fds = vec![0u8; needed as usize];
        let filled = unsafe {
            libc::proc_pidinfo(
                pid as c_int,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                fds.len() as c_int,
            )
        };
        if filled <= 0 {
            return None;
        }
        let count = (filled as usize).min(fds.len()) / size_of::<proc_fdinfo>();
        let mut endpoints = Vec::new();
        for index in 0..count {
            let base = index * size_of::<proc_fdinfo>();
            let ty: u32 = unsafe { read_at(&fds, base + 4)? };
            if ty != libc::PROX_FDTYPE_SOCKET as u32 {
                continue;
            }
            let fd: i32 = unsafe { read_at(&fds, base)? };
            if let Some(endpoint) = socket_endpoint(pid, fd) {
                endpoints.push(endpoint);
            }
        }
        Some(cap_endpoints(endpoints))
    }

    fn socket_endpoint(pid: u32, fd: i32) -> Option<ListenerEvidence> {
        let mut info = [0u8; SOCKET_BUFFER_LEN];
        let written = unsafe {
            libc::proc_pidfdinfo(
                pid as c_int,
                fd,
                PROC_PIDFDSOCKETINFO,
                info.as_mut_ptr().cast(),
                info.len() as c_int,
            )
        };
        let info = info.get(..usize::try_from(written).ok()?)?;
        if info.len() < size_of::<SocketFdInfo>() {
            return None;
        }
        let kind: i32 = unsafe { read_at(info, offset_of!(SocketFdInfo, psi.kind))? };
        let ty: i32 = unsafe { read_at(info, offset_of!(SocketFdInfo, psi.ty))? };
        let state: i32 = unsafe { read_at(info, offset_of!(SocketFdInfo, psi.proto.state))? };
        if kind != SOCKINFO_TCP || ty != libc::SOCK_STREAM || state != TSI_S_LISTEN {
            return None;
        }
        let port_offset = offset_of!(SocketFdInfo, psi.proto.ini.lport);
        let port_bytes: [u8; 2] = unsafe { read_at(&info, port_offset)? };
        let port = u16::from_be_bytes(port_bytes);
        if port == 0 {
            return None;
        }
        let family: i32 = unsafe { read_at(&info, offset_of!(SocketFdInfo, psi.family))? };
        // An IPv4 address sits in the trailing four bytes of `in4in6_addr`.
        let address_offset = offset_of!(SocketFdInfo, psi.proto.ini.laddr);
        let bind = if family == libc::AF_INET {
            classify_v4(
                info.get(address_offset + 12..address_offset + 16)
                    .unwrap_or(&[]),
            )
        } else if family == libc::AF_INET6 {
            classify_v6(info.get(address_offset..address_offset + 16).unwrap_or(&[]))
        } else {
            BindScope::Unknown
        };
        Some(ListenerEvidence { port, bind })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BindScope, ListenerEvidence, MAX_LISTENER_ENDPOINTS, cap_endpoints, classify_addr,
        classify_v4, classify_v6,
    };

    #[test]
    fn ipv4_scopes() {
        assert_eq!(classify_v4(&[127, 0, 0, 1]), BindScope::Loopback);
        assert_eq!(classify_v4(&[127, 255, 255, 255]), BindScope::Loopback);
        assert_eq!(classify_v4(&[0, 0, 0, 0]), BindScope::Wildcard);
        assert_eq!(classify_v4(&[192, 0, 2, 10]), BindScope::Specific);
    }

    #[test]
    fn ipv6_scopes() {
        assert_eq!(
            classify_v6(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            BindScope::Loopback
        );
        assert_eq!(classify_v6(&[0; 16]), BindScope::Wildcard);
        let mut doc = [0u8; 16];
        doc[..2].copy_from_slice(&[0x20, 0x01]);
        doc[2..4].copy_from_slice(&[0x0d, 0xb8]);
        assert_eq!(classify_v6(&doc), BindScope::Specific);
    }

    #[test]
    fn truncated_or_unknown_address_is_unknown() {
        assert_eq!(classify_v4(&[127, 0, 0]), BindScope::Unknown);
        assert_eq!(classify_v6(&[0; 15]), BindScope::Unknown);
        assert_eq!(
            classify_addr(false, Some([127, 0, 0, 1]), None),
            BindScope::Unknown
        );
        assert_eq!(classify_addr(true, None, None), BindScope::Unknown);
    }

    #[test]
    fn cap_keeps_the_four_smallest_ports_in_order() {
        let endpoints: Vec<_> = [9, 7000, 42, 1, 5000, 3]
            .into_iter()
            .map(|port| ListenerEvidence {
                port,
                bind: BindScope::Wildcard,
            })
            .collect();
        let capped = cap_endpoints(endpoints);
        assert_eq!(capped.len(), MAX_LISTENER_ENDPOINTS);
        assert_eq!(
            capped
                .iter()
                .map(|endpoint| endpoint.port)
                .collect::<Vec<_>>(),
            [1, 3, 9, 42]
        );
    }

    #[test]
    fn sorting_is_deterministic_and_bind_is_the_tie_breaker() {
        let endpoints = vec![
            ListenerEvidence {
                port: 80,
                bind: BindScope::Specific,
            },
            ListenerEvidence {
                port: 80,
                bind: BindScope::Loopback,
            },
            ListenerEvidence {
                port: 80,
                bind: BindScope::Wildcard,
            },
        ];
        let capped = cap_endpoints(endpoints.clone());
        assert_eq!(
            capped,
            [
                ListenerEvidence {
                    port: 80,
                    bind: BindScope::Loopback
                },
                ListenerEvidence {
                    port: 80,
                    bind: BindScope::Wildcard
                },
                ListenerEvidence {
                    port: 80,
                    bind: BindScope::Specific
                },
            ]
        );
        assert_eq!(cap_endpoints(endpoints.into_iter().rev().collect()), capped);
    }

    #[test]
    fn port_zero_is_dropped() {
        let capped = cap_endpoints(vec![
            ListenerEvidence {
                port: 0,
                bind: BindScope::Loopback,
            },
            ListenerEvidence {
                port: 8080,
                bind: BindScope::Loopback,
            },
        ]);
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].port, 8080);
    }
}
