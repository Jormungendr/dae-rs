// SPDX-License-Identifier: Apache-2.0
//! Transparent TPROXY TCP/UDP ingress, `Direct` `SO_MARK`/`MPTCP` dialer, 3-tier TCP relay
//! (`SOCKHASH` kernel offload -> `splice(2)` 256KiB pipe -> `64 KiB` aligned userspace buffer),
//! `IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR` UDP cmsg parser, and BPF map janitor.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

use aya::{
    Ebpf,
    maps::{HashMap as BpfHashMap, PerCpuArray, RingBuf, SockHash},
};
use dae_abi::{
    ConnState, DIRECT_STATS_DOWNLOAD, DIRECT_STATS_UPLOAD, DaeEvent, DirectStatsValue,
    PidPname, RedirectTuple, RoutingHandoffEntry, RoutingMeta, TCP_STATE_CLOSING,
    TrackedRedirectEntry, TuplesKey,
};
use rustix::pipe::{PipeFlags, SpliceFlags, fcntl_setpipe_size, pipe_with, splice};
use tokio::io::{AsyncRead, AsyncWrite, Interest};
use tokio::net::{TcpStream, UdpSocket as TokioUdpSocket};

use crate::ControlError;
use crate::epoch::{abi_to_ip, ip_to_abi};
use crate::netns::set_sockopt_int;

/// `64 KiB` (`2 * 32,768` bytes): integer multiple of AnyTLS's `32 KiB` max frame payload.
pub const RELAY_BUFFER_BYTES: usize = 64 * 1024;
/// Maximum wait for the reverse direction to send EOF after one side half-closes.
pub const HALF_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// `256 KiB` zero-copy kernel pipe capacity for Tier-2 `splice(2)` TCP forwarding.
pub const SPLICE_PIPE_BYTES: usize = 256 * 1024;
/// Linux `IPPROTO_MPTCP` (`262`).
const IPPROTO_MPTCP: i32 = 262;
/// Linux `IP_ORIGDSTADDR` (`20`, identical numeric value to `IP_RECVORIGDSTADDR`).
const IP_ORIGDSTADDR_CMSG: i32 = 20;
/// Linux `IPV6_ORIGDSTADDR` (`74`, identical numeric value to `IPV6_RECVORIGDSTADDR`).
const IPV6_ORIGDSTADDR_CMSG: i32 = 74;

/// Builds a canonical padding-free 40-byte [`TuplesKey`] from `(src, dst, l4proto)`.
pub fn make_tuples_key(src: SocketAddr, dst: SocketAddr, l4proto: u8) -> TuplesKey {
    TuplesKey {
        sip: ip_to_abi(unmap_ip(src.ip())),
        dip: ip_to_abi(unmap_ip(dst.ip())),
        sport_be: src.port().to_be(),
        dport_be: dst.port().to_be(),
        l4proto,
        pad: [0; 3],
    }
}

/// Normalizes `::ffff:a.b.c.d` `SocketAddr::V6` from dual-stack sockets into `SocketAddr::V4`.
pub fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => SocketAddr::V6(v6),
        },
    }
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
    }
}

/// Extracted first-packet metadata handed off from kernel TCX to userspace TPROXY listeners.
#[derive(Clone, Debug)]
pub struct ResolvedFlowMeta {
    pub meta: RoutingMeta,
    pub pid: u32,
    pub mac: [u8; 6],
    pub pname: String,
    pub routing_epoch_slot: u8,
}

/// Consumes `ROUTING_HANDOFF[key]` (or falls back to `CONN_STATE[key]`) for an accepted TCP/UDP flow.
pub fn lookup_and_consume_handoff(bpf: &mut Ebpf, key: &TuplesKey) -> Option<ResolvedFlowMeta> {
    if let Some(map) = bpf.map_mut("ROUTING_HANDOFF")
        && let Ok(mut handoff) = BpfHashMap::<_, TuplesKey, RoutingHandoffEntry>::try_from(map)
        && let Ok(entry) = handoff.get(key, 0)
    {
        let _ = handoff.remove(key);
        return Some(ResolvedFlowMeta {
            meta: entry.meta,
            pid: entry.pid,
            mac: entry.mac,
            pname: decode_c_pname(&entry.pname),
            routing_epoch_slot: entry.routing_epoch_slot,
        });
    }

    if let Some(map) = bpf.map("CONN_STATE")
        && let Ok(conn_map) = BpfHashMap::<_, TuplesKey, ConnState>::try_from(map)
        && let Ok(st) = conn_map.get(key, 0)
    {
        return Some(ResolvedFlowMeta {
            meta: st.meta,
            pid: st.pid,
            mac: st.mac,
            pname: decode_c_pname(&st.pname),
            routing_epoch_slot: st.routing_epoch_slot,
        });
    }
    None
}

fn decode_c_pname(raw: &[u8; 16]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

/// Options for `Direct` outbound TCP dialing.
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectDialOptions {
    /// Combined `SO_MARK` (e.g. `so_mark_from_dae` or `must_direct` mark) preventing self-capture loops.
    pub so_mark: u32,
    /// Attempt Multipath TCP (`IPPROTO_MPTCP = 262`) with transparent fallback to `IPPROTO_TCP`.
    pub mptcp: bool,
    /// Optional local source IP/port binding.
    pub bind_local: Option<SocketAddr>,
}

/// Dials `target` directly from the host network namespace with `SO_MARK`, `TCP_NODELAY`, and optional `MPTCP`.
#[expect(
    unsafe_code,
    reason = "Direct socket creation with IPPROTO_MPTCP + SO_MARK before non-blocking Tokio connect requires raw libc::socket/connect"
)]
pub async fn dial_direct_tcp(
    target: SocketAddr,
    opts: DirectDialOptions,
) -> Result<TcpStream, ControlError> {
    let target = normalize_socket_addr(target);
    let domain = if target.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };

    let raw_fd = if opts.mptcp {
        let fd = unsafe {
            libc::socket(
                domain,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                IPPROTO_MPTCP,
            )
        };
        if fd >= 0 {
            fd
        } else {
            unsafe {
                libc::socket(
                    domain,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    libc::IPPROTO_TCP,
                )
            }
        }
    } else {
        unsafe {
            libc::socket(
                domain,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_TCP,
            )
        }
    };

    if raw_fd < 0 {
        return Err(ControlError::Relay(format!(
            "socket() for direct dial to {target} failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `raw_fd >= 0` was just created by `libc::socket`.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    if opts.so_mark != 0 {
        let _ = set_sockopt_int(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            opts.so_mark as i32,
        );
    }
    let _ = set_sockopt_int(
        owned.as_raw_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_NODELAY,
        1,
    );

    if let Some(bind_addr) = opts.bind_local {
        let _ = set_sockopt_int(owned.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
        call_sockaddr_op(owned.as_raw_fd(), bind_addr, SockOp::Bind)
            .map_err(|e| ControlError::Relay(format!("bind({bind_addr}) failed: {e}")))?;
    }

    match call_sockaddr_op(owned.as_raw_fd(), target, SockOp::Connect) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => {
            return Err(ControlError::Relay(format!(
                "connect({target}) failed: {e}"
            )));
        }
    }

    // SAFETY: Transferring ownership of `owned` into `std::net::TcpStream` -> `tokio::net::TcpStream`.
    let std_stream = unsafe { std::net::TcpStream::from_raw_fd(libc::dup(owned.as_raw_fd())) };
    drop(owned);
    let stream = TcpStream::from_std(std_stream)
        .map_err(|e| ControlError::Relay(format!("TcpStream::from_std: {e}")))?;
    stream
        .writable()
        .await
        .map_err(|e| ControlError::Relay(format!("connect({target}) wait writable: {e}")))?;
    if let Some(err) = stream
        .take_error()
        .map_err(|e| ControlError::Relay(format!("take_error: {e}")))?
    {
        return Err(ControlError::Relay(format!(
            "connect({target}) socket error: {err}"
        )));
    }
    Ok(stream)
}

#[derive(Clone, Copy)]
enum SockOp {
    Bind,
    Connect,
}

#[expect(unsafe_code, reason = "libc::bind / libc::connect over stack sockaddr_in / sockaddr_in6")]
fn call_sockaddr_op(fd: i32, addr: SocketAddr, op: SockOp) -> io::Result<()> {
    let rc = match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            let ptr = core::ptr::from_ref(&sin).cast();
            let len = core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            // SAFETY: `sin` is properly initialized on stack.
            unsafe {
                match op {
                    SockOp::Bind => libc::bind(fd, ptr, len),
                    SockOp::Connect => libc::connect(fd, ptr, len),
                }
            }
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            let ptr = core::ptr::from_ref(&sin6).cast();
            let len = core::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            // SAFETY: `sin6` is properly initialized on stack.
            unsafe {
                match op {
                    SockOp::Bind => libc::bind(fd, ptr, len),
                    SockOp::Connect => libc::connect(fd, ptr, len),
                }
            }
        }
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// RAII guard for Tier-1 `SOCKHASH` (`FAST_SOCK`) in-kernel TCP zero-copy splicing.
///
/// Inserts both directions into `FAST_SOCK` so `tcp_offload_redirect` splices skbs directly in
/// kernel space, and pauses + unregisters both keys cleanly when the session ends.
pub struct SockHashSessionGuard {
    bpf: Arc<Mutex<Ebpf>>,
    client_peer_key: TuplesKey,
    outbound_peer_key: TuplesKey,
}

impl SockHashSessionGuard {
    pub fn try_register(
        bpf: Arc<Mutex<Ebpf>>,
        client: &TcpStream,
        outbound: &TcpStream,
    ) -> Option<Self> {
        let c_peer = normalize_socket_addr(client.peer_addr().ok()?);
        let c_local = normalize_socket_addr(client.local_addr().ok()?);
        let o_peer = normalize_socket_addr(outbound.peer_addr().ok()?);
        let o_local = normalize_socket_addr(outbound.local_addr().ok()?);

        // Key layout matching `tcp_offload_redirect`: `sip = remote, dip = local, sport = remote_port, dport = local_port`.
        let client_peer_key = make_tuples_key(c_peer, c_local, libc::IPPROTO_TCP as u8);
        let outbound_peer_key = make_tuples_key(o_peer, o_local, libc::IPPROTO_TCP as u8);

        {
            let mut guard = bpf.lock().ok()?;
            let map = guard.map_mut("FAST_SOCK")?;
            let mut fast_sock: SockHash<_, TuplesKey> = SockHash::try_from(map).ok()?;
            fast_sock
                .insert(&client_peer_key, outbound.as_raw_fd(), 0)
                .ok()?;
            if fast_sock
                .insert(&outbound_peer_key, client.as_raw_fd(), 0)
                .is_err()
            {
                let _ = fast_sock.remove(&client_peer_key);
                return None;
            }
        }

        Some(Self {
            bpf,
            client_peer_key,
            outbound_peer_key,
        })
    }
}

impl Drop for SockHashSessionGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.bpf.lock() {
            if let Some(pause_map) = guard.map_mut("TCP_OFFLOAD_PAUSE")
                && let Ok(mut pause) = BpfHashMap::<_, TuplesKey, u8>::try_from(pause_map)
            {
                let _ = pause.insert(&self.client_peer_key, &1u8, 0);
                let _ = pause.insert(&self.outbound_peer_key, &1u8, 0);
            }
            if let Some(fast_map) = guard.map_mut("FAST_SOCK")
                && let Ok(mut fast_sock) = SockHash::<_, TuplesKey>::try_from(fast_map)
            {
                let _ = fast_sock.remove(&self.client_peer_key);
                let _ = fast_sock.remove(&self.outbound_peer_key);
            }
            if let Some(pause_map) = guard.map_mut("TCP_OFFLOAD_PAUSE")
                && let Ok(mut pause) = BpfHashMap::<_, TuplesKey, u8>::try_from(pause_map)
            {
                let _ = pause.remove(&self.client_peer_key);
                let _ = pause.remove(&self.outbound_peer_key);
            }
        }
    }
}

/// Enables TCP keepalive (`idle=60s`, `interval=10s`, `count=3`) so vanished LAN/remote peers
/// cannot hold accepted `daens` sockets and relay buffers open forever.
pub fn enable_tcp_keepalive(stream: &TcpStream) {
    let fd = stream.as_raw_fd();
    let _ = set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    let _ = set_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 60);
    let _ = set_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10);
    let _ = set_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
}

/// Tier-3 `64 KiB` aligned bidirectional stream relay with a `60s` half-close grace timeout
/// so silent/dropped peers cannot leak tasks, `daens` sockets, or `128 KiB` copy buffers indefinitely.
pub async fn relay_bidirectional_64k<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let mut a_to_b = Box::pin(async move {
        let mut buf = vec![0u8; RELAY_BUFFER_BYTES];
        let mut total = 0u64;
        loop {
            let n = ar.read(&mut buf).await?;
            if n == 0 {
                let _ = bw.shutdown().await;
                return Ok::<u64, io::Error>(total);
            }
            bw.write_all(&buf[..n]).await?;
            total += n as u64;
        }
    });
    let mut b_to_a = Box::pin(async move {
        let mut buf = vec![0u8; RELAY_BUFFER_BYTES];
        let mut total = 0u64;
        loop {
            let n = br.read(&mut buf).await?;
            if n == 0 {
                let _ = aw.shutdown().await;
                return Ok::<u64, io::Error>(total);
            }
            aw.write_all(&buf[..n]).await?;
            total += n as u64;
        }
    });
    tokio::select! {
        r1 = &mut a_to_b => {
            let n1 = r1?;
            let n2 = tokio::time::timeout(HALF_CLOSE_TIMEOUT, &mut b_to_a)
                .await
                .unwrap_or(Ok(0))?;
            Ok((n1, n2))
        }
        r2 = &mut b_to_a => {
            let n2 = r2?;
            let n1 = tokio::time::timeout(HALF_CLOSE_TIMEOUT, &mut a_to_b)
                .await
                .unwrap_or(Ok(0))?;
            Ok((n1, n2))
        }
    }
}

/// Tier-2 Linux `splice(2)` zero-copy bidirectional TCP relay using two `256 KiB` non-blocking kernel pipes.
pub async fn relay_tcp_splice_zerocopy(
    client: &TcpStream,
    outbound: &TcpStream,
) -> io::Result<(u64, u64)> {
    let up = splice_unidirectional(client, outbound);
    let down = splice_unidirectional(outbound, client);
    let (u, d) = tokio::join!(up, down);
    Ok((u?, d?))
}

async fn splice_unidirectional(src: &TcpStream, dst: &TcpStream) -> io::Result<u64> {
    let (pipe_rd, pipe_wr) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC)
        .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    let _ = fcntl_setpipe_size(&pipe_wr, SPLICE_PIPE_BYTES);

    let flags = SpliceFlags::MOVE | SpliceFlags::NONBLOCK;
    let mut total = 0u64;
    let mut in_pipe = 0usize;

    loop {
        while in_pipe == 0 {
            src.readable().await?;
            match splice(src.as_fd(), None, &pipe_wr, None, SPLICE_PIPE_BYTES, flags) {
                Ok(0) => {
                    shutdown_write_fd(dst.as_raw_fd());
                    return Ok(total);
                }
                Ok(n) => {
                    in_pipe += n;
                }
                Err(err) if err == rustix::io::Errno::AGAIN => {
                    // Check for spurious wakeup or yield back to `readable().await`.
                    let _ = src.try_read(&mut [0u8; 0]);
                    break;
                }
                Err(err) if err == rustix::io::Errno::INTR => continue,
                Err(err) => return Err(io::Error::from_raw_os_error(err.raw_os_error())),
            }
        }

        while in_pipe > 0 {
            dst.writable().await?;
            match splice(&pipe_rd, None, dst.as_fd(), None, in_pipe, flags) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "splice to destination returned 0",
                    ));
                }
                Ok(n) => {
                    in_pipe -= n;
                    total += n as u64;
                }
                Err(err) if err == rustix::io::Errno::AGAIN => {
                    let _ = dst.try_write(&[]);
                }
                Err(err) if err == rustix::io::Errno::INTR => continue,
                Err(err) => return Err(io::Error::from_raw_os_error(err.raw_os_error())),
            }
        }
    }
}

#[expect(unsafe_code, reason = "half-close write side via libc::shutdown(SHUT_WR)")]
fn shutdown_write_fd(fd: i32) {
    // SAFETY: Valid TCP socket fd; `shutdown` error on already-closed peer is benign.
    let _ = unsafe { libc::shutdown(fd, libc::SHUT_WR) };
}

/// Transparent UDP datagram metadata decoded from `recvmsg` + `IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransparentUdpMeta {
    pub len: usize,
    pub client_src: SocketAddr,
    pub orig_dst: SocketAddr,
}

/// Asynchronously receives one TPROXY UDP datagram from `udp_sock` and extracts both `client_src`
/// and the original transparent destination `orig_dst` from ancillary `cmsghdr` data.
pub async fn recv_transparent_udp(
    udp_sock: &TokioUdpSocket,
    buf: &mut [u8],
) -> io::Result<TransparentUdpMeta> {
    loop {
        udp_sock.readable().await?;
        match udp_sock.try_io(Interest::READABLE, || {
            recvmsg_origdst_sync(udp_sock.as_raw_fd(), buf)
        }) {
            Ok(res) => return Ok(res),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
}

#[expect(
    unsafe_code,
    reason = "parsing Linux IP_ORIGDSTADDR / IPV6_ORIGDSTADDR cmsghdr from TPROXY UDP socket requires libc::recvmsg + CMSG_FIRSTHDR/CMSG_NXTHDR"
)]
pub fn recvmsg_origdst_sync(fd: i32, buf: &mut [u8]) -> io::Result<TransparentUdpMeta> {
    // SAFETY: `sockaddr_storage` is POD; zeroed memory is valid.
    let mut peer_storage: libc::sockaddr_storage = unsafe { core::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0u64; 16]; // 128 bytes, 8-byte aligned for `cmsghdr`

    let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
    msg.msg_name = core::ptr::from_mut(&mut peer_storage).cast();
    msg.msg_namelen = core::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = core::ptr::from_mut(&mut iov);
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = core::mem::size_of_val(&cmsg_buf) as _;

    // SAFETY: All pointers inside `msg` reference valid stack/caller buffers.
    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let client_src = decode_sockaddr_storage(&peer_storage).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "unrecognized peer sockaddr family",
        )
    })?;

    let mut orig_dst: Option<SocketAddr> = None;
    // SAFETY: Iterating kernel-populated `cmsghdr` chain inside `cmsg_buf`.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let hdr = &*cmsg;
            let data_ptr = libc::CMSG_DATA(cmsg);
            if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == IP_ORIGDSTADDR_CMSG {
                let sin: libc::sockaddr_in = core::ptr::read_unaligned(data_ptr.cast());
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(
                    ip,
                    u16::from_be(sin.sin_port),
                )));
                break;
            }
            if hdr.cmsg_level == libc::IPPROTO_IPV6 && hdr.cmsg_type == IPV6_ORIGDSTADDR_CMSG {
                let sin6: libc::sockaddr_in6 = core::ptr::read_unaligned(data_ptr.cast());
                let ip6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                orig_dst = Some(normalize_socket_addr(SocketAddr::V6(SocketAddrV6::new(
                    ip6,
                    u16::from_be(sin6.sin6_port),
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                ))));
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let orig_dst = orig_dst.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing IP_ORIGDSTADDR / IPV6_ORIGDSTADDR control message on TPROXY UDP socket",
        )
    })?;

    Ok(TransparentUdpMeta {
        len: n as usize,
        client_src: normalize_socket_addr(client_src),
        orig_dst,
    })
}

#[expect(unsafe_code, reason = "decoding kernel-populated sockaddr_storage by ss_family")]
fn decode_sockaddr_storage(ss: &libc::sockaddr_storage) -> Option<SocketAddr> {
    if ss.ss_family == (libc::AF_INET as libc::sa_family_t) {
        // SAFETY: `ss_family == AF_INET` guarantees `sockaddr_in` layout.
        let sin: libc::sockaddr_in = unsafe { core::ptr::read_unaligned(core::ptr::from_ref(ss).cast()) };
        let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
        Some(SocketAddr::V4(SocketAddrV4::new(
            ip,
            u16::from_be(sin.sin_port),
        )))
    } else if ss.ss_family == (libc::AF_INET6 as libc::sa_family_t) {
        // SAFETY: `ss_family == AF_INET6` guarantees `sockaddr_in6` layout.
        let sin6: libc::sockaddr_in6 = unsafe { core::ptr::read_unaligned(core::ptr::from_ref(ss).cast()) };
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        Some(SocketAddr::V6(SocketAddrV6::new(
            ip,
            u16::from_be(sin6.sin6_port),
            sin6.sin6_flowinfo,
            sin6.sin6_scope_id,
        )))
    } else {
        None
    }
}

/// Aggregated upload/download byte & packet totals for kernel pass-through `Direct` flows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct AggregatedDirectStats {
    pub upload_bytes: u64,
    pub upload_packets: u64,
    pub download_bytes: u64,
    pub download_packets: u64,
}

/// Sums per-CPU `DIRECT_STATS` counters from BPF.
pub fn read_direct_stats(bpf: &Ebpf) -> Result<AggregatedDirectStats, ControlError> {
    let map = bpf
        .map("DIRECT_STATS")
        .ok_or_else(|| ControlError::Info("missing `DIRECT_STATS` map".to_owned()))?;
    let arr: PerCpuArray<_, DirectStatsValue> = PerCpuArray::try_from(map)?;
    let up_cpus = arr.get(&DIRECT_STATS_UPLOAD, 0)?;
    let down_cpus = arr.get(&DIRECT_STATS_DOWNLOAD, 0)?;

    let mut out = AggregatedDirectStats::default();
    for v in up_cpus.iter() {
        out.upload_bytes = out.upload_bytes.saturating_add(v.bytes);
        out.upload_packets = out.upload_packets.saturating_add(v.packets);
    }
    for v in down_cpus.iter() {
        out.download_bytes = out.download_bytes.saturating_add(v.bytes);
        out.download_packets = out.download_packets.saturating_add(v.packets);
    }
    Ok(out)
}

/// Formatted dataplane ring-buffer event record ready for structured logs and `/api/v1/logs`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct FormattedDaeEvent {
    pub timestamp_ns: u64,
    pub event_type: u32,
    pub pid: u32,
    pub pname: String,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub outbound: u8,
    pub l4proto: u8,
}

/// Drains all currently queued `DaeEvent` records from a `RingBuf`.
pub fn drain_ringbuf_events<T: std::borrow::Borrow<aya::maps::MapData>>(
    ring: &mut RingBuf<T>,
) -> Vec<FormattedDaeEvent> {
    let mut out = Vec::new();
    while let Some(item) = ring.next() {
        if item.len() >= core::mem::size_of::<DaeEvent>() {
            let ev: DaeEvent =
                bytemuck::pod_read_unaligned(&item[..core::mem::size_of::<DaeEvent>()]);
            let sip = abi_to_ip(ev.sip);
            let dip = abi_to_ip(ev.dip);
            out.push(FormattedDaeEvent {
                timestamp_ns: ev.timestamp_ns,
                event_type: ev.event_type,
                pid: ev.pid,
                pname: decode_c_pname(&ev.pname),
                src: SocketAddr::new(sip, u16::from_be(ev.sport_be)),
                dst: SocketAddr::new(dip, u16::from_be(ev.dport_be)),
                outbound: ev.outbound,
                l4proto: ev.l4proto,
            });
        }
    }
    out
}

/// Monotonic `CLOCK_BOOTTIME` / `CLOCK_MONOTONIC` nanosecond reader matching `bpf_ktime_get_ns()`.
#[expect(unsafe_code, reason = "clock_gettime(CLOCK_MONOTONIC) matches bpf_ktime_get_ns()")]
pub fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid stack `timespec`.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 && ts.tv_sec >= 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    } else {
        0
    }
}

/// Prunes expired `CONN_STATE`, `REDIRECT_TRACK`, `ROUTING_HANDOFF`, and `COOKIE_PID` entries.
pub fn prune_stale_bpf_maps(
    bpf: &mut Ebpf,
    now_ns: u64,
    udp_idle_ns: u64,
    tcp_idle_ns: u64,
) -> usize {
    let mut removed = 0usize;

    if let Some(map) = bpf.map_mut("CONN_STATE")
        && let Ok(mut conn_map) = BpfHashMap::<_, TuplesKey, ConnState>::try_from(map)
    {
        let expired: Vec<TuplesKey> = conn_map
            .iter()
            .filter_map(Result::ok)
            .filter(|(k, v)| {
                let age = now_ns.saturating_sub(v.last_seen_ns);
                if k.l4proto == (libc::IPPROTO_UDP as u8) {
                    age > udp_idle_ns
                } else if v.tcp_state == TCP_STATE_CLOSING {
                    age > 15_000_000_000
                } else {
                    age > tcp_idle_ns
                }
            })
            .map(|(k, _)| k)
            .collect();
        for k in expired {
            if conn_map.remove(&k).is_ok() {
                removed += 1;
            }
        }
    }

    if let Some(map) = bpf.map_mut("REDIRECT_TRACK")
        && let Ok(mut rmap) =
            BpfHashMap::<_, RedirectTuple, TrackedRedirectEntry>::try_from(map)
    {
        let ttl = udp_idle_ns.max(tcp_idle_ns);
        let expired: Vec<RedirectTuple> = rmap
            .iter()
            .filter_map(Result::ok)
            .filter(|(_, v)| now_ns.saturating_sub(v.base.last_seen_ns) > ttl)
            .map(|(k, _)| k)
            .collect();
        for k in expired {
            if rmap.remove(&k).is_ok() {
                removed += 1;
            }
        }
    }

    if let Some(map) = bpf.map_mut("ROUTING_HANDOFF")
        && let Ok(mut hmap) = BpfHashMap::<_, TuplesKey, RoutingHandoffEntry>::try_from(map)
    {
        let expired: Vec<TuplesKey> = hmap
            .iter()
            .filter_map(Result::ok)
            .filter(|(_, v)| now_ns.saturating_sub(v.last_seen_ns) > 30_000_000_000)
            .map(|(k, _)| k)
            .collect();
        for k in expired {
            if hmap.remove(&k).is_ok() {
                removed += 1;
            }
        }
    }

    if let Some(map) = bpf.map_mut("COOKIE_PID")
        && let Ok(mut cmap) = BpfHashMap::<_, u64, PidPname>::try_from(map)
    {
        let expired: Vec<u64> = cmap
            .iter()
            .filter_map(Result::ok)
            .filter(|(_, v)| now_ns.saturating_sub(v.last_seen_ns) > tcp_idle_ns)
            .map(|(k, _)| k)
            .collect();
        for k in expired {
            if cmap.remove(&k).is_ok() {
                removed += 1;
            }
        }
    }

    removed
}

/// Linux `SO_COOKIE` (`57`) socket option identifier.
const SO_COOKIE_OPT: libc::c_int = 57;
/// Linux `SOL_UDP` (`17`) & `UDP_GRO` (`104`) socket option identifiers.
const SOL_UDP_OPT: libc::c_int = 17;
const UDP_GRO_OPT: libc::c_int = 104;

/// Queries the kernel's globally unique 64-bit `SO_COOKIE` for `fd`.
#[expect(unsafe_code, reason = "getsockopt(SOL_SOCKET, SO_COOKIE) syscall")]
pub fn get_socket_cookie(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<u64> {
    let mut cookie: u64 = 0;
    let mut len: libc::socklen_t = core::mem::size_of::<u64>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_COOKIE_OPT,
            (&raw mut cookie).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc == 0 {
        Ok(cookie)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Enables Linux kernel `UDP_GRO` (`104`) on a UDP socket so up to 64 segments coalesce per recv.
#[expect(unsafe_code, reason = "setsockopt(SOL_UDP, UDP_GRO) syscall")]
pub fn set_udp_gro_enabled(fd: std::os::fd::BorrowedFd<'_>, enabled: bool) -> io::Result<()> {
    let val: libc::c_int = i32::from(enabled);
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            SOL_UDP_OPT,
            UDP_GRO_OPT,
            (&raw const val).cast::<libc::c_void>(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Zero-syscall lookup of flow metadata (`orig_dst`, `pid`, `pname`, `RoutingMeta`) directly
/// from `BPF_MAP_TYPE_ARENA` (`ArenaCookieFunnel` first via `SO_COOKIE`, then `ArenaConnFunnel`).
pub fn lookup_flow_meta_arena(
    arena: &dae_arena::DaeArena,
    sock_fd: Option<std::os::fd::BorrowedFd<'_>>,
    key: &TuplesKey,
) -> Option<(Option<SocketAddr>, ResolvedFlowMeta)> {
    if let Some(fd) = sock_fd
        && let Ok(cookie) = get_socket_cookie(fd)
        && let Some(ce) = arena.lookup_cookie(cookie)
    {
        let orig_dst = if ce.orig_dport_be != 0 {
            Some(SocketAddr::new(
                abi_to_ip(ce.orig_dip),
                u16::from_be(ce.orig_dport_be),
            ))
        } else {
            None
        };
        return Some((
            orig_dst,
            ResolvedFlowMeta {
                meta: ce.meta,
                pid: ce.pid,
                mac: [0; 6],
                pname: decode_c_pname(&ce.pname),
                routing_epoch_slot: 0,
            },
        ));
    }
    if let Some((_, st)) = arena.lookup_conn(key) {
        return Some((
            None,
            ResolvedFlowMeta {
                meta: st.meta,
                pid: st.pid,
                mac: st.mac,
                pname: decode_c_pname(&st.pname),
                routing_epoch_slot: st.routing_epoch_slot,
            },
        ));
    }
    None
}
