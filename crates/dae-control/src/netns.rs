// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Linux RTNETLINK, isolated `daens` network namespace, `netkit` L2 / `veth` virtual
//! interface pair, `table 2023` TPROXY policy routing, and `IP_TRANSPARENT` socket orchestrator.

use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::Path;

use dae_abi::TPROXY_MARK;
use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};
use rustix::thread::{LinkNameSpaceType, UnshareFlags, move_into_link_name_space, unshare_unsafe};

use crate::ControlError;

/// Policy-routing table ID used inside `daens` (`ip rule add fwmark 0x8000000/0x8000000 table 2023`).
pub const DAE_TPROXY_ROUTE_TABLE: u32 = 2023;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWROUTE: u16 = 24;
const RTM_NEWRULE: u16 = 32;

const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;

const NLA_F_NESTED: u16 = 0x8000;
const IFF_UP: u32 = 0x1;
const ARPHRD_ETHER: u16 = 1;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_TXQLEN: u16 = 13;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_FD: u16 = 28;

const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;

// Linux 6.7+ `netkit` link attributes (`include/uapi/linux/if_link.h`).
const IFLA_NETKIT_PEER_INFO: u16 = 1;
const IFLA_NETKIT_POLICY: u16 = 3;
const IFLA_NETKIT_PEER_POLICY: u16 = 4;
const IFLA_NETKIT_MODE: u16 = 5;
const IFLA_NETKIT_SCRUB: u16 = 6;
const IFLA_NETKIT_PEER_SCRUB: u16 = 7;
const NETKIT_PASS: u32 = 0;
const NETKIT_L2: u32 = 0;
const NETKIT_SCRUB_NONE: u32 = 0;

// Fallback `veth` peer attribute (`include/uapi/linux/veth.h`).
const VETH_INFO_PEER: u16 = 1;

// `fib_rule_hdr` & `rtmsg` attributes.
const FR_ACT_TO_TBL: u8 = 1;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;

const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_HOST: u8 = 254;
const RTN_LOCAL: u8 = 2;
const RTA_OIF: u16 = 4;
const RTA_TABLE: u16 = 15;

/// Virtual link driver chosen for `dae0 <-> dae0peer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtualLinkKind {
    NetkitScrubNone,
    NetkitDefault,
    Veth,
}

/// Discovered host network interface properties.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub ifindex: u32,
    pub mac: [u8; 6],
    /// `true` for Ethernet/bridge/VLAN (`ARPHRD_ETHER`, `l3_off = 14`), `false` for raw L3 (`TUN`/`PPPoE`, `l3_off = 0`).
    pub is_l2: bool,
    pub mtu: u32,
}

/// Bound `IP_TRANSPARENT` sockets opened inside `daens` ready for `LISTEN_SOCKETS` & Tokio wrapping.
pub struct TransparentListeners {
    pub tcp4: std::net::TcpListener,
    pub tcp6: std::net::TcpListener,
    pub udp_dual: std::net::UdpSocket,
    pub port: u16,
}

/// Owns the isolated `daens` namespace file descriptor, `dae0` host interface, and saved sysctls.
pub struct DaeNetns {
    pub netns_fd: OwnedFd,
    pub host_link_name: String,
    pub peer_link_name: String,
    pub dae0_ifindex: u32,
    pub dae0peer_ifindex: u32,
    pub dae0peer_mac: [u8; 6],
    pub link_kind: VirtualLinkKind,
}

impl Drop for DaeNetns {
    fn drop(&mut self) {
        if let Ok(mut nl) = RtNetlink::open() {
            let _ = nl.delete_link_by_name(&self.host_link_name);
        }
    }
}

impl DaeNetns {
    /// Executes `f` synchronously inside `daens` on a dedicated short-lived OS thread so
    /// multi-threaded Tokio worker threads never mutate their thread-local network namespace.
    pub fn run_in_netns<T, F>(&self, f: F) -> Result<T, ControlError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, ControlError> + Send + 'static,
    {
        let dup_fd = self
            .netns_fd
            .try_clone()
            .map_err(|e| ControlError::Netlink(format!("failed to dup daens fd: {e}")))?;
        let join = std::thread::Builder::new()
            .name("dae-netns-op".to_owned())
            .spawn(move || {
                move_into_link_name_space(dup_fd.as_fd(), Some(LinkNameSpaceType::Network))
                    .map_err(|e| {
                        ControlError::Netlink(format!("setns(CLONE_NEWNET) into daens failed: {e}"))
                    })?;
                f()
            })
            .map_err(|e| ControlError::Netlink(format!("failed to spawn daens thread: {e}")))?;

        join.join()
            .map_err(|_| ControlError::Netlink("daens worker thread panicked".to_owned()))?
    }

    /// Creates an isolated `daens` namespace, provisions `dae0 <-> dae0peer` (`netkit` L2 preferred,
    /// `veth` fallback), configures `table 2023` local TPROXY delivery inside `daens`, enables
    /// required forwarding/`rp_filter` sysctls, and binds `IP_TRANSPARENT` TCPv4/TCPv6/UDPv6 sockets.
    pub fn bootstrap(
        host_link_name: &str,
        peer_link_name: &str,
        tproxy_port: u16,
    ) -> Result<(Self, TransparentListeners), ControlError> {
        Self::bootstrap_with_mtu(host_link_name, peer_link_name, tproxy_port, 10_000)
    }

    pub fn bootstrap_with_mtu(
        host_link_name: &str,
        peer_link_name: &str,
        tproxy_port: u16,
        mtu: u32,
    ) -> Result<(Self, TransparentListeners), ControlError> {
        let netns_fd = create_ephemeral_netns_fd()?;
        let mut nl = RtNetlink::open()?;

        // Clean up any leftover `dae0` from an unclean crash (SIGKILL).
        let _ = nl.delete_link_by_name(host_link_name);
        let _ = nl.delete_link_by_name(peer_link_name);

        let link_kind = nl.create_virtual_pair(host_link_name, peer_link_name, mtu)?;
        let (dae0_ifindex, _, _) = nl.get_link_by_name(host_link_name)?;
        let (host_peer_ifindex, _, _) = nl.get_link_by_name(peer_link_name)?;

        nl.move_link_to_netns(host_peer_ifindex, netns_fd.as_fd())?;
        nl.set_link_up(dae0_ifindex)?;

        // Configure `rp_filter = 0` and IPv4/IPv6 forwarding on host so TPROXY replies pass cleanly.
        let _ = write_sysctl("/proc/sys/net/ipv4/ip_forward", "1");
        let _ = write_sysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1");
        let _ = write_sysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "0");
        let _ = write_sysctl(
            &format!("/proc/sys/net/ipv4/conf/{host_link_name}/rp_filter"),
            "0",
        );

        let peer_name_owned = peer_link_name.to_owned();
        let dup_ns = netns_fd
            .try_clone()
            .map_err(|e| ControlError::Netlink(format!("failed to clone netns fd: {e}")))?;

        let (dae0peer_ifindex, dae0peer_mac, listeners) = std::thread::Builder::new()
            .name("dae-netns-init".to_owned())
            .spawn(move || -> Result<(u32, [u8; 6], TransparentListeners), ControlError> {
                move_into_link_name_space(dup_ns.as_fd(), Some(LinkNameSpaceType::Network))
                    .map_err(|e| ControlError::Netlink(format!("setns into daens failed: {e}")))?;

                let mut inner_nl = RtNetlink::open()?;
                let (lo_ifindex, _, _) = inner_nl.get_link_by_name("lo")?;
                let (peer_ifindex, peer_mac, _) = inner_nl.get_link_by_name(&peer_name_owned)?;

                inner_nl.set_link_up(lo_ifindex)?;
                inner_nl.set_link_up_noarp(peer_ifindex)?;

                // `ip rule add fwmark 0x8000000/0x8000000 table 2023` + `ip route add local default dev lo table 2023`
                for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
                    inner_nl.add_fwmark_rule(family, TPROXY_MARK, TPROXY_MARK, DAE_TPROXY_ROUTE_TABLE)?;
                    inner_nl.add_local_default_route(family, lo_ifindex, DAE_TPROXY_ROUTE_TABLE)?;
                    inner_nl.add_unicast_default_route(family, peer_ifindex, 254)?;
                }

                let _ = write_sysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "0");
                let _ = write_sysctl("/proc/sys/net/ipv4/conf/default/rp_filter", "0");
                let _ = write_sysctl(
                    &format!("/proc/sys/net/ipv4/conf/{peer_name_owned}/rp_filter"),
                    "0",
                );
                // When `src_valid_mark=1` (e.g. OpenWrt/ImmortalWrt), `fib_validate_source`
                // passes `skb->mark` (0x8000000) into rule table 2023 (`local default dev lo`),
                // classifying client source IPs as RTN_LOCAL and dropping redirected packets
                // as martian sources unless `accept_local=1` is enabled inside `daens`.
                let _ = write_sysctl("/proc/sys/net/ipv4/conf/all/accept_local", "1");
                let _ = write_sysctl("/proc/sys/net/ipv4/conf/default/accept_local", "1");
                let _ = write_sysctl(
                    &format!("/proc/sys/net/ipv4/conf/{peer_name_owned}/accept_local"),
                    "1",
                );

                let listeners = bind_transparent_sockets(tproxy_port)?;
                Ok((peer_ifindex, peer_mac, listeners))
            })
            .map_err(|e| ControlError::Netlink(format!("failed to spawn daens init thread: {e}")))?
            .join()
            .map_err(|_| ControlError::Netlink("daens init thread panicked".to_owned()))??;

        let handle = Self {
            netns_fd,
            host_link_name: host_link_name.to_owned(),
            peer_link_name: peer_link_name.to_owned(),
            dae0_ifindex,
            dae0peer_ifindex,
            dae0peer_mac,
            link_kind,
        };
        Ok((handle, listeners))
    }

    /// Creates a transparent outbound TCP or UDP reply socket inside `daens` bound to `spoof_src`
    /// (`IP_TRANSPARENT` + `SO_REUSEADDR`).
    pub fn bind_spoofed_udp_reply_socket(
        &self,
        spoof_src: SocketAddr,
    ) -> Result<std::net::UdpSocket, ControlError> {
        self.run_in_netns(move || bind_transparent_udp_reply(spoof_src))
    }
}

/// Inspects an existing network interface via RTNETLINK + `/sys/class/net`.
pub fn inspect_interface(name: &str) -> Result<InterfaceInfo, ControlError> {
    let mut nl = RtNetlink::open()?;
    let (ifindex, mac, arphrd) = nl.get_link_by_name(name)?;
    let mtu = std::fs::read_to_string(format!("/sys/class/net/{name}/mtu"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(1500);
    Ok(InterfaceInfo {
        name: name.to_owned(),
        ifindex,
        mac,
        is_l2: arphrd == ARPHRD_ETHER,
        mtu,
    })
}

/// Auto-detects default WAN interface names from `/proc/net/route` and `/proc/net/ipv6_route`.
pub fn detect_default_wan_interfaces() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(v4) = std::fs::read_to_string("/proc/net/route") {
        for line in v4.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let Some(iface) = cols.next() else { continue };
            let Some(dest) = cols.next() else { continue };
            let flags = cols.nth(1).and_then(|f| u32::from_str_radix(f, 16).ok()).unwrap_or(0);
            if dest == "00000000" && (flags & 0x1) != 0 && iface != "lo" && !iface.starts_with("dae") {
                let s = iface.to_owned();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
    if let Ok(v6) = std::fs::read_to_string("/proc/net/ipv6_route") {
        for line in v6.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10 {
                let dst = cols[0];
                let dst_plen = cols[1];
                let flags = u32::from_str_radix(cols[8], 16).unwrap_or(0);
                let iface = cols[9];
                // RTF_UP = 0x1, exclude RTF_REJECT (0x200) and loopback.
                if dst == "00000000000000000000000000000000"
                    && dst_plen == "00"
                    && (flags & 0x1) != 0
                    && (flags & 0x200) == 0
                    && iface != "lo"
                    && !iface.starts_with("dae")
                {
                    let s = iface.to_owned();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
        }
    }
    out
}

fn write_sysctl(path: &str, value: &str) -> io::Result<()> {
    if Path::new(path).exists() {
        std::fs::write(path, value)?;
    }
    Ok(())
}

#[expect(
    unsafe_code,
    reason = "unshare(CLONE_NEWNET) runs on a dedicated single-purpose OS thread immediately before opening /proc/self/task/<tid>/ns/net and exiting"
)]
fn create_ephemeral_netns_fd() -> Result<OwnedFd, ControlError> {
    let join = std::thread::Builder::new()
        .name("dae-netns-create".to_owned())
        .spawn(|| -> Result<OwnedFd, ControlError> {
            // SAFETY: This dedicated fresh OS thread shares no netns expectations with any other thread
            // and exits right after returning the new namespace file descriptor.
            unsafe { unshare_unsafe(UnshareFlags::NEWNET) }
                .map_err(|e| ControlError::Netlink(format!("unshare(CLONE_NEWNET) failed: {e}")))?;
            let tid = rustix::thread::gettid().as_raw_nonzero().get();
            let ns_file = File::open(format!("/proc/self/task/{tid}/ns/net")).map_err(|e| {
                ControlError::Netlink(format!("failed to open /proc/self/task/{tid}/ns/net: {e}"))
            })?;
            Ok(OwnedFd::from(ns_file))
        })
        .map_err(|e| ControlError::Netlink(format!("failed to spawn netns creator thread: {e}")))?;

    join.join()
        .map_err(|_| ControlError::Netlink("netns creator thread panicked".to_owned()))?
}

#[expect(
    unsafe_code,
    reason = "setsockopt IP_TRANSPARENT / IPV6_TRANSPARENT / IP_RECVORIGDSTADDR / IPV6_RECVORIGDSTADDR requires raw libc socket calls before wrapping in safe std sockets"
)]
fn bind_transparent_sockets(requested_port: u16) -> Result<TransparentListeners, ControlError> {
    // 1. Bind IPv4 TCP TPROXY listener first (allocating ephemeral port if `requested_port == 0`).
    let tcp4_fd = raw_socket(libc::AF_INET, libc::SOCK_STREAM)?;
    set_sockopt_int(tcp4_fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    set_sockopt_int(tcp4_fd.as_raw_fd(), libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    set_sockopt_int(tcp4_fd.as_raw_fd(), libc::SOL_IP, libc::IP_FREEBIND, 1)?;
    bind_std_addr(
        tcp4_fd.as_raw_fd(),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, requested_port)),
    )?;
    if unsafe { libc::listen(tcp4_fd.as_raw_fd(), 4096) } != 0 {
        return Err(ControlError::Netlink(format!(
            "listen(tcp4) failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `tcp4_fd` is a valid bound & listening TCP socket fd; ownership transfers to `TcpListener`.
    let tcp4 = unsafe { std::net::TcpListener::from_raw_fd( libc::dup(tcp4_fd.as_raw_fd()) ) };
    drop(tcp4_fd);
    tcp4.set_nonblocking(true)
        .map_err(|e| ControlError::Netlink(format!("tcp4 set_nonblocking: {e}")))?;
    let port = tcp4
        .local_addr()
        .map_err(|e| ControlError::Netlink(format!("tcp4 local_addr: {e}")))?
        .port();

    // 2. Bind IPv6-only TCP TPROXY listener on the exact same `port`.
    let tcp6_fd = raw_socket(libc::AF_INET6, libc::SOCK_STREAM)?;
    set_sockopt_int(tcp6_fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    set_sockopt_int(tcp6_fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
    set_sockopt_int(
        tcp6_fd.as_raw_fd(),
        libc::IPPROTO_IPV6,
        libc::IPV6_TRANSPARENT,
        1,
    )?;
    set_sockopt_int(tcp6_fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_FREEBIND, 1)?;
    bind_std_addr(
        tcp6_fd.as_raw_fd(),
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0)),
    )?;
    if unsafe { libc::listen(tcp6_fd.as_raw_fd(), 4096) } != 0 {
        return Err(ControlError::Netlink(format!(
            "listen(tcp6) failed: {}",
            io::Error::last_os_error()
        )));
    }
    let tcp6 = unsafe { std::net::TcpListener::from_raw_fd(libc::dup(tcp6_fd.as_raw_fd())) };
    drop(tcp6_fd);
    tcp6.set_nonblocking(true)
        .map_err(|e| ControlError::Netlink(format!("tcp6 set_nonblocking: {e}")))?;

    // 3. Bind dual-stack IPv6+IPv4 UDP TPROXY socket with `IP_RECVORIGDSTADDR` + `IPV6_RECVORIGDSTADDR`.
    let udp_fd = raw_socket(libc::AF_INET6, libc::SOCK_DGRAM)?;
    set_sockopt_int(udp_fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    set_sockopt_int(udp_fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)?;
    set_sockopt_int(udp_fd.as_raw_fd(), libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    set_sockopt_int(
        udp_fd.as_raw_fd(),
        libc::IPPROTO_IPV6,
        libc::IPV6_TRANSPARENT,
        1,
    )?;
    set_sockopt_int(
        udp_fd.as_raw_fd(),
        libc::SOL_IP,
        libc::IP_RECVORIGDSTADDR,
        1,
    )?;
    set_sockopt_int(
        udp_fd.as_raw_fd(),
        libc::IPPROTO_IPV6,
        libc::IPV6_RECVORIGDSTADDR,
        1,
    )?;
    bind_std_addr(
        udp_fd.as_raw_fd(),
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0)),
    )?;
    let udp_dual = unsafe { std::net::UdpSocket::from_raw_fd(libc::dup(udp_fd.as_raw_fd())) };
    drop(udp_fd);
    udp_dual
        .set_nonblocking(true)
        .map_err(|e| ControlError::Netlink(format!("udp_dual set_nonblocking: {e}")))?;

    Ok(TransparentListeners {
        tcp4,
        tcp6,
        udp_dual,
        port,
    })
}

#[expect(
    unsafe_code,
    reason = "transparent UDP spoof-source reply socket requires setsockopt IP_TRANSPARENT / IPV6_TRANSPARENT"
)]
fn bind_transparent_udp_reply(spoof_src: SocketAddr) -> Result<std::net::UdpSocket, ControlError> {
    let domain = if spoof_src.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let fd = raw_socket(domain, libc::SOCK_DGRAM)?;
    set_sockopt_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    set_sockopt_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    if spoof_src.is_ipv4() {
        set_sockopt_int(fd.as_raw_fd(), libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
        set_sockopt_int(fd.as_raw_fd(), libc::SOL_IP, libc::IP_FREEBIND, 1)?;
        set_sockopt_int(
            fd.as_raw_fd(),
            libc::SOL_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DONT,
        )?;
    } else {
        set_sockopt_int(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_TRANSPARENT,
            1,
        )?;
        set_sockopt_int(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_FREEBIND, 1)?;
    }
    bind_std_addr(fd.as_raw_fd(), spoof_src)?;
    // SAFETY: `fd` is a valid UDP socket; duplicate before dropping `OwnedFd` guard.
    let sock = unsafe { std::net::UdpSocket::from_raw_fd(libc::dup(fd.as_raw_fd())) };
    sock.set_nonblocking(true)
        .map_err(|e| ControlError::Netlink(format!("reply udp set_nonblocking: {e}")))?;
    Ok(sock)
}

#[expect(unsafe_code, reason = "thin wrapper around libc::socket returning RAII OwnedFd")]
fn raw_socket(domain: i32, ty: i32) -> Result<OwnedFd, ControlError> {
    // SAFETY: `libc::socket` with `SOCK_CLOEXEC` either returns a new fd or `-1`.
    let raw = unsafe { libc::socket(domain, ty | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(ControlError::Netlink(format!(
            "socket({domain}, {ty}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `raw >= 0` is freshly created by `libc::socket`.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[expect(unsafe_code, reason = "thin wrapper around libc::setsockopt for integer socket options")]
pub fn set_sockopt_int(fd: i32, level: i32, optname: i32, val: i32) -> Result<(), ControlError> {
    // SAFETY: `val` is a valid 4-byte `c_int` on stack.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            core::ptr::from_ref(&val).cast(),
            core::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(ControlError::Netlink(format!(
            "setsockopt(level={level}, opt={optname}, val={val}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[expect(unsafe_code, reason = "thin wrapper around libc::bind for IPv4/IPv6 SocketAddr")]
fn bind_std_addr(fd: i32, addr: SocketAddr) -> Result<(), ControlError> {
    match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `sin` is a properly initialized `sockaddr_in`.
            let rc = unsafe {
                libc::bind(
                    fd,
                    core::ptr::from_ref(&sin).cast(),
                    core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(ControlError::Netlink(format!(
                    "bind({addr}) failed: {}",
                    io::Error::last_os_error()
                )));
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
            // SAFETY: `sin6` is a properly initialized `sockaddr_in6`.
            let rc = unsafe {
                libc::bind(
                    fd,
                    core::ptr::from_ref(&sin6).cast(),
                    core::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(ControlError::Netlink(format!(
                    "bind({addr}) failed: {}",
                    io::Error::last_os_error()
                )));
            }
        }
    }
    Ok(())
}

// --- Pure-Rust Minimal RTNETLINK Client ---

struct RtNetlink {
    fd: OwnedFd,
    seq: u32,
}

impl RtNetlink {
    fn open() -> Result<Self, ControlError> {
        // `NETLINK_ROUTE == 0`, so `None` protocol opens `NETLINK_ROUTE` directly.
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|e| ControlError::Netlink(format!("socket(AF_NETLINK, NETLINK_ROUTE): {e}")))?;
        Ok(Self { fd, seq: 1 })
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn create_virtual_pair(
        &mut self,
        host_name: &str,
        peer_name: &str,
        txqlen: u32,
    ) -> Result<VirtualLinkKind, ControlError> {
        if self
            .try_create_netkit_pair(host_name, peer_name, txqlen, true)
            .is_ok()
        {
            return Ok(VirtualLinkKind::NetkitScrubNone);
        }
        if self
            .try_create_netkit_pair(host_name, peer_name, txqlen, false)
            .is_ok()
        {
            return Ok(VirtualLinkKind::NetkitDefault);
        }
        self.create_veth_pair(host_name, peer_name, txqlen)?;
        Ok(VirtualLinkKind::Veth)
    }

    fn try_create_netkit_pair(
        &mut self,
        host_name: &str,
        peer_name: &str,
        txqlen: u32,
        scrub_none: bool,
    ) -> Result<(), ControlError> {
        let seq = self.next_seq();
        let mut msg = NlBuf::new(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            seq,
        );
        msg.push_ifinfomsg(0, 0, 0, 0);
        msg.push_attr_cstr(IFLA_IFNAME, host_name);
        msg.push_attr_u32(IFLA_TXQLEN, txqlen);

        let linkinfo = msg.begin_nest(IFLA_LINKINFO);
        msg.push_attr_cstr(IFLA_INFO_KIND, "netkit");
        let data = msg.begin_nest(IFLA_INFO_DATA);
        msg.push_attr_u32(IFLA_NETKIT_MODE, NETKIT_L2);
        msg.push_attr_u32(IFLA_NETKIT_POLICY, NETKIT_PASS);
        msg.push_attr_u32(IFLA_NETKIT_PEER_POLICY, NETKIT_PASS);
        if scrub_none {
            msg.push_attr_u32(IFLA_NETKIT_SCRUB, NETKIT_SCRUB_NONE);
            msg.push_attr_u32(IFLA_NETKIT_PEER_SCRUB, NETKIT_SCRUB_NONE);
        }
        let peer_info = msg.begin_nest(IFLA_NETKIT_PEER_INFO);
        msg.push_ifinfomsg(0, 0, 0, 0);
        msg.push_attr_cstr(IFLA_IFNAME, peer_name);
        msg.push_attr_u32(IFLA_TXQLEN, txqlen);
        msg.end_nest(peer_info);
        msg.end_nest(data);
        msg.end_nest(linkinfo);

        self.request_ack(&msg.finish())
    }

    fn create_veth_pair(
        &mut self,
        host_name: &str,
        peer_name: &str,
        txqlen: u32,
    ) -> Result<(), ControlError> {
        let seq = self.next_seq();
        let mut msg = NlBuf::new(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            seq,
        );
        msg.push_ifinfomsg(0, 0, 0, 0);
        msg.push_attr_cstr(IFLA_IFNAME, host_name);
        msg.push_attr_u32(IFLA_TXQLEN, txqlen);

        let linkinfo = msg.begin_nest(IFLA_LINKINFO);
        msg.push_attr_cstr(IFLA_INFO_KIND, "veth");
        let data = msg.begin_nest(IFLA_INFO_DATA);
        let peer = msg.begin_nest(VETH_INFO_PEER);
        msg.push_ifinfomsg(0, 0, 0, 0);
        msg.push_attr_cstr(IFLA_IFNAME, peer_name);
        msg.push_attr_u32(IFLA_TXQLEN, txqlen);
        msg.end_nest(peer);
        msg.end_nest(data);
        msg.end_nest(linkinfo);

        self.request_ack(&msg.finish())
    }

    fn delete_link_by_name(&mut self, name: &str) -> Result<(), ControlError> {
        let seq = self.next_seq();
        let mut msg = NlBuf::new(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
        msg.push_ifinfomsg(0, 0, 0, 0);
        msg.push_attr_cstr(IFLA_IFNAME, name);
        self.request_ack(&msg.finish())
    }

    fn set_link_up(&mut self, ifindex: u32) -> Result<(), ControlError> {
        let seq = self.next_seq();
        let mut msg = NlBuf::new(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
        msg.push_ifinfomsg(0, ifindex as i32, IFF_UP, IFF_UP);
        self.request_ack(&msg.finish())
    }

    fn set_link_up_noarp(&mut self, ifindex: u32) -> Result<(), ControlError> {
        let seq = self.next_seq();
        let mut msg = NlBuf::new(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
        // `IFF_NOARP = 0x80`
        let flags = IFF_UP | 0x80;
        msg.push_ifinfomsg(0, ifindex as i32, flags, flags);
        self.request_ack(&msg.finish())
    }

    fn move_link_to_netns(
        &mut self,
        ifindex: u32,
        netns_fd: BorrowedFd<'_>,
    ) -> Result<(), ControlError> {
        let seq = self.next_seq();
        let mut msg = NlBuf::new(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
        msg.push_ifinfomsg(0, ifindex as i32, 0, 0);
        msg.push_attr_u32(IFLA_NET_NS_FD, netns_fd.as_raw_fd() as u32);
        self.request_ack(&msg.finish())
    }

    fn get_link_by_name(&mut self, name: &str) -> Result<(u32, [u8; 6], u16), ControlError> {
        let seq = self.next_seq();
        let mut msg = NlBuf::new(RTM_GETLINK, NLM_F_REQUEST, seq);
        msg.push_ifinfomsg(0, 0, 0, 0);
        msg.push_attr_cstr(IFLA_IFNAME, name);
        let req = msg.finish();

        rustix::io::write(&self.fd, &req)
            .map_err(|e| ControlError::Netlink(format!("send(RTM_GETLINK {name}): {e}")))?;
        let mut rx = vec![0u8; 8192];
        let n = rustix::io::read(&self.fd, &mut rx)
            .map_err(|e| ControlError::Netlink(format!("recv(RTM_GETLINK {name}): {e}")))?;
        if n < 32 {
            return Err(ControlError::Netlink(format!(
                "short netlink reply ({n}B) for `{name}`"
            )));
        }
        let nlmsg_type = u16::from_ne_bytes([rx[4], rx[5]]);
        if nlmsg_type == NLMSG_ERROR {
            let err_code = i32::from_ne_bytes([rx[16], rx[17], rx[18], rx[19]]);
            return Err(ControlError::Netlink(format!(
                "RTM_GETLINK `{name}` failed: errno {}",
                -err_code
            )));
        }
        // `ifinfomsg` starts at byte 16 (`16..32`).
        let ifi_type = u16::from_ne_bytes([rx[18], rx[19]]);
        let ifi_index = i32::from_ne_bytes([rx[20], rx[21], rx[22], rx[23]]);
        if ifi_index <= 0 {
            return Err(ControlError::Netlink(format!(
                "RTM_GETLINK `{name}` returned invalid ifindex {ifi_index}"
            )));
        }
        let mut mac = [0u8; 6];
        let mut pos = 32usize;
        let msg_end = (u32::from_ne_bytes([rx[0], rx[1], rx[2], rx[3]]) as usize).min(n);
        while pos + 4 <= msg_end {
            let rta_len = u16::from_ne_bytes([rx[pos], rx[pos + 1]]) as usize;
            let rta_type = u16::from_ne_bytes([rx[pos + 2], rx[pos + 3]]) & 0x3fff;
            if rta_len < 4 || pos + rta_len > msg_end {
                break;
            }
            if rta_type == IFLA_ADDRESS && rta_len >= 10 {
                mac.copy_from_slice(&rx[pos + 4..pos + 10]);
                break;
            }
            pos += (rta_len + 3) & !3;
        }
        Ok((ifi_index as u32, mac, ifi_type))
    }

    fn add_fwmark_rule(
        &mut self,
        family: u8,
        fwmark: u32,
        fwmask: u32,
        table: u32,
    ) -> Result<(), ControlError> {
        let seq = self.next_seq();
        let mut msg = NlBuf::new(
            RTM_NEWRULE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            seq,
        );
        // `fib_rule_hdr` (12 bytes)
        msg.buf.extend_from_slice(&[
            family,
            0,
            0,
            0,
            0,
            0,
            0,
            FR_ACT_TO_TBL,
            0,
            0,
            0,
            0,
        ]);
        msg.push_attr_u32(FRA_PRIORITY, 100);
        msg.push_attr_u32(FRA_FWMARK, fwmark);
        msg.push_attr_u32(FRA_FWMASK, fwmask);
        msg.push_attr_u32(FRA_TABLE, table);
        let res = self.request_ack(&msg.finish());
        match res {
            Err(ControlError::Netlink(ref s)) if s.contains("errno 17") => Ok(()),
            other => other,
        }
    }

    fn add_local_default_route(
        &mut self,
        family: u8,
        lo_ifindex: u32,
        table: u32,
    ) -> Result<(), ControlError> {
        let seq = self.next_seq();
        let mut msg = NlBuf::new(
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            seq,
        );
        // `rtmsg` (12 bytes)
        msg.buf.extend_from_slice(&[
            family,
            0,
            0,
            0,
            0,
            RTPROT_STATIC,
            RT_SCOPE_HOST,
            RTN_LOCAL,
            0,
            0,
            0,
            0,
        ]);
        msg.push_attr_u32(RTA_TABLE, table);
        msg.push_attr_u32(RTA_OIF, lo_ifindex);
        self.request_ack(&msg.finish())
    }

    fn add_unicast_default_route(
        &mut self,
        family: u8,
        oif: u32,
        table: u32,
    ) -> Result<(), ControlError> {
        let seq = self.next_seq();
        let mut msg = NlBuf::new(
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            seq,
        );
        // `RT_SCOPE_LINK = 253`, `RTN_UNICAST = 1`
        msg.buf.extend_from_slice(&[
            family,
            0,
            0,
            0,
            0,
            RTPROT_STATIC,
            253,
            1,
            0,
            0,
            0,
            0,
        ]);
        msg.push_attr_u32(RTA_TABLE, table);
        msg.push_attr_u32(RTA_OIF, oif);
        self.request_ack(&msg.finish())
    }

    fn request_ack(&mut self, payload: &[u8]) -> Result<(), ControlError> {
        rustix::io::write(&self.fd, payload)
            .map_err(|e| ControlError::Netlink(format!("netlink send: {e}")))?;
        let mut rx = [0u8; 1024];
        let n = rustix::io::read(&self.fd, &mut rx)
            .map_err(|e| ControlError::Netlink(format!("netlink recv: {e}")))?;
        if n < 20 {
            return Err(ControlError::Netlink(format!(
                "short netlink ack ({n} bytes)"
            )));
        }
        let nlmsg_type = u16::from_ne_bytes([rx[4], rx[5]]);
        if nlmsg_type == NLMSG_ERROR {
            let code = i32::from_ne_bytes([rx[16], rx[17], rx[18], rx[19]]);
            if code == 0 {
                return Ok(());
            }
            return Err(ControlError::Netlink(format!(
                "netlink operation failed with errno {} ({})",
                -code,
                io::Error::from_raw_os_error(-code)
            )));
        }
        Ok(())
    }
}

struct NlBuf {
    buf: Vec<u8>,
}

impl NlBuf {
    fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&0u32.to_ne_bytes()); // placeholder len
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // pid = 0 (kernel)
        Self { buf }
    }

    fn push_ifinfomsg(&mut self, family: u8, index: i32, flags: u32, change: u32) {
        self.buf.push(family);
        self.buf.push(0);
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf.extend_from_slice(&index.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&change.to_ne_bytes());
    }

    fn align4(&mut self) {
        while (self.buf.len() & 3) != 0 {
            self.buf.push(0);
        }
    }

    fn push_attr_bytes(&mut self, attr_type: u16, payload: &[u8]) {
        self.align4();
        let len = (4 + payload.len()) as u16;
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.align4();
    }

    fn push_attr_cstr(&mut self, attr_type: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.push_attr_bytes(attr_type, &bytes);
    }

    fn push_attr_u32(&mut self, attr_type: u16, val: u32) {
        self.push_attr_bytes(attr_type, &val.to_ne_bytes());
    }

    fn begin_nest(&mut self, attr_type: u16) -> usize {
        self.align4();
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(attr_type | NLA_F_NESTED).to_ne_bytes());
        start
    }

    fn end_nest(&mut self, start: usize) {
        self.align4();
        let len = (self.buf.len() - start) as u16;
        let bytes = len.to_ne_bytes();
        self.buf[start] = bytes[0];
        self.buf[start + 1] = bytes[1];
    }

    fn finish(mut self) -> Vec<u8> {
        self.align4();
        let total = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&total.to_ne_bytes());
        self.buf
    }
}
