// SPDX-License-Identifier: AGPL-3.0-only
//! Sans-IO `quinn_proto::Endpoint` driver running natively inside a Thread-per-Core `UringWorker`
//! with `UDP_GRO` batch receive, `UDP_SEGMENT` batch transmit, and local timer wheel scheduling.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use quinn_proto::{ConnectionHandle, Endpoint, EndpointConfig, EndpointEvent, Transmit};
use rustc_hash::FxHashMap;

/// Pure sans-IO `quinn-proto` runtime wrapper driven directly from an `io_uring` CQE loop
/// (zero Tokio reactor, zero `epoll`, zero cross-core locks).
pub struct SansIoQuicDriver {
    pub endpoint: Endpoint,
    pub next_timeout: Option<Instant>,
    pub pending_tx: Vec<(Transmit, Bytes)>,
    active_conns: FxHashMap<ConnectionHandle, quinn_proto::Connection>,
}

impl SansIoQuicDriver {
    pub fn new(config: EndpointConfig) -> Self {
        Self {
            endpoint: Endpoint::new(std::sync::Arc::new(config), None, true, None),
            next_timeout: None,
            pending_tx: Vec::with_capacity(64),
            active_conns: FxHashMap::default(),
        }
    }

    /// Feeds one decoded UDP datagram (potentially unpacked from a `UDP_GRO` batch) into
    /// `quinn_proto::Endpoint`, collecting any immediate response transmits.
    pub fn on_datagram(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<std::net::IpAddr>,
        ecn: Option<quinn_proto::EcnCodepoint>,
        data: BytesMut,
    ) {
        let mut resp_buf = Vec::new();
        if let Some(ev) = self.endpoint.handle(now, remote, local_ip, ecn, data, &mut resp_buf) {
            match ev {
                quinn_proto::DatagramEvent::ConnectionEvent(ch, cev) => {
                    if let Some(conn) = self.active_conns.get_mut(&ch) {
                        conn.handle_event(cev);
                        self.drain_connection(ch, now);
                    }
                }
                quinn_proto::DatagramEvent::Response(tx) => {
                    let payload = Bytes::copy_from_slice(&resp_buf[..tx.size.min(resp_buf.len())]);
                    self.pending_tx.push((tx, payload));
                }
                quinn_proto::DatagramEvent::NewConnection(_incoming) => {
                    // Client-side proxy driver ignores unsolicited inbound QUIC handshakes.
                }
            }
        }
    }

    /// Advances all active QUIC connection timers up to `now` and returns the earliest next deadline.
    pub fn on_timeout(&mut self, now: Instant) -> Option<Duration> {
        let handles: Vec<ConnectionHandle> = self.active_conns.keys().copied().collect();
        let mut earliest: Option<Instant> = None;
        for ch in handles {
            if let Some(conn) = self.active_conns.get_mut(&ch) {
                conn.handle_timeout(now);
            }
            self.drain_connection(ch, now);
            if let Some(conn) = self.active_conns.get_mut(&ch)
                && let Some(dl) = conn.poll_timeout()
            {
                earliest = Some(earliest.map_or(dl, |e| e.min(dl)));
            }
        }
        self.next_timeout = earliest;
        earliest.map(|dl| dl.saturating_duration_since(now))
    }

    fn drain_connection(&mut self, ch: ConnectionHandle, now: Instant) {
        let mut endpoint_events: Vec<EndpointEvent> = Vec::new();
        let mut buf = Vec::new();
        if let Some(conn) = self.active_conns.get_mut(&ch) {
            while let Some(ev) = conn.poll_endpoint_events() {
                endpoint_events.push(ev);
            }
            while let Some(tx) = conn.poll_transmit(now, 64, &mut buf) {
                let payload = Bytes::copy_from_slice(&buf[..tx.size.min(buf.len())]);
                self.pending_tx.push((
                    Transmit {
                        destination: tx.destination,
                        ecn: tx.ecn,
                        size: payload.len(),
                        segment_size: tx.segment_size,
                        src_ip: tx.src_ip,
                    },
                    payload,
                ));
                buf.clear();
            }
        }
        for ev in endpoint_events {
            if let Some(cev) = self.endpoint.handle_event(ch, ev)
                && let Some(conn) = self.active_conns.get_mut(&ch)
            {
                conn.handle_event(cev);
            }
        }
    }

    pub fn active_connections(&self) -> usize {
        self.active_conns.len()
    }
}
