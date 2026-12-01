//! Optional same-host transport for an already authenticated Flow. Both applications
//! explicitly select this mode. A connected IPv4 loopback socket has one peer.
use super::security::KIND_LOCAL_DATA;
use super::*;
use anyhow::Context;
use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use std::io::{ErrorKind, IoSliceMut};
use std::net::{Ipv4Addr, UdpSocket};
use tokio::io::unix::AsyncFd;
use zerocopy::IntoBytes;
use zeroize::{Zeroize, Zeroizing};

const GROUP: usize = 32;
const MAX_RX_GROUPS: usize = 4;
const MAX_UDP: usize = 65_507;
const SOCKET_REQUEST: usize = 1024 * 1024;
const PORT_PREFIX: &[u8] = b"lp2ln/loop-udp/1/port";
const PROOF_PREFIX: &[u8] = b"lp2ln/loop-udp/1/proof";

struct LocalSocket {
    io: AsyncFd<UdpSocket>,
    udp: UdpSocketState,
    remote: SocketAddr,
    _credit: IngressPermit,
}

/// Policy chosen by the application for its own authenticated localhost Flow.
#[derive(Clone, Copy, Debug)]
pub struct LocalDatagramOptions {
    /// Linux receive-buffer request in bytes, between 64 KiB and 4 MiB.
    pub receive_buffer_bytes: usize,
    /// Per-flow egress token bucket. Cloned senders share the same 32-record burst.
    pub packets_per_second: u32,
}
impl Default for LocalDatagramOptions {
    fn default() -> Self {
        Self {
            receive_buffer_bytes: SOCKET_REQUEST,
            packets_per_second: PACKETS_PER_SEC as u32,
        }
    }
}
struct LocalTx {
    buffer: Vec<u8>,
    pacer: Pacer,
    packets_per_second: u32,
}

#[derive(Clone)]
pub struct LocalDatagramSender {
    socket: Arc<LocalSocket>,
    shared: Arc<FlowShared>,
    tx: Arc<Mutex<LocalTx>>,
}

pub struct LocalDatagramFlow {
    flow: Flow,
    sender: LocalDatagramSender,
    rx: Vec<u8>,
    groups: usize,
}

/// Reusable application-owned storage for bounded received GRO groups.
pub struct LocalBatch {
    bytes: Zeroizing<Vec<u64>>,
    end: usize,
    entries: Vec<(std::ops::Range<usize>, Instant)>,
}
impl Default for LocalBatch {
    fn default() -> Self {
        Self {
            bytes: Zeroizing::new(vec![0; MAX_UDP.div_ceil(8)]),
            end: 0,
            entries: Vec::with_capacity(64),
        }
    }
}
impl LocalBatch {
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], Instant)> {
        self.entries
            .iter()
            .map(|(r, d)| (&self.bytes.as_bytes()[r.clone()], *d))
    }
}
trait LocalOutput {
    fn prepare_groups(&mut self, _groups: usize) {}
    fn clear(&mut self);
    fn push_record(&mut self, p: &[u8], d: Instant);
    fn discard_expired(&mut self, now: Instant) -> (usize, usize);
}
impl LocalOutput for LocalBatch {
    fn prepare_groups(&mut self, groups: usize) {
        let words = (groups * MAX_UDP).div_ceil(8);
        if self.bytes.len() < words {
            self.bytes.resize(words, 0);
        }
        self.entries.reserve(groups * 64);
    }
    fn clear(&mut self) {
        self.bytes[..self.end.div_ceil(8)].zeroize();
        self.end = 0;
        self.entries.clear();
    }
    fn push_record(&mut self, p: &[u8], d: Instant) {
        let range = self.end..self.end + p.len();
        self.bytes.as_mut_bytes()[range.clone()].copy_from_slice(p);
        self.end = range.end;
        self.entries.push((range, d));
    }
    fn discard_expired(&mut self, now: Instant) -> (usize, usize) {
        let old = self.entries.len();
        self.entries.retain(|(_, d)| *d > now);
        (old - self.entries.len(), self.entries.len())
    }
}
impl LocalOutput for Vec<(Bytes, Instant)> {
    fn clear(&mut self) {
        Vec::clear(self)
    }
    fn push_record(&mut self, p: &[u8], d: Instant) {
        self.push((Bytes::copy_from_slice(p), d))
    }
    fn discard_expired(&mut self, now: Instant) -> (usize, usize) {
        let old = self.len();
        self.retain(|(_, d)| *d > now);
        (old - self.len(), self.len())
    }
}
impl Flow {
    /// Select a bounded direct UDP transport between two IPv4 localhost applications.
    /// Both peers must call this before sending data on the fresh Flow.
    pub async fn into_local_datagrams(self) -> Result<LocalDatagramFlow> {
        self.into_local_datagrams_with_options(LocalDatagramOptions::default())
            .await
    }

    /// Request a bounded kernel receive buffer, charged to the node before allocation.
    /// Linux may double or clamp the request. The default request is one MiB.
    pub async fn into_local_datagrams_with_options(
        self,
        options: LocalDatagramOptions,
    ) -> Result<LocalDatagramFlow> {
        self.into_local_datagrams_with_receive_groups(options, 1)
            .await
    }

    /// Read up to four ready GRO groups per syscall. An available group is returned immediately.
    pub async fn into_local_datagrams_with_receive_groups(
        self,
        options: LocalDatagramOptions,
        groups: usize,
    ) -> Result<LocalDatagramFlow> {
        let receive_bytes = options.receive_buffer_bytes;
        ensure!(
            (1..=MAX_RX_GROUPS).contains(&groups),
            "invalid receive-group limit"
        );
        ensure!(
            (1..=5_000_000).contains(&options.packets_per_second),
            "invalid local egress rate"
        );
        ensure!(
            (64 * 1024..=4 * SOCKET_REQUEST).contains(&receive_bytes),
            "invalid receive buffer"
        );
        let socket_budget = 2 * (receive_bytes + SOCKET_REQUEST);
        let shared = self.sender.0.clone();
        shared.close_on_path_change()?;
        ensure!(
            shared.link.remote.ip() == Ipv4Addr::LOCALHOST,
            "requires IPv4 localhost"
        );
        {
            let locked = shared.live.lock().unwrap();
            ensure!(locked.is_some(), "Flow closed");
            ensure!(
                shared.metrics.transport_admitted.load(Ordering::Relaxed) == 0
                    && shared.metrics.authenticated.load(Ordering::Relaxed) == 0,
                "requires a fresh Flow"
            );
            shared.local_mode.store(true, Ordering::Release);
        }
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let udp = UdpSocketState::new((&sock).into())?;
        // Reserve before enlarging the socket. Linux doubles the requested buffer.
        let credit = shared
            .budget
            .native(socket_budget + (groups + 1) * MAX_UDP + 4096)
            .ok_or(FlowError::QueueFull)?;
        udp.set_recv_buffer_size((&sock).into(), receive_bytes)?;
        udp.set_send_buffer_size((&sock).into(), SOCKET_REQUEST)?;
        ensure!(
            udp.recv_buffer_size((&sock).into())? + udp.send_buffer_size((&sock).into())?
                <= socket_budget,
            "socket exceeds reservation"
        );
        let port = sock.local_addr()?.port();
        let ctl = self.control();
        let negotiate = async {
            let offer = [PORT_PREFIX, &port.to_be_bytes()].concat();
            let reply = ctl.exchange(&offer).await?;
            let peer_port = u16::from_be_bytes(
                reply
                    .strip_prefix(PORT_PREFIX)
                    .context("incompatible local transport")?
                    .try_into()?,
            );
            ensure!(peer_port != 0 && peer_port != port, "invalid peer port");
            let remote = SocketAddr::from((Ipv4Addr::LOCALHOST, peer_port));
            sock.connect(remote)?;
            let io = AsyncFd::new(sock)?;
            let mut secret = zeroize::Zeroizing::new([0u8; 32]);
            OsRng.try_fill_bytes(&mut secret[..])?;
            io.async_io(tokio::io::Interest::WRITABLE, |s| s.send(&secret[..]))
                .await?;
            // 33 bytes ensures an oversized, truncated challenge cannot match.
            let mut theirs = zeroize::Zeroizing::new([0u8; 33]);
            let (n, from) = io
                .async_io(tokio::io::Interest::READABLE, |s| {
                    s.recv_from(&mut theirs[..])
                })
                .await?;
            ensure!(n == 32 && from == remote, "invalid UDP path challenge");
            let proof = zeroize::Zeroizing::new([PROOF_PREFIX, &theirs[..32]].concat());
            let response = zeroize::Zeroizing::new(ctl.exchange(&proof).await?);
            ensure!(
                response.strip_prefix(PROOF_PREFIX) == Some(&secret[..]),
                "UDP path proof failed"
            );
            Ok::<_, anyhow::Error>(LocalSocket {
                io,
                udp,
                remote,
                _credit: credit,
            })
        };
        let socket = tokio::select! {
            _ = shared.closed.cancelled() => return Err(FlowError::Closed.into()),
            r = tokio::time::timeout(HANDSHAKE_TIMEOUT,negotiate) => Arc::new(r??),
        };
        shared.close_on_path_change()?;
        Ok(LocalDatagramFlow {
            flow: self,
            sender: LocalDatagramSender {
                socket,
                shared,
                tx: Arc::new(Mutex::new(LocalTx {
                    buffer: vec![0; MAX_UDP],
                    pacer: Pacer {
                        time: Instant::now(),
                        tokens: BURST,
                    },
                    packets_per_second: options.packets_per_second,
                })),
            },
            rx: vec![0; groups * MAX_UDP],
            groups,
        })
    }
}

impl LocalDatagramSender {
    /// Submit equally sized application records, each with its own deadline and tag.
    /// Success counts admission of the entire group to the local UDP socket.
    pub fn try_send_batch(&self, records: &[(&[u8], Instant)]) -> Result<(), FlowError> {
        let Some((first, _)) = records.first() else {
            return Ok(());
        };
        let max_segments = GROUP.min(self.socket.udp.max_gso_segments());
        let bytes = first.len();
        if records.len() > max_segments
            || bytes == 0
            || bytes > MAX_PAYLOAD
            || bytes > FlowSender(self.shared.clone()).max_payload()
            || records.iter().any(|(b, _)| b.len() != bytes)
        {
            return Err(FlowError::TooLarge);
        }
        let stride = bytes + OVERHEAD;
        let size = stride * records.len();
        if size > MAX_UDP {
            return Err(FlowError::TooLarge);
        }
        self.shared.close_on_path_change()?;
        let mut tx = self.tx.lock().unwrap();
        let mut guard = self.shared.live.lock().unwrap();
        let live = guard.as_mut().ok_or(FlowError::Closed)?;
        let now = Instant::now();
        live.bound.peer_upper_at(&self.shared.clock, now)?;
        let min = records.iter().map(|(_, d)| *d).min().unwrap();
        if min <= now || records.iter().any(|(_, d)| d.duration_since(now) > MAX_TTL) {
            return Err(FlowError::Expired);
        }
        let rate = tx.packets_per_second;
        if !tx.pacer.take_many(now, records.len(), rate as f64) {
            self.shared
                .metrics
                .paced
                .fetch_add(records.len() as u64, Ordering::Relaxed);
            return Err(FlowError::Paced);
        }
        for ((data, d), slot) in records
            .iter()
            .zip(tx.buffer[..size].chunks_exact_mut(stride))
        {
            live.keys
                .current
                .seal_into(KIND_LOCAL_DATA, self.shared.clock.timestamp(*d), data, slot)
                .map_err(|_| FlowError::Transport)?;
        }
        if Instant::now() >= min {
            return Err(FlowError::Expired);
        }
        self.socket
            .udp
            .try_send(
                self.socket.io.get_ref().into(),
                &Transmit {
                    destination: self.socket.remote,
                    ecn: None,
                    contents: &tx.buffer[..size],
                    segment_size: (records.len() > 1).then_some(stride),
                    src_ip: None,
                },
            )
            .map_err(|e| {
                if e.kind() == ErrorKind::WouldBlock {
                    FlowError::QueueFull
                } else {
                    FlowError::Transport
                }
            })?;
        self.shared
            .metrics
            .transport_admitted
            .fetch_add(records.len() as u64, Ordering::Relaxed);
        Ok(())
    }
}
impl LocalDatagramFlow {
    pub fn sender(&self) -> LocalDatagramSender {
        self.sender.clone()
    }
    pub fn control(&self) -> FlowControl {
        self.flow.control()
    }
    pub fn metrics(&self) -> FlowMetrics {
        self.flow.metrics()
    }
    /// Return ready receive groups, enforcing authenticated TTL again at application handoff.
    pub async fn recv_batch(&mut self, out: &mut Vec<(Bytes, Instant)>) -> Result<(), FlowError> {
        self.receive(out).await
    }
    pub async fn recv_into(&mut self, out: &mut LocalBatch) -> Result<(), FlowError> {
        self.receive(out).await
    }
    async fn receive(&mut self, out: &mut impl LocalOutput) -> Result<(), FlowError> {
        let sock = &self.sender.socket;
        let shared = &self.sender.shared;
        out.clear();
        out.prepare_groups(self.groups);
        loop {
            shared.close_on_path_change()?;
            let mut meta = [RecvMeta::default(); MAX_RX_GROUPS];
            let n = self.groups;
            let storage = &mut self.rx;
            let recv = sock.io.async_io(tokio::io::Interest::READABLE, |s| {
                let mut bufs = storage.chunks_exact_mut(MAX_UDP);
                let mut views: [IoSliceMut<'_>; MAX_RX_GROUPS] =
                    std::array::from_fn(|_| IoSliceMut::new(bufs.next().unwrap_or(&mut [])));
                sock.udp.recv(s.into(), &mut views[..n], &mut meta[..n])
            });
            let count = tokio::select! {
                biased;
                _=shared.closed.cancelled()=>return Err(FlowError::Closed),
                r=recv=>r.map_err(|_|FlowError::Transport)?,
            };
            {
                let charge: usize = meta[..count].iter().map(|m| m.len + 64 * 128).sum();
                let _reservation = shared.budget.wire(charge).ok_or(FlowError::QueueFull)?;
                let mut live = shared.live.lock().unwrap();
                let l = live.as_mut().ok_or(FlowError::Closed)?;
                let now = Instant::now();
                let before = l.bound.peer_upper_at(&shared.clock, now)?;
                let mut auth = 0u64;
                let mut expired = 0u64;
                let mut invalid = 0u64;
                let mut replay = 0u64;
                for (m, buffer) in meta[..count].iter().zip(self.rx.chunks_exact(MAX_UDP)) {
                    if m.addr != sock.remote
                        || m.stride < OVERHEAD
                        || m.stride > MAX_PAYLOAD + OVERHEAD
                        || m.len > MAX_UDP
                        || m.len % m.stride != 0
                        || m.len / m.stride > 64
                    {
                        invalid += 1;
                        continue;
                    }
                    for w in buffer[..m.len].chunks_exact(m.stride) {
                        match l.keys.with_record(KIND_LOCAL_DATA, w, now, |expiry, p| {
                            auth += 1;
                            if expiry <= before {
                                expired += 1;
                                return;
                            }
                            if expiry > before.saturating_add(MAX_TTL.as_micros() as u64)
                                || p.is_empty()
                            {
                                invalid += 1;
                                return;
                            }
                            out.push_record(
                                p,
                                now + Duration::from_micros((expiry - before) * 2500 / 2501),
                            );
                        }) {
                            Ok(_) => {}
                            Err(RecordError::Replay) => replay += 1,
                            Err(_) => invalid += 1,
                        }
                    }
                }
                shared
                    .metrics
                    .authenticated
                    .fetch_add(auth, Ordering::Relaxed);
                if invalid != 0 {
                    shared.metrics.invalid.fetch_add(invalid, Ordering::Relaxed);
                }
                if replay != 0 {
                    shared.metrics.replay.fetch_add(replay, Ordering::Relaxed);
                }
                let issued = Instant::now();
                if let Err(e) = l.bound.peer_upper_at(&shared.clock, issued) {
                    out.clear();
                    return Err(e);
                }
                let (late, delivered) = out.discard_expired(issued);
                expired += late as u64;
                if expired != 0 {
                    shared.metrics.expired.fetch_add(expired, Ordering::Relaxed);
                }
                if delivered != 0 {
                    shared
                        .metrics
                        .delivered
                        .fetch_add(delivered as u64, Ordering::Relaxed);
                    return Ok(());
                }
            }
            out.clear();
            tokio::task::yield_now().await;
        }
    }
}
