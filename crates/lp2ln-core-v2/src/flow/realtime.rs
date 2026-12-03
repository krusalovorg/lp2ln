use std::collections::VecDeque;
#[path = "streams.rs"]
pub(super) mod streams;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Result, ensure};
use bytes::Bytes;
use rand::TryRngCore;
use rand_core::OsRng;
use tokio::sync::{Notify, OwnedSemaphorePermit, mpsc, oneshot};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::crypto::NodeKeypair;
use crate::router::admission::{IngressBudget, IngressPermit};
use crate::types::PeerId;

use super::FlowId;
use super::security::{
    self, ControlStream, EndpointBinding, Epochs, KIND_ACK, KIND_DATA, KIND_REKEY, KIND_SYNC,
    MAX_RECORD_SIZE, OVERHEAD, RecordError, RecordKeys, Role,
};

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
pub(crate) const DATAGRAM_BUFFER: usize = 64 * 1024;
const MAX_TTL: Duration = Duration::from_secs(2);
const SYNC_LIFETIME: Duration = Duration::from_secs(300);
const MAX_PAYLOAD: usize = 4096;
const MAX_INCOMING_ITEMS: usize = 128;
const MAX_INCOMING_BYTES: usize = 256 * 1024;
pub(crate) const DEFAULT_FLOW_PPS: u32 = 10_000;
const BURST: f64 = 32.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowError {
    Closed,
    Expired,
    ClockUncertain,
    TooLarge,
    QueueFull,
    Paced,
    Transport,
    Unsupported,
}

impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Flow {self:?}")
    }
}
impl std::error::Error for FlowError {}

/// Maximum immediate submission or handoff. A batch never waits to fill.
pub const MAX_DATAGRAM_BATCH: usize = 32;

/// A batch can race path closure, a path MTU change or a record deadline.
/// Only the suffix starting at `admitted` is eligible for a new offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowBatchError {
    pub admitted: usize,
    pub cause: FlowError,
}

impl From<FlowError> for FlowBatchError {
    fn from(cause: FlowError) -> Self {
        Self { admitted: 0, cause }
    }
}

impl std::fmt::Display for FlowBatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} after {} admissions", self.cause, self.admitted)
    }
}

impl std::error::Error for FlowBatchError {}

struct BatchCiphertext {
    wire: Vec<u8>,
    // A one-byte tail slice retained by Quinn still owns the entire allocation.
    _credit: IngressPermit,
}

impl AsRef<[u8]> for BatchCiphertext {
    fn as_ref(&self) -> &[u8] {
        &self.wire
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowCapabilities {
    pub unordered_realtime: bool,
    pub ordered_control: bool,
}

#[derive(Clone, Debug)]
pub struct FlowLink {
    pub peer: PeerId,
    pub remote: SocketAddr,
    pub rtt: Duration,
    pub capabilities: FlowCapabilities,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct FlowMetrics {
    pub transport_admitted: u64,
    pub authenticated: u64,
    pub delivered: u64,
    pub invalid: u64,
    pub replay: u64,
    pub queue_age_us_total: u64,
    pub queue_age_us_max: u64,
    pub expired: u64,
    pub overloaded: u64,
    pub paced: u64,
}

#[derive(Default)]
struct Counters {
    epoch_rejections: AtomicU64,
    authentication_failures: AtomicU64,
    transport_admitted: AtomicU64,
    authenticated: AtomicU64,
    delivered: AtomicU64,
    invalid: AtomicU64,
    replay: AtomicU64,
    queue_age_us_total: AtomicU64,
    queue_age_us_max: AtomicU64,
    expired: AtomicU64,
    overloaded: AtomicU64,
    paced: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> FlowMetrics {
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        FlowMetrics {
            transport_admitted: load(&self.transport_admitted),
            authenticated: load(&self.authenticated),
            delivered: load(&self.delivered),
            invalid: load(&self.invalid),
            replay: load(&self.replay),
            queue_age_us_total: load(&self.queue_age_us_total),
            queue_age_us_max: load(&self.queue_age_us_max),
            expired: load(&self.expired),
            overloaded: load(&self.overloaded),
            paced: load(&self.paced),
        }
    }
}

struct Clock {
    epoch: Instant,
    wall: SystemTime,
}

impl Clock {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    fn timestamp(&self, instant: Instant) -> u64 {
        instant.saturating_duration_since(self.epoch).as_micros() as u64
    }

    fn now(&self) -> Result<u64, FlowError> {
        self.timestamp_checked(Instant::now())
    }

    fn timestamp_checked(&self, now: Instant) -> Result<u64, FlowError> {
        let monotonic = now.duration_since(self.epoch);
        let wall = self.wall.elapsed().map_err(|_| FlowError::ClockUncertain)?;
        if monotonic.abs_diff(wall) > Duration::from_millis(50) {
            return Err(FlowError::ClockUncertain);
        }
        Ok(monotonic.as_micros() as u64)
    }
}

#[derive(Clone, Copy)]
struct ClockBound {
    peer_minus_local_max: i64,
    calibrated: Instant,
}

impl ClockBound {
    fn peer_upper_now(&self, clock: &Clock) -> Result<u64, FlowError> {
        self.peer_upper_at(clock, Instant::now())
    }

    fn peer_upper_at(&self, clock: &Clock, now: Instant) -> Result<u64, FlowError> {
        let age = now.duration_since(self.calibrated);
        if age > SYNC_LIFETIME {
            return Err(FlowError::ClockUncertain);
        }
        // Allow 400 ppm relative drift and 1 ms timestamping error during
        // this bounded calibration interval. Suspension invalidates the clock.
        let error = age.as_micros() as i128 / 2500 + 1000;
        let upper = i128::from(clock.timestamp_checked(now)?)
            + i128::from(self.peer_minus_local_max)
            + error;
        Ok(upper.max(0) as u64)
    }
}

// Convert an authenticated sender expiry into a conservative deadline on
// this host, also allowing 400 ppm drift over the remaining lease.
fn local_handoff_deadline(observed: Instant, upper: u64, expiry: u64) -> Option<Instant> {
    if expiry <= upper {
        return None;
    }
    let remain = (expiry - upper).min(MAX_TTL.as_micros() as u64) * 2500 / 2501;
    Some(observed + Duration::from_micros(remain))
}

fn unpack_times<const N: usize>(data: &[u8]) -> Result<[u64; N]> {
    ensure!(data.len() == N * 8, "wrong clock confirmation size");
    Ok(std::array::from_fn(|i| {
        u64::from_be_bytes(data[i * 8..i * 8 + 8].try_into().unwrap())
    }))
}

fn times_bytes(values: &[u64]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

async fn read_control(
    control: &mut ControlStream,
    keys: &mut RecordKeys,
    kind: u8,
) -> Result<Vec<u8>> {
    let (expires, payload) = keys
        .open(kind, &control.read().await?)
        .map_err(|e| anyhow::anyhow!("bad encrypted control record: {e:?}"))?;
    ensure!(expires == 0, "invalid control deadline");
    Ok(payload)
}

async fn confirm(
    control: &mut ControlStream,
    keys: &mut RecordKeys,
    clock: &Clock,
    role: Role,
) -> Result<ClockBound> {
    let bound = match role {
        Role::Initiator => {
            let i1 = clock.now()?;
            control
                .write(&keys.seal(KIND_SYNC, 0, &i1.to_be_bytes())?)
                .await?;
            let reply = read_control(control, keys, KIND_ACK).await?;
            let i4 = clock.now()?;
            let [echo, r2, r3] = unpack_times(&reply)?;
            ensure!(
                echo == i1 && r3 >= r2 && i4 >= i1,
                "invalid clock confirmation reply"
            );
            control
                .write(&keys.seal(KIND_SYNC, 0, &times_bytes(&[i1, r2, r3, i4]))?)
                .await?;
            ensure!(
                read_control(control, keys, KIND_ACK).await?.is_empty(),
                "invalid key confirmation"
            );
            i128::from(r2) - i128::from(i1)
        }
        Role::Responder => {
            let [i1] = unpack_times(&read_control(control, keys, KIND_SYNC).await?)?;
            let r2 = clock.now()?;
            let r3 = clock.now()?;
            control
                .write(&keys.seal(KIND_ACK, 0, &times_bytes(&[i1, r2, r3]))?)
                .await?;
            let [echo, echo_r2, echo_r3, i4] =
                unpack_times(&read_control(control, keys, KIND_SYNC).await?)?;
            ensure!(
                echo == i1 && echo_r2 == r2 && echo_r3 == r3 && i4 >= i1,
                "invalid key confirmation"
            );
            control.write(&keys.seal(KIND_ACK, 0, &[])?).await?;
            i128::from(i4) - i128::from(r3)
        }
    };
    Ok(ClockBound {
        peer_minus_local_max: bound.try_into()?,
        calibrated: Instant::now(),
    })
}

struct Pacer {
    time: Instant,
    tokens: f64,
}

impl Pacer {
    fn take_many(&mut self, now: Instant, count: usize, packets_per_second: f64) -> bool {
        self.take_burst(now, count, packets_per_second, BURST)
    }

    fn take_burst(
        &mut self,
        now: Instant,
        count: usize,
        packets_per_second: f64,
        burst: f64,
    ) -> bool {
        let cost = count as f64;
        self.tokens = (self.tokens
            + now.duration_since(self.time).as_secs_f64() * packets_per_second)
            .min(burst);
        self.time = now;
        if self.tokens < cost {
            false
        } else {
            self.tokens -= cost;
            true
        }
    }
}

struct Live {
    keys: Epochs,
    bound: ClockBound,
    pacer: Pacer,
}

struct FlowShared {
    transition: EpochTransition,
    packets_per_second: u32,
    circuit_hop: Option<(FlowSender, usize)>,
    tasks: TaskTracker,
    #[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
    local_mode: std::sync::atomic::AtomicBool,
    connection: quinn::Connection,
    link: FlowLink,
    clock: Clock,
    closed: CancellationToken,
    live: Mutex<Option<Live>>,
    metrics: Counters,
    budget: Arc<IngressBudget>,
    incoming: ReceiveQueue,
}

impl FlowShared {
    fn transmit(&self, record: Bytes, deadline: Instant) -> Result<(), FlowError> {
        match &self.circuit_hop {
            Some((hop, _)) => hop.try_send(&record, deadline),
            None => self.connection.send_datagram(record).map_err(send_error),
        }
    }

    fn path_valid(&self) -> bool {
        self.connection.remote_address() == self.link.remote
            && !self.closed.is_cancelled()
            && self.connection.close_reason().is_none()
    }

    fn stop(&self) {
        self.closed.cancel();
        self.live.lock().unwrap().take();
        self.incoming.items.lock().unwrap().clear();
        self.connection.close(0_u32.into(), b"flow closed");
    }

    fn close_on_path_change(&self) -> Result<(), FlowError> {
        if self.path_valid() {
            Ok(())
        } else {
            self.stop();
            Err(FlowError::Closed)
        }
    }
}

#[derive(Clone)]
pub struct FlowSender(Arc<FlowShared>);

/// Subsets of the historical aggregate invalid-record counter on WAN Flows.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct FlowSecurityMetrics {
    pub epoch_rejections: u64,
    pub authentication_failures: u64,
}

/// UDP traffic observed by the connection, including control, ACKs and MTU probes.
/// Payload bytes exclude UDP, IP and link headers. Take deltas between snapshots.
#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct FlowUdpStats {
    pub rx_datagrams: u64,
    pub tx_datagrams: u64,
    pub rx_payload_bytes: u64,
    pub tx_payload_bytes: u64,
    pub tx_io_operations: u64,
    pub path_mtu: u16,
    pub congestion_window_bytes: u64,
    pub lost_quic_packets: u64,
}

impl FlowSender {
    pub fn security_metrics(&self) -> FlowSecurityMetrics {
        FlowSecurityMetrics {
            epoch_rejections: self.0.metrics.epoch_rejections.load(Ordering::Relaxed),
            authentication_failures: self
                .0
                .metrics
                .authentication_failures
                .load(Ordering::Relaxed),
        }
    }

    pub(super) fn reserve_queue(&self, bytes: usize) -> Option<IngressPermit> {
        self.0.budget.flow_queue(self.0.link.peer.as_str(), bytes)
    }

    pub fn udp_stats(&self) -> FlowUdpStats {
        let stats = self.0.connection.stats();
        FlowUdpStats {
            rx_datagrams: stats.udp_rx.datagrams,
            tx_datagrams: stats.udp_tx.datagrams,
            rx_payload_bytes: stats.udp_rx.bytes,
            tx_payload_bytes: stats.udp_tx.bytes,
            tx_io_operations: stats.udp_tx.ios,
            path_mtu: stats.path.current_mtu,
            congestion_window_bytes: stats.path.cwnd,
            lost_quic_packets: stats.path.lost_packets,
        }
    }

    /// Submit up to 32 immediately available application datagrams. Each is one
    /// existing Noise record in one QUIC DATAGRAM and has an independent deadline.
    /// The active QUIC path controls MTU, congestion, pacing and OS segmentation.
    /// Success counts local admissions. Physical UDP packets and remote deliveries
    /// must be measured independently.
    pub fn try_send_batch(&self, records: &[(&[u8], Instant)]) -> Result<usize, FlowBatchError> {
        if records.is_empty() {
            return Ok(0);
        }
        if let [(data, deadline)] = records {
            return self
                .try_send(data, *deadline)
                .map(|()| 1)
                .map_err(Into::into);
        }
        if records.len() > MAX_DATAGRAM_BATCH {
            return Err(FlowError::TooLarge.into());
        }
        let shared = &self.0;
        shared.close_on_path_change()?;
        let max_payload = self.max_payload();
        let mut state = shared.live.lock().unwrap();
        let live = state.as_mut().ok_or(FlowError::Closed)?;
        #[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
        if shared.local_mode.load(Ordering::Acquire) {
            return Err(FlowError::Unsupported.into());
        }
        let now = Instant::now();
        live.bound.peer_upper_at(&shared.clock, now)?;
        let mut total = 0;
        for &(data, deadline) in records {
            if data.is_empty() || data.len() > max_payload {
                return Err(FlowError::TooLarge.into());
            }
            if deadline <= now || deadline.duration_since(now) > MAX_TTL {
                shared.metrics.expired.fetch_add(1, Ordering::Relaxed);
                return Err(FlowError::Expired.into());
            }
            total += OVERHEAD + data.len();
        }
        if shared.connection.datagram_send_buffer_space() < total {
            shared
                .metrics
                .overloaded
                .fetch_add(records.len() as u64, Ordering::Relaxed);
            return Err(FlowError::QueueFull.into());
        }
        if !live
            .pacer
            .take_many(now, records.len(), f64::from(shared.packets_per_second))
        {
            shared
                .metrics
                .paced
                .fetch_add(records.len() as u64, Ordering::Relaxed);
            return Err(FlowError::Paced.into());
        }
        let credit = shared.budget.wire(total + 256).ok_or_else(|| {
            shared
                .metrics
                .overloaded
                .fetch_add(records.len() as u64, Ordering::Relaxed);
            FlowError::QueueFull
        })?;
        let mut wire = vec![0; total];
        let mut rest = &mut wire[..];
        for &(data, deadline) in records {
            let (record, tail) = rest.split_at_mut(OVERHEAD + data.len());
            live.keys
                .current
                .seal_into(KIND_DATA, shared.clock.timestamp(deadline), data, record)
                .map_err(|_| FlowError::Transport)?;
            rest = tail;
        }
        let mut slab = Bytes::from_owner(BatchCiphertext {
            wire,
            _credit: credit,
        });
        for (admitted, &(data, deadline)) in records.iter().enumerate() {
            let record = slab.split_to(OVERHEAD + data.len());
            let result = if Instant::now() >= deadline {
                shared.metrics.expired.fetch_add(1, Ordering::Relaxed);
                Err(FlowError::Expired)
            } else {
                shared.transmit(record, deadline)
            };
            if let Err(cause) = result {
                shared
                    .metrics
                    .transport_admitted
                    .fetch_add(admitted as u64, Ordering::Relaxed);
                return Err(FlowBatchError { admitted, cause });
            }
        }
        shared
            .metrics
            .transport_admitted
            .fetch_add(records.len() as u64, Ordering::Relaxed);
        Ok(records.len())
    }

    pub fn rtt(&self) -> Duration {
        self.0.connection.rtt()
    }

    pub fn max_payload(&self) -> usize {
        self.0
            .circuit_hop
            .as_ref()
            .map_or_else(
                || self.0.connection.max_datagram_size().unwrap_or_default(),
                |(hop, mtu)| hop.max_payload().min(*mtu),
            )
            .saturating_sub(OVERHEAD)
            .min(MAX_PAYLOAD)
    }

    /// Success counts admission into the bounded QUIC buffer. Unordered
    /// datagrams can be lost or expire in flight.
    pub fn try_send(&self, data: &[u8], deadline: Instant) -> Result<(), FlowError> {
        let shared = &self.0;
        shared.close_on_path_change()?;
        let now = Instant::now();
        if deadline <= now || deadline.duration_since(now) > MAX_TTL {
            shared.metrics.expired.fetch_add(1, Ordering::Relaxed);
            return Err(FlowError::Expired);
        }
        if data.is_empty() || data.len() > self.max_payload() {
            return Err(FlowError::TooLarge);
        }
        let mut locked = shared.live.lock().unwrap();
        let live = locked.as_mut().ok_or(FlowError::Closed)?;
        #[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
        if shared.local_mode.load(Ordering::Acquire) {
            return Err(FlowError::Unsupported);
        }
        let now = Instant::now();
        live.bound.peer_upper_at(&shared.clock, now)?;
        if !live
            .pacer
            .take_many(now, 1, f64::from(shared.packets_per_second))
        {
            shared.metrics.paced.fetch_add(1, Ordering::Relaxed);
            return Err(FlowError::Paced);
        }
        if shared.connection.datagram_send_buffer_space() < data.len() + OVERHEAD {
            shared.metrics.overloaded.fetch_add(1, Ordering::Relaxed);
            return Err(FlowError::QueueFull);
        }
        let _scratch = shared
            .budget
            .wire((data.len() + OVERHEAD) * 2 + 256)
            .ok_or_else(|| {
                shared.metrics.overloaded.fetch_add(1, Ordering::Relaxed);
                FlowError::QueueFull
            })?;
        let record = live
            .keys
            .current
            .seal(KIND_DATA, shared.clock.timestamp(deadline), data)
            .map_err(|_| FlowError::Transport)?;
        if Instant::now() >= deadline {
            shared.metrics.expired.fetch_add(1, Ordering::Relaxed);
            return Err(FlowError::Expired);
        }
        shared.transmit(Bytes::from(record), deadline)?;
        shared
            .metrics
            .transport_admitted
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn metrics(&self) -> FlowMetrics {
        self.0.metrics.snapshot()
    }
}

fn send_error(error: quinn::SendDatagramError) -> FlowError {
    match error {
        quinn::SendDatagramError::TooLarge => FlowError::TooLarge,
        quinn::SendDatagramError::ConnectionLost(_) => FlowError::Closed,
        _ => FlowError::Transport,
    }
}

struct Received {
    admitted: Instant,
    bytes: Bytes,
    expiry: u64,
    _node: IngressPermit,
    _flow: OwnedSemaphorePermit,
}

#[derive(Default)]
struct ReceiveQueue {
    items: Mutex<VecDeque<Received>>,
    ready: Notify,
}

impl ReceiveQueue {
    fn prune(&self, upper: u64) -> usize {
        let mut items = self.items.lock().unwrap();
        let before = items.len();
        items.retain(|queued| queued.expiry > upper);
        before - items.len()
    }
}

enum Command {
    Exchange(Vec<u8>, oneshot::Sender<Result<Vec<u8>>>),
    Rotate(oneshot::Sender<Result<()>>),
}

pub struct Flow {
    isolated_relay_hop: bool,
    identity: Arc<NodeKeypair>,
    id: FlowId,
    protocol: u16,
    role: Role,
    sender: FlowSender,
    commands: mpsc::Sender<Command>,
}

impl Flow {
    pub fn id(&self) -> FlowId {
        self.id
    }
    pub fn protocol(&self) -> u16 {
        self.protocol
    }
    pub fn link(&self) -> &FlowLink {
        &self.sender.0.link
    }
    pub fn sender(&self) -> FlowSender {
        self.sender.clone()
    }
    pub fn metrics(&self) -> FlowMetrics {
        self.sender.metrics()
    }

    pub async fn recv(&mut self) -> Result<Bytes, FlowError> {
        self.recv_with_deadline().await.map(|(bytes, _)| bytes)
    }

    /// Local monotonic expiry at application handoff. Consumers that buffer
    /// payloads can keep enforcing the authenticated sender's original TTL.
    pub async fn recv_with_deadline(&mut self) -> Result<(Bytes, Instant), FlowError> {
        let mut item = None;
        self.receive_ready(1, |bytes, deadline| item = Some((bytes, deadline)))
            .await?;
        Ok(item.expect("receive_ready handed off one datagram"))
    }

    /// Replace the caller's batch with up to `limit` unexpired, authenticated
    /// datagrams. Wait only when the queue has no fresh datagram. The original
    /// local expiration accompanies every payload even when the caller buffers it.
    pub async fn recv_batch(
        &mut self,
        out: &mut Vec<(Bytes, Instant)>,
        limit: usize,
    ) -> Result<usize, FlowError> {
        out.clear();
        if !(1..=MAX_DATAGRAM_BATCH).contains(&limit) {
            return Err(FlowError::TooLarge);
        }
        self.receive_ready(limit, |bytes, deadline| out.push((bytes, deadline)))
            .await
    }

    async fn receive_ready(
        &mut self,
        limit: usize,
        mut handoff: impl FnMut(Bytes, Instant),
    ) -> Result<usize, FlowError> {
        let shared = &self.sender.0;
        loop {
            if shared.closed.is_cancelled() {
                return Err(FlowError::Closed);
            }
            {
                let state = shared.live.lock().unwrap();
                let live = state.as_ref().ok_or(FlowError::Closed)?;
                let mut queue = shared.incoming.items.lock().unwrap();
                if !queue.is_empty() {
                    let observed = Instant::now();
                    let upper = live.bound.peer_upper_at(&shared.clock, observed)?;
                    let mut delivered = 0;
                    let mut age_total = 0;
                    let mut age_max = 0;
                    while delivered < limit {
                        let Some(item) = queue.pop_front() else { break };
                        let Some(deadline) = local_handoff_deadline(observed, upper, item.expiry)
                        else {
                            shared.metrics.expired.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let age = observed.duration_since(item.admitted).as_micros() as u64;
                        age_total += age;
                        age_max = age_max.max(age);
                        handoff(item.bytes, deadline);
                        delivered += 1;
                    }
                    if delivered > 0 {
                        shared
                            .metrics
                            .queue_age_us_total
                            .fetch_add(age_total, Ordering::Relaxed);
                        shared
                            .metrics
                            .queue_age_us_max
                            .fetch_max(age_max, Ordering::Relaxed);
                        shared
                            .metrics
                            .delivered
                            .fetch_add(delivered as u64, Ordering::Relaxed);
                        return Ok(delivered);
                    }
                }
            }
            // A Flow has one consumer. notify_one retains a permit across the
            // empty check and await, including when a whole batch was expired.
            tokio::select! {
                _ = shared.closed.cancelled() => return Err(FlowError::Closed),
                _ = shared.incoming.ready.notified() => {}
            }
        }
    }

    pub fn control(&self) -> FlowControl {
        FlowControl {
            commands: self.commands.clone(),
            initiator: self.role == Role::Initiator,
        }
    }
    pub async fn rotate_keys(&self) -> Result<()> {
        self.control().rotate_keys().await
    }

    pub fn close(&mut self) {
        self.sender.0.stop();
    }
}

/// Bounded ordered request/reply for applications which negotiated this feature
/// through their application protocol ID. Independent of datagram reception.
#[derive(Clone)]
pub struct FlowControl {
    commands: mpsc::Sender<Command>,
    initiator: bool,
}

impl FlowControl {
    pub async fn exchange(&self, local: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            (1..=512).contains(&local.len()),
            "invalid control payload length"
        );
        let (reply, result) = oneshot::channel();
        self.commands
            .try_send(Command::Exchange(local.to_vec(), reply))
            .map_err(|_| FlowError::QueueFull)?;
        tokio::time::timeout(HANDSHAKE_TIMEOUT + Duration::from_secs(2), result).await??
    }

    /// The initiator can request an authenticated fresh Noise handshake on
    /// the independent reliable control stream.
    pub async fn rotate_keys(&self) -> Result<()> {
        ensure!(self.initiator, "only initiator can rotate Flow keys");
        let (reply, result) = oneshot::channel();
        self.commands
            .try_send(Command::Rotate(reply))
            .map_err(|_| FlowError::QueueFull)?;
        tokio::time::timeout(HANDSHAKE_TIMEOUT + Duration::from_secs(1), result).await??
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.close();
    }
}

pub(crate) struct FlowLifetime {
    pub(crate) packets_per_second: u32,
    pub(crate) budget: Arc<IngressBudget>,
    pub(crate) native: Option<IngressPermit>,
    pub(crate) pre_auth: Option<IngressPermit>,
    pub(crate) end: CancellationToken,
    pub(crate) tasks: TaskTracker,
    pub(crate) slots: OwnedSemaphorePermit,
}

pub(crate) struct FlowRequest<'a> {
    pub(crate) peer: &'a str,
    pub(crate) protocol: u16,
}

pub(crate) async fn establish(
    endpoint: Arc<quinn::Endpoint>,
    connection: quinn::Connection,
    identity: Arc<NodeKeypair>,
    outbound: Option<FlowRequest<'_>>,
    allows: impl Fn(&str, u16) -> bool,
    mut lifetime: FlowLifetime,
) -> Result<Flow> {
    ensure!(
        connection
            .max_datagram_size()
            .is_some_and(|size| size > OVERHEAD),
        "peer has no usable QUIC DATAGRAM"
    );
    let clock = Clock::new();
    let progress = async {
        let outbound = match outbound {
            Some(request) => {
                let mut id = [0; 16];
                OsRng.try_fill_bytes(&mut id)?;
                Some((request.peer, FlowId(id), request.protocol))
            }
            None => None,
        };
        let (send, recv) = if outbound.is_some() {
            connection.open_bi().await?
        } else {
            connection.accept_bi().await?
        };
        let mut control = ControlStream { send, recv };
        let binding =
            security::authenticate_link(&connection, &mut control, &identity, outbound, allows)
                .await?;
        let peer_permit = lifetime
            .budget
            .admit_flow(binding.remote())
            .ok_or(FlowError::QueueFull)?;
        // Persistent scratch belongs to the connection credit, not the queue.
        // Current, retiring and in-flight rekey records may coexist.
        let scratch_credit = lifetime
            .budget
            .native(MAX_RECORD_SIZE * 3)
            .ok_or(FlowError::QueueFull)?;
        let mut keys = security::noise_xx(&mut control, &binding, &identity, 0).await?;
        let bound = confirm(&mut control, &mut keys, &clock, binding.role).await?;
        Ok::<_, anyhow::Error>((control, binding, keys, bound, peer_permit, scratch_credit))
    };
    let established = tokio::select! {
        biased;
        _ = lifetime.end.cancelled() => Err(FlowError::Closed.into()),
        result = tokio::time::timeout(HANDSHAKE_TIMEOUT, progress) => result.map_err(anyhow::Error::from).and_then(|r| r),
    };
    let (control, binding, keys, bound, peer_permit, scratch_credit) = match established {
        Ok(v) => v,
        Err(error) => {
            connection.close(1_u32.into(), b"flow negotiation failed");
            return Err(error);
        }
    };
    drop(lifetime.pre_auth.take());
    let closed = lifetime.end.child_token();
    Ok(start_flow(
        Established {
            control,
            binding,
            keys,
            bound,
            clock,
            identity,
        },
        FlowPath {
            connection,
            closed,
            budget: lifetime.budget,
            tasks: lifetime.tasks,
            carrier: None,
            packets_per_second: lifetime.packets_per_second,
        },
        (
            endpoint,
            lifetime.native,
            lifetime.slots,
            peer_permit,
            scratch_credit,
        ),
    ))
}

struct Established {
    control: ControlStream,
    binding: EndpointBinding,
    keys: RecordKeys,
    bound: ClockBound,
    clock: Clock,
    identity: Arc<NodeKeypair>,
}

struct FlowPath {
    packets_per_second: u32,
    connection: quinn::Connection,
    closed: CancellationToken,
    budget: Arc<IngressBudget>,
    tasks: TaskTracker,
    carrier: Option<(Flow, usize)>,
}

fn start_flow(established: Established, path: FlowPath, reservations: impl Send + 'static) -> Flow {
    let Established {
        control,
        binding,
        keys,
        bound,
        clock,
        identity,
    } = established;
    let FlowPath {
        connection,
        closed,
        budget,
        tasks,
        carrier,
        packets_per_second,
    } = path;
    let shared = Arc::new(FlowShared {
        transition: EpochTransition::new(),
        packets_per_second,
        tasks: tasks.clone(),
        circuit_hop: carrier.as_ref().map(|(hop, mtu)| (hop.sender(), *mtu)),
        #[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
        local_mode: false.into(),
        link: FlowLink {
            peer: PeerId::from(binding.remote()),
            remote: connection.remote_address(),
            rtt: connection.rtt(),
            capabilities: FlowCapabilities {
                unordered_realtime: true,
                ordered_control: true,
            },
        },
        connection,
        clock,
        closed,
        live: Mutex::new(Some(Live {
            keys: Epochs::new(keys),
            bound,
            pacer: Pacer {
                time: Instant::now(),
                tokens: BURST,
            },
        })),
        metrics: Counters::default(),
        budget,
        incoming: ReceiveQueue::default(),
    });
    let (commands, controls) = mpsc::channel(1);
    let task_shared = shared.clone();
    let id = binding.id;
    let protocol = binding.protocol;
    let role = binding.role;
    let stream_identity = identity.clone();
    tasks.spawn(async move {
        let _reservations = reservations;
        let control_shared = task_shared.clone();
        let control_task = control_loop(control_shared, control, identity, binding, controls);
        let receive_task = receive_loop(&task_shared, carrier.map(|(hop, _)| hop));
        tokio::select! {
            _ = task_shared.closed.cancelled() => {}
            _ = task_shared.connection.closed() => {}
            _ = control_task => {}
            _ = receive_task => {}
        }
        task_shared.stop();
    });
    Flow {
        isolated_relay_hop: false,
        identity: stream_identity,
        id,
        protocol,
        role,
        sender: FlowSender(shared),
        commands,
    }
}

// A peer may emit the new epoch immediately after writing its last confirmation
// on the ordered stream. Its DATAGRAM can overtake that confirmation on any WAN
// path. Only an old-key-authorized, freshly authenticated Noise exchange arms
// this gate. A peer-supplied outer epoch cannot arm it or select arbitrary keys.
pub(super) struct EpochTransition {
    pending: AtomicU32,
    installed: tokio::sync::watch::Sender<u32>,
}

impl EpochTransition {
    pub(super) fn new() -> Self {
        Self {
            pending: AtomicU32::new(0),
            installed: tokio::sync::watch::Sender::new(0),
        }
    }

    pub(super) fn arm(&self, epoch: u32) {
        self.pending.store(epoch, Ordering::Release);
    }

    pub(super) fn installed(&self, epoch: u32) {
        self.installed.send_replace(epoch);
        self.pending.store(0, Ordering::Release);
    }

    pub(super) fn candidate(&self, wire: &[u8]) -> Option<u32> {
        let pending = self.pending.load(Ordering::Acquire);
        if pending == 0 || !(OVERHEAD + 1..=OVERHEAD + MAX_PAYLOAD).contains(&wire.len()) {
            return None;
        }
        (wire[..4] == pending.to_be_bytes()).then_some(pending)
    }

    pub(super) async fn wait(
        &self,
        epoch: u32,
        stop: &CancellationToken,
    ) -> Result<bool, FlowError> {
        // subscribe() observes a completed install even if the gate changed
        // between reading the prefix and reaching this point.
        let mut installed = self.installed.subscribe();
        tokio::select! {
            biased;
            _ = stop.cancelled() => Err(FlowError::Closed),
            result = tokio::time::timeout(MAX_TTL, installed.wait_for(|&current| current >= epoch)) => Ok(matches!(result, Ok(Ok(_)))),
        }
    }
}

async fn read_datagram(shared: &FlowShared, hop: &mut Option<Flow>) -> Result<Bytes> {
    match hop {
        Some(hop) => Ok(hop.recv().await?),
        None => Ok(shared.connection.read_datagram().await?),
    }
}

async fn receive_loop(shared: &FlowShared, mut hop: Option<Flow>) -> Result<()> {
    let flow_budget = Arc::new(tokio::sync::Semaphore::new(MAX_INCOMING_BYTES));
    // The pinned hop is already authenticated. Meter work before taking the
    // shared allocation budget or decrypting the endpoint record. A queue-sized
    // burst accommodates network coalescing on a variable-delay path.
    let mut ingress_rate = Pacer {
        time: Instant::now(),
        tokens: MAX_INCOMING_ITEMS as f64,
    };
    #[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
    let mut path_activity = (Instant::now(), (0u64, 0u64));
    let mut retire = tokio::time::interval(Duration::from_millis(40));
    let receive_batch_limit = 32;
    let mut received_since_yield = 0;
    loop {
        if receive_batch_limit > 0 && received_since_yield >= receive_batch_limit {
            tokio::task::yield_now().await;
            received_since_yield = 0;
        }
        let wire = tokio::select! {
            _ = retire.tick() => {
                let upper = {
                    let mut state = shared.live.lock().unwrap();
                    let live = state.as_mut().ok_or(FlowError::Closed)?;
                    live.keys.retire(Instant::now());
                    live.bound.peer_upper_now(&shared.clock)?
                };
                #[cfg(all(target_os="linux", feature="loopback-dataplane"))]
                if shared.local_mode.load(Ordering::Acquire) && path_activity.0.elapsed()>=Duration::from_secs(1) {
                    let counters=(shared.metrics.transport_admitted.load(Ordering::Relaxed),
                                  shared.metrics.authenticated.load(Ordering::Relaxed));
                    if counters!=path_activity.1 {
                        // Only real data activity keeps the original QUIC identity/control path live.
                        // Both opted-in receivers discard these TLS-protected keepalives.
                        shared.connection.send_datagram(Bytes::from_static(b"lp2ln/local/1/active"))?;
                    }
                    path_activity=(Instant::now(),counters);
                }
                let n = shared.incoming.prune(upper);
                shared.metrics.expired.fetch_add(n as u64, Ordering::Relaxed);
                shared.close_on_path_change()?;
                continue;
            }
            result = read_datagram(shared, &mut hop) => result?,
        };
        received_since_yield += 1;
        #[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
        if shared.local_mode.load(Ordering::Acquire) {
            continue;
        }
        shared.close_on_path_change()?;
        if !ingress_rate.take_burst(
            Instant::now(),
            1,
            f64::from(shared.packets_per_second),
            MAX_INCOMING_ITEMS as f64,
        ) {
            shared.metrics.overloaded.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let Some(node) = shared.budget.wire(3 * wire.len() + 256) else {
            shared.metrics.overloaded.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        // One receive owner and one charged ciphertext. No decoded plaintext
        // or per-peer pending list exists here. Recheck AEAD, replay and the
        // original authenticated expiration after installation.
        if let Some(epoch) = shared.transition.candidate(&wire)
            && !shared.transition.wait(epoch, &shared.closed).await?
        {
            shared
                .metrics
                .epoch_rejections
                .fetch_add(1, Ordering::Relaxed);
            shared.metrics.invalid.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let record = {
            let mut slot = shared.live.lock().unwrap();
            let live = slot.as_mut().ok_or(FlowError::Closed)?;
            let now = Instant::now();
            let upper = live.bound.peer_upper_at(&shared.clock, now)?;
            live.keys
                .with_record(KIND_DATA, &wire, now, |expiry, payload| {
                    enqueue_authenticated(shared, &flow_budget, node, upper, expiry, payload);
                })
        };
        if let Err(error) = record {
            match error {
                RecordError::Epoch => {
                    shared
                        .metrics
                        .epoch_rejections
                        .fetch_add(1, Ordering::Relaxed);
                }
                RecordError::Authentication => {
                    shared
                        .metrics
                        .authentication_failures
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            let counter = if error == RecordError::Replay {
                &shared.metrics.replay
            } else {
                &shared.metrics.invalid
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn enqueue_authenticated(
    shared: &FlowShared,
    flow_budget: &Arc<tokio::sync::Semaphore>,
    mut node: IngressPermit,
    upper: u64,
    expiry: u64,
    payload: &[u8],
) {
    shared.metrics.authenticated.fetch_add(1, Ordering::Relaxed);
    if expiry <= upper {
        shared.metrics.expired.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if !(1..=MAX_PAYLOAD).contains(&payload.len())
        || expiry > upper.saturating_add(MAX_TTL.as_micros() as u64)
    {
        shared.metrics.invalid.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let mut items = shared.incoming.items.lock().unwrap();
    if shared.closed.is_cancelled() {
        return;
    }
    if items.len() >= MAX_INCOMING_ITEMS {
        shared.metrics.overloaded.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let charge = payload.len() + 256;
    let Ok(flow) = flow_budget.clone().try_acquire_many_owned(charge as u32) else {
        shared.metrics.overloaded.fetch_add(1, Ordering::Relaxed);
        return;
    };
    // Allocate retained plaintext only after replay, expiry and both queue limits.
    let wake = items.is_empty();
    let bytes = Bytes::copy_from_slice(payload);
    node.shrink(charge);
    items.push_back(Received {
        admitted: Instant::now(),
        expiry,
        bytes,
        _node: node,
        _flow: flow,
    });
    drop(items);
    if wake {
        shared.incoming.ready.notify_one();
    }
}

fn current_epoch(shared: &FlowShared) -> Result<u32> {
    Ok(shared
        .live
        .lock()
        .unwrap()
        .as_ref()
        .ok_or(FlowError::Closed)?
        .keys
        .current
        .epoch())
}

fn rekey_proof(shared: &FlowShared, epoch: u32) -> Result<Vec<u8>> {
    shared
        .live
        .lock()
        .unwrap()
        .as_mut()
        .ok_or(FlowError::Closed)?
        .keys
        .current
        .seal(KIND_REKEY, 0, &epoch.to_be_bytes())
}

fn check_rekey(shared: &FlowShared, wire: &[u8], expected: u32) -> Result<()> {
    let (expiry, data) = shared
        .live
        .lock()
        .unwrap()
        .as_mut()
        .ok_or(FlowError::Closed)?
        .keys
        .current
        .open(KIND_REKEY, wire)
        .map_err(|_| anyhow::anyhow!("invalid rekey proof"))?;
    ensure!(
        expiry == 0 && data == expected.to_be_bytes(),
        "invalid rekey epoch"
    );
    Ok(())
}

const KIND_APP: u8 = 5;

fn app_record(shared: &FlowShared, data: &[u8]) -> Result<Vec<u8>> {
    shared
        .live
        .lock()
        .unwrap()
        .as_mut()
        .ok_or(FlowError::Closed)?
        .keys
        .current
        .seal(KIND_APP, 0, data)
}

fn open_app(shared: &FlowShared, wire: &[u8]) -> Result<Vec<u8>> {
    let (expiry, payload) = shared
        .live
        .lock()
        .unwrap()
        .as_mut()
        .ok_or(FlowError::Closed)?
        .keys
        .current
        .open(KIND_APP, wire)
        .map_err(|e| anyhow::anyhow!("control: {e:?}"))?;
    ensure!(
        expiry == 0 && (1..=512).contains(&payload.len()),
        "invalid app control"
    );
    Ok(payload)
}

async fn control_loop(
    shared: Arc<FlowShared>,
    mut control: ControlStream,
    identity: Arc<NodeKeypair>,
    binding: EndpointBinding,
    mut commands: mpsc::Receiver<Command>,
) -> Result<()> {
    loop {
        if binding.role == Role::Initiator {
            let Some(command) = commands.recv().await else {
                return Ok(());
            };
            let reply = match command {
                Command::Rotate(reply) => reply,
                Command::Exchange(local, reply) => {
                    if reply.is_closed() {
                        return Ok(());
                    }
                    let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                        control.write(&app_record(&shared, &local)?).await?;
                        open_app(&shared, &control.read().await?)
                    })
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|r| r);
                    let failed = result.is_err();
                    let abandoned = reply.send(result).is_err();
                    if failed || abandoned {
                        return Ok(());
                    }
                    continue;
                }
            };
            let outcome = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                let next = current_epoch(&shared)?
                    .checked_add(1)
                    .ok_or(FlowError::Transport)?;
                control.write(&rekey_proof(&shared, next)?).await?;
                check_rekey(&shared, &control.read().await?, next)?;
                rotate(&shared, &mut control, &identity, &binding, next).await
            })
            .await;
            let result = outcome.map_err(anyhow::Error::from).and_then(|inner| inner);
            let fatal = result.is_err();
            let _ = reply.send(result);
            if fatal {
                return Ok(());
            }
        } else {
            let proof = control.read().await?;
            if let Ok(remote) = open_app(&shared, &proof) {
                let Some(Command::Exchange(local, reply)) =
                    tokio::time::timeout(HANDSHAKE_TIMEOUT, commands.recv()).await?
                else {
                    return Ok(());
                };
                if reply.is_closed() {
                    return Ok(());
                }
                tokio::time::timeout(
                    HANDSHAKE_TIMEOUT,
                    control.write(&app_record(&shared, &local)?),
                )
                .await??;
                if reply.send(Ok(remote)).is_err() {
                    return Ok(());
                }
                continue;
            }
            tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                let next = current_epoch(&shared)?
                    .checked_add(1)
                    .ok_or(FlowError::Transport)?;
                check_rekey(&shared, &proof, next)?;
                control.write(&rekey_proof(&shared, next)?).await?;
                rotate(&shared, &mut control, &identity, &binding, next).await
            })
            .await??;
        }
    }
}

async fn rotate(
    shared: &FlowShared,
    control: &mut ControlStream,
    identity: &NodeKeypair,
    binding: &EndpointBinding,
    next: u32,
) -> Result<()> {
    let _scratch = shared
        .budget
        .verified_control(binding.remote(), 16 * 1024)
        .ok_or(FlowError::QueueFull)?;
    let mut keys = security::noise_xx(control, binding, identity, next).await?;
    shared.transition.arm(next);
    let bound = confirm(control, &mut keys, &shared.clock, binding.role).await?;
    let mut slot = shared.live.lock().unwrap();
    let live = slot.as_mut().ok_or(FlowError::Closed)?;
    live.keys.install(keys, Instant::now())?;
    live.bound = bound;
    shared.transition.installed(next);
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
#[path = "loopback.rs"]
mod loopback;
#[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
pub use loopback::{LocalBatch, LocalDatagramFlow, LocalDatagramOptions, LocalDatagramSender};

#[path = "circuit.rs"]
pub mod circuit;

#[cfg(test)]
mod deadline_tests {
    use super::*;

    #[test]
    fn both_relay_hop_clock_bounds_consume_the_original_lease() {
        let now = Instant::now() + Duration::from_secs(200);
        let clock = Clock {
            epoch: now,
            wall: SystemTime::now(),
        };
        let local = clock.timestamp(now);
        // Equal clocks, 1 ms tuple/transit uncertainty per calibration.
        let two_hop = |age: Duration| {
            let bound = ClockBound {
                peer_minus_local_max: 1000,
                calibrated: now - age,
            };
            let upper = bound.peer_upper_at(&clock, now).unwrap();
            let at_relay = local_handoff_deadline(now, upper, local + 140_000)?;
            local_handoff_deadline(now, upper, clock.timestamp(at_relay))
        };
        assert!(two_hop(Duration::from_secs(172)).is_none());
        let expiry = two_hop(Duration::from_secs(10)).unwrap();
        assert!(expiry.duration_since(now) > Duration::from_millis(120));
        assert!(expiry.duration_since(now) < Duration::from_millis(140));
    }
}
