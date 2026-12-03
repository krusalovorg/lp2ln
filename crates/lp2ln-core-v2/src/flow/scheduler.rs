//! A bounded, single-owner outbound scheduler. Embed one per writer/shard.
use super::circuit::CircuitEndpoint;
use super::{Flow, FlowError, FlowId, FlowSender};
use crate::router::admission::IngressPermit;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Increasing service weight. Only the local host grants the ceiling.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TrafficClass {
    Background,
    ThroughputOriented,
    Interactive,
    LatencySensitive,
    Control,
}

#[derive(Clone, Copy, Debug)]
pub struct DatagramRequirements {
    pub class: TrafficClass,
    pub max_payload: usize,
    pub max_queue_age: Duration,
    pub max_packet_age: Duration,
    /// Application payload bytes, independent of QUIC's wire congestion window.
    pub bytes_per_second: u32,
    pub burst_bytes: u32,
    /// Exclusive reservation, including per-item overhead.
    pub queue_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledFlow(FlowId, u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dispatch {
    Idle,
    Sent(FlowId),
    Deferred(FlowId),
    Dropped(FlowId, FlowError),
}

struct Item {
    bytes: Box<[u8]>,
    queue_until: Instant,
    deadline: Instant,
}

const ITEM_OVERHEAD: usize = 2 * std::mem::size_of::<Item>() + 32;
// Interleaved weighted round robin in packet units: 1/2/3/4/5 slots.
const SLOTS: [usize; 15] = [4, 3, 2, 1, 0, 4, 3, 2, 1, 4, 3, 2, 4, 3, 4];
const TOKEN_SCALE: u128 = 1_000_000_000;

struct Lane {
    _credit: IngressPermit,
    generation: u64,
    sender: FlowSender,
    limits: DatagramRequirements,
    items: VecDeque<Item>,
    retained: usize,
    updated: Instant,
    tokens: u128,
}

pub struct FlowScheduler {
    lanes: HashMap<FlowId, Lane>,
    ready: [VecDeque<FlowId>; 5],
    cursor: usize,
    max_flows: usize,
    available_bytes: usize,
}

impl FlowScheduler {
    pub fn new(max_flows: usize, queue_bytes: usize) -> Self {
        Self {
            lanes: HashMap::new(),
            ready: Default::default(),
            cursor: 0,
            max_flows,
            available_bytes: queue_bytes,
        }
    }

    /// Register once per Flow. Reservation and class ceiling come from trusted
    /// local admission; producers only submit data with the returned handle.
    pub fn attach(
        &mut self,
        flow: &Flow,
        ceiling: TrafficClass,
        limits: DatagramRequirements,
    ) -> Result<ScheduledFlow, FlowError> {
        self.register(flow.id(), flow.sender(), ceiling, limits)
    }

    pub fn attach_circuit(
        &mut self,
        circuit: &CircuitEndpoint,
        ceiling: TrafficClass,
        limits: DatagramRequirements,
    ) -> Result<ScheduledFlow, FlowError> {
        self.register(circuit.id(), circuit.sender(), ceiling, limits)
    }

    fn register(
        &mut self,
        id: FlowId,
        sender: FlowSender,
        ceiling: TrafficClass,
        limits: DatagramRequirements,
    ) -> Result<ScheduledFlow, FlowError> {
        if limits.class > ceiling
            || limits.max_payload == 0
            || limits.max_payload > sender.max_payload()
            || limits.max_payload > limits.burst_bytes as usize
            || limits.bytes_per_second == 0
            || limits.max_queue_age.is_zero()
            || limits.max_packet_age.is_zero()
            || limits.max_packet_age > Duration::from_secs(2)
            || limits.max_queue_age > limits.max_packet_age
            || limits.queue_bytes < limits.max_payload.saturating_add(ITEM_OVERHEAD)
        {
            return Err(FlowError::Unsupported);
        }
        if self.lanes.len() >= self.max_flows
            || self.lanes.contains_key(&id)
            || limits.queue_bytes > self.available_bytes
        {
            return Err(FlowError::QueueFull);
        }
        static NEXT: Mutex<u64> = Mutex::new(0);
        let generation = {
            let mut next = NEXT.lock().unwrap();
            *next = next.checked_add(1).ok_or(FlowError::Closed)?;
            *next
        };
        let credit = sender
            .reserve_queue(limits.queue_bytes)
            .ok_or(FlowError::QueueFull)?;
        self.available_bytes -= limits.queue_bytes;
        self.lanes.insert(
            id,
            Lane {
                _credit: credit,
                generation,
                sender,
                limits,
                items: VecDeque::new(),
                retained: 0,
                updated: Instant::now(),
                tokens: u128::from(limits.burst_bytes) * TOKEN_SCALE,
            },
        );
        Ok(ScheduledFlow(id, generation))
    }

    pub fn detach(&mut self, flow: ScheduledFlow) {
        if self
            .lanes
            .get(&flow.0)
            .is_some_and(|lane| lane.generation == flow.1)
            && let Some(lane) = self.lanes.remove(&flow.0)
        {
            self.available_bytes += lane.limits.queue_bytes;
            self.ready[lane.limits.class as usize].retain(|id| *id != flow.0);
        }
    }

    /// Deadlines and original creation time use this host's monotonic clock.
    pub fn enqueue(
        &mut self,
        flow: ScheduledFlow,
        data: &[u8],
        created: Instant,
        deadline: Instant,
    ) -> Result<(), FlowError> {
        let lane = self.lanes.get_mut(&flow.0).ok_or(FlowError::Closed)?;
        if lane.generation != flow.1 {
            return Err(FlowError::Closed);
        }
        let now = Instant::now();
        if data.is_empty() || data.len() > lane.limits.max_payload {
            return Err(FlowError::TooLarge);
        }
        let queue_until = created
            .checked_add(lane.limits.max_queue_age)
            .ok_or(FlowError::Expired)?
            .min(deadline);
        if created > now
            || now >= queue_until
            || deadline.saturating_duration_since(created) > lane.limits.max_packet_age
        {
            return Err(FlowError::Expired);
        }
        let charge = data.len() + ITEM_OVERHEAD;
        if lane.limits.queue_bytes - lane.retained < charge {
            return Err(FlowError::QueueFull);
        }
        if lane.items.is_empty() {
            self.ready[lane.limits.class as usize].push_back(flow.0);
        }
        lane.items.push_back(Item {
            bytes: data.into(),
            queue_until,
            deadline,
        });
        lane.retained += charge;
        Ok(())
    }

    /// Attempt one packet; a paced writer yields the next visit to another
    /// eligible lane. The caller drives service and timers from its event loop.
    pub fn dispatch(&mut self) -> Dispatch {
        for _ in 0..SLOTS.len() {
            let class = SLOTS[self.cursor];
            self.cursor = (self.cursor + 1) % SLOTS.len();
            let Some(id) = self.ready[class].pop_front() else {
                continue;
            };
            let lane = self.lanes.get_mut(&id).expect("registered active lane");
            let item = lane.items.front().expect("nonempty active lane");
            let now = Instant::now();
            let new_tokens = now.duration_since(lane.updated).as_nanos()
                * u128::from(lane.limits.bytes_per_second);
            lane.tokens =
                (lane.tokens + new_tokens).min(u128::from(lane.limits.burst_bytes) * TOKEN_SCALE);
            lane.updated = now;
            let cost = item.bytes.len() as u128 * TOKEN_SCALE;
            let outcome = if now >= item.queue_until {
                Dispatch::Dropped(id, FlowError::Expired)
            } else if lane.tokens < cost {
                Dispatch::Deferred(id)
            } else {
                match lane.sender.try_send(&item.bytes, item.deadline) {
                    Ok(()) => {
                        lane.tokens -= cost;
                        Dispatch::Sent(id)
                    }
                    Err(FlowError::Paced | FlowError::QueueFull) => Dispatch::Deferred(id),
                    Err(error) => Dispatch::Dropped(id, error),
                }
            };
            if !matches!(outcome, Dispatch::Deferred(_)) {
                lane.retained -= item.bytes.len() + ITEM_OVERHEAD;
                lane.items.pop_front();
            }
            if !lane.items.is_empty() {
                self.ready[class].push_back(id);
            }
            return outcome;
        }
        Dispatch::Idle
    }
}
