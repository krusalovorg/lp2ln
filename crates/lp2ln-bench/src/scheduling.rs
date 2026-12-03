use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use lp2ln_core_v2::flow::{
    DatagramRequirements, Dispatch, FlowError, FlowScheduler, ScheduledFlow, TrafficClass,
};
use tokio::sync::Notify;

use crate::profile::Workload;

pub fn class(name: &str) -> Result<TrafficClass> {
    Ok(match name {
        "background" => TrafficClass::Background,
        "throughput_oriented" => TrafficClass::ThroughputOriented,
        "interactive" => TrafficClass::Interactive,
        "latency_sensitive" => TrafficClass::LatencySensitive,
        "control" => TrafficClass::Control,
        _ => anyhow::bail!("unknown traffic class"),
    })
}

pub struct Scheduler {
    inner: Mutex<FlowScheduler>,
    wake: Notify,
}

impl Scheduler {
    pub fn new(flows: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(FlowScheduler::new(flows, flows * 65536)),
            wake: Notify::new(),
        })
    }

    pub fn attach(
        self: &Arc<Self>,
        pipe: &crate::traffic::Pipe,
        w: &Workload,
        name: &str,
    ) -> Result<Queue> {
        let priority = class(name)?;
        let ttl = Duration::from_millis(w.deadline_ms);
        let limits = DatagramRequirements {
            class: priority,
            max_payload: w.payload_bytes,
            max_queue_age: Duration::from_millis(w.max_queue_ms.unwrap_or(w.deadline_ms)),
            max_packet_age: ttl,
            queue_bytes: 65536,
            bytes_per_second: w
                .scheduler_bps
                .map(|bps| bps.div_ceil(8) as u32)
                .unwrap_or((w.rate()? * w.payload_bytes as f64).ceil().max(1.0) as u32),
            burst_bytes: w
                .scheduler_burst_bytes
                .unwrap_or((w.burst * w.payload_bytes) as u32),
        };
        let mut scheduler = self.inner.lock().unwrap();
        let id = match pipe {
            crate::traffic::Pipe::Direct(f) => scheduler.attach(f, priority, limits)?,
            crate::traffic::Pipe::Circuit(c) => scheduler.attach_circuit(c, priority, limits)?,
            crate::traffic::Pipe::Streams(s) => scheduler.attach(s.flow(), priority, limits)?,
        };
        Ok(Queue {
            scheduler: self.clone(),
            id,
        })
    }

    pub async fn run(self: Arc<Self>) {
        loop {
            let mut active = false;
            {
                let mut scheduler = self.inner.lock().unwrap();
                for _ in 0..64 {
                    if scheduler.dispatch() == Dispatch::Idle {
                        active = false;
                        break;
                    }
                    active = true;
                }
            }
            if active {
                tokio::select! { _ = self.wake.notified() => {}, _ = tokio::time::sleep(Duration::from_millis(1)) => {} }
            } else {
                self.wake.notified().await;
            }
        }
    }
}

pub struct Queue {
    scheduler: Arc<Scheduler>,
    id: ScheduledFlow,
}

impl Queue {
    pub fn submit(&self, batch: &[(&[u8], Instant)], created: Instant) -> Result<usize> {
        let mut scheduler = self.scheduler.inner.lock().unwrap();
        let mut queued = 0;
        for &(data, deadline) in batch {
            match scheduler.enqueue(self.id, data, created, deadline) {
                Ok(()) => queued += 1,
                Err(FlowError::QueueFull | FlowError::Expired) => break,
                Err(e) => return Err(e.into()),
            }
        }
        self.scheduler.wake.notify_one();
        Ok(queued)
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        self.scheduler.inner.lock().unwrap().detach(self.id);
    }
}
