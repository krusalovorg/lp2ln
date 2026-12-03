use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use lp2ln_core_v2::flow::{
    DirectStreamSession, Flow, FlowControl, FlowError, FlowSender, FlowStream, FlowUdpStats,
};
use serde::Serialize;
use tokio::time::{MissedTickBehavior, interval_at};

use crate::profile::{Profile, Workload};

pub enum Pipe {
    Direct(Flow),
    Circuit(lp2ln_core_v2::flow::circuit::CircuitEndpoint),
    Streams(DirectStreamSession),
}

impl Pipe {
    pub fn sender(&self) -> FlowSender {
        match self {
            Self::Direct(f) => f.sender(),
            Self::Circuit(f) => f.sender(),
            Self::Streams(s) => s.flow().sender(),
        }
    }
    fn control(&self) -> FlowControl {
        match self {
            Self::Direct(f) => f.control(),
            Self::Circuit(f) => f.control(),
            Self::Streams(s) => s.flow().control(),
        }
    }

    async fn recv(&mut self) -> Result<bytes::Bytes> {
        match self {
            Self::Direct(f) => Ok(f.recv().await?),
            Self::Circuit(f) => Ok(f.recv().await?),
            Self::Streams(s) => Ok(s.recv().await?),
        }
    }
}

#[derive(Default, Serialize)]
pub struct Observation {
    pub offered: u64,
    pub admitted: u64,
    pub scheduler_enqueued: Option<u64>,
    pub delivered: u64,
    pub duplicates: u64,
    pub reordered: u64,
    pub outside_sequence_window: u64,
    pub jitter_us: Option<f64>,
    pub quic_rtt_upper_us_p50_p95_p99_p999: Option<[u64; 4]>,
    pub control_rtt_upper_us_p50_p95_p99_p999: Option<[u64; 4]>,
    pub udp_before: Option<FlowUdpStats>,
    pub udp_after: Option<FlowUdpStats>,
    pub bulk_rx_bytes: u64,
    pub bulk_tx_bytes: u64,
    pub bulk_exchange_us: Option<u64>,
    pub core_invalid: Option<u64>,
    pub core_epoch_rejections: Option<u64>,
    pub core_authentication_failures: Option<u64>,
    pub core_replay: Option<u64>,
    pub core_expired: Option<u64>,
    pub core_overloaded: Option<u64>,
    pub core_paced: Option<u64>,
    pub queue_age_us_total: Option<u64>,
    pub queue_age_us_max: Option<u64>,
    pub remote_admitted: u64,
    pub remote_delivered: u64,
    pub rekeys: u64,
}

// Exact duplicate detection inside this window. A late value outside the
// window is counted separately and cannot inflate delivered goodput.
struct SequenceWindow {
    slots: Box<[u64]>,
    max: Option<u64>,
    previous: Option<(u64, Instant)>,
}

impl SequenceWindow {
    fn new() -> Self {
        Self {
            slots: vec![u64::MAX; 4096].into_boxed_slice(),
            max: None,
            previous: None,
        }
    }

    fn receive(&mut self, data: &[u8], workload: &Workload, stats: &mut Observation) -> Result<()> {
        ensure!(
            data.len() == workload.payload_bytes,
            "received wrong benchmark payload size"
        );
        let sequence = u64::from_be_bytes(data[..8].try_into()?);
        let timestamp = u64::from_be_bytes(data[8..16].try_into()?);
        ensure!(
            sequence != u64::MAX && data[16..].iter().all(|b| *b == 0x5a),
            "invalid benchmark payload"
        );
        if self
            .max
            .is_some_and(|max| max.saturating_sub(sequence) >= self.slots.len() as u64)
        {
            stats.outside_sequence_window += 1;
            return Ok(());
        }
        let index = sequence as usize % self.slots.len();
        if self.slots[index] == sequence {
            stats.duplicates += 1;
            return Ok(());
        }
        self.slots[index] = sequence;
        if self.max.is_some_and(|max| sequence < max) {
            stats.reordered += 1;
        }
        self.max = Some(self.max.map_or(sequence, |max| max.max(sequence)));
        let now = Instant::now();
        if let Some((sent, previous)) = self.previous {
            // Delta of two intervals, each measured on one host.
            let variation = ((now - previous).as_micros() as i128
                - (i128::from(timestamp) - i128::from(sent)))
            .abs() as f64;
            let old = stats.jitter_us.unwrap_or(0.0);
            stats.jitter_us = Some(old + (variation - old) / 16.0);
        }
        self.previous = Some((timestamp, now));
        stats.delivered += 1;
        Ok(())
    }
}

fn percentiles(buckets: &BTreeMap<u64, u64>) -> Option<[u64; 4]> {
    let total: u64 = buckets.values().sum();
    if total == 0 {
        return None;
    }
    Some([500, 950, 990, 999].map(|p| {
        let target = (total * p).div_ceil(1000);
        let mut count = 0;
        for (&upper, &n) in buckets {
            count += n;
            if count >= target {
                return upper;
            }
        }
        unreachable!()
    }))
}

#[derive(Clone, Copy, Serialize)]
pub struct Lane {
    pub peer: usize,
    pub flow: usize,
    pub initiator: bool,
}

async fn bulk(stream: FlowStream, tx_bytes: u64, rx_bytes: u64) -> Result<(u64, u64, Option<u64>)> {
    let (mut tx, mut rx) = stream.split();
    let start = Instant::now();
    let send = async {
        let mut buf = [0u8; 4096];
        let mut sent = 0;
        while sent < tx_bytes {
            let size = (tx_bytes - sent).min(buf.len() as u64) as usize;
            buf[..size].fill((sent / 4096) as u8);
            tx.send(&buf[..size]).await?;
            sent += size as u64;
        }
        tx.finish().await?;
        anyhow::Ok(sent)
    };
    let receive = async {
        let mut received = 0;
        while let Some(record) = rx.recv().await? {
            ensure!(
                received < rx_bytes
                    && record.len() as u64 == (rx_bytes - received).min(4096)
                    && record.iter().all(|&b| b == (received / 4096) as u8),
                "bulk record mismatch"
            );
            received += record.len() as u64;
        }
        ensure!(received == rx_bytes, "truncated bulk stream");
        anyhow::Ok(received)
    };
    let (tx, rx) = tokio::try_join!(send, receive)?;
    Ok((tx, rx, Some(start.elapsed().as_micros() as u64)))
}

async fn probes(
    control: FlowControl,
    initiator: bool,
    seconds: u64,
    rekey: u64,
) -> Result<(Option<[u64; 4]>, u64)> {
    let start = tokio::time::Instant::now();
    let mut hist = BTreeMap::new();
    let mut rotations = 0;
    for i in 0..seconds {
        if initiator {
            tokio::time::sleep_until(start + Duration::from_secs(i)).await;
            if rekey > 0 && i > 0 && i % rekey == 0 {
                control.rotate_keys().await?;
                rotations += 1;
            }
        }
        let now = Instant::now();
        let token = i.to_be_bytes();
        ensure!(
            control.exchange(&token).await? == token,
            "control sample mismatch"
        );
        if initiator {
            let us = now.elapsed().as_micros() as u64;
            *hist.entry(us.div_ceil(100) * 100).or_default() += 1;
        }
    }
    Ok((percentiles(&hist), rotations))
}

pub async fn exercise(
    mut pipe: Pipe,
    lane: Lane,
    profile: &Profile,
    digest: &[u8; 32],
    queue: Option<crate::scheduling::Queue>,
) -> Result<Observation> {
    let w = profile.workload(lane.flow);
    let sender = pipe.sender();
    ensure!(
        w.payload_bytes <= sender.max_payload(),
        "workload payload {} exceeds path maximum {}",
        w.payload_bytes,
        sender.max_payload()
    );
    ensure!(
        pipe.control().exchange(digest).await? == digest,
        "profile differs across endpoints"
    );
    let mut stream = None;
    if w.stream_bytes > 0 {
        let Pipe::Direct(f) = pipe else {
            anyhow::bail!("bulk requires a direct Flow");
        };
        let s = f.into_stream_session().await?;
        stream = Some(if lane.initiator {
            s.open_stream().await?
        } else {
            s.accept_stream().await?
        });
        pipe = Pipe::Streams(s);
    }
    let start = tokio::time::Instant::now();
    let end = start + Duration::from_secs(profile.duration_s);
    let drain = end + Duration::from_millis(w.deadline_ms + 100);
    let rate = w.rate()?;
    let period = Duration::from_secs_f64(w.burst as f64 / rate.max(1.0));
    let mut timer = interval_at(start, period);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut samples = interval_at(start, Duration::from_millis(100));
    samples.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut hist = BTreeMap::new();
    let mut stats = Observation {
        udp_before: Some(sender.udp_stats()),
        ..Default::default()
    };
    let mut seqs = SequenceWindow::new();
    let mut payloads = vec![vec![0x5a; w.payload_bytes]; w.burst];
    let send = lane.initiator || profile.duplex;
    let ctrl = probes(
        pipe.control(),
        lane.initiator,
        profile.duration_s,
        profile.rekey_s.unwrap_or(0),
    );
    // Keep application work on reliable records independently runnable under
    // backpressure. Dropping this set cancels an unfinished transfer on error.
    let mut transfers = tokio::task::JoinSet::new();
    if let Some(stream) = stream {
        transfers.spawn(bulk(
            stream,
            if send { w.stream_bytes } else { 0 },
            if !lane.initiator || profile.duplex {
                w.stream_bytes
            } else {
                0
            },
        ));
    }
    let reliable = async {
        match transfers.join_next().await {
            Some(result) => result?,
            None => Ok((0, 0, None)),
        }
    };
    let packets = async {
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(drain) => break,
                _ = samples.tick() => {
                        let rtt = sender.rtt().as_micros() as u64;
                        *hist.entry(rtt.div_ceil(100) * 100).or_default() += 1;
                }
                _ = timer.tick(), if rate > 0.0 && send && tokio::time::Instant::now() < end => {
                    if tokio::time::Instant::now() >= end { continue; }
                    let timestamp = start.elapsed().as_micros() as u64;
                    for (offset, p) in payloads.iter_mut().enumerate() {
                        p[..8].copy_from_slice(&(stats.offered + offset as u64).to_be_bytes());
                        p[8..16].copy_from_slice(&timestamp.to_be_bytes());
                    }
                    let created = Instant::now();
                    let deadline = created + Duration::from_millis(w.deadline_ms);
                    let mut batch = [(&[][..], deadline); 32];
                    for (slot, payload) in batch.iter_mut().zip(&payloads) {
                        slot.0 = payload.as_slice();
                    }
                    if let Some(q) = &queue {
                        *stats.scheduler_enqueued.get_or_insert(0) += q.submit(&batch[..w.burst],created)? as u64;
                    } else if w.batch_send {
                        match sender.try_send_batch(&batch[..w.burst]) {
                            Ok(_) => (),
                            Err(e) if matches!(e.cause,FlowError::Paced|FlowError::Expired|FlowError::QueueFull) => (),
                            Err(e) => return Err(e.cause.into()),
                        }
                    } else {
                        for &(data,until) in &batch[..w.burst] {
                            match sender.try_send(data,until) {
                                Ok(()) => (),
                                Err(FlowError::Paced|FlowError::Expired|FlowError::QueueFull) => break,
                                Err(e) => return Err(e.into()),
                            }
                        }
                    }
                    stats.offered += w.burst as u64;
                }
                packet = pipe.recv() => seqs.receive(&packet?, w, &mut stats)?,
            }
        }
        anyhow::Ok(())
    };
    let ((), (rtt, rotations), (tx, rx, us)) =
        tokio::time::timeout(Duration::from_secs(profile.duration_s + 30), async {
            tokio::try_join!(packets, ctrl, reliable)
        })
        .await??;
    stats.control_rtt_upper_us_p50_p95_p99_p999 = rtt;
    stats.rekeys = rotations;
    (
        stats.bulk_tx_bytes,
        stats.bulk_rx_bytes,
        stats.bulk_exchange_us,
    ) = (tx, rx, us);
    stats.quic_rtt_upper_us_p50_p95_p99_p999 = percentiles(&hist);
    stats.udp_after = Some(sender.udp_stats());
    let m = sender.metrics();
    stats.admitted = m.transport_admitted;
    stats.core_invalid = Some(m.invalid);
    let security = sender.security_metrics();
    stats.core_epoch_rejections = Some(security.epoch_rejections);
    stats.core_authentication_failures = Some(security.authentication_failures);
    stats.core_replay = Some(m.replay);
    stats.core_expired = Some(m.expired);
    stats.core_overloaded = Some(m.overloaded);
    stats.core_paced = Some(m.paced);
    stats.queue_age_us_total = Some(m.queue_age_us_total);
    stats.queue_age_us_max = Some(m.queue_age_us_max);
    let remote = pipe
        .control()
        .exchange(&serde_json::to_vec(&(stats.admitted, stats.delivered))?)
        .await?;
    (stats.remote_admitted, stats.remote_delivered) = serde_json::from_slice(&remote)?;
    if !lane.initiator {
        // The initiator drops its handle only after receiving our authenticated
        // final counts. Keep the final reply's connection alive until then.
        tokio::time::timeout(Duration::from_secs(12), async {
            while pipe.recv().await.is_ok() {}
        })
        .await?;
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_and_duplicate_packets_cannot_inflate_goodput() {
        let w: Workload = serde_json::from_str(
            r#"{"payload_bytes":32,"target_pps":50,"burst":1,"deadline_ms":250}"#,
        )
        .unwrap();
        let mut window = SequenceWindow::new();
        let mut stats = Observation::default();
        let mut payload = [0x5a; 32];
        for sequence in [0_u64, 2, 1, 1, 4900, 0] {
            payload[..8].copy_from_slice(&sequence.to_be_bytes());
            payload[8..16].copy_from_slice(&(sequence * 100).to_be_bytes());
            window.receive(&payload, &w, &mut stats).unwrap();
        }
        assert_eq!(
            (
                stats.delivered,
                stats.duplicates,
                stats.reordered,
                stats.outside_sequence_window
            ),
            (4, 1, 1, 1)
        );
        assert!(window.receive(&payload[..16], &w, &mut stats).is_err());
    }

    #[test]
    fn percentiles_use_nearest_rank_on_observed_samples() {
        assert_eq!(percentiles(&BTreeMap::new()), None);
        assert_eq!(
            percentiles(&BTreeMap::from([(100, 95), (1500, 4), (4200, 1)])),
            Some([100, 100, 1500, 4200])
        );
    }
}
