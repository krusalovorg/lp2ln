//! Full-duplex, finite Opus reference workload on a provisioned circuit.
use crate::{Capture, FRAME, MAX_AGE, Playout, RATE};
use anyhow::{Context, Result, ensure};
use lp2ln_core_v2::flow::{
    FlowError,
    circuit::{CircuitEndpoint, CircuitLayerMetrics, CircuitSide},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::time::{MissedTickBehavior, interval_at};

const PERIOD: Duration = Duration::from_millis(20);
const READY: &[u8; 4] = b"ORP1";
const TONE_A: u32 = 450;
const TONE_B: u32 = 850;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Tone,
    File,
}

enum Source {
    Tone(Box<[i16; FRAME]>),
    File {
        reader: BufReader<File>,
        samples: u64,
        remaining: u64,
    },
}

impl Source {
    fn new(path: Option<&Path>, hz: u32, frames: u64) -> Result<Self> {
        if let Some(path) = path {
            let input = File::open(path).context("open PCM input")?;
            let meta = input.metadata()?;
            ensure!(
                meta.is_file() && meta.len().is_multiple_of(2),
                "expected a regular mono S16LE PCM file"
            );
            let samples = meta.len() / 2;
            ensure!(
                samples > 0 && (frames * FRAME as u64).saturating_sub(samples) < u64::from(RATE),
                "PCM input shorter than requested duration by at least one second"
            );
            return Ok(Self::File {
                reader: BufReader::new(input),
                samples,
                remaining: samples,
            });
        }
        let pcm = std::array::from_fn(|i| {
            let phase = std::f64::consts::TAU * hz as f64 * i as f64 / RATE as f64;
            (9000.0 * phase.sin()).round() as i16
        });
        Ok(Self::Tone(Box::new(pcm)))
    }

    fn samples(&self) -> Option<u64> {
        match self {
            Self::File { samples, .. } => Some(*samples),
            Self::Tone(_) => None,
        }
    }

    fn next_frame(&mut self, pcm: &mut [i16; FRAME]) -> Result<usize> {
        match self {
            Self::Tone(tone) => {
                pcm.copy_from_slice(tone.as_slice());
                Ok(FRAME)
            }
            Self::File {
                reader, remaining, ..
            } => {
                let n = (*remaining).min(FRAME as u64) as usize;
                let mut bytes = [0; 2 * FRAME];
                reader
                    .read_exact(&mut bytes[..2 * n])
                    .context("read PCM frame")?;
                *remaining -= n as u64;
                for (out, sample) in pcm.iter_mut().zip(bytes.as_chunks::<2>().0) {
                    *out = i16::from_le_bytes(*sample);
                }
                Ok(n)
            }
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Counters {
    pub tx_attempted: u64,
    pub tx_packets: u64,
    pub tx_opus_bytes: u64,
    pub tx_rejected: u64,
    pub rx_packets: u64,
    pub rx_opus_bytes: u64,
    pub rx_sequence_gaps: u64,
    pub rx_duplicates: u64,
    pub rx_reordered: u64,
    pub rx_late: u64,
    pub decoded_frames: u64,
    pub plc_frames: u64,
    pub jitter_ms: f64,
    /// Number of actually decoded samples with absolute amplitude above 128.
    pub active_decoded_samples: u64,
    pub peak_decoded_amplitude: u16,
    pub remote_tone_frames: u64,
}

/// Rejections are cumulative since probe start. Epoch and calibration age
/// describe the live context used by this layer at sampling time.
#[derive(Debug, Default, Serialize)]
pub struct LayerTelemetry {
    pub epoch: Option<u32>,
    pub calibration_age_ms: Option<u64>,
    pub authenticated: u64,
    pub delivered: u64,
    pub expired: u64,
    pub invalid: u64,
    pub replay: u64,
    pub overloaded: u64,
    pub paced: u64,
}

impl LayerTelemetry {
    fn since(initial: CircuitLayerMetrics, now: CircuitLayerMetrics) -> Self {
        let old = initial.flow;
        let new = now.flow;
        Self {
            epoch: now.epoch,
            calibration_age_ms: now.calibration_age.map(|d| d.as_millis() as u64),
            authenticated: new.authenticated - old.authenticated,
            delivered: new.delivered - old.delivered,
            expired: new.expired - old.expired,
            invalid: new.invalid - old.invalid,
            replay: new.replay - old.replay,
            overloaded: new.overloaded - old.overloaded,
            paced: new.paced - old.paced,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ToneReport {
    pub schema: u8,
    pub run_id: String,
    pub side: &'static str,
    pub local_source: SourceKind,
    pub remote_source: Option<SourceKind>,
    pub expected_remote_hz: Option<u32>,
    pub planned_frames: u64,
    pub refresh_interval_ms: u64,
    pub endpoint_flow: LayerTelemetry,
    pub relay_hop: LayerTelemetry,
    pub local_hop_rtt_ms: f64,
    pub max_rx_gap_ms: u64,
    pub min_handoff_lifetime_us: Option<u64>,
    pub source_samples: Option<u64>,
    pub consumed_source_samples: Option<u64>,
    pub padded_samples: u64,
    /// Both peers matched a sample of the other endpoint's media to an admitted local Opus packet.
    pub bidirectional_packet_receipts: bool,
    pub elapsed_ms: u64,
    #[serde(flatten)]
    pub counts: Counters,
    pub remote_tx_packets: Option<u64>,
    pub rx_missing_after_admission: Option<u64>,
    pub local_signal_verified: bool,
    pub remote_signal_verified: Option<bool>,
    pub passed: bool,
}

impl ToneReport {
    fn sample_layers(
        &mut self,
        endpoint: &CircuitEndpoint,
        initial: (CircuitLayerMetrics, CircuitLayerMetrics),
    ) {
        let (inner, hop) = endpoint.layer_metrics();
        self.endpoint_flow = LayerTelemetry::since(initial.0, inner);
        self.relay_hop = LayerTelemetry::since(initial.1, hop);
        self.local_hop_rtt_ms = endpoint.sender().rtt().as_secs_f64() * 1000.;
    }
}

struct Journal(Option<BufWriter<File>>);

impl Journal {
    fn new(path: Option<&Path>) -> Result<Self> {
        let file = path
            .map(|path| {
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                options.open(path).map(BufWriter::new)
            })
            .transpose()
            .context("create new telemetry journal")?;
        Ok(Self(file))
    }

    fn write(
        &mut self,
        event: &'static str,
        status: &'static str,
        report: &ToneReport,
    ) -> Result<()> {
        #[derive(Serialize)]
        struct Entry<'a> {
            event: &'static str,
            status: &'static str,
            #[serde(flatten)]
            report: &'a ToneReport,
        }
        if let Some(file) = &mut self.0 {
            serde_json::to_writer(
                &mut *file,
                &Entry {
                    event,
                    status,
                    report,
                },
            )?;
            file.write_all(b"\n")?;
            file.flush()?;
        }
        Ok(())
    }
}

// Goertzel evaluates one DFT bin. Both test frequencies span an integral
// number of cycles in 960 samples, independent of the decoder's phase delay.
fn tone_power(frame: &[i16; FRAME], hz: u32) -> f64 {
    let c = 2. * (std::f64::consts::TAU * hz as f64 / RATE as f64).cos();
    let (mut prev, mut older) = (0., 0.);
    for &s in frame {
        let next = f64::from(s) + c * prev - older;
        older = prev;
        prev = next;
    }
    prev * prev + older * older - c * prev * older
}

fn identify(pcm: &[i16; FRAME], expected: u32, other: u32) -> bool {
    let energy: f64 = pcm.iter().map(|&s| f64::from(s).powi(2)).sum();
    let target = tone_power(pcm, expected);
    energy > FRAME as f64 * 250_f64.powi(2)
        && 2. * target > 0.35 * FRAME as f64 * energy
        && target > 4. * tone_power(pcm, other)
}

fn ready(side: u8, source: SourceKind, frames: u64) -> Vec<u8> {
    let mut wire = READY.to_vec();
    wire.extend_from_slice(&[side, u8::from(source == SourceKind::File)]);
    wire.extend_from_slice(&frames.to_be_bytes());
    wire
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    version: u8,
    side: u8,
    tx: u64,
    verified: bool,
    heard: Option<(u64, [u8; 32])>,
}

struct Receiver {
    playout: Playout,
    seen: Vec<bool>,
    highest: Option<u64>,
    heard: Option<(u64, [u8; 32])>,
    last_unique_at: Instant,
}

impl Receiver {
    fn push(&mut self, data: &[u8], deadline: Instant, report: &mut ToneReport) -> Result<()> {
        let stats = &mut report.counts;
        ensure!(data.len() > 8, "truncated RTC frame");
        let seq = u64::from_be_bytes(data[..8].try_into()?);
        ensure!(seq < self.seen.len() as u64, "unexpected RTC sequence");
        if std::mem::replace(&mut self.seen[seq as usize], true) {
            stats.rx_duplicates += 1;
            return Ok(());
        }
        let now = Instant::now();
        self.playout.push(data, now, deadline)?;
        let remaining_us = deadline.saturating_duration_since(now).as_micros() as u64;
        report.min_handoff_lifetime_us = Some(
            report
                .min_handoff_lifetime_us
                .unwrap_or(u64::MAX)
                .min(remaining_us),
        );
        report.max_rx_gap_ms = report
            .max_rx_gap_ms
            .max(now.duration_since(self.last_unique_at).as_millis() as u64);
        self.last_unique_at = now;
        if self.heard.is_none() && seq.is_multiple_of(10) {
            self.heard = Some((seq, Sha256::digest(data).into()));
        }
        stats.rx_packets += 1;
        stats.rx_opus_bytes += (data.len() - 8) as u64;
        if self.highest.is_some_and(|max| seq < max) {
            stats.rx_reordered += 1;
        }
        let max = seq.max(self.highest.unwrap_or(0));
        self.highest = Some(max);
        stats.rx_sequence_gaps = max + 1 - stats.rx_packets;
        Ok(())
    }

    fn render(&mut self, report: &mut ToneReport, local_hz: u32) -> Result<()> {
        let before = self.playout.stats();
        if self
            .playout
            .next
            .is_some_and(|seq| seq >= report.planned_frames)
        {
            return Ok(());
        }
        let mut pcm = [0; FRAME];
        self.playout.render(Instant::now(), &mut pcm)?;
        let after = self.playout.stats();
        let stats = &mut report.counts;
        stats.decoded_frames = after.played;
        stats.rx_late = after.late;
        stats.plc_frames = after.gaps;
        stats.jitter_ms = after.jitter_us / 1000.;
        if after.played > before.played {
            for s in &pcm {
                let amplitude = s.unsigned_abs();
                stats.peak_decoded_amplitude = stats.peak_decoded_amplitude.max(amplitude);
                stats.active_decoded_samples += u64::from(amplitude > 128);
            }
            if report
                .expected_remote_hz
                .is_some_and(|hz| identify(&pcm, hz, local_hz))
            {
                stats.remote_tone_frames += 1;
            }
        }
        Ok(())
    }
}

/// Run both endpoints concurrently. A accepts raw 48 kHz mono signed
/// little-endian 16-bit PCM. B sends the reference tone. With no file A
/// sends its complementary tone. The caller treats passed=false as failure.
pub async fn run(
    endpoint: &mut CircuitEndpoint,
    side: CircuitSide,
    duration: Duration,
    pcm: Option<&Path>,
    telemetry: Option<&Path>,
) -> Result<ToneReport> {
    ensure!(
        duration.subsec_nanos() == 0 && (1..=220).contains(&duration.as_secs()),
        "duration must be 1..220 whole seconds"
    );
    let a = side == CircuitSide::Initiator;
    ensure!(a || pcm.is_none(), "PCM input belongs to endpoint A");
    let side_id = u8::from(!a);
    let (local_hz, remote_hz) = if a {
        (TONE_A, TONE_B)
    } else {
        (TONE_B, TONE_A)
    };
    let planned = duration.as_secs() * 50;
    // Two hop deadline conversions each consume the 400 ppm drift allowance.
    // Ten seconds accrue 8 ms across both hops, before RTT and processing.
    // Short trials rotate halfway through to exercise the same control path.
    let refresh_interval = (duration / 2).min(Duration::from_secs(10));
    let initial = endpoint.layer_metrics();
    let local_source = if pcm.is_some() {
        SourceKind::File
    } else {
        SourceKind::Tone
    };
    let mut source = Source::new(pcm, local_hz, planned)?;
    let mut journal = Journal::new(telemetry)?;
    let mut report = ToneReport {
        schema: 1,
        run_id: endpoint.id().0.iter().map(|n| format!("{n:02x}")).collect(),
        side: if a { "A" } else { "B" },
        local_source,
        remote_source: None,
        expected_remote_hz: None,
        planned_frames: planned,
        refresh_interval_ms: refresh_interval.as_millis() as u64,
        endpoint_flow: LayerTelemetry::default(),
        relay_hop: LayerTelemetry::default(),
        local_hop_rtt_ms: 0.,
        min_handoff_lifetime_us: None,
        max_rx_gap_ms: 0,
        source_samples: source.samples(),
        consumed_source_samples: source.samples().map(|_| 0),
        padded_samples: 0,
        bidirectional_packet_receipts: false,
        elapsed_ms: 0,
        counts: Counters::default(),
        remote_tx_packets: None,
        rx_missing_after_admission: None,
        local_signal_verified: false,
        remote_signal_verified: None,
        passed: false,
    };
    let control = endpoint.control();
    let hop_control = endpoint.hop_control();
    let handshake = ready(side_id, local_source, planned);
    let run_result = tokio::time::timeout(duration + Duration::from_secs(18), async {
        let remote_ready = control.exchange(&handshake).await?;
        let remote_source = if remote_ready == ready(1-side_id, SourceKind::Tone, planned) {
            SourceKind::Tone
        } else {
            ensure!(!a && remote_ready == ready(0, SourceKind::File, planned), "RTC probe profile mismatch");
            SourceKind::File
        };
        report.remote_source = Some(remote_source);
        report.expected_remote_hz = (remote_source == SourceKind::Tone).then_some(remote_hz);
        let mut capture = Capture::new()?;
        let mut receiver = Receiver { playout: Playout::new()?, seen: vec![false;planned as usize], highest: None, heard: None, last_unique_at: Instant::now() };
        let tx = endpoint.sender();
        let mut input = [0;FRAME];
        let start = tokio::time::Instant::now();
        let mut media = interval_at(start, PERIOD);
        media.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut sample = interval_at(start+Duration::from_secs(1), Duration::from_secs(1));
        sample.set_missed_tick_behavior(MissedTickBehavior::Skip);
        report.sample_layers(endpoint,initial);
        journal.write("start","running",&report)?;
        let finished_sending = tokio::sync::Notify::new();
        let both_sent = async {
            loop {
                tokio::select! {
                    biased;
                    _ = finished_sending.notified() => break,
                    _ = tokio::time::sleep(refresh_interval) => {}
                }
                // Each endpoint initiated its own hop. Only A drives end-to-end
                // rotation. The opposite role participates in Core's control loop.
                hop_control.rotate_keys().await?;
                if a { control.rotate_keys().await?; }
            }
            let response = control.exchange(&[0x45, side_id]).await?;
            ensure!(response == [0x45, 1-side_id], "incorrect end-of-media receipt");
            Ok::<(), anyhow::Error>(())
        };
        tokio::pin!(both_sent);
        let mut admitted_samples: BTreeMap<u64,[u8;32]> = BTreeMap::new();
        let mut drain_until = None;
        loop {
            tokio::select! {
                _ = media.tick() => {
                    let captured = Instant::now();
                    if report.counts.tx_attempted < planned {
                        let samples = source.next_frame(&mut input)?;
                        if let Some(total) = &mut report.consumed_source_samples {
                            *total += samples as u64;
                            report.padded_samples += (FRAME-samples) as u64;
                        }
                        let sequence = report.counts.tx_attempted;
                        report.counts.tx_attempted += 1;
                        let sent = capture.offer_counted(&tx, &input, captured, |packet| {
                            if sequence.is_multiple_of(10) {
                                admitted_samples.insert(sequence, Sha256::digest(packet).into());
                            }
                        });
                        match sent {
                            Ok(n) => { report.counts.tx_packets+=1; report.counts.tx_opus_bytes+=n as u64; }
                            Err(e) if matches!(e.downcast_ref::<FlowError>(), Some(FlowError::QueueFull|FlowError::Expired|FlowError::Paced)) => { report.counts.tx_rejected+=1; }
                            Err(e) => return Err(e),
                        }
                        if report.counts.tx_attempted == planned {
                            finished_sending.notify_one();
                        }
                    }
                    receiver.render(&mut report, local_hz)?;
                    if drain_until.is_some_and(|end| captured >= end) { break; }
                }
                result = &mut both_sent, if drain_until.is_none() => {
                    result?;
                    drain_until = Some(Instant::now()+MAX_AGE+Duration::from_millis(250));
                }
                received = endpoint.recv_with_deadline() => {
                    let (data, deadline) = received?;
                    receiver.push(&data, deadline, &mut report)?;
                }
                _ = sample.tick() => {
                    report.elapsed_ms = start.elapsed().as_millis() as u64;
                    report.sample_layers(endpoint,initial);
                    if receiver.highest != Some(planned-1) && drain_until.is_none() {
                        report.max_rx_gap_ms = report.max_rx_gap_ms.max(receiver.last_unique_at.elapsed().as_millis() as u64);
                    }
                    journal.write("sample","running",&report)?;
                }
            }
        }
        report.elapsed_ms = start.elapsed().as_millis() as u64;
        if receiver.highest != Some(planned-1) {
            report.max_rx_gap_ms = report.max_rx_gap_ms.max(receiver.last_unique_at.elapsed().as_millis() as u64);
        }
        let stats = &report.counts;
        let content_ok = match remote_source {
            SourceKind::Tone => stats.remote_tone_frames * 10 >= stats.decoded_frames * 8,
            SourceKind::File => stats.active_decoded_samples >= FRAME as u64,
        };
        report.local_signal_verified = stats.decoded_frames * 10 >= planned * 8 && content_ok && report.max_rx_gap_ms <= 1000;
        let proof = Proof { version:1, side:side_id, tx:stats.tx_packets, verified:report.local_signal_verified, heard:receiver.heard };
        let remote: Proof = serde_json::from_slice(&control.exchange(&serde_json::to_vec(&proof)?).await?)?;
        ensure!(remote.version==1 && remote.side==1-side_id && remote.tx <= planned && remote.tx >= stats.rx_packets, "invalid remote RTC receipt");
        report.remote_tx_packets=Some(remote.tx);
        report.rx_missing_after_admission=Some(remote.tx-stats.rx_packets);
        report.remote_signal_verified=Some(remote.verified);
        let matched = remote.heard.is_some_and(|(sequence,digest)| admitted_samples.get(&sequence)==Some(&digest));
        let result = control.exchange(&[0x56, side_id, u8::from(matched)]).await?;
        ensure!(result.len()==3 && result[..2]==[0x56,1-side_id] && result[2]<=1, "invalid source acknowledgement");
        report.bidirectional_packet_receipts = matched && result[2]==1;
        report.passed = report.local_signal_verified && remote.verified && report.bidirectional_packet_receipts;
        Ok::<(), anyhow::Error>(())
    }).await;
    report.sample_layers(endpoint, initial);
    let outcome = run_result.map_err(anyhow::Error::from).and_then(|r| r);
    journal.write(
        "final",
        if outcome.is_ok() && report.passed {
            "passed"
        } else {
            "failed"
        },
        &report,
    )?;
    outcome?;
    // Give the queued reliable completion reply time to reach the initiator
    // before an embedding caller drops the owning circuit and both hop legs.
    tokio::time::sleep(Duration::from_millis(500)).await;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detector_rejects_silence_and_local_loopback() {
        let mut pcm = [0; FRAME];
        assert!(!identify(&pcm, TONE_A, TONE_B));
        Source::new(None, TONE_B, 1)
            .unwrap()
            .next_frame(&mut pcm)
            .unwrap();
        assert!(!identify(&pcm, TONE_A, TONE_B));
        assert!(identify(&pcm, TONE_B, TONE_A));
    }
}
