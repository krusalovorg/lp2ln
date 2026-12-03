use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Trusted per-direction Core admission ceiling. Set above the offered rate
    /// when measuring processing capacity independently of token-bucket drops.
    pub flow_pps_ceiling: Option<u32>,
    #[serde(default = "setup_timeout")]
    pub setup_timeout_s: u64,
    pub peers: usize,
    pub flows_per_peer: usize,
    pub duration_s: u64,
    pub rounds: usize,
    pub duplex: bool,
    pub rekey_s: Option<u64>,
    pub workloads: Vec<Workload>,
}
fn setup_timeout() -> u64 {
    120
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Workload {
    pub payload_bytes: usize,
    pub target_pps: Option<u32>,
    pub bitrate_bps: Option<u64>,
    pub burst: usize,
    pub deadline_ms: u64,
    #[serde(default)]
    pub stream_bytes: u64,
    #[serde(default = "batch_default")]
    pub batch_send: bool,
    pub traffic_class: Option<String>,
    pub max_queue_ms: Option<u64>,
    pub scheduler_bps: Option<u64>,
    pub scheduler_burst_bytes: Option<u32>,
}

fn batch_default() -> bool {
    true
}

impl Workload {
    pub fn rate(&self) -> Result<f64> {
        let pps = match (self.target_pps, self.bitrate_bps) {
            (Some(p), None) => f64::from(p),
            (None, Some(b)) => b as f64 / (8.0 * self.payload_bytes as f64),
            _ => anyhow::bail!("set exactly one of target_pps or bitrate_bps"),
        };
        ensure!(
            pps == 0.0 && self.stream_bytes > 0 || (1.0..=5_000_000.0).contains(&pps),
            "invalid Flow PPS"
        );
        Ok(pps)
    }
}

impl Profile {
    pub fn ceiling(&self) -> Result<u32> {
        if let Some(rate) = self.flow_pps_ceiling {
            ensure!(
                (1..=5_000_000).contains(&rate),
                "invalid local Flow PPS ceiling"
            );
            return Ok(rate);
        }
        let mut rate = 10_000;
        for workload in &self.workloads {
            rate = rate.max(workload.rate()?.ceil() as u32);
        }
        Ok(rate)
    }

    pub fn validate(&self, relay: bool) -> Result<()> {
        self.ceiling()?;
        ensure!(
            (8..=240).contains(&self.setup_timeout_s),
            "setup timeout outside 8..=240 seconds"
        );
        ensure!((1..=4096).contains(&self.peers), "invalid peer pair count");
        ensure!(
            (1..=4).contains(&self.flows_per_peer),
            "Core permits four concurrent Flows per remote identity"
        );
        ensure!(
            (1..=86400).contains(&self.duration_s) && (1..=1000).contains(&self.rounds),
            "invalid duration or rounds"
        );
        ensure!(
            !self.workloads.is_empty() && self.workloads.len() <= self.flows_per_peer,
            "supply one or more workloads, up to flows_per_peer"
        );
        ensure!(
            !relay || self.peers * self.flows_per_peer <= 16,
            "one current relay has 32 hop slots, two per circuit"
        );
        let rekey = self.rekey_s.unwrap_or(0);
        ensure!(rekey <= 240, "rekey_s exceeds calibration interval");
        ensure!(
            relay || self.duration_s < 240 || rekey > 0,
            "a long direct run requires periodic rekey"
        );
        ensure!(
            !relay || self.duration_s <= 180,
            "use bounded relay rounds within circuit lifetime"
        );
        ensure!(
            self.peers * self.flows_per_peer * self.rounds <= 250_000,
            "report has too many rows"
        );
        for w in &self.workloads {
            ensure!(
                (16..=4096).contains(&w.payload_bytes),
                "payload must fit sequence and timestamp fields"
            );
            ensure!((1..=32).contains(&w.burst), "burst outside 1..=32");
            ensure!(
                (1..=2000).contains(&w.deadline_ms),
                "deadline outside 1..=2000 ms"
            );
            ensure!(
                !relay || w.stream_bytes == 0,
                "bulk streams currently require direct routes"
            );
            w.rate()?;
            if let Some(name) = &w.traffic_class {
                crate::scheduling::class(name)?;
            }
            if let Some(age) = w.max_queue_ms {
                ensure!(
                    w.traffic_class.is_some() && (1..=w.deadline_ms).contains(&age),
                    "invalid class queue age"
                );
            }
            if let Some(bps) = w.scheduler_bps {
                ensure!(
                    w.traffic_class.is_some() && (1..=8 * u64::from(u32::MAX)).contains(&bps),
                    "invalid scheduler bandwidth budget"
                );
            }
            if let Some(bytes) = w.scheduler_burst_bytes {
                ensure!(
                    w.traffic_class.is_some() && (w.payload_bytes as u32..=65536).contains(&bytes),
                    "invalid scheduler burst budget"
                );
            }
        }
        Ok(())
    }

    pub fn workload(&self, flow: usize) -> &Workload {
        &self.workloads[flow % self.workloads.len()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profiles_match_runtime_capabilities_and_resources() {
        let mut p: Profile =
            serde_json::from_str(include_str!("../../../tools/wan-profiles/interactive.json"))
                .unwrap();
        assert!(p.validate(true).is_ok());
        p.peers = 17;
        assert!(p.validate(true).is_err());
        assert!(p.validate(false).is_ok());
        p.workloads[0].traffic_class = Some("unbounded".into());
        assert!(p.validate(false).is_err());
        let mixed: Profile =
            serde_json::from_str(include_str!("../../../tools/wan-profiles/mixed.json")).unwrap();
        assert!(mixed.validate(false).is_ok());
        assert!(mixed.validate(true).is_err());
    }
}
