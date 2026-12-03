//! One finite, mutually authenticated Opus call through a pinned relay.
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use lp2ln_core_v2::PeerId;
use lp2ln_core_v2::crypto::NodeKeypair;
use lp2ln_core_v2::flow::Flow;
use lp2ln_core_v2::flow::circuit::{
    CIRCUIT_PROTOCOL, CircuitDialer, CircuitEndpoint, CircuitIdentity, CircuitLimits, CircuitRelay,
    CircuitSide, RelayEnd,
};
use lp2ln_core_v2::logger::LoggerOptions;
use lp2ln_core_v2::node::{NodeBuilder, NodeOptions, NodeRuntime};
use lp2ln_core_v2::transport::quic::{QuicTransport, QuicTransportOptions};
use serde_json::{Value, json};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

const PAIR_TIMEOUT: Duration = Duration::from_secs(120);
const RATE_LIMIT: u32 = 300;
const WAIT: &[u8] = b"lp2ln/rtc-probe/1/wait";
const START: &[u8] = b"lp2ln/rtc-probe/1/start";
const USAGE: &str = "lp2ln-rtc-probe init relay|a|b NEW_DIR
lp2ln-rtc-probe relay DIR A_HOP_PUB B_HOP_PUB BIND_IP:PORT SECONDS NEW_REPORT.json
lp2ln-rtc-probe a|b DIR RELAY_HOP_PUB OTHER_ENDPOINT_PUB RELAY_IP:PORT SECONDS NEW_REPORT.json
Select 1..=220 seconds. Share only hop.pub with the relay and endpoint.pub with the other endpoint.
LP2LN_RTC_PCM selects a mono 48 kHz signed 16-bit little-endian PCM file on A.
LP2LN_RTC_TELEMETRY selects a new local JSONL file on either endpoint.";

fn new_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    Ok(options.open(path)?)
}

fn init(role: &str, dir: &Path) -> Result<()> {
    ensure!(matches!(role, "relay" | "a" | "b"), "{USAGE}");
    #[cfg(unix)]
    let created =
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(dir);
    #[cfg(not(unix))]
    let created = fs::create_dir(dir);
    created.context("key directory must be new")?;
    let hop = NodeKeypair::generate();
    writeln!(new_file(&dir.join("hop.key"))?, "{}", hop.to_hex())?;
    writeln!(new_file(&dir.join("hop.pub"))?, "{}", hop.peer_id())?;
    if role != "relay" {
        let endpoint = CircuitIdentity::generate();
        writeln!(
            new_file(&dir.join("endpoint.key"))?,
            "{}",
            endpoint.to_private_record()
        )?;
        writeln!(
            new_file(&dir.join("endpoint.pub"))?,
            "{}",
            endpoint.peer_id()
        )?;
    }
    writeln!(new_file(&dir.join("role"))?, "{role}")?;
    Ok(())
}

fn pin(path: &Path) -> Result<PeerId> {
    let record = fs::read_to_string(path).context("open public pin file")?;
    let id = record.trim();
    ensure!(
        id.len() == 66
            && (id.starts_with("02") || id.starts_with("03"))
            && id
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "invalid public identity file"
    );
    Ok(PeerId::from(id))
}

fn local_hop(dir: &Path, role: &str) -> Result<NodeKeypair> {
    ensure!(
        fs::read_to_string(dir.join("role"))?.trim() == role,
        "key directory has a different role"
    );
    let record = fs::read_to_string(dir.join("hop.key"))?;
    let key = NodeKeypair::from_hex(record.trim())
        .map_err(|_| anyhow::anyhow!("invalid local hop key"))?;
    ensure!(
        pin(&dir.join("hop.pub"))?.as_str() == key.peer_id(),
        "local hop public/private mismatch"
    );
    Ok(key)
}

fn marker(seconds: u64) -> Vec<u8> {
    let mut tag = b"lp2ln/rtc-probe/1/ready".to_vec();
    tag.extend_from_slice(&seconds.to_be_bytes());
    tag
}

async fn hold_leg(hop: Flow, both: Arc<AtomicBool>, seconds: u64) -> Result<Flow> {
    let tag = marker(seconds);
    let ctrl = hop.control();
    loop {
        let ready = both.load(Ordering::Acquire);
        ensure!(
            ctrl.exchange(if ready { START } else { WAIT }).await? == tag,
            "RTC probe version or duration mismatch"
        );
        if ready {
            return Ok(hop);
        }
    }
}

async fn pair(server: &NodeRuntime, a: &PeerId, b: &PeerId, seconds: u64) -> Result<(Flow, Flow)> {
    let both = Arc::new(AtomicBool::new(false));
    let mut legs = JoinSet::new();
    let (mut seen_a, mut seen_b) = (false, false);
    for _ in 0..2 {
        let hop = server.accept_realtime_flow().await?;
        ensure!(
            hop.protocol() == CIRCUIT_PROTOCOL,
            "unexpected hop protocol"
        );
        let id = &hop.link().peer;
        if id == a && !seen_a {
            seen_a = true;
        } else if id == b && !seen_b {
            seen_b = true;
        } else {
            bail!("unexpected or duplicate incoming hop");
        }
        legs.spawn(hold_leg(hop, both.clone(), seconds));
    }
    both.store(true, Ordering::Release);
    let first = legs.join_next().await.context("missing first hop")???;
    let second = legs.join_next().await.context("missing second hop")???;
    Ok(if first.link().peer == *a {
        (first, second)
    } else {
        (second, first)
    })
}

async fn relay(
    key: NodeKeypair,
    a: PeerId,
    b: PeerId,
    address: SocketAddr,
    seconds: u64,
) -> Result<(bool, Value)> {
    ensure!(
        a != b && a.as_str() != key.peer_id() && b.as_str() != key.peer_id(),
        "roles require independent hop identities"
    );
    let mut options = NodeOptions::empty()
        .keypair(key)
        .allow_unsigned_packets(false)
        .with_logger_options(
            LoggerOptions::new()
                .file_enabled(false)
                .show_debug(false)
                .show_info(false),
        )
        .with_listen("quic", address);
    options.enable_topology_maintenance = false;
    options.lan_discovery.enabled = false;
    options.experimental.content = false;
    options.experimental.dht = false;
    options.direct_upgrade.enabled = false;
    let transport = QuicTransport::new_listener(
        Some(address),
        QuicTransportOptions {
            enable_realtime_flows: true,
            ..Default::default()
        },
    )
    .with_flow_packets_per_second(RATE_LIMIT)?;
    let mut node = NodeBuilder::new()
        .add_transport(Arc::new(transport))
        .build(options)?;
    node.start().await?;
    let result = async {
        node.authorize_realtime_peer(&a, CIRCUIT_PROTOCOL)?;
        node.authorize_realtime_peer(&b, CIRCUIT_PROTOCOL)?;
        tokio::time::timeout(Duration::from_secs(8), async {
            while node.bound_transport_addr("quic") != Some(address) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("relay bind deadline")?;
        println!("RTC_RELAY_READY");
        let (left, right) = tokio::time::timeout(PAIR_TIMEOUT, pair(&node, &a, &b, seconds))
            .await
            .context("pairing deadline")??;
        let service = CircuitRelay::new(CircuitLimits {
            max_circuits: 1,
            max_circuits_per_peer: 1,
            packets_per_second: RATE_LIMIT,
            bytes_per_second: 256 * 1024,
            lifetime: Duration::from_secs(seconds + 30),
            ..Default::default()
        })?;
        let stats = service
            .serve(left, right, &a, &b, CancellationToken::new())
            .await?;
        let ok = matches!(stats.end, RelayEnd::ControlClosed | RelayEnd::HopClosed)
            && stats.left_tx > 0
            && stats.right_tx > 0;
        Ok((ok, serde_json::to_value(stats)?))
    }
    .await;
    node.stop().await?;
    result
}

async fn endpoint(
    role: &str,
    dir: &Path,
    key: NodeKeypair,
    relay: PeerId,
    peer: PeerId,
    address: SocketAddr,
    seconds: u64,
) -> Result<(bool, Value)> {
    let scoped =
        CircuitIdentity::from_private_record(fs::read_to_string(dir.join("endpoint.key"))?.trim())?;
    ensure!(
        scoped.peer_id() == pin(&dir.join("endpoint.pub"))?,
        "local scoped public/private mismatch"
    );
    ensure!(
        key.peer_id() != peer.as_str()
            && key.peer_id() != scoped.peer_id().as_str()
            && peer != scoped.peer_id()
            && peer != relay
            && scoped.peer_id() != relay,
        "hop and endpoint public pins must be independent"
    );
    let dialer = CircuitDialer::new(key, relay.clone(), address, RATE_LIMIT)?;
    let result = async {
        let hop = dialer.open_hop().await?;
        let ctrl = hop.control();
        let tag = marker(seconds);
        tokio::time::timeout(PAIR_TIMEOUT, async {
            loop {
                match ctrl.exchange(&tag).await?.as_slice() {
                    START => return Ok::<(), anyhow::Error>(()),
                    WAIT => tokio::time::sleep(Duration::from_millis(250)).await,
                    _ => bail!("invalid relay pairing response"),
                }
            }
        })
        .await
        .context("other endpoint did not arrive")??;
        let side = if role == "a" {
            CircuitSide::Initiator
        } else {
            CircuitSide::Responder
        };
        // The first caller may have waited on the parked hop for two minutes.
        // Recalibrate both hop clocks before the timed media interval.
        hop.rotate_keys().await?;
        let mut circuit =
            CircuitEndpoint::connect(hop, &relay, &scoped, &peer, lp2ln_rtc::PROTOCOL, side)
                .await?;
        let pcm = std::env::var_os("LP2LN_RTC_PCM").map(PathBuf::from);
        let telemetry = std::env::var_os("LP2LN_RTC_TELEMETRY").map(PathBuf::from);
        ensure!(role == "a" || pcm.is_none(), "only A accepts LP2LN_RTC_PCM");
        let duration = Duration::from_secs(seconds);
        let report = tokio::time::timeout(
            duration + Duration::from_secs(24),
            lp2ln_rtc::circuit_probe::run(
                &mut circuit,
                side,
                duration,
                pcm.as_deref(),
                telemetry.as_deref(),
            ),
        )
        .await
        .context("media/confirmation deadline")??;
        // A receives the final authenticated result before closing. B keeps
        // the connection up for that reply until A has closed the circuit.
        if side == CircuitSide::Responder {
            tokio::time::timeout(Duration::from_secs(8), async {
                while circuit.recv().await.is_ok() {}
            })
            .await
            .context("peer closure deadline")?;
        }
        Ok((report.passed, serde_json::to_value(report)?))
    }
    .await;
    dialer.shutdown().await?;
    result
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [cmd, role, dir] = args.as_slice()
        && cmd == "init"
    {
        return init(role, dir.as_ref());
    }
    let [role, dir, one, two, addr, seconds, report_path] = args.as_slice() else {
        bail!("{USAGE}");
    };
    ensure!(matches!(role.as_str(), "relay" | "a" | "b"), "{USAGE}");
    let seconds: u64 = seconds.parse()?;
    ensure!((1..=220).contains(&seconds), "seconds must be 1..=220");
    let address: SocketAddr = addr.parse()?;
    ensure!(
        address.port() != 0 && (role == "relay" || !address.ip().is_unspecified()),
        "provide a usable address and nonzero port"
    );
    let dir = Path::new(dir);
    let key = local_hop(dir, role)?;
    let (one, two) = (pin(one.as_ref())?, pin(two.as_ref())?);
    let mut out = new_file(report_path.as_ref()).context("report path must be new")?;
    let result = if role == "relay" {
        relay(key, one, two, address, seconds).await
    } else {
        endpoint(role, dir, key, one, two, address, seconds).await
    };
    let document = match &result {
        Ok((ok, details)) => {
            json!({"schema":1,"role":role,"duration_s":seconds,"passed":ok,"details":details})
        }
        Err(_) => json!({"schema":1,"role":role,"duration_s":seconds,"passed":false}),
    };
    serde_json::to_writer_pretty(&mut out, &document)?;
    writeln!(out)?;
    ensure!(
        result?.0,
        "probe failed its duplex/quality criteria; inspect the report"
    );
    Ok(())
}
