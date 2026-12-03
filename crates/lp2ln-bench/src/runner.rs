use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use lp2ln_core_v2::PeerId;
use lp2ln_core_v2::crypto::NodeKeypair;
use lp2ln_core_v2::flow::Flow;
use lp2ln_core_v2::flow::circuit::{
    CIRCUIT_PROTOCOL, CircuitDialer, CircuitEndpoint, CircuitIdentity, CircuitLimits, CircuitRelay,
    CircuitSide,
};
use lp2ln_core_v2::logger::LoggerOptions;
use lp2ln_core_v2::node::{NodeBuilder, NodeOptions, NodeRuntime};
use lp2ln_core_v2::transport::quic::{QuicTransport, QuicTransportOptions};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::identity;
use crate::profile::Profile;
use crate::traffic::{Lane, Observation, Pipe, exercise};

const BASE_PROTOCOL: u16 = 0xfe40;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Listen,
    Dial,
    Relay,
    Pair,
}

impl Role {
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "listen" => Ok(Self::Listen),
            "dial" => Ok(Self::Dial),
            "relay" => Ok(Self::Relay),
            "pair" => Ok(Self::Pair),
            _ => anyhow::bail!("unknown role"),
        }
    }

    fn is_relay(self) -> bool {
        matches!(self, Self::Pair | Self::Relay)
    }
}

fn address(base: SocketAddr, offset: usize) -> Result<SocketAddr> {
    ensure!(base.port() != 0, "use a dedicated nonzero benchmark port");
    let port = base
        .port()
        .checked_add(offset.try_into()?)
        .context("port range exceeds 65535")?;
    Ok(SocketAddr::new(base.ip(), port))
}

async fn node(
    identity: NodeKeypair,
    listen: Option<SocketAddr>,
    profile: &Profile,
) -> Result<Arc<NodeRuntime>> {
    let mut opts = NodeOptions::empty()
        .keypair(identity)
        .allow_unsigned_packets(false)
        .with_logger_options(
            LoggerOptions::new()
                .file_enabled(false)
                .show_debug(false)
                .show_info(false),
        );
    opts.enable_topology_maintenance = false;
    opts.lan_discovery.enabled = false;
    opts.experimental.content = false;
    opts.experimental.dht = false;
    opts.direct_upgrade.enabled = false;
    let config = QuicTransportOptions {
        enable_realtime_flows: true,
        max_idle_timeout_secs: profile.setup_timeout_s + 30,
        ..Default::default()
    };
    let transport = match listen {
        Some(addr) => {
            opts = opts.with_listen("quic", addr);
            QuicTransport::new_listener(Some(addr), config)
        }
        None => QuicTransport::new_dial(config),
    };
    let ceiling = profile.ceiling()?;
    let mut node = NodeBuilder::new()
        .add_transport(Arc::new(transport.with_flow_packets_per_second(ceiling)?))
        .build(opts)?;
    node.start().await?;
    if let Some(expected) = listen {
        tokio::time::timeout(Duration::from_secs(8), async {
            while node.bound_transport_addr("quic") != Some(expected) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("benchmark listener failed to bind requested address")?;
    }
    Ok(Arc::new(node))
}

type Lanes = Vec<(Lane, Pipe)>;

async fn direct(
    role: Role,
    nodes: &[Arc<NodeRuntime>],
    peers: &[PeerId],
    base: SocketAddr,
    profile: &Profile,
) -> Result<Lanes> {
    let mut tasks = JoinSet::new();
    let gate = Arc::new(Semaphore::new(8));
    for (peer, (node, id)) in nodes.iter().cloned().zip(peers.iter().cloned()).enumerate() {
        let addr = address(base, peer)?;
        let flows = profile.flows_per_peer;
        let gate = gate.clone();
        tasks.spawn(async move {
            let _slot = if role == Role::Dial {
                Some(gate.acquire_owned().await?)
            } else {
                None
            };
            let mut rows = vec![];
            for flow in 0..flows {
                let protocol = BASE_PROTOCOL + flow as u16;
                let f = match role {
                    Role::Listen => node.accept_realtime_flow().await?,
                    _ => node.open_realtime_flow(&id, addr, protocol).await?,
                };
                ensure!(
                    f.link().peer == id && f.protocol() == protocol,
                    "unexpected direct Flow"
                );
                rows.push((
                    Lane {
                        peer,
                        flow,
                        initiator: role == Role::Dial,
                    },
                    Pipe::Direct(f),
                ));
            }
            anyhow::Ok(rows)
        });
    }
    collect_lanes(tasks).await
}

async fn collect_lanes(mut tasks: JoinSet<Result<Lanes>>) -> Result<Lanes> {
    let mut lanes = vec![];
    while let Some(task) = tasks.join_next().await {
        lanes.extend(task??);
    }
    Ok(lanes)
}

// The authenticated setup record identifies which pinned pair owns this hop.
// The Paris operator independently supplies the same profile and peer manifest.
fn label(digest: &[u8; 32], peer: usize, flow: usize, right: bool) -> Vec<u8> {
    let mut record = digest.to_vec();
    record.extend_from_slice(&(peer as u32).to_be_bytes());
    record.extend_from_slice(&(flow as u16).to_be_bytes());
    record.push(u8::from(right));
    record
}

async fn pair(
    nodes: &[Arc<CircuitDialer>],
    relay: &PeerId,
    profile: &Profile,
    digest: &[u8; 32],
) -> Result<Lanes> {
    let mut tasks = JoinSet::new();
    let (pairs, remainder) = nodes.as_chunks::<2>();
    ensure!(remainder.is_empty(), "incomplete endpoint pair");
    for (peer, [a, b]) in pairs.iter().enumerate() {
        let (a, b) = (a.clone(), b.clone());
        let relay = relay.clone();
        let flows = profile.flows_per_peer;
        let digest = *digest;
        tasks.spawn(async move {
            let (ak, bk) = (CircuitIdentity::generate(), CircuitIdentity::generate());
            let (aid, bid) = (ak.peer_id(), bk.peer_id());
            let mut rows = vec![];
            for flow in 0..flows {
                let (left, right) = tokio::try_join!(a.open_hop(), b.open_hop())?;
                let (lc, rc) = (left.control(), right.control());
                let (ll, rl) = (
                    label(&digest, peer, flow, false),
                    label(&digest, peer, flow, true),
                );
                let (lr, rr) = tokio::try_join!(lc.exchange(&ll), rc.exchange(&rl))?;
                ensure!(lr == digest && rr == digest, "relay profile mismatch");
                let protocol = BASE_PROTOCOL + flow as u16;
                let (left, right) = tokio::try_join!(
                    CircuitEndpoint::connect(
                        left,
                        &relay,
                        &ak,
                        &bid,
                        protocol,
                        CircuitSide::Initiator
                    ),
                    CircuitEndpoint::connect(
                        right,
                        &relay,
                        &bk,
                        &aid,
                        protocol,
                        CircuitSide::Responder
                    )
                )?;
                rows.push((
                    Lane {
                        peer,
                        flow,
                        initiator: true,
                    },
                    Pipe::Circuit(left),
                ));
                rows.push((
                    Lane {
                        peer,
                        flow,
                        initiator: false,
                    },
                    Pipe::Circuit(right),
                ));
            }
            anyhow::Ok(rows)
        });
    }
    collect_lanes(tasks).await
}

async fn relay(
    server: &NodeRuntime,
    peers: &[PeerId],
    profile: &Profile,
    digest: &[u8; 32],
) -> Result<Value> {
    let service = Arc::new(CircuitRelay::new(CircuitLimits::default())?);
    let mut waiting = HashMap::<(usize, usize, bool), Flow>::new();
    let mut paired = std::collections::HashSet::new();
    let mut tasks = JoinSet::new();
    let count = profile.peers * profile.flows_per_peer;
    let setup = Instant::now();
    tokio::time::timeout(Duration::from_secs(profile.setup_timeout_s), async {
        for _ in 0..count * 2 {
            let f = server.accept_realtime_flow().await?;
            ensure!(
                f.protocol() == CIRCUIT_PROTOCOL,
                "unexpected relay protocol"
            );
            let meta = f.control().exchange(digest).await?;
            ensure!(
                meta.len() == 39 && meta[..32] == digest[..] && meta[38] < 2,
                "relay setup mismatch"
            );
            let peer = u32::from_be_bytes(meta[32..36].try_into()?) as usize;
            let flow = u16::from_be_bytes(meta[36..38].try_into()?) as usize;
            let right = meta[38] == 1;
            ensure!(
                peer < profile.peers
                    && flow < profile.flows_per_peer
                    && !paired.contains(&(peer, flow)),
                "invalid circuit slot"
            );
            ensure!(
                f.link().peer == peers[2 * peer + usize::from(right)],
                "identity does not own this circuit slot"
            );
            if let Some(other) = waiting.remove(&(peer, flow, !right)) {
                let (left, right) = if right { (other, f) } else { (f, other) };
                let (a, b) = (peers[peer * 2].clone(), peers[peer * 2 + 1].clone());
                let service = service.clone();
                tasks.spawn(async move {
                    let stats = service
                        .serve(left, right, &a, &b, CancellationToken::new())
                        .await?;
                    let mut record = serde_json::to_value(stats)?;
                    record["peer"] = json!(peer);
                    record["flow"] = json!(flow);
                    anyhow::Ok(record)
                });
                paired.insert((peer, flow));
            } else {
                ensure!(
                    waiting.insert((peer, flow, right), f).is_none(),
                    "duplicated circuit slot"
                );
            }
        }
        anyhow::Ok(())
    })
    .await
    .context("relay setup deadline")??;
    ensure!(paired.len() == count, "incomplete circuit pairs");
    let setup_ms = setup.elapsed().as_millis() as u64;
    let mut circuits = vec![];
    tokio::time::timeout(Duration::from_secs(profile.duration_s + 35), async {
        while let Some(t) = tasks.join_next().await {
            circuits.push(t??);
        }
        anyhow::Ok(())
    })
    .await
    .context("circuits did not release before deadline")??;
    Ok(json!({"setup_ms":setup_ms,"circuits":circuits}))
}

async fn traffic(lanes: Lanes, profile: &Arc<Profile>, digest: [u8; 32]) -> Result<Vec<Value>> {
    let mut tasks = JoinSet::new();
    let mut schedulers = HashMap::new();
    let mut writers = JoinSet::new();
    for (lane, pipe) in lanes {
        let w = profile.workload(lane.flow);
        let queue = if let Some(name) = &w.traffic_class {
            let scheduler = schedulers
                .entry((lane.peer, lane.initiator))
                .or_insert_with(|| {
                    let scheduler = crate::scheduling::Scheduler::new(profile.flows_per_peer);
                    writers.spawn(scheduler.clone().run());
                    scheduler
                });
            Some(scheduler.attach(&pipe, w, name)?)
        } else {
            None
        };
        let profile = profile.clone();
        tasks.spawn(async move {
            let stats = exercise(pipe, lane, &profile, &digest, queue).await?;
            anyhow::Ok((lane, stats))
        });
    }
    let mut measured = vec![];
    while let Some(t) = tasks.join_next().await {
        measured.push(t??);
    }
    let mut rows = vec![];
    for (lane, s) in measured {
        rows.push(row(lane, s, profile)?);
    }
    Ok(rows)
}

fn row(lane: Lane, s: Observation, profile: &Profile) -> Result<Value> {
    ensure!(
        s.delivered <= s.remote_admitted && s.remote_delivered <= s.admitted,
        "endpoint counts disagree"
    );
    let seconds = profile.duration_s as f64;
    let bytes = profile.workload(lane.flow).payload_bytes;
    Ok(
        json!({"peer":lane.peer,"flow":lane.flow,"initiator":lane.initiator,"payload_bytes":bytes,
        "offered_pps":s.offered as f64/seconds,"tx_admitted_pps":s.admitted as f64/seconds,
        "rx_delivered_pps":s.delivered as f64/seconds,"rx_goodput_bps":s.delivered as f64*bytes as f64*8.0/seconds,
        "rx_missing_after_admission":s.remote_admitted-s.delivered,"observation":s}),
    )
}

pub async fn run(
    role: Role,
    dir: &Path,
    manifest: &Path,
    base: SocketAddr,
    profile: Arc<Profile>,
) -> Result<Vec<Value>> {
    profile.validate(role.is_relay())?;
    let (locals, remotes) = match role {
        Role::Relay => (1, 2 * profile.peers),
        Role::Pair => (2 * profile.peers, 1),
        _ => (profile.peers, profile.peers),
    };
    let peers = identity::manifest(manifest, remotes)?;
    let keys = (0..locals)
        .map(|i| identity::private(dir, i))
        .collect::<Result<Vec<_>>>()?;
    let mut ids: HashSet<_> = peers.iter().map(PeerId::as_str).collect();
    ensure!(
        keys.iter().all(|key| ids.insert(key.peer_id())),
        "each endpoint requires an independent identity"
    );
    let digest: [u8; 32] = Sha256::digest(serde_json::to_vec(&*profile)?).into();
    let mut rounds = vec![];
    for round in 0..profile.rounds {
        let began = Instant::now();
        let mut nodes = vec![];
        let mut dialers = vec![];
        for (i, key) in keys.iter().enumerate() {
            if role == Role::Pair {
                dialers.push(Arc::new(CircuitDialer::new(
                    key.clone(),
                    peers[0].clone(),
                    base,
                    profile.ceiling()?,
                )?));
                continue;
            }
            let listen = if matches!(role, Role::Listen | Role::Relay) {
                Some(address(base, i)?)
            } else {
                None
            };
            let n = node(key.clone(), listen, &profile).await?;
            if role == Role::Listen {
                for flow in 0..profile.flows_per_peer {
                    n.authorize_realtime_peer(&peers[i], BASE_PROTOCOL + flow as u16)?;
                }
            } else if role == Role::Relay {
                for id in &peers {
                    n.authorize_realtime_peer(id, CIRCUIT_PROTOCOL)?;
                }
            }
            nodes.push(n);
        }
        eprintln!("benchmark nodes ready for round {}", round + 1);
        let result = async {
            if role == Role::Relay {
                relay(&nodes[0], &peers, &profile, &digest).await
            } else {
                let lanes =
                    tokio::time::timeout(Duration::from_secs(profile.setup_timeout_s), async {
                        if role == Role::Pair {
                            pair(&dialers, &peers[0], &profile, &digest).await
                        } else {
                            direct(role, &nodes, &peers, base, &profile).await
                        }
                    })
                    .await
                    .context("Flow setup deadline")??;
                let setup_ms = began.elapsed().as_millis() as u64;
                Ok(json!({"setup_ms":setup_ms,"lanes":traffic(lanes,&profile,digest).await?}))
            }
        }
        .await;
        let cleanup = Instant::now();
        for dialer in dialers {
            dialer.shutdown().await?;
        }
        for n in nodes {
            n.stop().await?;
        }
        let mut result = result?;
        result["cleanup_ms"] = json!(cleanup.elapsed().as_millis() as u64);
        result["round"] = json!(round + 1);
        rounds.push(result);
        if round + 1 < profile.rounds && matches!(role, Role::Dial | Role::Pair) {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    Ok(rounds)
}
