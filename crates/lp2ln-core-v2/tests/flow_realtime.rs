use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lp2ln_core_v2::crypto::NodeKeypair;
use lp2ln_core_v2::event_core::prelude::{CoreEvent, TransportEvent};
use lp2ln_core_v2::flow::{Flow, FlowError, FlowSender};
use lp2ln_core_v2::logger::LoggerOptions;
use lp2ln_core_v2::node::{NodeBuilder, NodeOptions, NodeRuntime};
use lp2ln_core_v2::transport::quic::{QuicTransport, QuicTransportOptions};
use lp2ln_core_v2::{Packet, PeerId};

const PROTOCOL: u16 = 0xff81;
const MAX_WAIT: Duration = Duration::from_secs(12);

#[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
#[path = "flow_realtime/local_rate.rs"]
mod local_rate;

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn mixed_streams_control_and_scheduled_datagrams() {
    use lp2ln_core_v2::flow::{
        DatagramRequirements, Dispatch, FlowScheduler, RoutingPolicy, TrafficClass,
    };
    let (b_node, addr) = listener(true).await;
    let a_node = dialer().await;
    for policy in [RoutingPolicy::RelayOnly, RoutingPolicy::MultiHopRequired] {
        let err = a_node
            .open_direct_flow(&b_node.peer_id().into(), addr, PROTOCOL, policy)
            .await
            .err()
            .unwrap();
        assert_eq!(
            err.downcast_ref::<FlowError>(),
            Some(&FlowError::Unsupported)
        );
    }
    let (a, b) = open(&a_node, &b_node, addr).await;
    let (mut second, mut second_rx) = open(&a_node, &b_node, addr).await;
    let (a, b) = tokio::try_join!(a.into_stream_session(), b.into_stream_session()).unwrap();
    let mut b = b;
    let (bulk_a, bulk_b) = tokio::try_join!(a.open_stream(), b.accept_stream()).unwrap();
    let (other_a, other_b) = tokio::try_join!(a.open_stream(), b.accept_stream()).unwrap();
    let (mut writer, _) = bulk_a.split();
    let (_, mut reader) = bulk_b.split();
    let (_, mut reply_reader) = other_a.split();
    let (mut reply_writer, _) = other_b.split();
    let ctrl_a = a.flow().control();
    let ctrl_b = b.flow().control();
    let limits = DatagramRequirements {
        class: TrafficClass::LatencySensitive,
        max_payload: 120,
        max_queue_age: Duration::from_secs(1),
        max_packet_age: Duration::from_secs(2),
        bytes_per_second: 24_000,
        burst_bytes: 4096,
        queue_bytes: 4096,
    };
    let mut scheduler = FlowScheduler::new(2, 8192);
    assert_eq!(
        scheduler.attach(a.flow(), TrafficClass::Interactive, limits),
        Err(FlowError::Unsupported)
    );
    let hi = scheduler
        .attach(a.flow(), TrafficClass::LatencySensitive, limits)
        .unwrap();
    let low_limits = DatagramRequirements {
        class: TrafficClass::Background,
        ..limits
    };
    let lo = scheduler
        .attach(&second, TrafficClass::Background, low_limits)
        .unwrap();
    let t = Instant::now();
    for i in 0..14 {
        for lane in [lo, hi] {
            scheduler
                .enqueue(lane, &[i; 120], t, t + Duration::from_secs(2))
                .unwrap();
        }
    }
    assert_eq!(
        scheduler.enqueue(lo, &[0; 121], t, t + Duration::from_secs(1)),
        Err(FlowError::TooLarge)
    );
    for _ in 0..20 {
        if scheduler.enqueue(lo, &[99; 120], t, t + Duration::from_secs(2))
            == Err(FlowError::QueueFull)
        {
            break;
        }
    }
    assert_eq!(
        scheduler.enqueue(lo, &[99; 120], t, t + Duration::from_secs(2)),
        Err(FlowError::QueueFull)
    );
    let send = async {
        let mut first_low = None;
        for visit in 0..80 {
            match scheduler.dispatch() {
                Dispatch::Sent(id) if id == second.id() => {
                    first_low.get_or_insert(visit);
                }
                Dispatch::Sent(_) => {}
                Dispatch::Idle => break,
                other => panic!("unexpected admission {other:?}"),
            }
        }
        assert!(first_low.unwrap() < 5);
    };
    tokio::time::timeout(MAX_WAIT, async {
        tokio::join!(
            send,
            async {
                for seq in 0..128 {
                    writer.send(&vec![seq; 4096]).await.unwrap();
                }
                writer.finish().await.unwrap();
            },
            async {
                for seq in 0..128 {
                    assert_eq!(reader.recv().await.unwrap().unwrap(), vec![seq; 4096]);
                }
                assert!(reader.recv().await.unwrap().is_none());
            },
            async {
                reply_writer.send(b"independent stream").await.unwrap();
                reply_writer.finish().await.unwrap();
            },
            async {
                assert_eq!(
                    reply_reader.recv().await.unwrap().unwrap(),
                    b"independent stream"
                );
                assert!(reply_reader.recv().await.unwrap().is_none());
            },
            async {
                let (left, right) =
                    tokio::try_join!(ctrl_a.exchange(b"request"), ctrl_b.exchange(b"response"))
                        .unwrap();
                assert_eq!(left, b"response");
                assert_eq!(right, b"request");
            },
            async {
                let mut first = std::collections::BTreeSet::new();
                let mut background = std::collections::BTreeSet::new();
                for _ in 0..14 {
                    first.insert(b.recv().await.unwrap()[0]);
                }
                while background.len() < 14 {
                    let value = second_rx.recv().await.unwrap()[0];
                    if value < 14 {
                        background.insert(value);
                    }
                }
                assert_eq!(first, (0..14).collect());
                assert_eq!(background, (0..14).collect());
            }
        );
    })
    .await
    .unwrap();
    scheduler.detach(lo);
    let replacement = scheduler
        .attach(&second, TrafficClass::Background, low_limits)
        .unwrap();
    scheduler.detach(lo);
    let now = Instant::now();
    assert_eq!(
        scheduler.enqueue(lo, b"x", now, now + Duration::from_secs(1)),
        Err(FlowError::Closed)
    );
    assert_eq!(
        scheduler.enqueue(replacement, b"x", now - Duration::from_secs(2), now),
        Err(FlowError::Expired)
    );
    scheduler.detach(replacement);
    let t = Instant::now();
    scheduler
        .enqueue(hi, b"late", t, t + Duration::from_millis(5))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(
        scheduler.dispatch(),
        Dispatch::Dropped(a.flow().id(), FlowError::Expired)
    );
    second.close();
    a_node.stop().await.unwrap();
    b_node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordered_stream_limits_truncation_and_slot_recovery() {
    use lp2ln_core_v2::flow::STREAM_PAYLOAD;
    let (b_node, addr) = listener(true).await;
    let a_node = dialer().await;
    let (a, b) = open(&a_node, &b_node, addr).await;
    let (a, b) = tokio::try_join!(a.into_stream_session(), b.into_stream_session()).unwrap();
    tokio::time::timeout(MAX_WAIT, async {
        let mut active = Vec::new();
        for _ in 0..8 {
            active.push(tokio::try_join!(b.open_stream(), a.accept_stream()).unwrap());
        }
        let denied = b.open_stream().await.err().unwrap();
        assert_eq!(
            denied.downcast_ref::<FlowError>(),
            Some(&FlowError::QueueFull)
        );
        drop(active.pop());
        let (left, right) = tokio::try_join!(b.open_stream(), a.accept_stream()).unwrap();
        let (mut out, _) = left.split();
        let (_, mut input) = right.split();
        assert_eq!(
            out.send(&vec![0; STREAM_PAYLOAD + 1])
                .await
                .unwrap_err()
                .downcast_ref::<FlowError>(),
            Some(&FlowError::TooLarge)
        );
        out.send(b"partial transfer").await.unwrap();
        assert_eq!(input.recv().await.unwrap().unwrap(), b"partial transfer");
        drop(out);
        assert!(
            input.recv().await.is_err(),
            "bare FIN accepted as complete transfer"
        );
    })
    .await
    .unwrap();
    a_node.stop().await.unwrap();
    b_node.stop().await.unwrap();
}

fn options() -> NodeOptions {
    let mut opts = NodeOptions::empty()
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
    opts
}

async fn listener(enable: bool) -> (NodeRuntime, SocketAddr) {
    listener_at(enable, "127.0.0.1:0".parse().unwrap()).await
}

async fn listener_at(enable: bool, address: SocketAddr) -> (NodeRuntime, SocketAddr) {
    listener_with_rate(enable, address, 10_000).await
}

async fn listener_with_rate(
    enable: bool,
    address: SocketAddr,
    rate: u32,
) -> (NodeRuntime, SocketAddr) {
    let config = QuicTransportOptions {
        enable_realtime_flows: enable,
        ..Default::default()
    };
    let mut node = NodeBuilder::new()
        .add_transport(Arc::new(
            QuicTransport::new_listener(None, config)
                .with_flow_packets_per_second(rate)
                .unwrap(),
        ))
        .build(options().with_listen("quic", address))
        .unwrap();
    let mut events = node.core_bus().subscribe_events();
    node.start().await.unwrap();
    let bound = tokio::time::timeout(MAX_WAIT, async {
        loop {
            if let CoreEvent::Transport(TransportEvent::Ready(ready)) = events.recv().await.unwrap()
                && let Some(bound) = ready.listen_addr
            {
                return bound;
            }
        }
    })
    .await
    .unwrap();
    (node, bound)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn remote_sender_cannot_raise_the_receivers_packet_budget() {
    let (receiver, addr) = listener_with_rate(true, "127.0.0.1:0".parse().unwrap(), 1).await;
    let sender = dialer_with_rate(200_000).await;
    let (a, mut b) = open(&sender, &receiver, addr).await;
    let start = Instant::now();
    let send = async {
        let tx = a.sender();
        for _ in 0..24 {
            let deadline = Instant::now() + Duration::from_secs(1);
            assert_eq!(tx.try_send_batch(&[(b"x".as_slice(), deadline); 8]), Ok(8));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let receive = async {
        let mut batch = Vec::new();
        while let Ok(result) =
            tokio::time::timeout(Duration::from_millis(600), b.recv_batch(&mut batch, 32)).await
        {
            result.unwrap();
        }
    };
    tokio::join!(send, receive);
    let metrics = b.metrics();
    assert!(metrics.authenticated <= 128 + start.elapsed().as_secs());
    assert!(metrics.authenticated >= 8 && metrics.overloaded > 0);
    assert_eq!(metrics.invalid + metrics.replay, 0);
    drop((a, b));
    sender.stop().await.unwrap();
    receiver.stop().await.unwrap();
}

async fn dialer() -> NodeRuntime {
    dialer_with_rate(10_000).await
}

async fn dialer_with_rate(rate: u32) -> NodeRuntime {
    let config = QuicTransportOptions {
        enable_realtime_flows: true,
        ..Default::default()
    };
    let mut node = NodeBuilder::new()
        .add_transport(Arc::new(
            QuicTransport::new_dial(config)
                .with_flow_packets_per_second(rate)
                .unwrap(),
        ))
        .build(options())
        .unwrap();
    node.start().await.unwrap();
    node
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn bounded_wan_batch_interoperates_with_single_datagrams_and_rekey() {
    use lp2ln_core_v2::flow::{FlowBatchError, MAX_DATAGRAM_BATCH};

    let (receiver, addr) = listener_at(true, "[::1]:0".parse().unwrap()).await;
    let sender = dialer_with_rate(1).await;
    let (a, mut b) = open(&sender, &receiver, addr).await;
    let tx = a.sender();
    let large = vec![2; tx.max_payload()];
    let oversized = vec![3; 4097];
    let expiry = Instant::now() + Duration::from_secs(2);
    let now = Instant::now();
    let record = (b"a".as_slice(), expiry);
    for (records, cause) in [
        (vec![record, (&oversized, expiry)], FlowError::TooLarge),
        (vec![record, (b"b", now)], FlowError::Expired),
        (vec![record; MAX_DATAGRAM_BATCH + 1], FlowError::TooLarge),
    ] {
        assert_eq!(
            tx.try_send_batch(&records),
            Err(FlowBatchError { admitted: 0, cause })
        );
    }
    assert_eq!(a.metrics().transport_admitted, 0);
    let mut batch = Vec::new();
    assert_eq!(b.recv_batch(&mut batch, 0).await, Err(FlowError::TooLarge));
    let stats_before = tx.udp_stats();
    assert_eq!(
        tx.try_send_batch(&[record, (&large, expiry), (b"xyz", expiry)]),
        Ok(3)
    );
    assert_eq!(
        tx.clone()
            .try_send_batch(&[record; MAX_DATAGRAM_BATCH])
            .unwrap_err()
            .cause,
        FlowError::Paced
    );
    let mut delivered = Vec::new();
    tokio::time::timeout(MAX_WAIT, async {
        while delivered.len() < 3 {
            let n = b.recv_batch(&mut batch, 2).await.unwrap();
            assert!((1..=2).contains(&n));
            for (bytes, deadline) in batch.drain(..) {
                assert!(deadline > Instant::now());
                delivered.push(bytes);
            }
        }
    })
    .await
    .unwrap();
    assert!(delivered.iter().any(|b| b.as_ref() == large));
    assert!(delivered.iter().any(|b| b.as_ref() == b"a"));
    assert!(delivered.iter().any(|b| b.as_ref() == b"xyz"));
    assert!(tx.udp_stats().tx_payload_bytes > stats_before.tx_payload_bytes);
    assert!(tx.udp_stats().tx_datagrams > stats_before.tx_datagrams);
    a.rotate_keys().await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    tx.try_send_batch(&[(b"new epoch", deadline), (b"two", deadline)])
        .unwrap();
    let mut last = [b.recv().await.unwrap(), b.recv().await.unwrap()];
    last.sort_unstable();
    assert_eq!(last[0].as_ref(), b"new epoch");
    assert_eq!(last[1].as_ref(), b"two");
    assert_eq!(b.metrics().invalid + b.metrics().replay, 0);
    drop((a, b));
    sender.stop().await.unwrap();
    receiver.stop().await.unwrap();
}

async fn open(a: &NodeRuntime, b: &NodeRuntime, address: SocketAddr) -> (Flow, Flow) {
    b.authorize_realtime_peer(&PeerId::from(a.peer_id()), PROTOCOL)
        .unwrap();
    let peer = PeerId::from(b.peer_id());
    let (a, b) = tokio::time::timeout(MAX_WAIT, async {
        tokio::join!(
            a.open_realtime_flow(&peer, address, PROTOCOL),
            b.accept_realtime_flow()
        )
    })
    .await
    .unwrap();
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.id(), b.id());
    assert_eq!(a.protocol(), PROTOCOL);
    assert_eq!(a.link().peer, peer);
    assert!(a.link().capabilities.unordered_realtime && b.link().capabilities.ordered_control);
    (a, b)
}

async fn fire(
    tx: FlowSender,
    size: usize,
    n: u16,
    period: Duration,
    ttl: Duration,
    done: tokio::sync::oneshot::Sender<()>,
) {
    assert!(tx.max_payload() >= size, "MTU holds {}", tx.max_payload());
    let mut timer = tokio::time::interval(period);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    for seq in 0..n {
        timer.tick().await;
        let mut data = vec![0x42; size];
        data[..2].copy_from_slice(&seq.to_be_bytes());
        tx.try_send(&data, Instant::now() + ttl).unwrap();
    }
    let _ = done.send(());
}

async fn observe(
    rx: &mut Flow,
    size: usize,
    n: u16,
    ttl: Duration,
    done: tokio::sync::oneshot::Receiver<()>,
) -> usize {
    let mut seen = std::collections::BTreeSet::new();
    // A delayed sender tick is still an offer with a fresh deadline. A fixed
    // observation window from test startup could finish before all offers on
    // coarser platform timers. Drain for the original TTL after the last offer.
    let drain = async {
        done.await.unwrap();
        tokio::time::sleep(ttl).await
    };
    tokio::pin!(drain);
    tokio::time::timeout(MAX_WAIT, async {
        while seen.len() < usize::from(n) {
            let item = tokio::select! {
                _ = &mut drain => break,
                result = rx.recv() => result.unwrap(),
            };
            assert_eq!(item.len(), size);
            assert!(item[2..].iter().all(|&b| b == 0x42));
            let seq = u16::from_be_bytes(item[..2].try_into().unwrap());
            assert!(seq < n && seen.insert(seq));
        }
    })
    .await
    .expect("Flow generator and drain exceeded the test deadline");
    seen.len()
}

async fn duplex(
    a: &mut Flow,
    b: &mut Flow,
    size: usize,
    frames: u16,
    period: Duration,
    minimum: usize,
) {
    let a_tx = a.sender();
    let b_tx = b.sender();
    let ttl = Duration::from_millis(650);
    let (a_done, observe_a) = tokio::sync::oneshot::channel();
    let (b_done, observe_b) = tokio::sync::oneshot::channel();
    let (_, _, a_count, b_count) = tokio::join!(
        fire(a_tx, size, frames, period, ttl, a_done),
        fire(b_tx, size, frames, period, ttl, b_done),
        observe(a, size, frames, ttl, observe_b),
        observe(b, size, frames, ttl, observe_a),
    );
    eprintln!(
        "size={size} period_us={} min={minimum} observed={a_count}/{b_count}",
        period.as_micros()
    );
    assert!(a_count >= minimum && b_count >= minimum);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn bidirectional_flow_50_pps_bulk_and_rotation() {
    let (receiver, addr) = listener(true).await;
    let sender = dialer().await;
    let (mut a, mut b) = open(&sender, &receiver, addr).await;

    let legacy = sender.connect("quic", addr).await.unwrap();
    let source = sender.router().unwrap();
    let target_router = receiver.router().unwrap();
    let mut observed_bulk = target_router.subscribe_authenticated();
    let bulk = async {
        for id in 1..=240 {
            let packet = Packet {
                signature: None,
                data: vec![0x61; 64 * 1024],
                nodes: vec![],
                sender: sender.peer_id().into(),
                receiver: receiver.peer_id().into(),
                max_hops: 1,
                request_id: Some(id),
                chunk_stream_id: None,
                chunk_index: None,
                total_chunks: None,
                protocol_id: Some(lp2ln_core_v2::storage::block_transfer::BLOCK_PROTOCOL_ID),
            };
            source
                .send_to_session(legacy.clone(), packet)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
    };
    let bulk_receive = async {
        let mut ids = std::collections::BTreeSet::new();
        tokio::time::timeout(MAX_WAIT, async {
            while ids.len() < 240 {
                let item = observed_bulk.recv().await.unwrap();
                if item.packet.protocol_id
                    == Some(lp2ln_core_v2::storage::block_transfer::BLOCK_PROTOCOL_ID)
                {
                    assert_eq!(item.packet.data.len(), 64 * 1024);
                    assert!(ids.insert(item.packet.request_id.unwrap()));
                }
            }
        })
        .await
        .unwrap();
    };
    tokio::join!(
        bulk,
        bulk_receive,
        duplex(&mut a, &mut b, 60, 50, Duration::from_millis(20), 50)
    );
    for size in [120, 300, 1000] {
        duplex(&mut a, &mut b, size, 50, Duration::from_millis(20), 50).await;
    }
    let id = a.id();
    a.rotate_keys().await.unwrap();
    assert_eq!(a.id(), id);
    duplex(&mut a, &mut b, 1000, 400, Duration::from_millis(2), 395).await;
    eprintln!("counts_a={:?} counts_b={:?}", a.metrics(), b.metrics());
    assert_eq!(a.metrics().invalid + b.metrics().invalid, 0);
    assert_eq!(a.metrics().replay + b.metrics().replay, 0);
    sender.stop().await.unwrap();
    assert!(matches!(a.recv().await, Err(FlowError::Closed)));
    receiver.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deadlines_overload_and_shutdown_have_observable_outcomes() {
    let (receiver, addr) = listener(true).await;
    let sender = dialer().await;
    let (mut a, mut b) = open(&sender, &receiver, addr).await;
    assert_eq!(
        a.sender().try_send(b"stale", Instant::now()),
        Err(FlowError::Expired)
    );
    assert_eq!(
        a.sender().try_send(
            &vec![0; a.sender().max_payload() + 1],
            Instant::now() + Duration::from_secs(1)
        ),
        Err(FlowError::TooLarge)
    );
    // Keep the receiver idle long enough to shed a full burst after expiry.
    let tx = a.sender();
    for _ in 0..20 {
        for _ in 0..20 {
            let _ = tx.try_send(&[1; 300], Instant::now() + Duration::from_millis(350));
        }
        tokio::time::sleep(Duration::from_millis(4)).await;
    }
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(b.metrics().overloaded > 0);
    assert!(b.metrics().expired > 0);
    let receiver_budget = receiver.router().unwrap();
    assert_eq!(receiver_budget.ingress_memory().ingress_bytes, 0);
    let deadline = Instant::now() + Duration::from_secs(1);
    tx.try_send(b"still live", deadline).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), b.recv())
            .await
            .unwrap()
            .unwrap(),
        b"still live".as_slice()
    );
    a.close();
    assert_eq!(tx.try_send(b"closed", deadline), Err(FlowError::Closed));
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), b.recv())
            .await
            .unwrap(),
        Err(FlowError::Closed)
    ));
    sender.stop().await.unwrap();
    receiver.stop().await.unwrap();
    assert_eq!(receiver_budget.ingress_memory().native_credit_bytes, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authorization_expected_peer_and_downgrade_fail_closed() {
    let (receiver, addr) = listener(true).await;
    let sender = dialer().await;
    let expected = PeerId::from(receiver.peer_id());
    let unrelated = PeerId::from(NodeKeypair::generate().peer_id());
    assert!(
        sender
            .open_realtime_flow(&expected, addr, PROTOCOL)
            .await
            .is_err()
    );
    receiver
        .authorize_realtime_peer(&PeerId::from(sender.peer_id()), PROTOCOL)
        .unwrap();
    assert!(
        sender
            .open_realtime_flow(&unrelated, addr, PROTOCOL)
            .await
            .is_err()
    );
    assert!(
        sender
            .open_realtime_flow(&expected, addr, PROTOCOL + 1)
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), receiver.accept_realtime_flow())
            .await
            .is_err()
    );
    let (legacy, legacy_addr) = listener(false).await;
    assert!(
        sender
            .open_realtime_flow(&PeerId::from(legacy.peer_id()), legacy_addr, PROTOCOL)
            .await
            .is_err()
    );
    assert!(sender.connect("quic", legacy_addr).await.is_ok());
    let (a, b) = open(&sender, &receiver, addr).await;
    drop((a, b));
    sender.stop().await.unwrap();
    receiver.stop().await.unwrap();
    legacy.stop().await.unwrap();
}

struct Shaper {
    addr: SocketAddr,
    active: Arc<std::sync::atomic::AtomicBool>,
    dropped: Arc<std::sync::atomic::AtomicU64>,
    reordered: Arc<std::sync::atomic::AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Shaper {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn shaper(server: SocketAddr, bps_per_direction: u64) -> Shaper {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use tokio::net::UdpSocket;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let active = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicU64::new(0));
    let reordered = Arc::new(AtomicU64::new(0));
    let task = tokio::spawn({
        let (active, dropped, reordered) = (active.clone(), dropped.clone(), reordered.clone());
        async move {
            let mut source = None;
            let mut pending = Vec::<(Instant, SocketAddr, Vec<u8>, u64)>::new();
            let mut timer = tokio::time::interval(Duration::from_millis(1));
            let mut buffer = vec![0; 65536];
            let mut number = 0_u64;
            let mut highest = 0;
            let mut available = [Instant::now(); 2];
            loop {
                tokio::select! {
                    packet = socket.recv_from(&mut buffer) => {
                        let (n, from) = packet.unwrap();
                        let target = if from == server {
                            let Some(client) = source else { continue; };
                            client
                        } else {
                            source = Some(from);
                            server
                        };
                        if !active.load(Ordering::Relaxed) {
                            socket.send_to(&buffer[..n], target).await.unwrap();
                            continue;
                        }
                        number += 1;
                        if number % 13 == 0 || pending.len() >= 128 {
                            dropped.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let delay = Duration::from_millis(5 + (number % 5) * 4);
                        let link = usize::from(from == server);
                        let start = Instant::now().max(available[link]);
                        if bps_per_direction > 0 {
                            available[link] = start + Duration::from_micros((n as u64 * 8_000_000).div_ceil(bps_per_direction));
                        }
                        pending.push((available[link].max(Instant::now()) + delay, target, buffer[..n].to_vec(), number));
                    }
                    _ = timer.tick() => {
                        let mut i = 0;
                        while i < pending.len() {
                            if pending[i].0 > Instant::now() { i += 1; continue; }
                            let (_, to, bytes, seq) = pending.swap_remove(i);
                            if seq < highest { reordered.fetch_add(1, Ordering::Relaxed); }
                            highest = highest.max(seq);
                            socket.send_to(&bytes, to).await.unwrap();
                        }
                    }
                }
            }
        }
    });
    Shaper {
        addr,
        active,
        dropped,
        reordered,
        task,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn real_quic_duplex_with_transport_loss_jitter_and_reordering() {
    use std::sync::atomic::Ordering;
    let (receiver, addr) = listener(true).await;
    let sender = dialer().await;
    let network = shaper(addr, 500_000).await;
    let (mut a, mut b) = open(&sender, &receiver, network.addr).await;
    network.active.store(true, Ordering::Relaxed);
    duplex(&mut a, &mut b, 300, 75, Duration::from_millis(20), 54).await;
    eprintln!(
        "shaper_dropped={} shaper_reordered={}",
        network.dropped.load(Ordering::Relaxed),
        network.reordered.load(Ordering::Relaxed)
    );
    assert!(network.dropped.load(Ordering::Relaxed) > 0);
    assert!(network.reordered.load(Ordering::Relaxed) > 0);
    assert_eq!(a.metrics().invalid + b.metrics().invalid, 0);
    assert_eq!(a.metrics().replay + b.metrics().replay, 0);
    sender.stop().await.unwrap();
    receiver.stop().await.unwrap();
}

/// LP2LN_SOAK_SECONDS defaults to a twenty minute duplex run. One clock for
/// both endpoints permits latency measurements without cross-device clock bias.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "long-running M1 endurance test"]
async fn simultaneous_flow_endurance() {
    let seconds: u64 = std::env::var("LP2LN_SOAK_SECONDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1200);
    assert!((4..=1800).contains(&seconds));
    let (listener, addr) = listener(true).await;
    let sender = dialer().await;
    let audio = open(&sender, &listener, addr).await;
    let fast = open(&sender, &listener, addr).await;
    let start = Instant::now();
    let resources = tokio::spawn(async move {
        while start.elapsed().as_secs() < seconds {
            if let (Ok(status), Ok(stat)) = (
                std::fs::read_to_string("/proc/self/status"),
                std::fs::read_to_string("/proc/self/stat"),
            ) {
                let rss = status
                    .lines()
                    .find(|l| l.starts_with("VmRSS:"))
                    .unwrap_or("");
                let fields: Vec<_> = stat
                    .rsplit_once(") ")
                    .unwrap()
                    .1
                    .split_whitespace()
                    .collect();
                eprintln!(
                    "resource elapsed_s={} {rss} user_ticks={} sys_ticks={}",
                    start.elapsed().as_secs(),
                    fields[11],
                    fields[12]
                );
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });
    async fn endpoint(mut rx: Flow, start: Instant, seconds: u64, pps: u64, rotate: bool) {
        let tx = rx.sender();
        let send = async {
            let mut interval = tokio::time::interval(Duration::from_micros(1_000_000 / pps));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut offers = 0u64;
            while start.elapsed().as_secs() < seconds {
                interval.tick().await;
                let mut data = [0u8; 120];
                data[..8].copy_from_slice(&(start.elapsed().as_micros() as u64).to_be_bytes());
                data[8..16].copy_from_slice(&offers.to_be_bytes());
                let _ = tx.try_send(&data, Instant::now() + Duration::from_millis(180));
                offers += 1;
            }
            offers
        };
        let receive = async {
            let mut latency = [0u64; 2001];
            let mut received = 0;
            let mut jitter = 0.;
            let mut previous = None::<u64>;
            let mut rotation = 3;
            while start.elapsed() < Duration::from_secs(seconds) + Duration::from_millis(250) {
                if rotate && start.elapsed().as_secs() >= rotation {
                    rx.rotate_keys().await.unwrap();
                    rotation += 60;
                }
                if let Ok(result) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await
                {
                    let data = result.unwrap();
                    let sent = u64::from_be_bytes(data[..8].try_into().unwrap());
                    let age = start.elapsed().as_micros() as u64 - sent;
                    if let Some(old) = previous {
                        jitter += (age.abs_diff(old) as f64 - jitter) / 16.;
                    }
                    previous = Some(age);
                    latency[(age / 100).min(2000) as usize] += 1;
                    received += 1;
                }
            }
            let quantile = |p| {
                let mut cumulative = 0;
                latency
                    .iter()
                    .position(|&n| {
                        cumulative += n;
                        cumulative * 100 >= received * p
                    })
                    .unwrap()
                    * 100
                    + 100
            };
            eprintln!(
                "pps={pps} initiator={rotate} seconds={seconds} received={received} payload_Bps={} latency_us_upper={}/{}/{} jitter_us={jitter:.1} metrics={:?}",
                received * 120 / seconds,
                quantile(50),
                quantile(95),
                quantile(99),
                rx.metrics()
            );
            assert!(received > seconds * pps * 9 / 10);
            assert_eq!(rx.metrics().invalid + rx.metrics().replay, 0);
        };
        let (offered, _) = tokio::join!(send, receive);
        eprintln!("pps={pps} initiator={rotate} offered={offered}");
        // Keep peer alive until both terminal observation windows have elapsed.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    tokio::join!(
        endpoint(audio.0, start, seconds, 50, true),
        endpoint(audio.1, start, seconds, 50, false),
        endpoint(fast.0, start, seconds, 500, true),
        endpoint(fast.1, start, seconds, 500, false)
    );
    resources.abort();
    sender.stop().await.unwrap();
    listener.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn control_exchange_cancellation_and_revocation() {
    let (listener, addr) = listener(true).await;
    let client = dialer().await;
    let (x, y) = open(&client, &listener, addr).await;
    let (a, b) = (x.control(), y.control());
    assert!(a.exchange(&[0; 513]).await.is_err());
    let (left, right) = tokio::join!(a.exchange(b"left"), b.exchange(b"right"));
    assert_eq!(left.unwrap(), b"right");
    assert_eq!(right.unwrap(), b"left");
    listener
        .revoke_realtime_peer(&PeerId::from(client.peer_id()), PROTOCOL)
        .unwrap();
    assert!(
        client
            .open_realtime_flow(&PeerId::from(listener.peer_id()), addr, PROTOCOL)
            .await
            .is_err()
    );
    let task = tokio::spawn(async move { a.exchange(b"pending").await });
    tokio::task::yield_now().await;
    drop(y);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    drop(x);
    let router = listener.router().unwrap();
    client.stop().await.unwrap();
    listener.stop().await.unwrap();
    assert_eq!(router.ingress_memory().native_credit_bytes, 0);
}

#[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
#[tokio::test]
async fn local_group_auth_rekey_expiry_and_close() {
    let a = dialer().await;
    let (b, address) = listener(true).await;
    let (first, second) = open(&a, &b, address).await;
    let legacy = first.sender();
    let (aa, bb) = tokio::join!(first.into_local_datagrams(), second.into_local_datagrams());
    let (mut aa, mut bb) = (aa.unwrap(), bb.unwrap());
    let tx = aa.sender();
    let mut group = Vec::new();
    let bytes = [19; 120];
    let deadline = || Instant::now() + Duration::from_millis(150);
    assert_eq!(
        legacy.try_send(&bytes, deadline()),
        Err(FlowError::Unsupported)
    );
    assert_eq!(
        tx.try_send_batch(&[(&bytes, Instant::now())]),
        Err(FlowError::Expired)
    );
    for _ in 0..2 {
        tx.try_send_batch(&[(bytes.as_slice(), deadline()); 8])
            .unwrap();
        let mut count = 0;
        while count < 8 {
            tokio::time::timeout(MAX_WAIT, bb.recv_batch(&mut group))
                .await
                .unwrap()
                .unwrap();
            assert!(
                group
                    .iter()
                    .all(|(p, d)| **p == bytes[..] && *d > Instant::now())
            );
            count += group.len();
        }
        assert_eq!(count, 8);
        bb.sender().try_send_batch(&[(&bytes, deadline())]).unwrap();
        tokio::time::timeout(MAX_WAIT, aa.recv_batch(&mut group))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(group.len(), 1);
        aa.control().rotate_keys().await.unwrap();
    }
    tx.try_send_batch(&[(&bytes, Instant::now() + Duration::from_millis(8))])
        .unwrap();
    tokio::time::sleep(Duration::from_millis(15)).await;
    tx.try_send_batch(&[(&bytes, deadline())]).unwrap();
    tokio::time::timeout(MAX_WAIT, bb.recv_batch(&mut group))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(group.len(), 1);
    assert!(bb.metrics().expired > 0);
    drop(aa);
    assert_eq!(
        tx.try_send_batch(&[(&bytes, deadline())]),
        Err(FlowError::Closed)
    );
    tokio::time::timeout(MAX_WAIT, bb.recv_batch(&mut group))
        .await
        .unwrap()
        .unwrap_err();
    drop((bb, tx, legacy));
    a.stop().await.unwrap();
    b.stop().await.unwrap();
}

#[cfg(all(target_os = "linux", feature = "loopback-dataplane"))]
#[tokio::test]
async fn local_options_share_rate_limit_across_senders() {
    use lp2ln_core_v2::flow::{LocalBatch, LocalDatagramOptions};
    let a = dialer().await;
    let (b, address) = listener(true).await;
    let (left, right) = open(&a, &b, address).await;
    let policy = LocalDatagramOptions {
        receive_buffer_bytes: 64 * 1024,
        packets_per_second: 1,
    };
    let (left, right) = tokio::join!(
        left.into_local_datagrams_with_options(policy),
        right.into_local_datagrams_with_receive_groups(LocalDatagramOptions::default(), 4)
    );
    let (left, mut right) = (left.unwrap(), right.unwrap());
    let first = left.sender();
    let second = left.sender();
    let payload = [37; 120];
    let deadline = Instant::now() + Duration::from_millis(500);
    for len in 117..=120 {
        first
            .try_send_batch(&[(&payload[..len], deadline); 8])
            .unwrap();
    }
    assert_eq!(
        second.try_send_batch(&[(&payload, deadline)]),
        Err(FlowError::Paced)
    );
    let mut slab = LocalBatch::default();
    let mut n = 0;
    let mut lengths = [0; 4];
    while n < 32 {
        tokio::time::timeout(MAX_WAIT, right.recv_into(&mut slab))
            .await
            .unwrap()
            .unwrap();
        for (bytes, expiry) in slab.iter() {
            assert!((117..=120).contains(&bytes.len()));
            assert_eq!(bytes, &payload[..bytes.len()]);
            lengths[bytes.len() - 117] += 1;
            assert!(expiry > Instant::now());
            n += 1;
        }
    }
    assert_eq!(n, 32);
    assert_eq!(lengths, [8; 4]);
    assert_eq!(left.metrics().paced, 1);
    drop((left, right, first, second));
    a.stop().await.unwrap();
    b.stop().await.unwrap();
}

fn private_dialer(
    relay: &NodeRuntime,
    addr: SocketAddr,
) -> lp2ln_core_v2::flow::circuit::CircuitDialer {
    lp2ln_core_v2::flow::circuit::CircuitDialer::new(
        NodeKeypair::generate(),
        relay.peer_id().into(),
        addr,
        10_000,
    )
    .unwrap()
}

async fn relay_hop(
    client: &lp2ln_core_v2::flow::circuit::CircuitDialer,
    relay: &NodeRuntime,
) -> (Flow, Flow) {
    use lp2ln_core_v2::flow::circuit::CIRCUIT_PROTOCOL;
    relay
        .authorize_realtime_peer(&client.hop_peer_id(), CIRCUIT_PROTOCOL)
        .unwrap();
    tokio::time::timeout(MAX_WAIT, async {
        tokio::try_join!(client.open_hop(), relay.accept_realtime_flow())
    })
    .await
    .expect("relay hop timeout")
    .expect("authenticated relay hop")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn relay_circuit_authenticates_scoped_endpoints_rotates_and_closes_both_legs() {
    use lp2ln_core_v2::flow::circuit::*;
    use tokio_util::sync::CancellationToken;

    let (r, addr) = listener(true).await;
    let a = private_dialer(&r, addr);
    let b = private_dialer(&r, addr);
    let (ah, ra) = relay_hop(&a, &r).await;
    let (bh, rb) = relay_hop(&b, &r).await;
    let r_id = PeerId::from(r.peer_id());
    let a_hop_id = a.hop_peer_id();
    let b_hop_id = b.hop_peer_id();
    let a_id = CircuitIdentity::generate();
    let b_id = CircuitIdentity::generate();
    let (a_scoped, b_scoped) = (a_id.peer_id(), b_id.peer_id());
    assert_ne!(a_scoped, a_hop_id);
    assert_ne!(b_scoped, b_hop_id);
    let relay = CircuitRelay::new(CircuitLimits {
        burst_bytes: 256,
        ..Default::default()
    })
    .unwrap();
    let owner = relay.clone();
    let stop = CancellationToken::new();
    let cancel = stop.clone();
    let forward = tokio::spawn(async move {
        owner
            .serve(ra, rb, &a_hop_id, &b_hop_id, cancel)
            .await
            .unwrap()
    });
    let (left, right) = tokio::try_join!(
        CircuitEndpoint::connect(
            ah,
            &r_id,
            &a_id,
            &b_scoped,
            PROTOCOL,
            CircuitSide::Initiator
        ),
        CircuitEndpoint::connect(
            bh,
            &r_id,
            &b_id,
            &a_scoped,
            PROTOCOL,
            CircuitSide::Responder
        ),
    )
    .unwrap();
    let (mut left, mut right) = (left, right);
    assert_eq!(relay.active(), 1);
    assert_eq!(left.id(), right.id());
    assert_eq!(
        left.try_send(b"stale", Instant::now()),
        Err(FlowError::Expired)
    );
    assert_eq!(
        left.try_send(
            &vec![0; left.max_payload() + 1],
            Instant::now() + Duration::from_secs(1)
        ),
        Err(FlowError::TooLarge)
    );
    let ttl = Duration::from_secs(1);
    left.try_send(b"before rotate", Instant::now() + ttl)
        .unwrap();
    assert_eq!(
        &tokio::time::timeout(MAX_WAIT, right.recv())
            .await
            .unwrap()
            .unwrap()[..],
        b"before rotate"
    );
    tokio::try_join!(left.rotate_hop_keys(), right.rotate_hop_keys()).unwrap();
    left.rotate_keys().await.unwrap();
    let (lc, rc) = (left.control(), right.control());
    let (reply, request) =
        tokio::try_join!(lc.exchange(b"request"), rc.exchange(b"reply")).unwrap();
    assert_eq!(reply, b"reply");
    assert_eq!(request, b"request");
    right
        .try_send(b"after rotate", Instant::now() + ttl)
        .unwrap();
    assert_eq!(
        &tokio::time::timeout(MAX_WAIT, left.recv())
            .await
            .unwrap()
            .unwrap()[..],
        b"after rotate"
    );
    // Larger than the assigned circuit byte burst, but smaller than the hop
    // MTU. Drain a sentinel to prove that quota refusal preserves the route.
    left.try_send(&[0x5c; 256], Instant::now() + ttl).unwrap();
    left.try_send(b"sentinel", Instant::now() + ttl).unwrap();
    assert_eq!(
        &tokio::time::timeout(MAX_WAIT, right.recv())
            .await
            .unwrap()
            .unwrap()[..],
        b"sentinel"
    );
    stop.cancel();
    let stats = tokio::time::timeout(MAX_WAIT, forward)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (stats.left_rx, stats.right_rx, stats.left_tx, stats.right_tx),
        (3, 1, 1, 2)
    );
    assert_eq!(stats.end, RelayEnd::Cancelled);
    assert_eq!(stats.forwarded, 3);
    assert_eq!(stats.received, 4);
    assert_eq!(stats.dropped, 1);
    assert_eq!(stats.quota_drops, 1);
    assert_eq!(relay.active(), 0);
    assert_eq!(
        tokio::time::timeout(MAX_WAIT, left.recv()).await.unwrap(),
        Err(FlowError::Closed)
    );
    assert_eq!(
        tokio::time::timeout(MAX_WAIT, right.recv()).await.unwrap(),
        Err(FlowError::Closed)
    );
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    r.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn relay_circuit_refuses_unapproved_pair_and_wrong_endpoint_identity() {
    use lp2ln_core_v2::flow::circuit::*;
    use tokio_util::sync::CancellationToken;

    let (r, addr) = listener(true).await;
    let a = private_dialer(&r, addr);
    let b = private_dialer(&r, addr);
    let (ah, ra) = relay_hop(&a, &r).await;
    let (bh, rb) = relay_hop(&b, &r).await;
    let relay = CircuitRelay::new(Default::default()).unwrap();
    let (a_hop_id, b_hop_id) = (a.hop_peer_id(), b.hop_peer_id());
    assert!(
        relay
            .serve(ra, rb, &b_hop_id, &a_hop_id, CancellationToken::new())
            .await
            .is_err()
    );
    assert_eq!(relay.active(), 0);
    drop((ah, bh));

    let (ah, ra) = relay_hop(&a, &r).await;
    let (bh, rb) = relay_hop(&b, &r).await;
    let r_id = r.peer_id().into();
    let a_id = CircuitIdentity::generate();
    let b_id = CircuitIdentity::generate();
    let (a_scoped, wrong) = (a_id.peer_id(), CircuitIdentity::generate().peer_id());
    let stop = CancellationToken::new();
    let owner = relay.clone();
    let cancel = stop.clone();
    let forward = tokio::spawn(async move {
        owner
            .serve(ra, rb, &a_hop_id, &b_hop_id, cancel)
            .await
            .unwrap()
    });
    let (left, right) = tokio::join!(
        CircuitEndpoint::connect(ah, &r_id, &a_id, &wrong, PROTOCOL, CircuitSide::Initiator),
        CircuitEndpoint::connect(
            bh,
            &r_id,
            &b_id,
            &a_scoped,
            PROTOCOL,
            CircuitSide::Responder
        ),
    );
    assert!(left.is_err() && right.is_err());
    stop.cancel();
    assert_eq!(forward.await.unwrap().forwarded, 0);
    assert_eq!(relay.active(), 0);
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    r.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_circuit_privacy_requires_isolated_dialer() {
    use lp2ln_core_v2::flow::circuit::*;
    let (r, addr) = listener(true).await;
    let ordinary = dialer().await;
    let relay = r.peer_id().into();
    r.authorize_realtime_peer(&ordinary.peer_id().into(), CIRCUIT_PROTOCOL)
        .unwrap();
    let (hop, _accepted) = tokio::try_join!(
        ordinary.open_realtime_flow(&relay, addr, CIRCUIT_PROTOCOL),
        r.accept_realtime_flow()
    )
    .unwrap();
    let local = CircuitIdentity::generate();
    let remote = CircuitIdentity::generate().peer_id();
    let reason = CircuitEndpoint::connect(
        hop,
        &relay,
        &local,
        &remote,
        PROTOCOL,
        CircuitSide::Initiator,
    )
    .await
    .err()
    .expect("public hop admitted for private endpoint");
    assert!(reason.to_string().contains("dedicated relay dialer"));
    ordinary.stop().await.unwrap();
    r.stop().await.unwrap();
}
