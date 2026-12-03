use super::*;
use lp2ln_core_v2::flow::{LocalBatch, LocalDatagramOptions};
use tokio::task::JoinSet;

/// Fixed IPv4 localhost addresses. Measures unique application observations of the
/// separately authenticated Linux UDP socket. Run the same fixture on both revisions.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "opt-in protected loopback throughput measurement"]
async fn protected_udp_rate() {
    let pairs = std::env::var("LP2LN_LOCAL_PAIRS").map_or(1, |s| s.parse().unwrap());
    assert!((1..=16).contains(&pairs));
    const SECONDS: u64 = 4;
    const GROUP: usize = 32;
    let mut nodes = Vec::new();
    let mut flows = Vec::new();
    for _ in 0..pairs {
        let a = dialer().await;
        let (b, addr) = listener(true).await;
        let (tx, rx) = open(&a, &b, addr).await;
        let opts = LocalDatagramOptions {
            receive_buffer_bytes: 4 * 1024 * 1024,
            packets_per_second: 5_000_000,
        };
        flows.push(
            tokio::try_join!(
                tx.into_local_datagrams_with_receive_groups(opts, 4),
                rx.into_local_datagrams_with_receive_groups(opts, 4)
            )
            .unwrap(),
        );
        nodes.extend([a, b]);
    }
    let mut writers = JoinSet::new();
    let mut readers = JoinSet::new();
    let mut send_flows = Vec::new();
    let start = Instant::now() + Duration::from_millis(250);
    let end = start + Duration::from_secs(SECONDS);
    for (tx, mut rx) in flows {
        let sender = tx.sender();
        send_flows.push(tx);
        writers.spawn_blocking(move || {
            let mut bufs = [[0x5a_u8; 120]; GROUP];
            let mut admitted: u64 = 0;
            let mut group = GROUP;
            std::thread::sleep(start.saturating_duration_since(Instant::now()));
            while Instant::now() < end {
                for (i, buf) in bufs.iter_mut().take(group).enumerate() {
                    buf[..8].copy_from_slice(&(admitted + i as u64).to_be_bytes());
                }
                let expiry = Instant::now() + Duration::from_millis(250);
                let batch: [(&[u8], Instant); GROUP] =
                    std::array::from_fn(|i| (bufs[i].as_slice(), expiry));
                match sender.try_send_batch(&batch[..group]) {
                    Ok(()) => admitted += group as u64,
                    Err(FlowError::Paced | FlowError::QueueFull | FlowError::Expired) => continue,
                    Err(FlowError::TooLarge) if group > 1 => group /= 2,
                    Err(e) => panic!("local sender: {e}"),
                }
            }
            (admitted, group)
        });
        readers.spawn(async move {
            // Max admissions = local PPS budget * duration plus the first burst.
            let mut seen = vec![0_u64; (5_000_000 * SECONDS as usize + GROUP).div_ceil(64)];
            let mut batch = LocalBatch::default();
            let (mut active, mut delivered) = (0_u64, 0_u64);
            let drain = (end + Duration::from_millis(275)).into();
            while let Ok(count) = tokio::time::timeout_at(drain, rx.recv_into(&mut batch)).await {
                count.unwrap();
                let before_end = Instant::now() <= end;
                for (p, _) in batch.iter() {
                    assert_eq!((p.len(), p[119]), (120, 0x5a));
                    let seq = u64::from_be_bytes(p[..8].try_into().unwrap()) as usize;
                    let word = &mut seen[seq / 64];
                    let bit = 1 << (seq % 64);
                    assert_eq!(*word & bit, 0, "duplicate application sequence");
                    *word |= bit;
                    active += u64::from(before_end);
                    delivered += 1;
                }
            }
            let m = rx.metrics();
            assert_eq!(m.invalid + m.replay, 0);
            (active, delivered)
        });
    }
    let mut admitted = 0_u64;
    let mut min_group = GROUP;
    while let Some(row) = writers.join_next().await {
        let (n, group) = row.unwrap();
        admitted += n;
        min_group = min_group.min(group);
    }
    let (mut active, mut delivered) = (0, 0);
    while let Some(row) = readers.join_next().await {
        let (a, d) = row.unwrap();
        active += a;
        delivered += d;
    }
    assert!(delivered > 0 && delivered <= admitted);
    println!(
        "LOCAL_RATE pairs={pairs} seconds={SECONDS} payload=120 batch={min_group} admitted={admitted} received_before_end={active} received_after_drain={delivered} admitted_pps={} delivered_pps={}",
        admitted / SECONDS,
        active / SECONDS
    );
    drop(send_flows);
    for mut node in nodes {
        node.stop().await.unwrap();
    }
}
