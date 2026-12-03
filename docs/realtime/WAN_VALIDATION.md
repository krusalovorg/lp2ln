# WAN Flow validation

Base revision `9f39617f93ecd8c220f5e6efe130d10c93f6e572`. Local verification used the pinned Rust 1.100.0 toolchain. GitHub returned zero Actions runs and zero check runs for the merge SHA when queried on 3 December 2026.

| Check | Observation |
|---|---|
| Linux release workspace | `cargo build --locked --release --workspace` succeeded. The release suite below passed 307 tests with zero failures and three ignored. The ignored entries comprised an illustrative doctest and two opt-in measurements. Both measurement tests were run separately. |
| Endpoint security | Certified Noise identities, exporter binding, downgrade refusal, record tampering, nonce domains, replay, epoch overlap, authenticated next-epoch arrival before the control ACK, bounded resource refusal and shutdown covered by release tests. After the rekey change, three churn rounds delivered all 11,428 admitted records with 48 rotations. |
| Reliable streams and QoS | Independent bidirectional streams on one connection, authenticated end-of-stream, truncation refusal, slot recovery, class ceiling, stale producer handle rejection, queue deadline, control progress, concurrent bulk and background delivery passed. A busier mixed benchmark lost datagrams to expiry. |
| Relay and identity scope | Live three-node single-hop tests covered duplex application data, endpoint and hop rekey, wrong scoped identity, unauthorized pair, denial of a publicly configured hop for RelayOnly, quota refusal, cancellation and closed endpoints. Reservation tests covered node/peer exhaustion and release. |
| Simulated WAN | The deterministic QUIC loss/jitter/reorder test passed. A separate 10 s Linux netem trial used a new namespace, delay 20 ± 3 ms, loss 1% and reorder 5% with 50% correlation. The direct dialer received 495/500 remote admissions. The two relayed endpoints received 496/500 and 490/500. |
| Live direct WAN, Riga ↔ Paris | A ten-second duplex run on 3 December 2026 used one authenticated direct Flow. Riga received 494/494 Paris admissions and Paris received 500/500 Riga admissions. Both receiver reports had zero expiry, invalid records, replay, duplicates, reordering and overload. |
| Endurance | The separate release soak ran 120 s with simultaneous duplex 50 and 500 PPS Flows. All four receiving lanes had zero invalid, replay, expired and overload events. |
| Application regressions | Release suite passed the real Opus two-way encode/decode and 4 MiB durable file/hash check through rekey, legacy QUIC packet lifecycle, storage, and mixed legacy file/chat/control admission. |
| Scale | 1,000 direct Flow connections, 2,000 endpoint identities, 5,000/5,000 delivered at low rate. Relay scale has separate admission constraints. |
| Formatting and lint | All changed Rust files passed rustfmt. Full `cargo fmt --all --check` reported the same 37 pre-existing files on base and branch snapshots. Strict Linux workspace Clippy reported documentation-list errors in the unchanged magic-folder crate. The benchmark crate passed its separate strict lint check. |
| Debug workspace | An unoptimized Linux run under concurrent work missed the legacy QUIC matrix's 8 s cutoff and the RTC audible-frame threshold (112 frames). The same release targets passed with their delivery and playout assertions enabled. |

```sh
cargo test --locked --release --workspace --no-fail-fast \
  --features lp2ln-core-v2/packet-trace,lp2ln-core-v2/loopback-dataplane -- --test-threads=1
LP2LN_SOAK_SECONDS=120 cargo test --locked --release -p lp2ln-core-v2 \
  --features packet-trace,loopback-dataplane --test flow_realtime simultaneous_flow_endurance -- --ignored --nocapture
```

## Direct measurement between Riga and Paris

Paris dialed a listener in Riga. Both sides completed their reports and exchanged authenticated final counts. The workload targeted 50 PPS in each direction with a 120-byte synthetic payload, one record per offer and a 250 ms deadline.

| Direction | Offered | Admitted | Observed by receiver | Received PPS | Receiver QUIC RTT p50 / p99 |
|---|---:|---:|---:|---:|---:|
| Paris → Riga | 494 | 494 | 494 | 49.4 | 37.6 / 43.2 ms |
| Riga → Paris | 500 | 500 | 500 | 50.0 | 38.0 / 43.2 ms |

Paris generated six fewer offers than its nominal 500. The receivers accounted for every admitted application datagram. RTT values are upper histogram bin boundaries from the receiving endpoint's own QUIC connection. The two processes sampled their UDP counters over separate local intervals, including control traffic. This run establishes direct WAN delivery at the specified rate. [Direction-level counters from both endpoint reports](measurements/2026-12-03-riga-paris-direct.csv)

Amsterdam ↔ Paris, higher-rate WAN capacity, a matched LiveKit comparison, multi-hop, large relay fan-in and the five-million-PPS-per-core target remain open. Direct stream key renewal currently uses a fresh stream. The circuit gives its operator visibility into adjacent addresses and timings.

[Architecture and API](WAN_DATAPLANE.md) · [Protected local UDP](PROTECTED_LOOPBACK.md) · [QUIC DATAGRAM trials](WAN_DATAGRAMS.md) · [Relay CPU and forwarding costs](CIRCUITS.md) · [Two-VDS procedure and workload observations](WAN_BENCHMARKS.md)
