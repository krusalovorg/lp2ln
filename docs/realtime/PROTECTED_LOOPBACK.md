# Protected Linux UDP throughput

The Linux-only `LocalDatagramFlow` path delivered a median **2,411,920 authenticated application datagrams/s** at saturation with eight independent peer pairs on this WSL2 host. Each receive is counted once. The receiver delivered 84.5–95.4% of socket admissions after the drain in these three trials. With four pairs and the same CPU set, the median was **1,810,944/s** and every admitted sequence reached its receiver in all three trials.

| Allowed logical CPUs | Independent pairs | origin/main median delivered PPS | Branch median delivered PPS | Change |
|---|---:|---:|---:|---:|
| 0–7 | 1 | 507,088 | 485,616 | −4.2% |
| 0–7 | 4 | 1,413,352 | 1,357,448 | −4.0% |
| 0–15 | 4 | 1,745,136 | 1,810,944 | +3.8% |
| 0–15 | 8 | 2,027,408 | 2,411,920 | +19.0% |

Both binaries used Rust 1.100.0 in release mode on an AMD Ryzen 7 5800X (8 physical cores, 16 logical CPUs). They shared the same local-only fixture, payload and affinity. `origin/main` was `9f39617f93ecd8c220f5e6efe130d10c93f6e572`. The branch binary included the WAN Flow changes and the rekey fix. The harness opened one fresh mutually authenticated Flow for each pair, negotiated the protected UDP socket, offered 120-byte application payloads in groups of 32 for four seconds per run, and used four receive groups and a 4 MiB receive-buffer request. Every record carried its own nonce, authentication tag, sequence number and 250 ms TTL. The 5M PPS sender ceiling per Flow was a local admission setting.

Senders and receivers shared the specified CPU set. Throughput divides the unique application observations before the end of the four-second window by four. A 275 ms drain after that window measures eventual delivery and detects missing sequences separately. Each receiver checked payload size, marker, sequence uniqueness, replay and invalid-record counters. Across each matrix row the trial order was main, branch, branch, main, main, branch. Short trials, host scheduling and the small sample count limit performance attribution. The historical 2.049M PPS figure has no hardware, concurrency or loss metadata in this checkout. Only the two revisions in this table share a verified harness. [All 24 trial counters](measurements/2026-12-03-protected-loopback.csv)

Run the branch fixture on a Linux host with at least 16 allowed logical CPUs:

```sh
cargo test --locked --release -p lp2ln-core-v2 --features packet-trace,loopback-dataplane --test flow_realtime --no-run
LP2LN_LOCAL_PAIRS=8 taskset -c 0-15 cargo test --locked --release -p lp2ln-core-v2 --features packet-trace,loopback-dataplane --test flow_realtime local_rate::protected_udp_rate -- --ignored --nocapture
```

For a paired comparison, copy only `tests/flow_realtime/local_rate.rs` and its conditional module declaration into an isolated checkout of the reference revision. Build both binaries before timing. Preserve the affinity, order, toolchain and flags. The matrix measures both endpoints on one physical host. The portable WAN path and the relay each have separate measurements. [WAN datagram A/B](WAN_DATAGRAMS.md) · [Single-hop relay](CIRCUITS.md)
