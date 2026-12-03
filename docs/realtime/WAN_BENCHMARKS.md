# Running the WAN benchmark

`lp2ln-bench` runs finite, mutually authenticated workloads between pinned LP2LN identities. Each direct peer has its own runtime and each Flow uses a separate QUIC connection, Noise keys, replay window and ingress credits. On a relay run the Amsterdam process hosts both groups of independent dial-only endpoints. Each pair authenticates fresh scoped endpoint identities over the two authorized hops. Paris forwards the encrypted endpoint records. The operators must provision the same logical profile on both machines. The benchmark binds its own sockets and exits when the configured rounds finish.

## Provision two test hosts

Use an isolated account and test address on each Linux VDS. On both machines check out the same commit, record its SHA and build the pinned toolchain in release mode. The Ubuntu build environment needs a C toolchain, Rustup, Python 3 and the repository's native development packages (`libpcap-dev` and `libwayland-dev`). Run these from the checkout.

```sh
git rev-parse HEAD
rustup show active-toolchain
cargo build --locked --release -p lp2ln-bench
export BENCH="$PWD/target/release/lp2ln-bench"
export LAB="$HOME/lp2ln-bench-lab"
umask 077
mkdir -p "$LAB"
```

Authorize UDP 45800 from Amsterdam to the Paris test interface and allow return traffic. The direct role uses one consecutive Paris UDP port per peer pair starting at 45800. The single relay listens on one UDP port. Amsterdam uses ephemeral source ports. Keep the two tests sequential when using the same port. Use the existing management SSH connection to exchange public manifests. Set the SSH host aliases `paris-lab` and `amsterdam-lab` for the two operators in advance. Run key generation once with new directory names. Private `*.key` files stay on the host that generated them.

On Paris:

```sh
"$BENCH" init "$LAB/paris" 1
scp "$LAB/paris/public.json" amsterdam-lab:lp2ln-bench-lab/paris-public.json
```

On Amsterdam:

```sh
"$BENCH" init "$LAB/direct" 1
"$BENCH" init "$LAB/endpoints" 2
scp "$LAB/direct/public.json" paris-lab:lp2ln-bench-lab/direct-public.json
scp "$LAB/endpoints/public.json" paris-lab:lp2ln-bench-lab/endpoints-public.json
```

For N independent direct pairs, provision N identities on each host. For N relayed pairs, provision 2N hop identities on Amsterdam and one relay identity on Paris. Regenerate in a new directory when expanding. Local profile settings govern consent and load. A remote peer cannot configure the generator. Supply a literal address in `PARIS_TEST_IP` on both hosts and the interface name in `BENCH_IFACE` on the host being sampled. For IPv6, bracket the address in the socket argument. Use a fresh output directory per invocation. Start Paris first and then launch Amsterdam within the 120-second setup window.

### Direct WAN

Paris:

```sh
python3 tools/wan_bench.py run listen tools/wan-profiles/interactive.json "$LAB/paris" "$LAB/direct-public.json" "${PARIS_TEST_IP}:45800" "$LAB/direct-paris-01" --binary "$BENCH" --interface "$BENCH_IFACE"
```

Amsterdam:

```sh
python3 tools/wan_bench.py run dial tools/wan-profiles/interactive.json "$LAB/direct" "$LAB/paris-public.json" "${PARIS_TEST_IP}:45800" "$LAB/direct-amsterdam-01" --binary "$BENCH" --interface "$BENCH_IFACE"
```

### Single-hop relay

Paris:

```sh
python3 tools/wan_bench.py run relay tools/wan-profiles/interactive.json "$LAB/paris" "$LAB/endpoints-public.json" "${PARIS_TEST_IP}:45800" "$LAB/relay-paris-01" --binary "$BENCH" --interface "$BENCH_IFACE"
```

Amsterdam:

```sh
python3 tools/wan_bench.py run pair tools/wan-profiles/interactive.json "$LAB/endpoints" "$LAB/paris-public.json" "${PARIS_TEST_IP}:45800" "$LAB/relay-amsterdam-01" --binary "$BENCH" --interface "$BENCH_IFACE"
```

## Profiles and capacity

The JSON files under `tools/wan-profiles/` select the traffic pattern. `peers` counts independent endpoint pairs, `flows_per_peer` counts concurrent connections per pair, `rounds` rebuilds all sessions, and `duration_s` is the generator window. `duplex: false` selects initiator-to-responder application traffic. Each lane picks `workloads[flow_index % workloads.length]`. Set either `target_pps` or application `bitrate_bps` per sending lane. `burst` packets share a generation tick, `deadline_ms` controls authenticated expiry and `payload_bytes` includes the 16-byte sequence/timestamp header. The benchmark verifies payload length and contents at delivery. An oversized payload fails against the negotiated path MTU. To measure syscalls and sealing with identical burst arrivals, alternate `batch_send` true/false and hold `flow_pps_ceiling` fixed above the offered rate.

| Workload | Profile | What to vary |
|---|---|---|
| A, small packets | small-packets.json | Repeat at 32, 60, 80, 120, 256, 512, 1,000 B and just below the measured path payload ceiling. Sweep offered PPS on one lane and then several. |
| B, interactive | interactive.json | 50 PPS, 120 B, 20 ms generation interval, duplex. Test 60, 80, 160 and 300 B independently. |
| C, high bitrate | high-bitrate.json | 1,000 B, 8 Mbit/s payload, bursts of four. Vary deadline and burst together with observed queue time. |
| D, reliable bulk | bulk.json | A direct authenticated ordered stream. Change `stream_bytes` per sending direction, record size is up to 4,096 B. Receiver checks each record and authenticated FIN. |
| E, mixed | mixed.json | Concurrent short datagrams, higher bitrate datagrams, a lower-priority flow with bulk, and reliable control probes. Compare per-lane goodput and tails with dedicated runs. |
| F, churn | churn.json | Rebuild independent nodes, links and keys per round from provisioned identities. Change pairs, flows and rounds separately. Setup on a listening host includes waiting for the dialer. |
| F, concurrent peers | many-peers.json | 32 virtual endpoints on each host, one live session per pair and 5 PPS per sender. Change the number of identities separately from PPS. |
| F, independent sessions | thousand-peers.json | 1,000 peer pairs, one unidirectional application workload per duplex Flow, 1 PPS per initiator. Each listening endpoint has its own UDP port. |
| Endurance | endurance.json | Direct 1,200-second interval, endpoint rekey every 60 s. Increase duration after a successful short run. Relay supports multiple bounded rounds. |

When `traffic_class` is specified, each peer's lanes share its Core outbound scheduler. Choices are `background`, `throughput_oriented`, `interactive`, `latency_sensitive` and `control`. The local operator grants the configured class when attaching the Flow. An optional `max_queue_ms` limits queue residency within the packet deadline. The report separates scheduler enqueue from QUIC admission. The scheduler uses its scalar writer. The direct batched path is selected when the workload omits a class.

`scheduler_bps` and `scheduler_burst_bytes` let the operator vary the payload-byte budget independently of the generator. Defaults use the offered bitrate and the generated burst size. `setup_timeout_s` accepts 8 through 240 seconds, with a default of 120. Run the server and dialer from matching profiles.

Current admission limits include four live Flows per remote identity and 32 Flow slots per relay transport, or at most 16 simultaneous two-leg circuits before other memory or CPU limits. Multiple relay processes are separate instances. Thousands of sessions on one relay and million-PPS call equivalence require a future scale result. Direct workloads provision separate listeners and identities up to 4,096 pairs. Setup deadlines, file descriptors, available UDP ports and RAM can constrain the run earlier. Report the first refusal. Do not extrapolate throughput by counting a high-rate stream as many peers.

## Metrics and controlled experiments

Each host writes `run.json`, `flows.csv` and `report.md` plus environment and host samples. `local.log` is a private diagnostic log that can contain addresses. The report bundles omit credentials and endpoints. On Linux `system.csv` contains process CPU and RSS, utilization and steal for each core, UDP kernel counters and optional interface byte, packet and drop rates. Keep `system.jsonl` for raw values. These counters cover the whole host or interface. Other workloads, virtual NIC segmentation/coalescing and provider rate limits affect physical-packet attribution.

- Offered is the count the generator actually attempted. Admitted TX is the local transport handoff. Delivered RX is unique validated application data before the drain deadline. Missing is the remote admitted count minus local unique delivery. PPS and payload goodput use the generation window; drain is extra. Missed timer ticks are skipped. A low offered/target ratio identifies generator saturation before making any claim about relay capacity.
- Control request/reply RTT uses one initiator clock and samples at 1 Hz; it includes endpoint service. Quinn RTT is sampled at 10 Hz and on a circuit describes the local hop. Histograms report upper edges of 100 µs bins with nearest-rank p50/p95/p99/p99.9. Short samples have insufficient tail statistics. Jitter is a 1/16 EWMA of differences between arrival and departure intervals. No cross-host timestamp subtraction enters latency.
- `udp_before/after` are per-connection Quinn counters including UDP payload, ACK, control, PMTU probes and bulk, sampled across traffic plus drain. Use differences for UDP RX/TX packets, bytes, send operations and transport loss. For L2 or physical UDP PPS, sample a dedicated interface or provider counter and record offload settings. Virtual-interface counters cannot establish actual physical NIC PPS.
- Relay counters distinguish directional input, admitted output, quota, MTU, expiry, closure and overload. Processing time covers local forwarding service. For application goodput use the endpoints. Record negotiated MTU, CPU topology, kernel version, steal, generator headroom, kernel and NIC drops for each trial. Compare RSS at N and 2N peers with fixed flows per peer and at N and 2N flows with fixed peers. Report the range across at least five repetitions.
- For a repeatable CPU profile, run the benchmark binary for a fresh trial with `perf stat -e cycles,instructions,context-switches,cache-misses -- "$BENCH" run ...` using the same role and arguments as above. Divide measured cycles by the corresponding validated deliveries or relay forwards and label the denominator. Whole-process profiles include setup/teardown; use `perf stat -p PID` during steady state to isolate forwarding. Capture stacks with `perf record -F 99 -g -p PID -- sleep 30`, then `perf script | stackcollapse-perf.pl | flamegraph.pl > flame.svg` when those tools and privileges are available. For allocator counts use a separate instrumented run (e.g. heaptrack); its timings are separate. Leave counters unavailable when PMU, provider NIC or allocator instrumentation is absent.
- Pin receiver and generator to disjoint sets of cores for same-host tests. For two VDS, observe both endpoint groups on Amsterdam, its virtual NIC capacity and RTT as load rises. If it saturates first, add independent generator machines or report an upper bound on offered load. For privacy, churn, provider and path-diversity tests, additional network locations are necessary.

The two-process loopback check runs with disposable identities and a local socket:

```sh
python3 tools/wan_bench.py local direct tools/wan-profiles/mixed.json "$LAB/local-mixed" --binary "$BENCH"
python3 tools/wan_bench.py local relay tools/wan-profiles/interactive.json "$LAB/local-relay" --binary "$BENCH"
```

Linux impairment experiments can use an ephemeral **new network namespace** on a lab machine with `iproute2` and network namespace privileges. The following applies the qdisc to the new namespace's loopback interface only. Use the same binary and fresh output directories for an unshaped control. Seed support depends on the installed iproute2 and kernel.

```sh
sudo unshare --net -- sh -ec '
  ip link set lo up
  tc qdisc add dev lo root netem delay 20ms 3ms loss 1% reorder 5% 50% seed 13
  exec python3 tools/wan_bench.py local direct tools/wan-profiles/interactive.json "$1" --binary "$2"
' sh "$LAB/shaped-01" "$BENCH"
```

## Two-process loopback observations, 3 December 2026

These are correctness and capacity observations on one 16-logical-CPU WSL2 host, debug Rust binaries and the real QUIC/Noise path. The smaller trials overlapped other work. Each side ran as a separate process. The sender and receiver compared counts over authenticated control and the summary below counts each application record once. The CSV includes per-role totals, sampled RSS, setup/teardown times and binary hashes. [Per-trial counters](measurements/2026-12-03-workloads.csv)

| Workload | Confirmed result |
|---|---|
| Single relay, 10 s | Each endpoint sent and received 500 synthetic 120 B records. Paris-role process accepted 1,000 hop records and forwarded all 1,000. |
| Direct, 65 s | 3,250 accepted and delivered each way. Six live key rotations. Zero invalid, replay or expired records. Initiator control RTT p50/p95/p99/p99.9 upper bin edges were 1.5/2.4/7.8/7.8 ms across 65 samples. |
| Direct mixed, 10 s | With an independently scheduled bulk task, each receiver verified 4 MiB. Combined datagrams delivered 3,024 of 3,173 transport admissions. Counters observed 150 expiries and zero invalid/replay records. Expiry includes send-side and receive-side events. An earlier run delivered 2,942/3,141 with 201 expiries. These trials expose deadline loss under competing workloads. They do not isolate a scheduler improvement. |
| Churn with live rekey | Four pairs × two Flows × three rounds, 48 rotations. Two runs before the epoch transition fix observed one and two invalid records respectively. The corrected run delivered all 11,428 admitted records with zero epoch, invalid, replay or expiry rejections. |
| 32 independent direct pairs | All 32 duplex Flows were established before load started. Each direction delivered all 1,600 offered records over 10 seconds. Peak process RSS was 75/76 MiB on dial/listen roles. |
| 1,000 independent direct pairs | 2,000 provisioned endpoint identities with 1,000 simultaneously open connections before payload generation. Every initiator offered five records over five seconds. The 1,000 receivers verified all 5,000. Invalid, replay, epoch, expiry and overload counters were zero. Dial-side setup took 14.174 s; elapsed listening setup including remote startup took 34.724 s. Shutdown took 0.946/0.944 s. Peak RSS was 1,814/1,834 MiB. |

The 1,000-pair trial distributes the listeners across 1,000 runtime instances. Each individual remote receives 1 PPS and maintains its own keys and admission budget. This establishes low-rate concurrent session behavior under this topology. Single-relay fan-in, 10,000 live circuits, provider PPS limits and sustained WAN capacity require separate data.

## Audio and LiveKit comparison

The synthetic duplex workload has no DTX and sends 50 × 120-byte application payloads per second per sender. At full delivery a two-person circuit contributes 100 relay RX and 100 relay TX application records/s. Thus 100, 500, 1,000, 3,000, 5,000 and 10,000 calls imply 10k, 50k, 100k, 300k, 500k and 1M PPS **in each direction** respectively. These are offered-workload targets. They exclude control and physical packet overhead. To exercise the real decoder, jitter buffer and concealment in the application run `cargo test --locked --release -p lp2ln-rtc --test voice_flow -- --nocapture`. Track PCM gaps, playout deadlines and jitter separately from synthetic PPS.

For the comparison, use the same Paris host, vCPU affinity, network path, subscriber fanout (one listener per publisher) and independent Amsterdam clients. Pin LiveKit server, SDK, CLI and codecs. Use one two-person room per pair, fixed packetization and bitrate, DTX off, identical source PCM, E2EE enabled at matching endpoints, the same relay-only/IP-disclosure and transport requirements, and record FEC/RTX/PLC, buffering, and actual selected ICE paths. Measure delivered frames, decoded dropouts, RTT, playout latency, CPU, RSS and wire rates after equal warm-up. Check saturation on clients separately and interleave repeat runs. The stock CLI can characterize SFU traffic, but comparable bidirectional audio and decoded quality require verifying the SDK workload and subscriptions. Published room fanout figures use a different load shape. [LiveKit load-testing options](https://docs.livekit.io/reference/developer-tools/livekit-cli/perf/) · [LiveKit benchmarking methodology](https://docs.livekit.io/transport/self-hosting/benchmark/)
