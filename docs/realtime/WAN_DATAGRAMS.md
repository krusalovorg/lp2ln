# Direct WAN datagrams

`NodeRuntime::open_realtime_flow` establishes a Flow on the pinned peer's IPv4
or IPv6 QUIC endpoint. The receiver authorizes the peer and protocol and calls
`accept_realtime_flow`. A Flow-enabled listener uses QUIC Retry to validate the
return address before reserving per-connection credit and starting TLS. Legacy
QUIC clients on that listener participate in the same standard Retry. A
legacy-only listener retains its previous connection setup.

The sender's `try_send_batch` accepts up to 32 immediately available payloads
of different sizes and deadlines. It takes the existing epoch lock once,
reserves a bounded ciphertext allocation and seals each existing data record
with its own directional nonce and AEAD tag. Quinn receives a slice for each
DATAGRAM. All slices retain the node budget for the entire allocation through
their last use. A failed submission returns the length of the accepted prefix.
Preflight checks for a full group include its rate allowance and available
send-buffer space. Empty batches return zero. Single-record batches use the
existing scalar sender. Already queued datagrams, kernel buffers, TLS
encryption and path processing have their own costs.

The authenticated receiver checks the endpoint replay window, expiry, item
limit and byte limits before copying payload out of reusable crypto scratch.
`recv_batch` clears the caller's vector and returns once at least one valid
record can be handed off. Its limit ranges from one to 32. Each payload carries
the conservative local expiration instant. A caller buffering it beyond handoff
must recheck that instant. The scalar and batch APIs interoperate on the
existing wire version, including during authenticated key rotation.

A DATAGRAM in the next epoch can arrive before the last ordered rekey
confirmation. The receive owner can hold one charged ciphertext for up to the
two-second maximum record lifetime. Only the exact epoch of a local,
old-key-authorized and freshly authenticated Noise exchange enables the wait.
Install wakes the owner, which performs the usual endpoint AEAD, replay and
original deadline checks. Shutdown cancels the wait. Unknown epochs outside
that transition fail immediately. `FlowSender::security_metrics` separates
epoch rejections from AEAD failures within the aggregate invalid count.

A trusted embedder can configure the per-Flow packet ceiling before giving the
transport to the node builder using `QuicTransport::with_flow_packets_per_second`.
The default is 10,000 PPS in each direction. Sender clones share a 32-record
burst. Ingress permits an independent burst of 128 records for network
coalescing. It charges work on the authenticated hop before reserving endpoint
decode memory. A sender's local ceiling cannot change the remote one.

## WAN transport decisions

| Mechanism | Implementation and measurement boundary |
|---|---|
| Path MTU and congestion | The existing QUIC connection controls PMTU discovery, congestion window and pacing. Each protected record must fit its current DATAGRAM maximum. Flow closes on a path change. A new UDP port, NAT mapping or route does not inherit authenticated path state. |
| Linux syscall batching | The pinned Quinn backend (`quinn-udp` 0.5.15) uses `recvmmsg` on Linux, `sendmsg` with UDP segmentation where supported, and opportunistic GRO. Available segmentation limits are supplied by the backend. The Core batch works with a maximum of one OS segment too. No additional `sendmmsg` sender or Linux-only wire format is required. |
| CPU and memory | Independent Flows have separate epoch locks and scratch. A batch cannot span two identities or allocate more than its checked wire size plus its bookkeeping charge. Bounded application batching preserves transport scheduling opportunities for other Flows. |
| Affinity, reuseport and buffer pools | CPU affinity can be set for benchmark processes. Worker pinning, multiple reuseport listeners, global ciphertext pools and vectorized AEAD require separate measurements. Reuseport dispatch for established QUIC connection IDs would also need connection affinity. |
| Counters | `FlowSender::udp_stats` reports the connection's UDP datagram counts, UDP payload bytes, send I/O operations, PMTU, congestion window and inferred lost QUIC packets. These include ACKs, control and probes. A relayed endpoint observes its adjacent carrier here. Device counters are required to establish NIC wire rates. |

The dedicated GSO/GRO loopback experiment keeps its original host-only
admission. This WAN implementation moves batching to the congestion-controlled
UDP carrier and reuses the established Flow handshake and ciphertext format.
It does not establish a separate raw UDP side channel on the public Internet.

## Matched release measurement

The comparison runner submits the same 32-record bursts, target, payload and
deadline to one authenticated receiver. It switches only scalar versus batched
submissions and records each full endpoint report. Both modes use a generous
local admission ceiling so token-bucket granularity does not determine the
comparison. Fresh endpoints and keys are generated for each repetition.

```bash
cargo build --locked --release -p lp2ln-bench
taskset -c 10-13 python3 tools/compare_wan_batch.py target/release/lp2ln-bench /tmp/lp2ln-batch-results
```

Select CPUs allowed on the test host. The output directory must be new.
The offered and delivered rates use the configured measurement interval.
The aggregate CPU time includes the two endpoint processes, setup, shutdown
and the Python measurement wrappers. QUIC RTT and probe RTT are round-trip
measurements on the sending endpoint's own clock.

### Results on 3 December 2026

Linux 6.18.58.1-microsoft-standard-WSL2, AMD Ryzen 7 5800X, four shared
logical CPUs (10–13), Rust 1.100.0. Both roles ran in separate processes on
loopback. Each target used three six-second runs per API in order scalar,
batch, batch, scalar, scalar, batch. Other builds and tests ran on the host.
The release binary SHA-256 was
`f07fba4aa640dbe963879ce5b69e897bb5cbfb65ffcec2962fa1f23775e39f28`.
The second series used `--pps 300000` with otherwise identical settings.

| Target PPS | Send API | Offered PPS | Locally admitted PPS | Receiver-confirmed PPS | Sender UDP datagrams/s | Aggregate CPU s |
|---:|---|---:|---:|---:|---:|---:|
| 50,000 | Scalar | 49,755 | 49,755 | 49,738 | 7,704 | 4.017 |
| 50,000 | Batch | 49,488 | 49,488 | 49,488 | 7,664 | 3.755 |
| 300,000 | Scalar | 281,157 | 244,361 | 199,108 | 35,328 | 12.024 |
| 300,000 | Batch | 284,821 | 243,147 | 197,314 | 35,199 | 10.813 |

Values are per-column medians. Offered PPS counts records prepared for the
burst, including its undispatched suffix on local refusal. All twelve runs
reported zero endpoint authentication failures, replay rejections, duplicates
and expired records on the receiving side. At 300,000 target PPS the local
egress queue refused offers and the remote received fewer records than the
sender admitted. In the first scalar run the gap was 295,101 application
records, of which the remote Core counted 1,284 overload drops. Further
attribution requires instrumentation inside Quinn, kernel socket counters
and controlled runs at each layer. Doubling a queue limit would change the
latency bound.

The batch API had lower median aggregate CPU time in both series. Delivered
PPS ranges overlapped. Under the higher load the control RTT maximum among
six one-second probes per trial varied from 1.6 to 17 ms for batch and 3.0
to 5.9 ms for scalar. These small probe samples cannot establish a latency
percentile guarantee. The measurements do not establish peak per-core PPS
or an Amsterdam–Paris performance result. The WSL instance had no `perf`
or flamegraph executable, so cycles per packet were unavailable.
[Trial counters](measurements/2026-12-03-datagram-batch.csv)
