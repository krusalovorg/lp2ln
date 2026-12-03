# Provisioned single-hop circuits

A circuit joins two outbound, mutually authenticated Flow connections to a relay. The application exchanges two fresh scoped public identifiers over an authenticated invitation and authorizes the corresponding hop identities at the relay. The invitation carries a relay address, role, application protocol and endpoint public key. An endpoint address is unnecessary.

## Establishment and forwarding

1. A and B each use a dedicated `CircuitDialer` pinned to the relay's address and identity. The dialer opens its hop with `CIRCUIT_PROTOCOL` (0xff83). The existing Flow TLS exporter proof, Noise handshake, replay checks, congestion control and resource accounting run independently on each hop.
2. On the relay, a trusted caller supplies both accepted flows and the expected A/B hop identities to `CircuitRelay::serve`. The two flows are matched by identity and role. A peer cannot request a destination address or trigger an outbound connection.
3. Each endpoint opens one additional reliable control stream over its authenticated QUIC connection. The relay checks the versioned preface and role, reserves two legs and distributes the same random 128-bit circuit identifier and conservative MTU. The relay bridges length-prefixed control frames with a 2 KiB frame cap, a per-direction rate limit and time-bounded writes.
4. `CircuitEndpoint::connect` runs the existing signed Noise XX handshake end to end across these streams. Its prologue includes both scoped identities in role order, application protocol, circuit ID, epoch, capability bits and version. The encrypted key confirmation and clock calibration complete before data becomes available.
5. The endpoint encrypts the application datagram with its end-to-end Flow keys. Its hop Flow encrypts and sends the record to the relay. Authenticated QUIC connection demultiplexing selects a pre-bound circuit leg. After hop replay, deadline and quota checks, the relay sends the opaque end-to-end record on the opposite leg. Both directions use the same in-memory pair until cancellation, expiry or disconnection. Application delivery requires endpoint authentication, replay admission and an unexpired end-to-end deadline.

The sender subtracts both record headers when determining the maximum payload. The relay advertises the smaller of its two egress limits. A later path MTU decrease can produce a counted drop. Each outgoing hop preserves the admission deadline from incoming hop delivery. Endpoints also verify the original end-to-end deadline. Congestion control applies independently on each hop.

## Routing and disclosure

`CircuitEndpoint` accepts a relay hop and a remote scoped identifier. Its public API has no parameter for the other endpoint's address and no route to a direct-upgrade, descriptor, DHT or catalog lookup. Closing the circuit retires the endpoint Flow. A reconnect requires a newly authorized pair and a new endpoint handshake. `DirectOnly` and `MultiHopRequired` reject this candidate. `NodeRuntime::open_direct_flow` rejects `RelayOnly` and `MultiHopRequired` before dialing.

`CircuitIdentity::generate` creates a dedicated key that the circuit API never exports to the topology subsystem. Public node identities used for ordinary topology/discovery may resolve to routable addresses independently of a circuit. Keep those identifiers out of endpoint invitations and application messages. `RelayOnly` requires a hop created by `CircuitDialer` and rejects a Flow from an ordinary node runtime before opening the circuit control stream. The private dialer owns only an outbound QUIC transport, a receive ledger, a dedicated hop key, and one pinned relay address/key. It never instantiates a listener, router, discovery, topology, STUN, DHT, direct-upgrade or debug service. Use a fresh, separately provisioned hop key for this client. Reusing an externally published key can link the hop to an existing public descriptor. The relay operator observes the adjacent addresses, ingress identities, traffic sizes and timings. Provisioning, public graphs and timing can still permit correlation.

## Resource ownership

Share one `CircuitRelay` per node. The relay defaults to 64 concurrent circuits and four per hop peer, with a 240-second lifetime. The existing transport's credit and active-Flow limits may refuse a hop earlier. Each circuit has a duplex token bucket for packets and bytes, defaults of 10,000 PPS and 4 MiB/s, and a burst of 32 records and 64 KiB. Data credit accrues from admission and discards any surplus at close, so churn cannot mint fresh data bursts. Concurrent circuit reservations bound the aggregate per-peer and per-node data rates without shared per-packet lookups. Admission consumes one circuit slot and a slot for each peer atomically. Teardown or cancellation releases all slots, including on partial handshake. The data worker holds at most one received record outside existing bounded Flow queues. There is no independent relay write queue. Admission refusal, excessive control traffic, egress backpressure or a closed leg produce finite outcomes.

The endpoint initiator can call `rotate_keys` for the end-to-end epoch. Both endpoints own an outbound hop and can independently call `rotate_hop_keys`. For lifetimes above five minutes, refresh all three calibrations before the existing Flow clock horizon. Relay and endpoint owners measure RX, egress admission and final delivery at their respective boundaries. `RelayStats` records per-leg RX/TX, drop causes, serving termination, and dequeue-to-egress processing duration on the relay clock. The endpoint sender exposes its adjacent relay-connection RTT. Measure circuit RTT using encrypted request/response.

## Validation and scope

Run `cargo test -p lp2ln-core-v2 --test flow_realtime relay_circuit` for two real QUIC hop connections, duplex delivery, separate identity and key checks, rekey and teardown. Run `cargo test -p lp2ln-core-v2 --lib flow::realtime::circuit` for reservation and token-bucket boundaries. Production deployments also need a trusted provisioning service for pairing and scoped-key invitations.

This implementation reserves two dedicated hop Flows per circuit. Multi-hop establishment, multiplexing many circuits on one hop connection, dynamic rerouting and per-relay CPU sharding require additional protocol and resource contracts. Localhost validation covers protocol behavior. Capacity and queue latency on real WAN paths require independent measurement.

## Local release CPU calibration, 2026-12-03

Three finite loopback runs used Ubuntu WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`, an AMD Ryzen 7 5800X with 16 logical CPUs visible, and the optimized benchmark executable with SHA-256 `22e3f20de0d193e7b22b623ac4efe756061f980d041fa677b7d3a5a52f737d63`. The two independent endpoints shared one generator process. A separate process served one authenticated single-hop circuit. Each run used a fresh pair of scoped endpoint identities and provisioned hop identities. The workload used a 10 s generation window, 120 B opaque payloads, a target of 2,000 application datagrams/s per direction, bursts of four and a 250 ms deadline. CPU affinity was unrestricted.

| Run | Actual offered PPS, duplex | Relay RX / forwarded | Circuit quota drops | Endpoint delivered PPS, duplex | Relay user cycles / forward | Relay user instructions / forward | Relay task-clock µs / forward | Mean dequeue-to-admission µs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 3,990.0 | 39,900 / 39,895 | 5 | 3,989.5 | 105,326 | 37,849 | 79.82 | 9.36 |
| 2 | 3,979.2 | 39,792 / 39,781 | 11 | 3,978.1 | 90,356 | 37,328 | 63.67 | 7.75 |
| 3 | 3,962.0 | 39,620 / 39,605 | 15 | 3,960.5 | 103,910 | 37,613 | 79.05 | 9.88 |

The Linux `perf_event_open` API measured counters on the relay PID before exec with inheritance for its worker threads. Hardware events excluded kernel and hypervisor execution. Event time running equaled time enabled in each trial. The numerator includes relay startup, pair admission, steady traffic, control exchanges, drain and teardown. The denominator is an authenticated opaque datagram admitted to the opposite hop. The endpoint processes are outside the CPU numerator. Total user-mode cycles were 4,201,976,303, 3,594,436,114 and 4,115,365,216 respectively.

The measured circuit drops account for all differences between endpoint admissions and validated deliveries. The relay reported zero malformed, expired, MTU, egress-overload or closed-leg drops. Peak relay RSS from Linux `wait4` ranged from 11,552 to 11,744 KiB. System CPU time was 1.58–1.93 s per run and user CPU time 0.81–1.06 s. These low-rate fixed-load runs include kernel and scheduling work alongside crypto. The `perf` executable was absent, so function samples and flamegraphs were unavailable in this run. Physical NIC drops, allocation counts and real-WAN limits remain unmeasured.

To reproduce the workload, copy `tools/wan-profiles/interactive.json`, change its first workload to `"target_pps": 2000` and `"burst": 4`, and run the two roles in [Running the WAN benchmark](WAN_BENCHMARKS.md). On a Linux host with `perf`, wrap only the relay executable in `perf stat -e cycles:u,instructions:u,task-clock --`. Use a fresh output directory for each run and divide by that run's reported relay forward count.
