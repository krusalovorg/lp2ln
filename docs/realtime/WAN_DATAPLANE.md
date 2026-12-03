# Universal WAN Flow

The embedded API exposes authenticated peers, bidirectional flows, ordered streams, deadline-bearing datagrams and provisioned single-hop circuits. An application protocol number identifies the owner of the payload. The same bytes API serves game commands, sensor data, chat, file transfers and media.

## Core and application boundary

| Component | Owns |
|---|---|
| Core Flow | Channel binding, Noise identities and epochs, replay admission, path size, sender deadlines, peer-clock bounds, congestion-aware transport admission, queue reservations and delivery counters |
| Core Router and SessionManager | Legacy packet routing, adjacent links, subscriptions and managed ingress. Flow has separate negotiated ingress on the QUIC listener. |
| App Plane and SDK | IPC capabilities, subscriptions, credits and public application handoff |
| RTC | Opus, PCM frame duration, negotiation, playout and call state |
| Benchmark | Payload generation, identities, offered load, sequence observations and comparison between workloads |

The Core manifest has no dependency on RTC or Opus. The legacy storage integration does depend on `lp2ln-content` and re-exports manifest, lease and encryption interfaces. Existing callers can continue using these interfaces. Future extraction can move storage registration into the node host while preserving the original re-exports through a compatibility feature. DHT contacts in Core are routing-table peers. The existing WebRTC transport identifier carries no codec or call logic.

## Delivery and route selection

| Requirement | API and contract |
|---|---|
| Independent datagrams, duplex, bounded age | `FlowSender::try_send`, `try_send_batch`, `Flow::recv_with_deadline`. Supply a local monotonic deadline for each datagram, including best-effort data. The current profile permits up to two seconds. A batch error identifies the admitted prefix. |
| Small ordered control | `FlowControl::exchange` with bounded 512-byte application records over the established reliable control channel |
| Reliable messages and continuous bulk | Both endpoints consume their Flow with `into_stream_session`. Open and accept independent bidirectional streams. Send ordered records up to `STREAM_PAYLOAD`, concatenate at the application boundary for byte-stream semantics, and use authenticated `finish` for completeness. Independent streams can progress independently. |
| Independent reliable ordering domains | Open a stream per domain. An aggregate reliable-unordered message delivery service would additionally need message identities, acknowledgements and lifetime rules. |
| Route and privacy | `RoutingPolicy::select` selects from locally provisioned candidates. `DirectPreferred` favors direct. `RelayAllowed` honors candidate order. The explicit direct dial validates policy before using the address. `RelayOnly` requires a private circuit and its scoped endpoint identities. `MultiHopRequired` returns unsupported. |
| QoS and resources | A trusted host registers a Flow or circuit with `FlowScheduler`, a class ceiling and byte limits. The producer passes its handle, creation time, bytes and deadline to enqueue. The host calls `dispatch` on its writer event loop and detaches the handle at teardown. |

Each direct stream derives an identifier from its parent Flow and QUIC stream ID. A fresh exporter-bound peer proof and certified Noise XX handshake bind the ordered record context to that identifier. Each direction has independent nonce state. An authenticated empty record ends one direction. An interrupted frame or bare transport FIN is a read error. A cancelled partial I/O operation consumes that half-stream. Receive credit, an eight-stream admission limit per session and a node reservation bound live state. The stream keys are independent of parent datagram rekeys. Establish a fresh stream for a new key domain before its record limit. Application-level receipts are required for claims of durable storage or remote processing.

The scheduler visits five traffic classes with packet weights 1 through 5, and rotates between active flows within a class. Backpressured flows retain their place for a later round. Admission reserves each queue against its scheduler, peer and node. Bytes-per-second and burst limits apply to application payload. QUIC also paces wire packets and accounts for congestion. Queue age ends at transport admission. The receiver separately checks the original authenticated expiry. The scheduler requires service from its owner even for expiry. Its fairness guarantee is in packet opportunities per active class within one scheduler.

## WAN transport and optimization decisions

The portable accelerated path uses QUIC DATAGRAM over UDP. A producer offers up to 32 immediately available records under one sender lock, with independent AEAD records, a shared ciphertext allocation and a bounded memory reservation. The implementation uses the path's current maximum datagram size. The protocol works with independent packet loss and reordering and carries no application-specific header. The kernel packet count can differ from both the number of submitted records and the number of I/O operations. QUIC DATAGRAM participates in connection congestion control. [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html)

The experimental Linux direct socket in `flow/loopback.rs` relies on a validated loopback tuple and an already authenticated control Flow. Its throughput measurements cover that deployment. A dedicated WAN socket would need independent path validation, rebinding, congestion response, MTU discovery and anti-amplification accounting. The WAN batch implementation delegates those mechanisms and platform-specific UDP segmentation to Quinn. TCP, legacy QUIC and existing public Flow entry points continue to operate with their existing wire layouts.

| Candidate | Measurement or implementation boundary |
|---|---|
| sendmmsg/recvmmsg, GSO/GRO | Record OS, interface settings, QUIC datagram and I/O deltas. Coalescing varies with platform and path. Compare equal offered bursts with scalar and batch admission. |
| Buffer reuse and AEAD | Per-session scratch already exists. The new sender amortizes allocation, node reservation and lock acquisition across a bounded batch. Each record still receives a separate nonce and tag. |
| SO_REUSEPORT, CPU affinity, sharding | Require cross-core measurements and stable packet-to-connection ownership. A port per independent benchmark listener does not establish scaling of a shared production listener. |
| Latency and fairness | Compare delivery, RTT tails, queue age, pacing and drops at the same offered load. A higher sender enqueue rate alone does not establish a transport improvement. |

The [datagram measurements](WAN_DATAGRAMS.md) include CPU time, confirmed PPS, physical UDP counters and the scalar/batch trial data. The [protected Linux loopback comparison](PROTECTED_LOOPBACK.md) exercises the separate local socket at the same revision and load as its main-branch reference. For circuit admission and identity scope see [Single-hop circuits](CIRCUITS.md). For commands, limitations and measurement definitions see [WAN benchmark runs](WAN_BENCHMARKS.md).
