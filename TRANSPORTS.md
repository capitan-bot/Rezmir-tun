# Phase 2 transport adapters

Each rule accepts a new optional JSON field `transport`. Its value defaults to
`tcp`, so Phase 1 configs work on two upgraded nodes. Upgrade **both** endpoints
together for a new transport. The rule name, traffic protocol, transport and
direction must agree; link port, address, user port and target are separate.

| transport | Carrier | Security | Multiplexing |
| --- | --- | --- | --- |
| tcp | TCP | mutual TLS 1.3 | one TLS connection per flow |
| tcpmux | TCP | mutual TLS 1.3, Yamux | streams share an authenticated connection per rule |
| ws | WebSocket over TCP | mutual TLS inside WebSocket | one WebSocket per flow |
| wss | WebSocket over TLS/TCP | mutual TLS outside WebSocket | one WebSocket per flow |
| quic | QUIC over UDP | mutual TLS 1.3 | bidirectional streams share a QUIC connection per rule |
| kcp | KCP over UDP | mutual TLS over reliable KCP stream | one KCP stream per flow |

The user's traffic protocol (`tcp` or `udp`) is independent of the carrier.
UDP application data is still carried as length-framed datagrams in reliable
streams, including over QUIC/KCP. Native QUIC DATAGRAM and FEC are not in this
phase. This matters for latency-sensitive or lossy paths.

For QUIC only, set `"bbr": true` on both nodes to select Quinn's BBR congestion
controller; false/omitted uses its default. Verify performance on real paths.
BBR is disabled for other transports. QUIC/KCP listeners need UDP at the link
port, and other transports need TCP. User-facing firewall rules depend on user
traffic protocol. Do not open both without need.

The WebSocket path is `/rezmir`. WSS currently uses the private pair CA and
requires a client certificate during its TLS handshake. Plain WS still has
end-to-end mutual TLS after WebSocket upgrade. CDN termination of WSS is not
supported in this initial adapter, and neither HTTP SNI impersonation nor
third-party domain fronting is included. Ordinary TLS/HTTP/QUIC metadata
remains observable. KCP headers are not obfuscated. This is a transport
compatibility release, not a guarantee against network filtering or shutdown.

See SMART.md for ordered auto selection. Profile controls, packet-loss tests, IP source spoofing,
external port reachability and management enrollment are later work.
Connection windows, handshake limits, bounded queues and shared carriers
control resource growth. KCP's library allocates protocol state before TLS
authentication; restrict its listening port to authorized peers. No transport
can reconnect existing user streams seamlessly after carrier failure.

The local tests exercise TCP echo, UDP echo (including zero-byte datagrams),
parallel TCP sessions and reconnection with a restarted Exit. They do not
certify graceful TCP half-close for WebSocket/KCP adapters, sustained
throughput, WAN loss or real-world NAT/firewall compatibility. TLS close
warnings can appear after deliberately interrupted sessions.
