# Smart transport and recovery (0.3.0)

Smart is an ordered group of 2–4 existing transport paths, not a new wire protocol.
The same user-facing port stays open. For each new flow the Entry tries the
highest-priority eligible path, including an authenticated START/ACK handshake
with the Exit. A failed attempt is bounded at 3 seconds per path; that path goes
to the end of the order for retry_primary_secs (default 20, range 5–300).
All paths are eligible as a last resort. If the preferred path recovers it is
retried after that window, on the next new flow or optional probe. The
selected field in status means last successful acquisition, not real-time
guaranteed reachability. Concurrent flows can choose different paths.

For Smart, link, bbr and source_ip are configured inside paths. Paths must be
listed with exactly the same IDs, order, direction, protocol and carrier on
both machines. Use distinct link listener ports; user_listen is independent.
max_sessions is divided among paths (remainder goes to earliest paths), with
the original total entry semaphore. Reverse workers are bounded and reconnect
with 1–15 second backoff. Each logical rule uses a path-qualified authenticated
rule name. Upgrade both nodes to this release before using Smart.

## Status and health
Entry may specify a top-level status_file (e.g. /run/rezmir/status.json). The
file is atomically replaced every two seconds from counters in memory.
It contains path attempts, successes, failures, last successful/failed Unix
times, and last successful path. No credentials or traffic contents.
```sh
rezmir-core status /run/rezmir/status.json
```
Do not expose the file to unauthenticated users. The provided systemd unit
creates the runtime directory; it requires no additional capability.
health_interval_secs=0 (default) turns periodic checking off; 5–300 enables
a low-rate authenticated acquisition, skipped when the user session cap is
full. No payload is sent. TCP probe opens a connection to the fixed target,
so it may appear in its connection logs. UDP probe only verifies the link and
Exit's ability to create a UDP socket; it does not verify application response.
Health checks and user acquisitions share status counters. Status is not
a throughput or latency measurement or a claim about national networks.

An active TCP session is not transparently migrated. A failed session needs a
new client connection; a UDP client may need to retry or establish a new flow.
Blackholed existing KCP/TCP streams may take longer to time out. No user
payload is replayed by Smart. The sample uses WSS then QUIC/BBR; both need a
real reachable path. Reverse and direct are per rule, not per path. A complete
network cut that blocks both directions/all paths cannot be solved here.

## WAN/source-address readiness (not spoof)

On the machine that initiates the tunnel connection, source_ip optionally
selects an ordinary local IP to bind before dialing (TCP family, QUIC, KCP).
It must be an address the administrator is authorized to use and provisioned
by the OS/network provider; it does not change the peer or perform IP forgery.
The listen-side setting is rejected. It is not a routing-policy or NAT
configuration. Kernel bind success alone does not establish source ownership
or reachability and is affected by system settings. Do not enable nonlocal
binding for this feature.
```sh
rezmir-core check-source 127.0.0.1
```
This checks TCP and UDP local bind only. For a real network, measure
bidirectional reachability and source address observed on both owned servers.
A provider that filters source addresses or has no physical/logical route
cannot be made reachable by a transport option. True spoofing, raw packet
injection, and provider-specific return paths are NOT implemented.
The separate Paqet project describes a raw-TCP-packet carrier with KCP:
https://github.com/hanselime/paqet/blob/master/README.md
It is not the same as local source IP binding. No native Paqet adapter or
interoperability claim in this phase. Evaluate on authorized infrastructure
before adding a separately reviewed adapter; no third-party code is copied.

## Test
```sh
./scripts/test-all.sh
```
The Smart test stops the primary TCP relay and closes its connections, then
restarts it; it checks byte equality through the same user port with a QUIC
backup and return to WSS in direct/reverse and TCP/UDP combinations.
This is an isolated loopback test, not a real ISP outage/DPI test. Memory
numbers in reports are process RSS at one light workload, not a load benchmark.

## Phase 3.1 addendum
The paqet and provider_relay types now support authenticated TCP loopback handoff to externally managed carriers. They are not native raw wire implementations. See PAQET-FA.md. The carrier field in status names the configured handoff, not a verification of on-wire packet identity.
