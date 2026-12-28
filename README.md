# Rezmir Core — Phase 4

Independent server-to-server port forwarding prototype (Rust/Tokio/rustls).
No source, wire format, assets or configuration format from Kariz are used.

## Current scope

Six independent carriers plus ordered Smart fallback are implemented. See [SMART.md](SMART.md). See [TRANSPORTS.md](TRANSPORTS.md) for carrier details, BBR and limits.

- One process per node manages multiple fixed-port rules.
- Entry accepts TCP/UDP user traffic; Exit connects only to its own fixed configured target.
- Direct: Entry opens the authenticated link to Exit.
- Reverse: Exit maintains a bounded number of preconnected TLS slots to Entry.
- Mutual TLS with a private per-pair CA. Client verifies the listening node's role hostname.
- Automatic retry for reverse slots (bounded backoff); direct reconnect on subsequent user connections.
- UDP datagrams are length-framed in reliable streams; native QUIC datagrams are not implemented.
- Bounded session counts and fixed UDP queues; two Tokio worker threads.
- Config check, systemd unit, reproducible loopback integration test.

## Build

Linux x86_64 or aarch64, a recent stable Rust toolchain, C compiler/linker, OpenSSL CLI, Python 3 (tests).

```sh
./scripts/build.sh
./scripts/test-all.sh
```

The release binary is `target/release/rezmir-core`. The lockfile is part of the repository.
Create new pair credentials on a trusted admin machine before deployment:

```sh
./scripts/gen-certs.sh ./certs
```

Do not publish credentials. Keep the CA private key offline. Send the contents of
`certs/entry/` exclusively to Entry, and `certs/exit/` exclusively to Exit over an
authenticated SSH channel. Use a dedicated CA for each independent pair.
Only the relevant three PEM files are needed at runtime.

## Configure each server manually (test stage)

The templates use RFC 5737 example addresses. Replace them with addresses
that you own/administer. On the Entry, edit the user-facing ports.
On Exit, edit the actual service target (e.g. an already running service).
This core does not supply a user VPN, DNS, or default gateway itself.
The source service may observe the Exit's address instead of the original client IP.

The same named tunnel must have the same mode and protocol on both nodes.
For direct, the link listener is on Exit and the dialer on Entry. For reverse,
the listener is on Entry and the dialer on Exit. The user port and link port are separate.
Each rule uses its own link port (TCP for tcp/tcpmux/ws/wss; UDP for quic/kcp). The dial address points to that listener.
Choose the fixed destination carefully. Do not expose unauthenticated services to the Internet.

Example layout on each machine:
```text
/etc/rezmir/config.json
/etc/rezmir/tls/ca.pem
/etc/rezmir/tls/cert.pem
/etc/rezmir/tls/key.pem
```

Run as unprivileged user on high ports during development:
```sh
./target/release/rezmir-core check ./config.json
./target/release/rezmir-core run ./config.json
```
The config examples use absolute PEM paths. For local use, adjust them to your
own files. For systemd, create a dedicated system user/group `rezmir`, install
the binary at `/usr/local/bin/rezmir-core`, copy config and only the correct
node's certificate files to the layout above with directory permissions 0750
and private-key mode 0640 owned by root:rezmir. Install the provided unit in
`/etc/systemd/system/rezmir-core.service`, reload systemd and enable/start the
service. The only granted capability is binding low ports.
Allow the user-facing ports at Entry as required. Allow the required link TCP or UDP ports at the
listening node only from the known peer as appropriate. Leave management/SSH
access in place. Do not expose the fixed Exit service publicly unless intended.

## Limitations

No GUI integration, enrollment/agent, updater, public install URL, raw IP source spoofing, native Paqet adapter, or production readiness claim. TCP resets,
path blocks, data loss and total outages are not solved in this release.
Existing connections are not migrated across a restarted peer. Reverse idle
slots periodically expire; reconnect is bounded and availability can take
several seconds. A UDP flow is one logical encrypted stream; if either direction stays idle
for ~90s it expires. UDP packets may be dropped when queues fill. Reliable streams can introduce head-of-line blocking for UDP, especially under packet loss.
Session limits are upper bounds for active sessions; reverse idle slots and
handshakes also use memory. No live RAM guarantee; benchmark with real load.
The network protocol is intentionally fixed-target and does not permit remote arbitrary commands.

## Next milestones

Phase 3: Smart fallback, entry-side status, low-rate optional checks and
local source binding included. See SMART.md for limits.
Phase 4: panel/agent and secure enrollment. Phase 5: integrate Rezmir UI.
Final release: CI artifacts, checksums, signing and a reviewed installer using
a real GitHub repository URL.

Phase 3.1 adds explicit loopback-only Paqet and provider_relay handoff carriers. See PAQET-FA.md and integrations/ for paired config generation and source observation. Paqet is an external upstream dependency; raw wire interoperability is untested. Provider-specific spoof is not implemented.

Phase 3.2 adds an experimental private-lab-only spoof_quic bridge using IPv4 raw sockets and a fixed peer, with QUIC mutual TLS and directional HMAC. No public WAN support or provider authorization is asserted. See SPOOF-LAB-FA.md.

Phase 3.3 supports independently chosen lab bridge source modes (normal UDP or raw IPv4) on each side, with an explicit bridge_quic carrier for both-normal mode. The bridges remain restricted to RFC1918 lab addresses. See ASYMMETRIC-FA.md.

Phase 3.4 adds a single-threaded Rust lab bridge binary with fixed buffers, bounded replay memory, a new RZ34 frame format and configurable packet-rate limits. Both sides must upgrade together. Python bridge retained as an incompatible RZ32 benchmark reference. See OPTIMIZATION-FA.md.

## Phase 4: central panel and Agent

See [PANEL-FA.md](PANEL-FA.md) for deployment, security boundaries and limitations. The independent panel and agent use TLS 1.3, one-time invitations, and a bounded polling control plane. Run `python3 tests/control_plane.py` after building release binaries.

## Phase 4.1 network benchmark
Opt-in benchmark dashboard and bounded responder; see PERFORMANCE-FA.md. Runtime core remains v0.4.0.

## Phase 4.2 performance tuning
Rust core version 0.4.2. See PERFORMANCE42-FA.md for profiles, changes and measurements.

## Phase 5 — management UI
See [PHASE5-FA.md](PHASE5-FA.md) for the RTL panel, paired tunnel management, configuration backup/restore, audit history, and integration tests.

## Phase 6 — Operations and one-command install
See [PHASE6-FA.md](PHASE6-FA.md) for automatic backups, optional Telegram alerts, host traffic history, manual standby switching, versioned installer, upgrade and rollback.
