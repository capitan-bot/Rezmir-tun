# Phase 4.2 verification index

- `phase42-build.txt`: Linux x86_64 Rust 1.101.0 release build with locked dependencies. Two existing classical ring-provider deprecation warnings (no post-quantum claim).
- `phase42-unit.txt`: profile-limit/congestion-control checks and zero-byte/large datagram framing boundary tests, 2 passed.
- `phase42-regression-{tcp,tcpmux,ws,wss,quic,kcp}.txt`: direct/reverse TCP and UDP, concurrent TCP sessions, restart/reconnect, invalid configuration. All passed.
- `phase42-transport-matrix.txt`: balanced 14-route TCP throughput and UDP response runs, all completed. The build was active during part of this matrix: use it as functional evidence only.
- `phase42-eco-matrix.txt`: actual eco 14-route TCP and UDP functional run, all completed.
- `phase42-comparison.json`, `phase42-comparison.txt`, `PHASE42-COMPARISON.md`: A/B, 50ms synthetic RTT, no induced loss. Results are short and mixed: TCPMux and QUIC improved notably; some KCP/WSS cases regressed. Combined post-test RSS and CPU percentage slightly increased. No blanket performance guarantee.
- `phase42-burst.txt`: 8 sequential short reverse TCP sessions, one slot and 100ms pause after graceful closure. Median 912.30 ms → 4.06 ms setup time. Not physical ping.
- `phase42-loss-speed.txt` and JSON: six direct/reverse QUIC/(BBR)/KCP routes on speed profile, 25ms one-way delay and discard each 100th UDP datagram per proxy direction; 6/6 completed. These are ordinary local proxy tests, not IP-layer packet loss calibration. Other regression tasks overlapped, so throughput numbers are illustrative only.
- `phase42-kcp-latency.txt` and JSON: both KCP routes on latency profile completed; no universal speedup established.
- `phase42-control.txt`: TLS management v0.4.2, profile UI markup, two Agents, paired tunnel with profile, invalid-config rejection, panel outage, cached restore, reconnect, stop and revoke, all passed.
- `phase42-dashboard.txt`: local benchmark dashboard and optional UDP generator. Passed. Browser visual test and systemd install under PID 1 not performed.
- `phase42-smart*.txt`: fallback/recovery and configuration tests (see logs for actual results).

No raw carrier source changes were made to improve spoofing; Paqet/provider/raw carrier performance on real nodes was not measured. No tests were run on actual Iranian/German servers or national network outage. Source ZIP excludes binaries, build caches and generated keys. Use the same release on both endpoints; build on target architecture. Source versions previous phases remain available.
