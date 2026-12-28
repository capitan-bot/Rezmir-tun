# Phase 3.4 — measured lab results
Locked release build successful (both binaries). Three Rust unit tests:
directional HMAC/tamper/replay, sliding replay window with reordering, IPv4
and UDP checksum verification passed. 8 paired manifests validated; public
source, mismatched mode, wrong key permissions, unknown key and invalid rate
rejected. 16 real private raw/normal bridge integration combinations passed
(4 source profiles × 2 directions × 2 user protocols), plus WSS fallback and
failback in four reverse TCP cases. Both normal modes use no CAP_NET_RAW;
explicit denial on both raw bridges causes ordinary WSS fallback. Controlled
loss test: four concurrent TCP sessions and equality-checked 128 KiB payloads;
one of every 20 UDP relay packets dropped by test harness; 63 drops observed
and all transfers passed. This is not ISP packet loss, not a latency benchmark.
Current logs named phase34-*.log; old version records are historical.

## Benchmark (private network namespace, actual raw sockets)
All runs serial, one TCP session, random repeated block checked end-to-end.
Python baseline is former RZ32 bridge and Rust RZ34 bridge; same Rust core.
Short benchmark 16 MiB uploaded and 16 MiB downloaded, at equal 2500 PPS
and Rust new default 25000 PPS. Linux /proc process metrics are snapshots
(RSS includes process memory, excludes kernel socket memory), CPU seconds sum
user + system CPU of the two bridge processes; core CPU reported separately.

| Bridge | PPS | Upload Mbps | Download Mbps | elapsed s | bridge CPU s both | bridge RSS KiB two nodes |
|---|---:|---:|---:|---:|---:|---|
| Python RZ32 | 2500 | 27.87 | 28.02 | 9.606 | 7.76 | 16260 / 16356 |
| Rust RZ34 | 2500 | 27.96 | 28.07 | 9.581 | 1.15 | 1244 / 1232 |
| Rust RZ34 | 25000 | 333.27 | 311.68 | 0.833 | 0.41 | 1252 / 1248 |

Same-limit CPU time reduced 85.2%, average measured bridge RSS reduced 92.4%.
Average measured combined core + bridge RSS per node about 21.4 MiB Python
vs 6.6 MiB Rust at same cap. No claim of lower CPU at arbitrary throughput.
At new default, longer 128 MiB each direction transfer: 241.01 Mbps upload,
267.28 Mbps download, 8.473 s elapsed; bridge CPU 5.79 s across both nodes,
core CPU 8.18 s, bridge RSS 1224/1240 KiB, core RSS 5744/5932 KiB. Combined
per node 6.8–7.0 MiB RSS. Token bucket starts full (short-run speeds can
exceed theoretical sustained cap). 25000 × 1200 × 8 = 240 Mbps nominal inner
packet rate before payload overhead; measured rates include burst credit.
Benchmark loopback only, not representative of WAN round-trip delay,
provider filters, national shutdowns, many-user scaling or continuous
high load. Short benchmark 0.833 s is especially sensitive to burst credit
and timer resolution; report longer benchmark as primary speed observation.
No public WAN support added; raw and normal bridges remain RFC1918 lab only.
