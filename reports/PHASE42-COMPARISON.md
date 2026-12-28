# Phase 4.2: A/B measurement summary

Synthetic 25ms one-way delay, ordinary TCP/UDP proxy, no loss; one repeated round per route, six RTT probes, adaptive byte cap 1 MiB. Both binaries ran on loopback; some baseline tests overlapped a build and a lightweight local benchmark also ran. Results are indicative, not a standardized WAN throughput test. Rates below use the lower of measured upload/download, in decimal Mbps.

| Route | Old bottleneck Mbps | New balanced Mbps | Change | Old RTT ms | New RTT ms |
|---|---:|---:|---:|---:|---:|
| tcp-direct | 139.39 | 144.50 | +3.7% | 52.86 | 51.63 |
| tcpmux-direct | 17.11 | 39.20 | +129.2% | 53.10 | 52.07 |
| ws-direct | 145.77 | 146.07 | +0.2% | 54.52 | 53.51 |
| wss-direct | 152.69 | 128.56 | -15.8% | 53.10 | 51.94 |
| quic-direct | 15.21 | 24.72 | +62.5% | 52.21 | 53.90 |
| kcp-direct | 0.74 | 0.62 | -16.4% | 53.35 | 51.46 |
| quic-bbr-direct | 11.42 | 17.29 | +51.4% | 51.52 | 53.87 |
| tcp-reverse | 144.51 | 146.71 | +1.5% | 51.85 | 57.10 |
| tcpmux-reverse | 20.05 | 37.67 | +87.8% | 52.11 | 52.76 |
| ws-reverse | 141.02 | 148.23 | +5.1% | 52.18 | 53.08 |
| wss-reverse | 151.10 | 147.00 | -2.7% | 51.87 | 52.51 |
| quic-reverse | 14.06 | 22.83 | +62.3% | 52.92 | 53.15 |
| kcp-reverse | 1.15 | 0.64 | -43.8% | 52.17 | 53.10 |
| quic-bbr-reverse | 12.07 | 20.63 | +71.0% | 52.27 | 54.28 |

## Resource samples

| Version | Combined RSS before MiB | Combined RSS after MiB | Combined CPU seconds | Duration seconds | Avg CPU (one logical CPU) |
|---|---:|---:|---:|---:|---:|
| before | 11.32 | 13.54 | 1.46 | 37.70 | 3.87% |
| after | 11.32 | 13.68 | 1.70 | 40.34 | 4.21% |

Both sets of 14 routes finished successfully. Some carriers improved, others did not. KCP and WSS showed regressions in this specific short delayed test. The tests do not establish lower CPU/RAM across all profiles, calibrated real-world packet loss, sustained WAN speed, or a universal ranking. Use the actual pair benchmark to pick profiles and carriers. Eco/legacy keep smaller buffers and the earlier KCP interval.

Reverse burst test (one slot, 8 connections, 100ms pause after graceful close) is documented separately in phase42-burst.txt. It measures setup time rather than physical RTT.
