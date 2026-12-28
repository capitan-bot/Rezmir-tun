# Test record — version 0.3.0

Release build: successful on Linux, using locked Cargo dependencies.
Current regression logs: regression-*.log (all six carriers, all four
direction/protocol combinations; concurrent TCP, remote restart); phase1-regression.log
(legacy TCP compatibility and rejection of unauthenticated peers).
Smart: smart-{direct,reverse}-{tcp,udp}.log (four isolated loopback scenarios,
actual primary relay cut, fallback and recovery through the same user port).
smart-validation.log: one valid config and twelve malformed/unsupported configs
rejected. The first UDP test harness exhausted its own idle-flow cap by opening
new sockets while polling status. The final tests wait for status independently
of payload checks and use a bounded 16-session test cap.
These are localhost tests with small traffic samples, not WAN, DPI, throughput
or peak-memory measurements. True IP spoofing / native Paqet are not implemented
or tested. The source bind check used local loopback and a nonlocal example
address; kernel accepted the former and rejected the latter in this environment.
Historical phase1-test.txt and phase2-test.txt are preserved as earlier results.
