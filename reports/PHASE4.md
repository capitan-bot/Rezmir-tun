# Phase 4 verification

- Release binaries were built in the work session before the execution environment restarted. The control integration suite runs against those binaries (Linux x86_64), with TLS connections over loopback and ephemeral test credentials. No test keys are included.
- `phase4-control-test.txt`: authenticated enrollment, private CA trust, one-time invitations, agent heartbeat, idle process CPU/RSS, paired TCP reverse data path, invalid-config rollback, offline continuity, cached start, persistence, stop and revoke.
- `phase4-core-regression.txt`: direct/reverse TCP and UDP and reconnect, unauthenticated link rejection and invalid config checks. Core RSS is captured after traffic by the regression test.
- `node --check assets/panel/app.js` and shell syntax checks passed. Browser visual testing, systemd install under PID 1, production stress testing, Internet routing/DPI behavior and live Iranian/German nodes have not been tested.
- CPU is process CPU time divided by measured wall time over 11 seconds, expressed as percent of one logical CPU. RSS is resident process memory, not a per-user or total system budget. Idle measurements exclude the data-plane core. Local results are not a guarantee of production performance.
- Source release only; build binaries on the destination architecture. GitHub CI is configured but has not been run on GitHub in this session.
