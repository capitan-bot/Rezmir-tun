# Test record — 0.3.1
Locked release build: passed.
- external-config.log: pair generator, direct/reverse, private output, invalid port, authenticated observed-source loopback test.
- external-validation.log: valid Smart configuration and 15 malformed/unsupported configurations rejected.
- paqet-handoff-*.log: four direct/reverse TCP/UDP Smart integration scenarios using an ordinary local TCP relay as test double for the separately installed Paqet carrier. Actual cut, fallback, recovery; status checks configured carrier name.
- provider-handoff.log: analogous reverse TCP test for operator-provisioned external carrier.
- regression-*.log: all original six carriers, four direction/protocol combinations, concurrent TCP, restart/reconnect.
- wss-smart-regression.log: WSS Smart reverse TCP regression.
- phase3-archive/ contains earlier release records (historical, not current raw transport tests).

No Paqet executable was run; workspace cannot access raw network sockets
(no effective capabilities), and no owned WAN test endpoints were provided.
No actual source spoofing, raw packet interoperability, DPI/shutdown test,
or external carrier RSS/throughput benchmark is claimed. Source audit
demonstrates ordinary local source-IP observation, not IP forgery.
