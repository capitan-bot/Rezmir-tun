# Phase 3.2 real raw packet lab results
Release build 0.3.2 passed. Four separate isolated Linux network namespaces
were used for direct/reverse TCP/UDP echo tests. IPv4 source 10.77.2.92 did not
appear among explicitly assigned interface addresses; raw packet receiver
observed 10.77.2.92 and matching payload. Directional HMAC, tamper rejection,
and replay rejection passed. All four raw+QUIC data tests passed. Reverse TCP
also passed after stopping and restarting the listener bridge, switching
to WSS and back. See spoof-lab-*.log.
Core RSS at light workload ~4.9–5.4 MiB per process, Python bridge ~12.6 MiB
per process; combined roughly 18 MiB per node. This is not a peak memory,
speed, WAN or national shutdown benchmark. Tests used private loopback subnets,
not real ISP routers. The kernel may consider subnet addresses local even
without explicit interface assignment; the assigned-address enumeration
rather than bind success was used to verify the source distinction.
The prototype permits only RFC1918 addresses. No public server deployment
or provider anti-spoof test is included. Previous logs are historical 0.3.1
and earlier; current regression logs are named phase32-*.log.
