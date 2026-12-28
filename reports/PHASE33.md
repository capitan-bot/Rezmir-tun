# Phase 3.3 test record
Locked release build successful. All four profiles (double, entry-only, exit-only,
normal) tested in four combinations (direct/reverse × TCP/UDP) = 16 successful
data tests through real private lab sockets. Each ran in a fresh network
namespace. On every normal bridge, CAP_NET_RAW was removed from its bounding
set; effective capability status verified after successful data transfer.
The temporary preliminary raw packet demonstration in the parent lab test is
separate from the normal bridge process. The normal bridge itself sends only
ordinary UDP. Directional HMAC, replay, and tampering checks passed.
All four reverse TCP scenarios passed bridge outage, WSS fallback and restoring
the bridge. Profile generation validated 8 paired combinations and five
malformed/public-address configurations rejected.
The raw-denied-both scenario explicitly removes CAP_NET_RAW on both raw-mode
bridges and checks ordinary WSS fallback. That is not an ISP filtering test.
QUIC legacy regression and Smart config validation are in phase33-* logs.
Measured light workload core and Python bridge combined about 18 MiB per node;
not peak RAM, ISP or speed measurement. Previous versions' logs remain as
historical records. Newly added modes are restricted to private RFC1918 lab
addresses; no live Iran/Germany WAN test, no claim of public ISP spoofing.
