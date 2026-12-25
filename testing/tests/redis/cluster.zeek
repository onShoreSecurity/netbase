# @TEST-DOC: In a cluster, the proxies look for new values, and only they connect to Redis. They report each value once, no matter how many workers saw it.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-PORT: MANAGER_PORT
# @TEST-PORT: PROXY_1_PORT
# @TEST-PORT: PROXY_2_PORT
# @TEST-NOT-ALTERNATIVE: fifo
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: with-redis cluster %INPUT
# @TEST-EXEC: zeek-cut msg <manager/notice.log | sort >notices
# @TEST-EXEC: btest-diff notices
# @TEST-EXEC: cat */.stdout | sort >connections
# @TEST-EXEC: btest-diff connections

@load redis-test
@load cluster-test

# Enough for the proxies to connect to Redis before the first interval ends, and to see all of them end.
redef Netbase::obs_interval = 3 secs;
@if ( Cluster::is_enabled() )
redef linger = 5 secs;
@endif

event Netbase::store_opened()
    {
    print fmt("%s is connected to Redis", Cluster::node);
    }

@TEST-START-FILE traffic.py
from tracegen import Trace

t = Trace()
for client in ("10.1.0.1", "10.1.0.2", "10.1.0.3"):
    # Both workers see port 443, but only one of them the other ports.
    for i in range(2):
        t.tcp(1, (client, 40000 + i), (f"8.8.8.{i}", 443), b"hello")
        t.tcp(1, (client, 41000 + i), (f"8.8.8.{i}", 7000 + i), b"hello")

# Time has to go on for the workers to finish with these. Two pairs of addresses, one for each.
for i in range(300):
    t.udp(2 + i / 10, ("8.8.4.4", 1), (f"8.8.8.{i % 2}", 1), b"tick")

t.share(0, 2).write("1.pcap")
t.share(1, 2).write("2.pcap")
@TEST-END-FILE
