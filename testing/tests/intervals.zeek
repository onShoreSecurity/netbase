# @TEST-DOC: The intervals are the same for all hosts. They go by the time in the packets and start at multiples of obs_interval, except for the first one, which starts with the packets. A connection counts in the interval in which it ends.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT >done
# @TEST-EXEC: rows netbase.log starttime endtime address total_conns | sed 's/\.000000//g' | grep -v 10.1.1 >rows
# @TEST-EXEC: btest-diff rows
# @TEST-EXEC: btest-diff done
# @TEST-EXEC: test $(rows netbase.log starttime address | grep -c 10.1.1) = 250
# The current interval is not logged in pieces, however many hosts there are.
# @TEST-EXEC: cp netbase.log all.log
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT Netbase::max_open_observations=1 | diff done -
# @TEST-EXEC: test $(rows netbase.log address | wc -l) = $(rows all.log address | wc -l)
# The packets end while the last interval is being logged.
# @TEST-EXEC: zeek -C -r short.pcap %INPUT >done-short
# @TEST-EXEC: btest-diff done-short
# @TEST-EXEC: test $(rows netbase.log starttime address | grep -c 10.1.1) = 250
# Or they go on much later. Then there is no reason to take time for the rest.
# @TEST-EXEC: zeek -C -r gap.pcap %INPUT >done-gap
# @TEST-EXEC: btest-diff done-gap
# @TEST-EXEC: test $(rows netbase.log starttime address | grep -c 10.1.1) = 250
# Or only a single one follows.
# @TEST-EXEC: zeek -C -r one.pcap %INPUT >done-one
# @TEST-EXEC: btest-diff done-one
# @TEST-EXEC: test $(rows netbase.log starttime address | grep -c 10.1.1) = 250

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };

event Netbase::intervals_done(until: time)
    {
    print fmt("%.1f: done until %.0f", network_time(), until);
    }

@TEST-START-FILE traffic.py
from tracegen import ACK, FIN, Trace

t = Trace()
for i in range(3000, 3600, 5):
    t.udp(i + 40, ("8.8.4.4", 1), ("8.8.8.8", 1), b"tick")
t.tcp(3100, ("10.1.0.1", 40001), ("8.8.8.8", 80), b"first")
t.tcp(3200, ("10.1.0.2", 40001), ("8.8.8.8", 80), b"first")
t.tcp(3400, ("10.1.0.1", 40002), ("8.8.8.8", 80), b"second")

# From the first interval into the second
client, server = ("10.1.0.3", 40001), ("8.8.8.8", 80)
t.tcp(3250, client, server, b"hello", close=False)
t.segment(3350, client, server, FIN | ACK, 7, 2)
t.segment(3350.001, server, client, FIN | ACK, 2, 8)
t.segment(3350.002, client, server, ACK, 8, 3)

# After a break of two intervals, more hosts than are logged at once
for i in range(250):
    t.tcp(4300 + i / 10, (f"10.1.1.{i}", 40001), ("8.8.8.8", 80), b"many")
for i in range(4300, 4500, 5):
    t.udp(i, ("8.8.4.4", 1), ("8.8.8.8", 1), b"tick")
# That takes a few seconds, if there are enough packets.
for i in range(600):
    t.udp(4500 + i / 10, ("8.8.4.4", 1), ("8.8.8.8", 1), b"tick")
t.write("traffic.pcap")
t.frames = [x for x in t.frames if x[0] < 4510]
t.write("short.pcap")
for i in range(100):
    t.udp(6010 + i / 10, ("8.8.4.4", 1), ("8.8.8.8", 1), b"tick")
    if i == 0:
        t.write("one.pcap")
t.write("gap.pcap")
@TEST-END-FILE
