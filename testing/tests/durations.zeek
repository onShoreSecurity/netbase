# @TEST-DOC: A connection has no duration if its last packets have an earlier time than the first ones.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: rows netbase.log address out_orig_conns out_dur_avg out_dur_min out_dur_max int_orig_conns int_dur_avg int_dur_min int_dur_max >output
# @TEST-EXEC: btest-diff output

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };

@TEST-START-FILE traffic.py
from tracegen import ACK, FIN, HEADER, Trace, record

t = Trace()
for server in "8.8.8.8", "10.1.1.1":
    for port, end in (40000, 1002), (40001, 1.002):
        client = "10.1.0.1", port
        t.tcp(1000, client, (server, 443), b"hello", close=False)
        t.segment(end, client, (server, 443), FIN | ACK, 6, 1)
        t.segment(end, (server, 443), client, FIN | ACK, 1, 7)

# In this order, not in that of their times
with open("traffic.pcap", "wb") as f:
    f.write(HEADER + b"".join(record(*x) for x in t.frames))
@TEST-END-FILE
