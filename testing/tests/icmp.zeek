# @TEST-DOC: ICMP has no ports, so a ping counts as a connection but not as one to a low port.  A host has a row if it answers one.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: rows netbase.log address total_conns out_orig_conns ext_port_cnt out_to_lowports int_orig_conns int_port_cnt int_to_lowports >rows
# @TEST-EXEC: btest-diff rows

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };

@TEST-START-FILE traffic.py
from tracegen import Trace

ECHO, REPLY = b"\x08\0\0\0\0\x01\0\x01ping", b"\0\0\0\0\0\x01\0\x01ping"

t = Trace()
for peer in "8.8.8.8", "10.1.0.2":
    t.ip(1, "10.1.0.1", peer, 1, ECHO)
    t.ip(1.01, peer, "10.1.0.1", 1, REPLY)
for host in "10.1.0.3", "10.1.0.4":
    t.ip(1, "8.8.8.8", host, 1, ECHO)
t.ip(1.01, "10.1.0.3", "8.8.8.8", 1, REPLY)
t.tcp(2, ("10.1.0.1", 40001), ("8.8.8.8", 443), b"hello")
t.tcp(3, ("10.1.0.1", 40002), ("10.1.0.2", 445), b"hello")
t.write("traffic.pcap")
@TEST-END-FILE
