# @TEST-DOC: Only hosts that sent something get an observation, and multicast or broadcast addresses are no peers.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: rows netbase.log address total_conns int_host_cnt ext_host_cnt int_port_cnt ext_port_cnt int_resp_conns int_orig_bytes_sent out_orig_bytes_sent inbound_server_bytes_sent weirds_sent weirds_recvd >rows
# @TEST-EXEC: btest-diff rows

@load netbase

redef Site::local_nets += { 10.0.0.0/8, [fe80::]/10 };

@TEST-START-FILE traffic.py
from tracegen import ACK, SYN, Trace

t = Trace()

# A scan of addresses that nobody uses, from inside and from outside.
for i in range(3):
    t.segment(1, ("10.1.0.1", 40000), (f"10.1.0.{200 + i}", 445), SYN)
    t.segment(1, ("8.8.8.8", 40000), (f"10.1.0.{210 + i}", 445), SYN)
# With data in the SYN, it is weird as well.
t.segment(1, ("8.8.8.8", 40000), ("10.1.0.213", 445), SYN, payload=b"x")

# Fragments that must not be fragmented are weird without belonging to a connection.
t.ip(1, "10.1.0.4", "10.1.0.221", 17, bytes(64), fragment=0x6000)
t.ip(1, "8.8.8.8", "10.1.0.222", 17, bytes(64), fragment=0x6000)

# The answer to a SYN with a forged source, which is an address that nobody uses either.
t.segment(1, ("8.8.8.8", 443), ("10.1.0.220", 40000), SYN | ACK, ack=1)

# Multicast over IPv4 (link-local and global) and IPv6, and a DHCP client without an address.
t.udp(1, ("10.1.0.2", 5353), ("224.0.0.251", 5353), b"mdns")
t.udp(1, ("10.1.0.2", 5000), ("233.1.1.1", 5000), b"video")
t.udp(1, ("fe80::2", 5353), ("ff02::fb", 5353), b"mdns")
t.udp(1, ("0.0.0.0", 68), ("255.255.255.255", 67), b"discover")

# A host whose address ends in 255, as there is in any network larger than a /24.
t.tcp(1, ("10.1.0.3", 40000), ("10.1.1.255", 7000), b"hello")

t.write("traffic.pcap")
@TEST-END-FILE
