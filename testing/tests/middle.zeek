# @TEST-DOC: If Zeek does not see how a connection begins, as after a restart, a server is not taken for the client of its clients.  What a host refuses is no contact.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: python3 geoip.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# Zeek 5 has the two sides of 10.1.0.12 the other way round.
# @TEST-EXEC: rows conn.log id.orig_h id.orig_p id.resp_h id.resp_p conn_state history | grep -v 10.1.0.12 >output
# @TEST-EXEC: rows netbase.log address total_conns out_orig_conns out_orig_bytes_sent out_orig_bytes_rcvd ext_port_cnt ext_country_cnt ext_asn_cnt inbound_server_conns ext_client_cnt >>output
# @TEST-EXEC: rows netbase.log address int_orig_conns int_orig_bytes_sent int_orig_bytes_rcvd int_port_cnt int_resp_conns int_client_cnt >>output
# @TEST-EXEC: python3 values.py >>output
# @TEST-EXEC: btest-diff output

@load netbase
@load netbase/parts

redef Site::local_nets += { 10.0.0.0/8, [fd00::]/8 };
redef mmdb_dir = ".";

@TEST-START-FILE traffic.py
from tracegen import ACK, FIN, PSH, RST, SYN, Trace

t = Trace()
for i, (server, client) in enumerate([
    (("10.1.0.1", 8443), ("203.1.1.1", 50000)),  # a server and an external client
    (("10.1.0.2", 32767), ("203.1.1.1", 32768)),
    (("8.8.8.8", 8443), ("10.1.0.3", 50000)),  # an external server and a client
    (("10.1.0.4", 8443), ("10.1.0.5", 50000)),  # both inside
    (("10.1.0.6", 32768), ("203.1.1.1", 50000)),  # there is no telling
    (("10.1.0.11", 20000), ("203.1.1.1", 7001)),  # nor here
    (("10.1.0.7", 443), ("203.1.1.1", 50000)),  # Zeek knows that this one is a server
]):
    # The server sends something, the client answers, and both close the connection.
    steps = [(0, ACK | PSH, b"x" * 500), (1, ACK | PSH, b"y" * 100), (0, ACK | FIN, b""), (1, ACK | FIN, b""), (0, ACK, b"")]
    sides, seq = (server, client), [1000, 5000]
    for k, (side, flags, payload) in enumerate(steps):
        t.segment(1000 + i + k / 100, sides[side], sides[1 - side], flags, seq[side], seq[1 - side], payload)
        seq[side] += len(payload) + bool(flags & FIN)

# With a part of the beginning, there is no doubt, whatever the ports are.
t.tcp(1010, ("10.1.0.8", 8443), ("8.8.8.8", 50000), b"hello", b"hi")
t.tcp(1015, ("10.1.0.12", 8443), ("8.8.8.8", 50000), b"hello", b"hi")  # without the SYN
t.tcp(1016, ("10.1.0.22", 8443), ("8.8.8.8", 50000), b"hello", b"hi")  # without the SYN-ACK
t.frames = [x for x in t.frames if x[0] not in (1015, 1016.001)]

# A server closes a connection, but the client is gone. A computer or a NAT refuses the packet, or nobody answers.
t.segment(1017, ("10.1.0.19", 8443), ("203.1.1.1", 50000), FIN | ACK, 1, 1)
t.segment(1017.1, ("203.1.1.1", 50000), ("10.1.0.19", 8443), RST, 1)
t.segment(1018, ("10.1.0.20", 8443), ("203.1.1.1", 50000), FIN | ACK, 1, 1)

# Scans from outside, which a host refuses. If they come from the port of a server, Zeek takes the host for the client.
for host, port, flags in ("10.1.0.9", 8443, ACK), ("10.1.0.14", 443, ACK), ("10.1.0.15", 443, SYN | ACK), ("10.1.0.16", 8443, SYN | ACK):
    t.segment(1020, ("8.8.8.8", port), (host, 50000), flags, 1, 1)
    t.segment(1020.1, (host, 50000), ("8.8.8.8", port), RST, 1)

# With ICMP, an error is a connection of its own. A ping is something that the host wants.
t.udp(1022, ("8.8.8.8", 40000), ("10.1.0.17", 161), b"hello")
for kind in 3, 4, 5, 11, 12:
    t.ip(1022.1, "10.1.0.17", "8.8.8.8", 1, bytes([kind, 0, 0, 0, 0, 0, 0, 0]) + t.frames[-1][1][14:42])
t.ip(1022.2, "10.1.0.18", "8.8.8.8", 1, b"\x08\0\0\0\0\x01\0\x01ping")
t.udp(1023, ("2001:4860::1", 40000), ("fd00::1", 161), b"hello")
for kind in 1, 2, 3, 4:
    t.ip(1023.1, "fd00::1", "2001:4860::1", 58, bytes([kind, 0, 0, 0, 0, 0, 0, 0]) + t.frames[-1][1][14:62])
t.ip(1023.2, "fd00::2", "2001:4860::1", 58, b"\x80\0\0\0\0\x01\0\x01ping")

# Nobody answers. That says where the host wanted to go, too.
t.segment(1025, ("10.1.0.13", 40000), ("203.1.1.1", 443), SYN, 1)
t.udp(1026, ("10.1.0.21", 40000), ("203.1.1.1", 53), b"hello")

# With UDP, there is no beginning to see.
t.udp(1030, ("10.1.0.10", 5000), ("8.8.8.8", 50000), b"hello")
t.udp(1030.1, ("8.8.8.8", 50000), ("10.1.0.10", 5000), b"hi")
t.write("traffic.pcap")
@TEST-END-FILE

@TEST-START-FILE geoip.py
NUMBERS = {2: bytes([5 << 5 | 2]), 4: bytes([6 << 5 | 4]), 8: bytes([8, 2])}

def encode(x, size=4):
    """In the format of the databases of MaxMind."""
    if isinstance(x, dict):
        return bytes([7 << 5 | len(x)]) + b"".join(map(encode, sum(x.items(), ())))
    if isinstance(x, str):
        return bytes([2 << 5 | len(x)] if len(x) < 29 else [2 << 5 | 29, len(x) - 29]) + x.encode()
    return NUMBERS[size] + x.to_bytes(size, "big") if isinstance(x, int) else x

def write(name, low, high):
    """One entry is for all addresses below 128.0.0.0, and the other one for the rest."""
    low, high = encode(low), encode(high)
    # IPv4 addresses come after 96 bits that are 0.
    low_at, high_at = 97 + 16, 97 + 16 + len(low)
    tree = b"".join(at.to_bytes(3, "big") for i in range(97) for at in (i + 1 if i < 96 else low_at, high_at))
    about = {"record_size": 24, "ip_version": 6, "binary_format_major_version": 2, "binary_format_minor_version": 0}
    about = {name: encode(value, 2) for name, value in about.items()}
    about.update(node_count=97, build_epoch=encode(1, 8), database_type=name, languages=bytes([0, 4]), description={})
    with open(name + ".mmdb", "wb") as f:
        f.write(tree + bytes(16) + low + high + b"\xab\xcd\xefMaxMind.com" + encode(about))

write("GeoLite2-Country", {"country": {"iso_code": "US"}}, {"country": {"iso_code": "IS"}})
write("GeoLite2-ASN", {"autonomous_system_number": 15169}, {"autonomous_system_number": 64500})
@TEST-END-FILE

@TEST-START-FILE values.py
import json

rows = map(json.loads, open("netbase_parts.log"))
print(*sorted(" ".join([row["address"], *sorted(row["values"])]) for row in rows if "values" in row), sep="\n")
@TEST-END-FILE
