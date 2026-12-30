# @TEST-DOC: If Zeek does not see how a connection begins, as after a restart, a server is not taken for the client of its clients.  What a host refuses is no contact.  All bytes that it sends count.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: geoip
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# Zeek 5 has the two sides of 10.1.0.12 the other way round.
# @TEST-EXEC: rows conn.log id.orig_h id.orig_p id.resp_h id.resp_p conn_state history | grep -v 10.1.0.12 >output
# @TEST-EXEC: python3 fields.py >>output
# @TEST-EXEC: python3 values.py >>output
# @TEST-EXEC: btest-diff output

@load netbase
@load netbase/parts

redef Site::local_nets += { 10.0.0.0/8, [fd00::]/8 };
redef mmdb_dir = ".";

@TEST-START-FILE traffic.py
import struct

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
    (("8.8.8.8", 80), ("10.1.0.30", 50000)),  # or that it uses HTTP
    (("10.1.0.31", 80), ("10.1.0.32", 50000)),
    # If the client begins, and has the port of one, that is a contact.
    (("10.1.0.33", 50000), ("8.8.8.8", 443)),
    (("10.1.0.34", 32768), ("8.8.8.8", 32767)),
    (("10.1.0.35", 32767), ("8.8.8.8", 443)),
    (("10.1.0.36", 50000), ("10.1.0.31", 80)),
]):
    # The first side sends something, the other one answers, and both close the connection.
    reply, request = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", b"GET / HTTP/1.1\r\nHost: www\r\n\r\n"
    first, second = (reply, request) if server[1] == 80 else (request, reply) if client[1] == 80 else (b"x" * 500, b"y" * 100)
    steps = [(0, ACK | PSH, first), (1, ACK | PSH, second), (0, ACK | FIN, b""), (1, ACK | FIN, b""), (0, ACK, b"")]
    sides, seq = (server, client), [1000, 5000]
    for k, (side, flags, payload) in enumerate(steps):
        t.segment(1000 + i / 2 + k / 100, sides[side], sides[1 - side], flags, seq[side], seq[1 - side], payload)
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

# This is all that a host does: the answer to a SYN that Zeek did not see, and the end of a connection that
# it had forgotten.
t.segment(1021, ("10.1.0.37", 8443), ("8.8.8.8", 50000), SYN | ACK, 1, 1)
t.segment(1021, ("10.1.0.38", 50000), ("8.8.8.8", 443), RST, 1)
# Something comes from the port of a server, and the host does only one of these. That is not a refusal.
for host, flags, payload in ("10.1.0.39", ACK, b""), ("10.1.0.40", ACK | PSH, b"hi"), ("10.1.0.41", ACK | FIN, b""):
    t.segment(1021, ("8.8.8.8", 443), (host, 50000), ACK | PSH, 1, 1, b"hello")
    t.segment(1021.1, (host, 50000), ("8.8.8.8", 443), flags, 1, 6, payload)
# Here, Zeek gets these two the other way round.
for client, server in (("8.8.8.8", 50000), ("10.1.0.42", 9999)), (("10.1.0.47", 50000), ("8.8.8.8", 9999)):
    t.segment(1021, server, client, SYN | ACK, 1, 2)
    t.segment(1021.1, client, server, SYN, 1)
    t.segment(1021.2, client, server, ACK | PSH, 2, 2, b"hello")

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
# This is none of our business.
t.udp(1026, ("203.1.1.1", 40000), ("8.8.8.8", 53), b"hello")

# With UDP, there is no beginning to see.
t.udp(1030, ("10.1.0.10", 5000), ("8.8.8.8", 50000), b"hello")
t.udp(1030.1, ("8.8.8.8", 50000), ("10.1.0.10", 5000), b"hi")

# If the first message is an answer, the DNS analyzer takes its sender for the server. This client sends one.
name = b"\7example\3com\0" + struct.pack("!HH", 1, 1)
question, answer = (struct.pack("!HHHHHH", 7, flags, 1, 0, 0, 0) + name for flags in (0x0100, 0x8183))
tcp_answer = struct.pack("!H", len(answer)) + answer
outside = "8.8.8.8", 53
for i, message in enumerate([answer, answer, b"\0\x08" + question[2:]]):
    t.udp(1040 + i / 10, *[("10.1.0.23", 50000), outside][:: -1 if i == 1 else 1], message)
t.tcp(1041, ("10.1.0.24", 50000), outside, tcp_answer, tcp_answer)
# The same without the beginning, to a server inside, and from and to the same port
t.segment(1041, ("10.1.0.43", 50000), outside, ACK | PSH, 1, 1, tcp_answer)
t.segment(1041.1, outside, ("10.1.0.43", 50000), ACK, 1, 1 + len(tcp_answer))
t.udp(1041, ("10.1.0.44", 50000), ("10.1.0.27", 53), answer)
t.udp(1041, ("10.1.0.45", 5353), ("8.8.8.8", 5353), answer)
# This is one, and answers somebody who had asked the whole network.
t.udp(1042, ("10.1.0.25", 5353), ("10.1.0.26", 5353), answer)
# And here somebody outside sends one to a server, and asks something after that.
for i, message in enumerate([answer, question, answer]):
    ends = ("8.8.8.8", 50000), ("10.1.0.27", 53)
    t.udp(1043 + i / 10, *ends[:: -1 if i == 2 else 1], message)
# This server says no more than that it is there.
t.segment(1044, ("8.8.8.8", 50000), ("10.1.0.28", 53), SYN, 1)
t.segment(1044.1, ("10.1.0.28", 53), ("8.8.8.8", 50000), SYN | ACK, 1, 2)
t.segment(1044.2, ("8.8.8.8", 50000), ("10.1.0.28", 53), ACK | PSH, 2, 2, tcp_answer)
# Somebody uses the port of one, says something else, and the host answers with an answer.
for somebody, host in (outside, "10.1.0.29"), (("10.1.0.27", 53), "10.1.0.46"):
    t.udp(1045, somebody, (host, 9999), b"hello")
    t.udp(1045.1, (host, 9999), somebody, answer)

# These send something in ways that make them look like servers: with a SYN-ACK, from port 514 or 53 with UDP, also to a
# host inside that says nothing, and with a server that answers a SYN with a SYN.
t.segment(1050, ("10.1.0.50", 8443), ("8.8.8.8", 50000), SYN | ACK, 1, 1, b"hello")
for i in range(2):
    t.udp(1051 + i / 10, ("10.1.0.52", 514), ("8.8.8.8", 50000 + i), b"hello")
    t.udp(1051.05 + i / 10, ("8.8.8.8", 50000 + i), ("10.1.0.52", 514), b"hi")
t.udp(1052, ("10.1.0.48", 53), ("10.1.0.49", 50000), b"hello")
host, server = ("10.1.0.51", 50000), ("8.8.8.8", 4444)
for i, (side, flags, seq, ack, payload) in enumerate([
    (0, SYN, 1000, 0, b""), (1, SYN, 5000, 0, b""), (0, SYN | ACK, 1000, 5001, b""), (1, ACK, 5001, 1001, b""),
    (0, ACK | PSH, 1001, 5001, b"hello"), (1, ACK, 5001, 1006, b""), (0, ACK | FIN, 1006, 5001, b""), (1, ACK | FIN, 5001, 1007, b""),
]):
    t.segment(1053 + i / 100, *(host, server)[:: -1 if side else 1], flags, seq, ack, payload)
t.write("traffic.pcap")
@TEST-END-FILE

@TEST-START-FILE fields.py
import re

print("What there is to say about the addresses:")
rows = []
for line in open("netbase.log"):
    values = line.rstrip("\n").split("\t")
    if values[0] == "#fields":
        names = values[1:]
    elif not line.startswith("#"):
        address = values[names.index("address")]
        # The versions of Zeek differ in these: who gets the packets if the DNS analyzer exchanges the sides
        # of a TCP connection, and who is who in the one with 10.1.0.12.
        differ = {"10.1.0.24": "_pkts_", "10.1.0.43": "_pkts_|_bytes_|^pcr_", "10.1.0.12": "^weirds_"}.get(address, "^$")
        found = (x for x in zip(names, values) if x[1] not in ("0", "0.0", "-", "(empty)", "F"))
        rows.append(" ".join([address] + ["%s=%s" % x for x in found if not re.search("^address$|time$|_dur_|" + differ, x[0])]))
print(*sorted(rows), sep="\n")
@TEST-END-FILE

@TEST-START-FILE values.py
import json

rows = map(json.loads, open("netbase_parts.log"))
print(*sorted(" ".join([row["address"], *sorted(row["values"])]) for row in rows if "values" in row), sep="\n")
@TEST-END-FILE
