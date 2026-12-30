# @TEST-DOC: Whatever somebody outside sends, a host that only answers or refuses it does not look like a client, there is no row for an address where nobody is, and all bytes that a host sends count.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: geoip
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: python3 fields.py >output
# @TEST-EXEC: python3 contacts.py >>output
# @TEST-EXEC: btest-diff output

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };
redef mmdb_dir = ".";

@TEST-START-FILE traffic.py
import collections
import json
import struct
from itertools import product

from tracegen import ACK, FIN, PSH, RST, SYN, Trace

NAME = b"\7example\3com\0" + struct.pack("!HH", 16, 1)
SERVER_HELLO = b"\2\0\0\x26\3\1" + b"r" * 32 + b"\0\0\x2f\0"
CLIENT_HELLO = b"\1\0\0\x36\3\1" + b"r" * 32 + b"\0\0\2\0\x2f\1\0" + b"\0\x0b\0\0\0\7\0\5\0\0\2hi"
DATA = {
    "data": b"x" * 10,
    "request": b"GET / HTTP/1.1\r\nHost: www\r\n\r\n",
    "post": b"POST / HTTP/1.1\r\nHost: www\r\nContent-Length: 0\r\n\r\n",
    "error": b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
    "failure": b"HTTP/1.1 500 Failure\r\nContent-Length: 0\r\n\r\n",
    "client hello": b"\x16\3\1" + struct.pack("!H", len(CLIENT_HELLO)) + CLIENT_HELLO,
    "hello": b"\x16\3\1" + struct.pack("!H", len(SERVER_HELLO)) + SERVER_HELLO,
    "question": struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + NAME,
    "answer": struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0) + NAME + b"\xc0\x0c" + struct.pack("!HHIHB", 16, 1, 60, 4, 3) + b"abc",
    "no name": struct.pack("!HHHHHH", 7, 0x8183, 1, 0, 0, 0) + NAME,
}
DNS = "question", "answer", "no name"
FLAGS = {"SYN": SYN, "SYN-ACK": SYN | ACK, "ACK": ACK, "FIN": FIN | ACK, "RST": RST}


def service(packets):
    """What a service with TCP answers to each of them."""
    is_open = False
    for what in packets:
        if is_open:
            yield {"SYN": "ACK", "SYN-ACK": "ACK", "ACK": None, "RST": None, "FIN": "FIN"}.get(what, "data")
        else:
            yield {"SYN": "SYN-ACK", "RST": None}.get(what, "RST")
        is_open = what not in ("FIN", "RST") and (is_open or what == "SYN")


# Zeek takes the side with one of these ports for the server, except for the last one.
PORTS = 53, 443, 4444
t = Trace()
n = 0


def cases(sequences, breaks):
    """Each of them comes from another address, once at once, and once with a break before the last packet, in
    which Zeek forgets the connection."""
    global n
    for packets, port, pause, host in product(sequences, PORTS, breaks, ("service", "refuses", "nobody")):
        n += 1
        times = [1000 + n / 100 + i / 10 for i in range(len(packets))]
        times[-1] += pause
        address = "10.1.0.%d" % (1 + ("service", "refuses", "nobody").index(host))
        yield packets, times, ("8.%d.%d.8" % divmod(n, 256), port), address, host


flags = (*FLAGS, "data")
sequences = [x for n in (1, 2) for x in product((*FLAGS, *DATA), repeat=n)] + [*product(flags, repeat=3)]
sequences += [("SYN", *x) for x in product(DNS, repeat=2)]
for packets, times, peer, address, host in cases(sequences, (0, 310)):
    of_dns = any(x in DNS for x in packets)
    here = address, 53 if of_dns else 80 if packets[-1] in ("request", "post", "error", "failure") else 9999
    answers = service(packets) if host == "service" else [None if x == "RST" else "RST" for x in packets]
    seq = {peer: 1000, here: 5000}
    for at, packet, answer in zip(times, packets, answers):
        for at, src, dst, what in (at, peer, here, packet), (at + 0.01, here, peer, answer if host != "nobody" else None):
            if what:
                payload = b"" if what in FLAGS else DATA[what]
                if of_dns and payload:
                    payload = struct.pack("!H", len(payload)) + payload
                ack = 0 if what in ("SYN", "RST") else seq[dst]
                t.segment(at, src, dst, FLAGS.get(what, PSH | ACK), seq[src], ack, payload)
                seq[src] += len(payload) + (what in ("SYN", "SYN-ACK", "FIN"))

for packets, times, peer, address, host in cases([x for n in (1, 2, 3) for x in product(("data", *DNS), repeat=n)], (0, 70)):
    here = address, 53 if any(x in DNS for x in packets) else 9999
    for at, what in zip(times, packets):
        t.udp(at, peer, here, DATA[what])
        if host == "service":
            t.udp(at + 0.01, here, peer, DATA["answer" if what == "question" else "data"])
        elif host == "refuses":
            t.ip(at + 0.01, here[0], peer[0], 1, b"\3\3\0\0\0\0\0\0" + t.frames[-1][1][14:42])
        # These send back whatever they get. The last one only gets questions.
        for echo in [("10.1.0.4", 53), ("10.1.0.5", 9999)] + [("10.1.0.6", 53)] * ({*packets} == {"question"}):
            t.udp(at, peer, echo, DATA[what])
            t.udp(at + 0.01, echo, peer, DATA[what])

# With ICMP, there are only questions and answers.
for packets, times, peer, address, host in cases([*product((0, 3, 8, 11, 13, 14), repeat=2)], (0, 70)):
    for at, kind in zip(times, packets):
        t.ip(at, peer[0], address, 1, bytes([kind, 0, 0, 0, 0, 1, 0, 1]) + b"ping")
        answer = {8: 0, 13: 14}.get(kind)
        if answer is not None and host != "nobody":
            t.ip(at + 0.01, address, peer[0], 1, bytes([answer, 0, 0, 0, 0, 1, 0, 1]) + b"ping")
t.write("traffic.pcap")

# What is in the packets after the headers of IP, and of TCP, UDP or ICMP
sent = collections.Counter()
for _, frame in t.frames:
    sent[".".join(map(str, frame[26:30]))] += len(frame) - 34 - (20 if frame[23] == 6 else 8)
with open("sent.json", "w") as f:
    json.dump(sent, f)
@TEST-END-FILE

@TEST-START-FILE fields.py
import collections
import json

with open("sent.json") as f:
    sent = json.load(f)
fields = collections.defaultdict(set)
for line in open("netbase.log"):
    values = line.rstrip("\n").split("\t")
    if values[0] == "#fields":
        names = values[1:]
    elif not line.startswith("#"):
        row = dict(zip(names, values))
        # Zeek 5 has no weirds about some of the packets.
        fields[row["address"]] |= {name for name, x in row.items() if x not in ("0", "-", "(empty)", "F") and not name.startswith("weirds")}
        sent[row["address"]] -= int(row["out_orig_bytes_sent"]) + int(row["inbound_server_bytes_sent"])
print("What there is to say about the addresses:")
for address in sorted(fields):
    print(address, *sorted(fields[address] - {"address", "starttime", "endtime"}))
more = [address for address in sent if address.startswith("10.") and sent[address] > 0]
print("Hosts that sent more bytes than that:", *more or ["none"])
@TEST-END-FILE

@TEST-START-FILE contacts.py
import argparse

import learn

learn.Seen.SIZE = 1 << 20
args = argparse.Namespace(parts=[], conn=["conn.log"], state=":memory:", notices=None, rows=None, suppressions=None, once=True)
args.__dict__.update(max_hosts=100, max_pairs=1000, notices_per_day=10, learn_days=0)
run = learn.Run(args)
run.read(4e9)
print("Known from conn.log:", *sorted(run.habits["conn"].hosts))
print("Contacts of theirs: %d. Ports that they used:" % run.beacons.seen.n, *run.habits["conn"].users or ["none"])
@TEST-END-FILE
