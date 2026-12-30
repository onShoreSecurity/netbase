# @TEST-DOC: Beacons among ordinary traffic are found in the logs of four processes, whatever the format of the logs, and nothing else is, whatever somebody outside does.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: sh -c 'mkdir 0 && cd 0 && zeek -C -r ../0.pcap "$1"' sh %INPUT
# @TEST-EXEC: sh -c 'mkdir 1 && cd 1 && zeek -C -r ../1.pcap "$1" LogAscii::use_json=T' sh %INPUT
# @TEST-EXEC: sh -c 'mkdir 2 && cd 2 && zeek -C -r ../2.pcap "$1" LogAscii::use_json=T LogAscii::json_timestamps=JSON::TS_ISO8601' sh %INPUT
# @TEST-EXEC: sh -c 'mkdir 3 && cd 3 && zeek -C -r ../3.pcap "$1" LogAscii::use_json=T LogAscii::json_timestamps=JSON::TS_MILLIS' sh %INPUT
# @TEST-EXEC: netbase-learn run --conn '?/conn.log' --once --learn-days 1 --suppressions suppressions.tsv >notice.log 2>stderr
# There is nothing to complain about.
# @TEST-EXEC: test ! -s stderr
# @TEST-EXEC: python3 output.py >output
# @TEST-EXEC: btest-diff output

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };

@TEST-START-FILE suppressions.tsv
#fields	entry
beacon=8.8.3.99:5000/tcp
@TEST-END-FILE

@TEST-START-FILE traffic.py
import random
import struct
from tracegen import ACK, PSH, Trace

# Addresses for documentation would not do: they are local for Zeek.
BEGIN = 1700000000
HOUR = 3600
END = 44 * HOUR
random.seed(1)
t = Trace()
port = 10000

def connect(at, host, server, *data, protocol="tcp"):
    global port
    port = port + 1 if port < 60000 else 10000
    client = f"10.1.0.{host}", port
    data = data or (b"x" * 100, b"y" * 200)
    if protocol == "tcp":
        t.tcp(BEGIN + at, client, server, *data)
    else:
        t.udp(BEGIN + at, client, server, data[0])
        t.udp(BEGIN + at + 0.01, server, client, data[1])

def beacon(first, period, jitter, *args, last=END, **kwargs):
    while first < last:
        connect(first, *args, **kwargs)
        first += period * (1 + jitter * (2 * random.random() - 1))

# After a day of learning
beacon(27 * HOUR, 300, 0.2, 1, ("8.8.1.1", 443))
beacon(30 * HOUR, 60, 0.5, 2, ("8.8.2.9", 8443))
beacon(31 * HOUR, HOUR, 0.05, 3, ("8.8.1.3", 80))
# For three hours only at the very end of the logs
beacon(END - 3.2 * HOUR, 300, 0, 8, ("8.8.1.8", 443))
# Not DNS, although it uses the port
beacon(28 * HOUR, 120, 0, 4, ("8.8.2.77", 53), b"hello", b"hello", protocol="udp")

# These are not new: the server only gets another address in the same network
beacon(HOUR, 600, 0.1, 5, ("8.8.3.10", 443), last=30 * HOUR)
beacon(30 * HOUR, 600, 0.1, 5, ("8.8.3.11", 443))
# In the suppressions
beacon(28 * HOUR, 300, 0.1, 6, ("8.8.3.99", 5000))
# One of these is enough
for host in range(10, 15):
    beacon(28 * HOUR + 60 * host, 900, 0.1, host, ("8.8.3.200", 443))
# Regular by nature
query = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\3www\0" + struct.pack("!HH", 1, 1)
answer = struct.pack("!HHHHHH", 7, 0x8183, 1, 0, 0, 0) + b"\3www\0" + struct.pack("!HH", 1, 1)
beacon(28 * HOUR, 300, 0, 7, ("8.8.2.53", 53), query, answer, protocol="udp")
beacon(28 * HOUR, 300, 0, 7, ("8.8.2.54", 123), b"\x23" + bytes(47), b"\x24\1" + bytes(46), protocol="udp")
# Inside the network, or to it
beacon(28 * HOUR, 300, 0, 7, ("10.1.0.99", 443))

# These connections stay open, but are quiet for so long that Zeek only sees the middle of them. The host opened the
# first one, and somebody outside the second one, from the port of a server.
HELLO = b"hello"
for client, server in (("10.1.0.20", 5000), ("8.8.4.1", 8443)), (("8.8.4.2", 443), ("10.1.0.21", 40000)):
    t.tcp(BEGIN + 28 * HOUR, client, server, HELLO, HELLO, close=False)
    for i in range(1, 60):
        said = 2 + 5 * i
        t.segment(BEGIN + 28 * HOUR + 360 * i, client, server, PSH | ACK, said, said, HELLO)
        t.segment(BEGIN + 28 * HOUR + 360 * i + 0.01, server, client, PSH | ACK, said, said + 5, HELLO)
# With UDP, Zeek always takes the side with port 443 for the server. The first one of these hosts is a client. The others
# only answer, and the last one says something once more after two minutes.
for i in range(60):
    at = BEGIN + 28 * HOUR + 300 * i
    for client, server in (
        (("10.1.0.22", 443), ("8.8.4.3", 50000)),
        (("8.8.4.4", 443), ("10.1.0.23", 40000)),
        (("8.8.4.5", 50000), ("10.1.0.24", 443)),
    ):
        t.udp(at, client, server, HELLO)
        t.udp(at + 0.01, server, client, HELLO)
    t.udp(at + 120, server, client, HELLO)

# Contacts at random times
for host in range(1, 20):
    for server in range(3):
        at = 0
        while at < END:
            connect(at, host, (f"8.8.2.{100 + host * 3 + server}", 443))
            at += random.expovariate(1 / 1200)

for i in range(4):
    t.share(i, 4, ports=True).write(f"{i}.pcap")
@TEST-END-FILE

@TEST-START-FILE output.py
import glob
import json

found = 0
for path in sorted(glob.glob("?/conn.log")):
    print("%s: %s contacts of 10.1.0.1 with 8.8.1.1" % (path, "some" if sum("8.8.1.1" in x for x in open(path)) > 9 else "no"))
for line in open("notice.log"):
    notice = json.loads(line)
    if notice["note"] != "Netbase::Beacon":
        continue
    # The connection it points to is one of them.
    uid = any(notice["uid"] in x and notice["src"] in x and notice["dst"] in x for path in glob.glob("?/conn.log") for x in open(path))
    print("%.1f h: %s [%s] uid found: %s" % ((notice["ts"] - 1700000000) / 3600, notice["msg"], notice["sub"], uid))
@TEST-END-FILE
