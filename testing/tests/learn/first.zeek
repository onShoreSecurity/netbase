# @TEST-DOC: Ports and software that are new to a host are found in the logs of two processes. What it only tried is not, and neither are answers.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: sh -c 'mkdir 0 && cd 0 && zeek -C -r ../0.pcap "$1"' sh %INPUT
# @TEST-EXEC: sh -c 'mkdir 1 && cd 1 && zeek -C -r ../1.pcap "$1" LogAscii::use_json=T' sh %INPUT
# @TEST-EXEC: netbase-learn run --conn '?/conn.log' --parts '?/netbase_parts.log' --once --learn-days 1 --notices-per-day 100 --suppressions suppressions >notice.log
# @TEST-EXEC: python3 output.py >output
# @TEST-EXEC: btest-diff output

@load netbase
@load netbase/parts

redef Site::local_nets += { 10.0.0.0/8 };

@TEST-START-FILE suppressions
10.1.0.0/24|int_port=9000-9010/tcp
software=HTTP::BROWSER_Wget
@TEST-END-FILE

@TEST-START-FILE traffic.py
from tracegen import SYN, Trace

BEGIN = 1700000000
HOUR = 3600
ANSWER = b"\0\7\x81\x83\0\1\0\0\0\0\0\0\7example\3com\0\0\1\0\1"
WEB = "8.8.1.1", 443
t = Trace()
port = 40000

def connect(at, host, server, *data):
    global port
    port += 1
    t.tcp(BEGIN + at, (f"10.1.0.{host}", port), server, *data or (b"hello", b"hello"))

def try_(at, host, server):
    global port
    port += 1
    t.segment(BEGIN + at, (f"10.1.0.{host}", port), server, SYN)

def udp(at, client, server, answer=True):
    t.udp(BEGIN + at, client, server, b"hello")
    if answer:
        t.udp(BEGIN + at + 0.01, server, client, b"hello")

def get(at, host, agent):
    connect(at, host, ("10.1.0.80", 80), f"GET / HTTP/1.1\r\nHost: www\r\nUser-Agent: {agent}\r\n\r\n".encode(), b"HTTP/1.1 204 No Content\r\n\r\n")

for hour in range(48):
    for host in range(1, 12):
        connect(hour * HOUR + host, host, WEB)
        get(hour * HOUR + 20 + host, host, "curl/8.%d.0" % (hour // 24))
    udp(hour * HOUR + 40, ("10.1.0.53", 53), ("10.1.0.1", 34000 + hour))
connect(5 * HOUR, 2, ("10.1.0.99", 49666))

# After a day of learning
connect(30 * HOUR, 1, ("8.8.2.2", 22))
connect(31 * HOUR, 1, ("8.8.2.2", 22))
connect(30 * HOUR, 2, ("8.8.1.1", 55123))
connect(30 * HOUR + 360, 2, ("8.8.1.1", 55124))
# A scan of which only a few ports answer, and not all at the same time
for i in range(20):
    (connect if i in (3, 7, 12) else try_)(31 * HOUR + 10 * i, 3, ("10.1.0.99", 7000 + i))
# One Notice for many peers
for i in range(20):
    udp(32 * HOUR + i, ("10.1.0.4", 50000), ("8.8.3.%d" % i, 41000 + 100 * i))
udp(33 * HOUR, ("10.1.0.4", 50001), ("8.8.3.1", 9999), answer=False)
# One of these ports says something
for i in range(2):
    udp(33 * HOUR + 600 * i, ("10.1.0.6", 50002), ("8.8.3.%d" % i, 51820))
# The server has other ones now, which is not new to its client. Another server is.
connect(32 * HOUR, 2, ("10.1.0.99", 49700))
connect(33 * HOUR, 2, ("10.1.0.98", 49701))
# In the suppressions
connect(34 * HOUR, 5, ("10.1.0.99", 9005))
connect(34 * HOUR, 5, ("10.1.0.99", 9011))
get(35 * HOUR, 6, "Wget/1.21")
# Two within an hour are one Notice
get(35 * HOUR, 7, "evil/1.0")
get(35 * HOUR + 1200, 7, "worse/1.0")
# Names that look like two suppressions
get(35 * HOUR, 10, "x%0aunusual=out_orig_bytes_sent/1.0")
get(35 * HOUR, 8, "y,unusual=out_orig_bytes_sent/1.0")
# The first connection of a server
connect(36 * HOUR, 80, ("8.8.4.4", 4443))
# These look like the answers of a DNS server, and Zeek takes their sender for one. Nobody has the address 10.1.0.200.
for i in range(4):
    t.udp(37 * HOUR + BEGIN + i, *[("10.1.0.11", 50003), ("8.8.5.5", 53)][:: -1 if i % 2 else 1], ANSWER)
    t.udp(37 * HOUR + BEGIN + i, ("8.8.5.5", 50003), ("10.1.0.200", 53), ANSWER)
# Nobody does anything between these. They are the last ones in the logs.
for minutes, service, agent in (30, 8443, "late/1.0"), (40, 8444, "late/1.0"), (180, 8445, "later/1.0"):
    connect(47 * HOUR + minutes * 60, 8, ("8.8.2.2", service))
    get(47 * HOUR + minutes * 60, 9, agent)
for i in range(2):
    t.share(i, 2, ports=True).write(f"{i}.pcap")
@TEST-END-FILE

@TEST-START-FILE output.py
import glob
import json

rows = [x for path in glob.glob("?/conn.log") for x in open(path)]
for line in open("notice.log"):
    notice = json.loads(line)
    if ":New_" in notice["note"]:
        print("%.1f h: %s: %s [%s]" % ((notice["ts"] - 1700000000) / 3600, notice["note"], notice["msg"], notice["sub"]))
        if "uid" in notice:
            # The connection it points to is one of them.
            what = notice["uid"], notice["src"], notice["dst"], str(notice["p"]), notice["proto"]
            print("  uid found:", any(all(x in row for x in what) for row in rows))
@TEST-END-FILE
