# @TEST-DOC: Four processes, each with its share of the packets from a FIFO, write everything it takes to get the rows that a single process logs for all packets.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: mkfifo 0.fifo 1.fifo 2.fifo 3.fifo
# @TEST-EXEC: sh -c 'for i in 0 1 2 3; do timeout 60 cat $i.pcap >$i.fifo & (mkdir $i && cd $i && zeek -C -r pcap::../$i.fifo "$1") || exit 1; done' sh %INPUT
# @TEST-EXEC: zeek -C -r all.pcap %INPUT LogAscii::use_json=T
# @TEST-EXEC: netbase-learn merge [0123]/netbase_parts.log >merged.log
# @TEST-EXEC: python3 compare.py >output
# @TEST-EXEC: btest-diff output

@load netbase
@load netbase/parts

redef Site::local_nets += { 10.0.0.0/8 };
redef Netbase::cidr_labels += { [10.1.0.1/32] = set("role:test") };

@TEST-START-FILE traffic.py
import struct
from tracegen import Trace

def dns(name, qtype=1, rcode=None):
    flags = 0x0100 if rcode is None else 0x8180 | rcode
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
    return struct.pack("!HHHHHH", 7, flags, 1, 0, 0, 0) + labels + struct.pack("!BHH", 0, qtype, 1)

t = Trace()
for interval in range(3):
    at = 3000 + 300 * interval
    for i in range(3):
        host = f"10.1.0.{i}"
        for j in range(8 - i):
            # The same ports of different peers, so that no process sees all of them, and some more than one
            t.tcp(at + 60 + j, (host, 40000 + j), (f"8.8.{interval}.{j}", 1000 + j // 2 + i), b"x" * (j + 1), b"y" * 10 * i)
            t.tcp(at + 80 + j, (host, 41000 + j), (f"10.1.1.{j}", 2000 + j // 3), b"x" * 50, b"y" * j)
            request = f"GET / HTTP/1.1\r\nHost: www\r\nUser-Agent: agent/{j % 3}.0\r\n\r\n".encode()
            t.tcp(at + 100 + j, (host, 42000 + j), (f"10.1.1.{j}", 80), request, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            name = "x" * (j + i) + ".example.com"
            t.udp(at + 100 + j, (host, 43000 + j), ("10.1.1.53", 53), dns(name))
            t.udp(at + 100.01 + j, ("10.1.1.53", 53), (host, 43000 + j), dns(name, rcode=j % 4))

# Something for each process that makes its time go on
for i in range(3000 + 40, 3900, 1):
    t.udp(i, ("8.8.4.4", 1), ("8.8.8.8", 1 + i % 4), b"tick")

t.write("all.pcap")
for i in range(4):
    t.share(i, 4, ports=True).write(f"{i}.pcap")
@TEST-END-FILE

@TEST-START-FILE compare.py
import json

def rows(path):
    return {(r["starttime"] // 300 * 300, r["address"]): r for r in map(json.loads, open(path))}

def same(name, a, b):
    if name == "updated_software":
        # Each process only knows the versions that it saw before, so it can report an update that others do not.
        return set(a or []) <= set(b or [])
    if isinstance(a, (list, str)) or isinstance(b, (list, str)):
        return sorted(a or []) == sorted(b or [])
    # A count of 0 is not in the merged row. Each process gets its first and last packets at times of its own.
    return abs((a or 0) - (b or 0)) < (4 if name in ("starttime", "endtime") else 1e-6)

one, merged = rows("netbase.log"), rows("merged.log")
print("the same hosts and intervals:", one.keys() == merged.keys())
for key, row in sorted(one.items()):
    other = merged[key]
    # Before 9.0, Zeek forgets that it saw a version once it saw another one, and so reports more updates.
    values = sum(v not in (0, []) for k, v in row.items() if k != "updated_software")
    print("%.0f %s: %d fields with a value," % (*key, values), "different:",
          [(k, row.get(k), other.get(k)) for k in row.keys() | other.keys() if not same(k, row.get(k), other.get(k))])
@TEST-END-FILE
