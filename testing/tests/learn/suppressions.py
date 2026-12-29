# @TEST-DOC: What is in the suppressions is not reported: for all hosts, for one of them, or for a network, and for a range of ports or some servers.
# @TEST-EXEC: { python3 %INPUT 2>&1 || touch failed; } | sed "s,$PWD/,," >output && test ! -e failed
# @TEST-EXEC: btest-diff output

import argparse
import json
import os
import sys

import learn

sys.stderr = sys.stdout
PATH = "suppressions"


def write(data):
    with open(PATH, "wb") as f:
        f.write(data)


def ask(*questions, server=None):
    for source, *what in questions:
        print("  %s:" % source, *("%s %s," % (x, "covered" if suppressions.cover(source, x, server) else "not covered") for x in what))


write(b"""#fields\tentry
# Comments and empty lines mean nothing.

ext_asn=15169
10.1.0.1|ext_country=RU
2003::/56|ext_country=RU
10.2.3.4/16|int_port=8000-8099/tcp
ext_port=8443/tcp
ext_port=30000-40000/udp
  int_port=32768-65535/udp\t
10.1.0.2|software=HTTP::BROWSER_a|b=c, d
software=HTTP::BROWSER_curl_8.5.0
software=HTTP::BROWSER_a_b_unkn
ext_asn=AS64496
ext_country=de
10.1.0.3|unusual=long_conns
beacon=8.8.1.1:443/tcp
# As a Notice about several things has it
10.1.0.5|ext_port=1/tcp, ext_port=2/udp, ext_country=FR
""")
suppressions = learn.Suppressions(PATH)
ask(
    ("10.1.0.1", "ext_asn=15169", "ext_asn=1516", "ext_asn=151690", "ext_country=RU", "ext_country=CN"),
    ("10.1.0.11", "ext_country=RU"),
    ("2003:0:0:ff::1", "ext_country=RU"),
    ("2003:0:0:100::1", "ext_country=RU"),
    ("10.2.255.1", "int_port=8000/tcp", "int_port=8050/tcp", "int_port=8099/tcp", "int_port=7999/tcp", "int_port=8100/tcp"),
    ("10.2.255.1", "int_port=8050/udp", "ext_port=8050/tcp"),
    ("10.3.0.1", "int_port=8050/tcp"),
    ("10.1.0.1", "ext_port=8443/tcp", "ext_port=443/tcp", "ext_port=8443/udp"),
    ("10.1.0.1", "ext_port=32767/udp", "ext_port=32768-65535/udp", "int_port=32768-65535/udp"),
    ("10.1.0.1", "ext_port=51820/udp", "int_port=51820/udp"),
    ("10.1.0.2", "software=HTTP::BROWSER_a|b=c, d", "software=HTTP::BROWSER_a"),
    ("10.1.0.2", "software=HTTP::BROWSER_curl", "software=HTTP::BROWSER_a_b", "software=HTTP::BROWSER"),
    # The last one is from a damaged line.
    ("10.1.0.2", "ext_asn=64496", "ext_country=DE", "ext_asn=6 496"),
    ("10.1.0.3", "unusual=long_conns", "unusual=ext_host_cnt"),
    ("10.1.0.4", "unusual=long_conns", "ext_port=1/tcp"),
    ("10.1.0.5", "ext_port=1/tcp", "ext_port=2/udp", "ext_port=3/tcp", "ext_country=FR"),
)

ask(("10.1.0.4", "beacon=8.8.1.1:443/tcp", "beacon=8.8.1.1:80/tcp"), server="8.8.1.1")

print("Entries with servers:")
write(b"""int_port=22/tcp on 10.1.1.5
10.1.0.1|int_port=32768-65535/tcp on 10.1.1.0/24
int_port=1-65535/udp on 2003::/64
ext_port=1-65535/tcp on 8.8.1.1
ext_port=51820/udp on 8.8.1.1
beacon=8.8.1.1
beacon=8.8.2.0/24:80/tcp
beacon=8.8.3.1:5000-65535/udp
beacon=2001:db8::1:443/tcp
beacon=2001:db8:1::5/64
""")
for server in "10.1.1.5", "10.1.1.6", "10.1.2.5", "2003::5", "8.8.1.1", "8.8.1.2":
    print("On %s:" % server)
    high = "int_port=32768-65535/tcp on " + server
    ask(("10.1.0.1", "int_port=22/tcp", high, "int_port=53/udp"), ("10.1.0.2", high), server=server)
    ask(("10.1.0.1", "ext_port=22/tcp", "ext_port=50000/tcp", "ext_port=22/udp", "ext_port=51820/udp"), server=server)
print("Beacons:")
for server in "8.8.1.1", "8.8.2.9", "8.8.3.1", "2001:db8::1", "2001:db8::2", "2001:db8:1::9":
    ask(("10.1.0.1", *("beacon=%s:%s" % (server, port) for port in ("80/tcp", "443/tcp", "50000/udp"))), server=server)

print("As a Notice about several hosts has it:")
write(b"""10.1.0.1|beacon=8.8.1.1:443/tcp, 2003::1|beacon=2001:db8::1:443/tcp, 10.1.0.2|beacon=8.8.1.2:443/tcp
10.1.0.1|unusual=long_conns, unusual=int_host_cnt, 10.1.0.2|unusual=ext_host_cnt
ext_asn=1, 10.1.0.1|ext_asn=2, ext_asn=3
10.1.0.1|ext_asn=4, 10.1.0.256|ext_asn=5, ext_asn=6
10.1.0.1|software=A|b=c, 10.1.0.2|software=D
""")
for source in "10.1.0.1", "10.1.0.2", "2003::1":
    for server in "8.8.1.1", "8.8.1.2", "2001:db8::1":
        ask((source, "beacon=%s:443/tcp" % server), server=server)
    ask((source, "unusual=long_conns", "unusual=int_host_cnt", "unusual=ext_host_cnt"))
    ask((source, *("ext_asn=%d" % i for i in range(1, 7))))
    ask((source, "software=A|b=c", "software=D", "software=A"))

print("Entries that mean nothing, and one that does:")
write(b"""\xff
ext_asn
ext_asm=15169
ext_asn=
10.1.0.256|ext_asn=15169
10.1.0.1-10.1.0.9|ext_asn=15169
ext_port=443
ext_port=http/tcp
|ext_asn=1
10.1.0.1|ext_asn=15169|2
ext_port=49152-51819/udp
int_port=51821-65535/udp
int_port=49666/tcp
int_port=49666/tcp on 10.1.1.5
int_port=22/tcp on server
int_port=22/tcp 10.1.1.5
ext_port=443/quic
software=
unusual=bytes
ext_country=Russia
beacon=
beacon=8.8.1.1:443
beacon=8.8.1.1/443/tcp
ext_country=US
""")
ask(("10.1.0.1", "ext_asn=15169", "ext_country=US", "ext_port=443/tcp", "ext_asn=1"), server="8.8.1.1")
ask(("10.1.0.1", "software=HTTP::BROWSER_curl", "unusual=long_conns", "beacon=8.8.1.1:443/tcp"), server="8.8.1.1")
print("The same size, but another entry:")
write(b"ext_asn=1\n")
os.utime(PATH, (1, 1))
ask(("10.1.0.1", "ext_asn=1", "ext_asn=2"))
write(b"ext_asn=2\n")
ask(("10.1.0.1", "ext_asn=1", "ext_asn=2"))
print("Another file:")
with open("new", "wb") as f:
    f.write(b"ext_asn=3\n")
os.rename("new", PATH)
ask(("10.1.0.1", "ext_asn=2", "ext_asn=3"))
print("It is gone, and comes back:")
os.rename(PATH, "gone")
ask(("10.1.0.1", "ext_asn=3"))
write(b"ext_asn=4\n")
ask(("10.1.0.1", "ext_asn=3", "ext_asn=4"))
print("It cannot be opened, or read:")
os.remove(PATH)
os.mkdir(PATH)
ask(("10.1.0.1", "ext_asn=3", "ext_asn=4"))
os.rmdir(PATH)
os.symlink("/proc/self/mem", PATH)
ask(("10.1.0.1", "ext_asn=3", "ext_asn=4"))
print("None at the start, and none at all:")
suppressions = learn.Suppressions("none")
ask(("10.1.0.1", "ext_asn=4"))
suppressions = learn.Suppressions(None)
ask(("10.1.0.1", "ext_asn=4"))

print("Five hosts contact a server, the first one all the time, and the second one from the next day on:")
row = {"id.orig_p": 50000, "id.resp_h": "8.8.1.1", "id.resp_p": 443, "proto": "tcp", "conn_state": "SF", "local_orig": True, "local_resp": False}
with open("conn.log", "w") as f:
    for i in range(6 * 32):
        for host in range(1, 6 if i < 2 else 3 if i > 6 * 25 else 2):
            f.write(json.dumps({**row, "ts": 1700000000 + i * 600 + host, "uid": "C1", "id.orig_h": "10.1.0.%d" % host}) + "\n")
args = argparse.Namespace(parts=[], conn=["conn.log"], state=":memory:", notices="notice.log", rows=None, suppressions="learning")
args.__dict__.update(max_hosts=100, max_pairs=1000, notices_per_day=10, learn_days=1, once=True)
for entry in "ext_asn=1", "10.1.0.1|beacon=8.8.1.1", "beacon=8.8.1.1":
    with open("learning", "w") as f:
        f.write(entry + "\n")
    learn.Run(args)()
    with open("notice.log") as f:
        print("  %s:" % entry, *(json.loads(line)["msg"] for line in f))
    os.remove("notice.log")
