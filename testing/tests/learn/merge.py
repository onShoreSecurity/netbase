# @TEST-DOC: An interval is complete once all processes are done with it. Those that are quiet or far behind are not waited for. What they write later is a further part of the same interval.
# @TEST-EXEC: python3 %INPUT >output
# @TEST-EXEC: netbase-learn run --once --parts killed.log --rows rows.log
# @TEST-EXEC: cat rows.log >>output
# Only if there is a next time, it matters whether the process has been quiet for a while.
# @TEST-EXEC: netbase-learn run --once --parts killed.log --rows later.log --state later.db
# @TEST-EXEC: test ! -s later.log
# @TEST-EXEC: touch -d '1 hour ago' killed.log
# @TEST-EXEC: netbase-learn run --once --parts killed.log --rows quiet.log --state quiet.db
# @TEST-EXEC: cmp rows.log quiet.log
# Nor if there are too many hosts to wait: ten of these are as much as there is room for.
# @TEST-EXEC: netbase-learn run --once --parts flood.log --rows flooded.log --state flood.db --max-hosts 1 2>/dev/null
# @TEST-EXEC: test $(wc -l <flooded.log) -eq 11
# @TEST-EXEC: echo "The logs of three processes that have ended:" >>output
# @TEST-EXEC: netbase-learn merge a.log b.log.gz c.log >>output 2>&1
# @TEST-EXEC-FAIL: netbase-learn merge a.log d.log >>output 2>&1
# @TEST-EXEC-FAIL: netbase-learn merge a.log e.log.gz >>output 2>&1
# @TEST-EXEC: btest-diff output
# It does not mind that nobody wants to read more.
# @TEST-EXEC: netbase-learn merge many.log 2>stderr | head -1 >/dev/null
# @TEST-EXEC: test ! -s stderr

import gzip
import json

import learn

MINUTE = 60
merger = learn.Merger()
now = 0
PART = {"obs_interval": 5 * MINUTE, "address": "10.1.0.1", "counts": [], "values": [], "more": [], "stats": []}


def add(process, row):
    merger.add(process, learn.Parts.parse(row)[2], now)


def part(process, start, end, **fields):
    add(process, {**PART, "peer": process, "starttime": start, "endtime": end, **fields})


def done(process, until):
    add(process, {"peer": process, "obs_interval": 5 * MINUTE, "done_until": until})


def show(what, *when):
    found = list(merger.complete(*when))
    print(what, "" if found else "nothing")
    for (start, _), hosts in found:
        for address, host in hosts.items():
            print("  %d: %s %s" % (start, address, host.fields()))


part("a", 10, 290, counts=["total_conns=3", "out_orig_conns=3"], values=["ext_ports=80/tcp", "ext_ports=443/tcp"],
     more=["ext_ports=5"], stats=["out_dur=2,10,4,6"])
part("b", 5, 280, counts=["total_conns=4"], values=["ext_ports=443/tcp", "ext_countries=IE", *("ip_labels=" + x for x in "zoo dc os:linux site:b a".split())],
     more=["ext_ports=2"], stats=["out_dur=1,2,2,2"])
part("a", 20, 285, counts=["total_conns=1"], stats=["out_dur=1,8,8,8"])
done("a", 300)
show("One of two is done:", now)
done("b", 300)
show("Both are:", now)

for minute in range(5, 20, 5):
    part("a", minute * MINUTE, minute * MINUTE + 299, counts=["total_conns=1"])
    done("a", (minute + 5) * MINUTE)
now = 10 * MINUTE - 1
show("One is quiet for almost two intervals:", now)
now += 1
show("There is more to read:")
show("There is not, and it is quiet for two intervals:", now)

part("b", 301, 599, counts=["total_conns=2"])
done("b", 600)
show("It goes on:", now)
part("a", 65 * MINUTE, 65 * MINUTE + 299, counts=["total_conns=1"])
done("a", 70 * MINUTE)
show("It is twelve intervals behind:")
done("a", 75 * MINUTE)
show("Thirteen:")
now += 86401
done("a", 80 * MINUTE)
show("Quiet for a day:", now)
print("  not forgotten:", *(name for name, _ in merger.writers))

merger = learn.Merger()
part("a", 600, 601, counts=["total_conns=1"])
done("a", 900)
part("b", 300, 301, counts=["total_conns=2"])
done("b", 900)
show("The first interval turns up last:", now)

row = {**PART, "starttime": 0, "endtime": 1, "counts": ["total_conns=1"]}
size = learn.Observation(row).size()
row = {**row, "counts": ["total_conns=1", "out_orig_conns=1"], "stats": ["out_dur=1,8,8,8"], "values": ["ext_hosts=8.8.8.8", "ext_hosts=8.8.4.4", "ip_labels=dc"]}
print("What a host counts as, in bytes: %d, and with more fields and values: %d" % (size, learn.Observation(row).size()))
merger = learn.Merger(room=3 * size)
done("b", 300)
for start, host in (300, 1), (300, 2), (600, 1), (600, 1):
    part("a", start, start + 1, address="10.1.0.%d" % host, counts=["total_conns=1"])
show("There is room for 3 hosts, counted in each interval:", now)
part("a", 600, 601, address="10.1.0.2", counts=["total_conns=1"])
show("With one more, the first interval does not wait any longer:", now)
part("b", 300, 301, counts=["total_conns=2"])
show("What comes too late for it:", now)
done("a", 900)
done("b", 900)
show("Which is another part then:", now)
print("  waiting:", merger.waiting)
for start in 900, 1200:
    part("a", start, start + 1, counts=["total_conns=1"])
show("There is room for these two:", now)
part("a", 1200, 1201, values=["ext_ports=%d/tcp" % i for i in range(8)])
show("One of them turns out to have 8 values. These take more room than another host:", now)
part("b", 1200, 1201, values=["ext_ports=%d/tcp" % i for i in range(8)])
print("  The same values do not take it twice:", merger.waiting == merger.open[1200, 300]["10.1.0.1"].size())
done("a", 1500)
done("b", 1500)
show("After that:", now)
print("  waiting:", merger.waiting)

print("The log of a process that did not get to the end of an interval:")
with open("killed.log", "w") as log:
    for address in "10.1.0.2", "10.1.0.1":
        row = {**PART, "peer": "a", "address": address, "starttime": 1700000100, "endtime": 1700000200}
        log.write(json.dumps({**row, "counts": ["total_conns=7"]}) + "\n")

with open("flood.log", "w") as log:
    for i in range(12):
        row = {**PART, "peer": "a", "address": "10.1.0.%d" % i, "starttime": 1700000100, "endtime": 1700000200}
        log.write(json.dumps({**row, "counts": ["total_conns=1"], "values": ["ext_ports=%d/tcp" % (1000 + j) for j in range(25)]}) + "\n")

for name in "a", "b", "c":
    with (gzip.open(name + ".log.gz", "wt") if name == "b" else open(name + ".log", "w")) as log:
        # One started later, another one stopped earlier.
        for i in {"a": range(16), "b": range(1, 16), "c": range(2)}[name]:
            for peer in ("p1", "p2") if name == "a" else ("zeek",):
                # The parts of two proxies in one log do not have to be in order.
                n = max(i - 1, 0) if peer == "p2" else i
                row = {**PART, "peer": peer, "starttime": 1700000100 + 300 * n, "endtime": 1700000200 + 300 * n}
                log.write(json.dumps({**row, "counts": ["total_conns=%d" % {"p1": 1, "p2": 10, "zeek": 100}[peer]]}) + "\n")
                # Damaged lines
                log.write('{"peer": "zeek", "obs_inter\n' if name == "c" and i == 1 else "")
                log.write(json.dumps({**row, "starttime": 1e999}) + "\n" if name == "b" and i == 1 else "")
                log.write(json.dumps({"peer": peer, "obs_interval": 300, "done_until": 1700000400 + 300 * n}) + "\n")

with open("many.log", "w") as log:
    for i in range(50000):
        log.write(json.dumps({**PART, "peer": "a", "starttime": 300 * i, "endtime": 300 * i + 1}) + "\n")
