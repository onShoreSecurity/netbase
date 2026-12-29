# @TEST-DOC: The program starts with exactly what it saved, and survives a clock that was wrong.
# What SQLite says to a full disk depends on what it wants to write first.
# @TEST-EXEC: { python3 %INPUT 2>&1 || touch failed; } | sed -E "s,$PWD/|(disk I/O error|database or disk is full),,g" >output && test ! -e failed
# @TEST-EXEC: btest-diff output
# There is no guessing what a strange file means.
# @TEST-EXEC: echo "This is no database, but it has some lines of text." >text.db && for i in 1 2 3 4 5 6 7 8 9; do cat text.db text.db >more && cat more >text.db; done
# @TEST-EXEC-FAIL: netbase-learn run --once --conn conn.log --state text.db 2>text
# @TEST-EXEC-FAIL: netbase-learn run --once --conn conn.log --state missing/state.db 2>state
# @TEST-EXEC: grep -q "not a database" text && grep -q "unable to open" state
# @TEST-EXEC-FAIL: netbase-learn run --once --conn conn.log --notices missing/notice.log 2>notices
# @TEST-EXEC: grep -q "^netbase-learn: .*No such file" notices
# @TEST-EXEC-FAIL: netbase-learn run --once --conn conn.log --max-pairs 0 2>pairs
# @TEST-EXEC-FAIL: netbase-learn run --once --conn conn.log --max-hosts 0 2>hosts
# @TEST-EXEC: grep -q "at least 1" pairs && grep -q "at least 1" hosts

import argparse
import json
import os
import random
import resource
import signal
import sys
import types

import learn

sys.stderr = sys.stdout
HOUR = 3600
DAY = 24 * HOUR
BEGIN = 20000 * DAY
random.seed(1)
args = argparse.Namespace(parts=["parts.log"], conn=["conn.log"], state="state.db", notices="notice.log", rows=None)
args.__dict__.update(suppressions=None, max_hosts=20000, max_pairs=500000, notices_per_day=360, learn_days=8, once=True)


def contents(x):
    """All that is in an object."""
    if isinstance(x, dict):
        return {key: contents(value) for key, value in x.items()}
    if isinstance(x, (list, tuple)):
        return [contents(value) for value in x]
    if hasattr(x, "__slots__"):
        return {name: contents(getattr(x, name)) for name in x.__slots__}
    if hasattr(x, "__dict__") and type(x).__module__ == "learn":
        return {name: contents(value) for name, value in vars(x).items()}
    # Files and the like
    return x if isinstance(x, (int, float, str, bytes, bytearray, learn.array, type(None))) else type(x)


# When a host began to contact each server. The last ones are found within a day.
SERVERS = [(i % 2, 21 * i) for i in range(10)] + [(0, 220), (0, 230)]


def write(first, last):
    """The logs for these hours."""
    with open("parts.log", "a") as parts, open("conn.log", "a") as conn:

        def connect(at, host, server, uid, port="443/tcp", length=0):
            values = at, uid, host, server, *port.split("/"), length
            conn.write("%.6f\t%s\t10.1.0.%d\t50000\t%s\t%s\t%s\t-\t%d\tSF\tT\tF\n" % values)

        for hour in range(first, last):
            start = BEGIN + hour * HOUR
            for i in range(6):
                n = 10**12 if (i, hour) == (3, 575) else int(10 ** random.uniform(3, 9))
                labels = ["ip_labels=os:linux", "ip_labels=role:web"] if i % 2 else []
                counts = ["out_orig_conns=1", "out_orig_bytes_sent=%d" % n, "dns_as_client=%d" % (n // 10**5)]
                row = {"peer": "zeek", "obs_interval": HOUR, "address": "10.1.0.%d" % i, "starttime": start, "endtime": start + 9}
                # There is always something new that is not reported yet.
                values = labels + ["ext_ports=%d/tcp" % n, "ext_asns=%d" % random.expovariate(0.1), "software=A_%d_1" % hour]
                row.update({"counts": counts, "values": values, "more": ["ext_ports=2"], "stats": ["out_dur=2,1.1,.5,.6"]})
                parts.write(json.dumps(row) + "\n")
            if hour == 239:
                # Together, they are larger than any number in a log.
                row.update({"counts": ["large=%d" % (learn.LARGEST - 1)], "stats": ["large=1,%d,0,1" % (learn.LARGEST - 1)]})
                parts.write((json.dumps(row) + "\n") * 2)
            # The last interval of these is not over.
            if hour != 239:
                parts.write(json.dumps({"peer": "zeek", "obs_interval": HOUR, "done_until": start + HOUR}) + "\n")
            for minute in range(0, 60, 10):
                for i, (host, began) in enumerate(SERVERS):
                    if hour >= began and (hour + i) % 24 < 20:
                        connect(start + minute * 60 + i, host, "8.8.%d.8" % i, "C%d" % (hour * i), length=99)
                        if i % 2:
                            connect(start + minute * 60 + i + 10, host, "8.8.%d.8" % i, "C%d" % (hour * i), length=9)
            # Somebody asks one of them for something.
            values = start + HOUR - 2, "Q", "8.9.1.1", 5000 + hour % 48, "10.1.0.4", 5000 + hour % 30
            conn.write("%.6f\t%s\t%s\t%d\t%s\t%d\tudp\t-\t-\tSF\tF\tT\n" % values)
            for host in range(5):
                port = "%d/%s" % (random.expovariate(0.1), random.choice(["tcp", "udp"]))
                connect(start + HOUR - 1, host, "8.9.1.1", "D", port if host else "%d/tcp" % hour)


def everything(run):
    parts = {name: getattr(run, name) for name in ("parts", "connections", "merger", "volumes", "limits", "beacons", "notices")}
    parts.update(("habits from " + log, habits) for log, habits in run.habits.items())
    return {name: contents(part) for name, part in parts.items()}


with open("conn.log", "w") as conn:
    # Only the first line says what is where.
    conn.write("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\tconn_state\tlocal_orig\tlocal_resp\n")
write(0, 240)
run = learn.Run(args)
run()
run.notices.more, run.notices.summed_up = {"10.1.0.9": ["long_conns", "int_host_cnt"]}, BEGIN + 239 * HOUR
for i in range(3):
    run.limits.add("int_port", "10.1.0.%d" % i, i)
# As if there had been no room for others.
run.beacons.floor = 2
for contacts in run.beacons.series.values():
    contacts.floor = 1
before = everything(run)

# No file can get larger. That is much like a full disk.
resource.setrlimit(resource.RLIMIT_FSIZE, (1, resource.RLIM_INFINITY))
run.state.written("before")
print("Saved while the disk is full:", run.save())
resource.setrlimit(resource.RLIMIT_FSIZE, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
print("And later:", run.save())
for what in "one", "another", "one":
    run.state.written(what)
connect = learn.sqlite3.connect
learn.sqlite3.connect = lambda *args, **options: connect(*args, **options, timeout=0)
try:
    learn.Run(args)
except learn.sqlite3.OperationalError as e:
    print("A second program:", e)
run.state.db.close()
run = learn.Run(args)
for name, after in everything(run).items():
    for key in after:
        same = "the same" if before[name][key] == after[key] else "different"
        print("%s.%s:" % (name, key), same, "" if after[key] else "(empty)")
state = run.state
print("New since then:", *("%s: %s" % (what, state.is_new(what)) for what in ("before", "one", "another", "a third")))
print("And when that is saved:", run.save(), state.is_new("one"), state.db.execute("SELECT * FROM written").fetchall())
print("One log that cannot be written does not stop the other one:", end=" ")
outputs = run.outputs
run.outputs = [types.SimpleNamespace(flush=lambda name=name: print(name, end=" ")) for name in ("rows,", "Notices,")]
print(run.save())
run.outputs = outputs

print("The clock is a year ahead, and then right again after another start:")


def now(day):
    """Reads what there is, and says what it learned."""
    learn.time.time = lambda: BEGIN + day * DAY
    run.read(learn.time.time())
    volumes, beacons = run.volumes, run.beacons
    hosts = volumes.hosts.values()
    print("  day %d: hosts: %d, last seen on day %d, days: %d, until day %.1f" % (
        day, len(hosts), max(host.seen for host in hosts) - BEGIN // DAY, volumes.days, (volumes.until - BEGIN) / DAY))
    print("    beacons: %d, last found on day %.1f, days: %d, until day %.1f" % (
        len(beacons.series), (max(beacons.known.values()) - BEGIN) / DAY, beacons.days, (beacons.now - BEGIN) / DAY))
    for log, habits in run.habits.items():
        print("    habits from %s: hosts: %d, days: %d, until day %.1f" % (log, len(habits.hosts), habits.days, (habits.now - BEGIN) / DAY))
    asked = habits.hosts["10.1.0.4"].asked.values()
    print("    asked on %d UDP ports, last on day %d" % (len(asked), max(asked) - BEGIN // DAY))
    assert max(beacons.seen.began, beacons.seen.day) <= beacons.now
    assert all(done <= learn.time.time() for done, _ in run.merger.writers.values())
    assert run.merger.room == 10 * args.max_hosts * 5000
    times = [json.loads(line)["ts"] for line in open("notice.log")]
    print("    Notices: %d, the last one on day %.1f" % (len(times), (times[-1] - BEGIN) / DAY))


write(375 * 24, 377 * 24)
now(377)
run.save()
run.state.db.close()
run = learn.Run(args)
now(10)
write(240, 24 * 24)
now(24)
args.parts, args.state = [], ":memory:"
run = learn.Run(args)
for day in 377, 10:
    run.read(BEGIN + day * DAY)
    print("  with nothing but conn.log: until day %.1f" % ((run.beacons.now - BEGIN) / DAY))
with open("internal.log", "w") as log:
    row = {"ts": BEGIN + 377 * DAY, "uid": "C1", "id.orig_h": "10.1.0.1", "id.orig_p": 50000, "id.resp_h": "10.1.0.2", "id.resp_p": 22}
    log.write(json.dumps({**row, "proto": "tcp", "conn_state": "SF", "local_orig": True, "local_resp": True}) + "\n")
args.conn = ["internal.log"]
run = learn.Run(args)
for day in 377, 10:
    run.read(BEGIN + day * DAY)
    print("  with nothing but internal connections: until day %.1f" % ((run.habits["conn"].now - BEGIN) / DAY))

print("It runs until it gets a signal:")
clock = 0
reads, saves = [], []


def sleep(seconds):
    """Passes the time."""
    global clock
    clock += seconds
    if clock == 3 * HOUR:
        os.kill(os.getpid(), signal.SIGTERM)
    assert clock <= 3 * HOUR


def save():
    """Does not work the first time."""
    saves.append(clock)
    return len(saves) > 1


learn.time.sleep, learn.time.monotonic = sleep, lambda: clock
run.read, run.save, args.once = lambda now: reads.append(clock), save, False
run()
print("  logs read after", *reads[:3], "...", *reads[-2:], "s, state saved after", *saves, "s")


def monotonic():
    """As if each row took a second."""
    global clock
    clock += 1
    if clock == 100:
        os.kill(os.getpid(), signal.SIGTERM)
    return clock


learn.time.sleep, learn.time.monotonic = lambda seconds: None, monotonic
learn.time.time = lambda: BEGIN + 24 * DAY
print("If it is still reading then, it goes on for 10 s:")
for args.parts, args.conn in (["parts.log"], []), ([], ["conn.log"]):
    for args.once in False, True:
        clock = 0
        run = learn.Run(args)
        run.save = lambda: print("  %s%s: saved after %d s" % ((args.parts + args.conn)[0], ", --once" * args.once, clock)) or True
        run()
