# @TEST-DOC: The program starts with exactly what it saved, and survives a clock that was wrong.
# What SQLite says to a full disk depends on what it wants to write first.
# @TEST-EXEC: python3 %INPUT 2>&1 | sed -E "s,$PWD/|(disk I/O error|database or disk is full),,g" >output
# @TEST-EXEC: btest-diff output
# There is no guessing what a strange file means.
# @TEST-EXEC: python3 -c 'import learn; learn.sqlite3.connect("other.db").execute("PRAGMA user_version = 99")'
# @TEST-EXEC-FAIL: netbase-learn run --once --conn conn.log --state other.db 2>other
# @TEST-EXEC: echo "This is no database, but it has some lines of text." >text.db && for i in 1 2 3 4 5 6 7 8 9; do cat text.db text.db >more && cat more >text.db; done
# @TEST-EXEC-FAIL: netbase-learn run --once --conn conn.log --state text.db 2>text
# @TEST-EXEC-FAIL: netbase-learn run --once --conn conn.log --state missing/state.db 2>state
# @TEST-EXEC: grep -q "another version" other && grep -q "not a database" text && grep -q "unable to open" state
# @TEST-EXEC-FAIL: netbase-learn run --once --conn conn.log --notices missing/notice.log 2>notices
# @TEST-EXEC: grep -q "^netbase-learn: .*No such file" notices

import argparse
import json
import os
import random
import resource
import signal
import sys

import learn

sys.stderr = sys.stdout
HOUR = 3600
DAY = 24 * HOUR
BEGIN = 20000 * DAY
random.seed(1)
args = argparse.Namespace(parts=["parts.log"], conn=["conn.log"], state="state.db", notices="notice.log", rows=None)
args.__dict__.update(suppressions=None, max_hosts=20000, notices_per_day=360, learn_days=8, once=True)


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

        def connect(at, host, server, uid):
            conn.write("%.6f\t%s\t10.1.0.%d\t%s\t443\ttcp\t-\t-\tT\tF\n" % (at, uid, host, server))

        for hour in range(first, last):
            start = BEGIN + hour * HOUR
            for i in range(6):
                n = 10**12 if (i, hour) == (3, 575) else int(10 ** random.uniform(3, 9))
                labels = ["ip_labels=os:linux", "ip_labels=role:web"] if i % 2 else []
                counts = ["out_orig_conns=1", "out_orig_bytes_sent=%d" % n, "dns_as_client=%d" % (n // 10**5)]
                row = {"peer": "zeek", "obs_interval": HOUR, "address": "10.1.0.%d" % i, "starttime": start, "endtime": start + 9}
                row.update({"counts": counts, "values": labels + ["ext_ports=%d/tcp" % n], "more": ["ext_ports=2"], "stats": ["out_dur=2,1.1,.5,.6"]})
                parts.write(json.dumps(row) + "\n")
            # The last interval of these is not over.
            if hour != 239:
                parts.write(json.dumps({"peer": "zeek", "obs_interval": HOUR, "done_until": start + HOUR}) + "\n")
            for minute in range(0, 60, 10):
                for i, (host, began) in enumerate(SERVERS):
                    if hour >= began and (hour + i) % 24 < 20:
                        connect(start + minute * 60 + i, host, "8.8.%d.8" % i, "C%d" % (hour * i))
            for host in range(5):
                connect(start + HOUR - 1, host, "8.9.1.1", "D")


PARTS = "parts", "connections", "merger", "volumes", "limits", "beacons"
with open("conn.log", "w") as conn:
    # Only the first line says what is where.
    conn.write("#fields\tts\tuid\tid.orig_h\tid.resp_h\tid.resp_p\tproto\tservice\tduration\tlocal_orig\tlocal_resp\n")
write(0, 240)
run = learn.Run(args)
run()
before = {name: contents(getattr(run, name)) for name in PARTS}

# No file can get larger. That is much like a full disk.
resource.setrlimit(resource.RLIMIT_FSIZE, (1, resource.RLIM_INFINITY))
run.state.written("test", BEGIN + 5 * HOUR)
print("Saved while the disk is full:", run.save())
resource.setrlimit(resource.RLIMIT_FSIZE, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
print("And later:", run.save())
run.state.written("test", BEGIN + 4 * HOUR)
run.state.written("test", BEGIN + 3 * HOUR)
connect = learn.sqlite3.connect
learn.sqlite3.connect = lambda *args, **options: connect(*args, **options, timeout=0)
try:
    learn.Run(args)
except learn.sqlite3.OperationalError as e:
    print("A second program:", e)
run.state.db.close()
run = learn.Run(args)
for name in PARTS:
    after = contents(getattr(run, name))
    for key in after:
        same = "the same" if before[name][key] == after[key] else "different"
        print("%s.%s:" % (name, key), same, "" if after[key] else "(empty)")
state = run.state
print("Written since then:", *((what, (until - BEGIN) / HOUR, state.is_new(what, until), state.is_new(what, until + 1)) for what, until in sorted(state.before.items())))
print("What comes late is not taken for something from before a crash, once that is saved:", run.save(), state.is_new("test", BEGIN))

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
    assert max(beacons.seen.began, beacons.seen.day) <= beacons.now and sum(beacons.servers.values()) == len(beacons.series)
    assert all(done <= learn.time.time() for done, _ in run.merger.writers.values())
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
print("  logs read after", *reads[:3], "... s, state saved after", *saves, "s")
