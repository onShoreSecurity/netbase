# @TEST-DOC: Stopped and started again, crashed or with a full disk, it writes the same as if it had never stopped, and nothing twice.
# @TEST-EXEC: python3 %INPUT >output
# @TEST-EXEC: btest-diff output

import json
import os
import random
import sqlite3
import subprocess
import sys

random.seed(1)
BEGIN = 1700006400
HOUR = 3600
END = 60 * HOUR


def parts():
    """The rows of two processes, with the time they are written. One is an hour and a half behind."""
    for hour in range(END // HOUR):
        for i in range(2):
            at = BEGIN + (hour + 1) * HOUR
            written = at + 1.5 * HOUR * i
            for host in range(20):
                n = {(3, 30): 10**9, (4, 45): 10**9, (5, 59): 10**10}.get((host, hour), 10**5)
                n = int(n * (0.5 + random.random()))
                counts = ["out_orig_conns=1", "out_orig_bytes_sent=%d" % n, "dns_as_client=%d" % (n / 10**4)]
                values = ["ext_countries=%d" % (hour // 3)] if hour % 20 == host else []
                row = {"address": "10.1.0.%d" % host, "starttime": at - HOUR + 1, "endtime": at - 2, "counts": counts, "values": values}
                yield written, i, {"peer": "zeek", "obs_interval": HOUR, "more": [], "stats": [], **row}
            yield written, i, {"peer": "zeek", "obs_interval": HOUR, "done_until": at}
    # Part of an interval that has been written long ago
    late = {"counts": ["out_orig_conns=1"], "values": [], "more": [], "stats": []}
    for hour, host in (24, 8), (40, 9):
        at = BEGIN + hour * HOUR
        yield at + 5.5 * HOUR, 0, {"peer": "zeek", "obs_interval": HOUR, "address": "10.1.0.%d" % host, "starttime": at, "endtime": at, **late}


def connections():
    # Host, server, first contact and period
    beacons = [(1, 1, 26, 600), (2, 2, 30, 900), (2, 3, 32, 900), (6, 4, 2, 600), (7, 5, 40, 1800), (7, 6, 55, 60)]
    times = []
    for host, server, first, period in beacons:
        times += [(BEGIN + first * HOUR + i * period, host, server, 443) for i in range((END - first * HOUR) // period)]
    times += [(BEGIN + random.random() * END, random.randrange(20), random.randrange(6, 30), 443) for _ in range(5000)]
    # Every other one of these is new in the last minutes before the program ends.
    times += [(BEGIN + hour * HOUR - 60 * (hour % 2), hour % 20, 30, 1000 + hour // 5) for hour in range(1, END // HOUR)]
    for n, (at, host, server, port) in enumerate(sorted(times)):
        row = {"ts": at, "uid": "C%d" % n, "id.orig_h": "10.1.0.%d" % host, "id.orig_p": 50000, "id.resp_h": "8.8.%d.8" % server}
        row.update({"id.resp_p": port, "proto": "tcp", "duration": 0.1, "conn_state": "SF", "local_orig": True, "local_resp": False})
        yield at + 0.1, n % 2, row


rows = {"parts": sorted(parts(), key=lambda x: x[0]), "conn": list(connections())}


def run(name, stops):
    """Lets the logs grow until the hour of each of the *stops*, and runs the program so that it ends
    in that way. Zeek may have started new logs since it ran the last time."""
    os.mkdir(name)
    # At once, all of one log is read before the other. What that leaves of a limit for both must not matter.
    command = ["run", "--once", "--learn-days", "1", "--notices-per-day", "1000", "--state", name + "/state.db"]
    command += ["--parts", name + "/*.parts.log", "--conn", name + "/*.conn.log"]
    command += ["--rows", name + "/netbase.log", "--notices", name + "/notice.log"]
    last = 0
    for hour, end, rotated in stops:
        for stop, rotate in (BEGIN + (hour - 2) * HOUR, rotated), (BEGIN + hour * HOUR, False):
            for log, lines in rows.items():
                for process in range(2):
                    path = "%s/%d.%s.log" % (name, process, log)
                    with open(path, "a") as f:
                        f.writelines(json.dumps(x) + "\n" for at, p, x in lines if p == process and last < at <= stop)
                    if rotate:
                        os.rename(path, path[:-4] + "-%d" % hour)
            last = stop
        result = subprocess.run([sys.executable, "run.py", end, *command], stderr=subprocess.PIPE)
        print("Hour %d:" % hour, end or "stopped", result.returncode)
        # What SQLite says depends on what it wants to write first.
        for line in sorted(result.stderr.decode().replace(os.getcwd() + "/", "").splitlines()):
            print("  " + line[:75])
    found = [json.loads(line) for line in open(name + "/notice.log")]
    return sorted((x["src"], x["note"], x["sub"] if "dst" in x else x["msg"]) for x in found), open(name + "/netbase.log").read()


LAST = END // HOUR + 2
notices, merged = run("at-once", [(LAST, "", False)])
for notice in notices:
    print(*notice)
print(len(merged.splitlines()), "rows")
days = [day for day, in sqlite3.connect("at-once/state.db").execute("SELECT day FROM scores")]
print("Days with scores:", *sorted(set(days)))

stops = [(7, "", False), (23, "crash", True), (29, "", False), (34, "full", True), (41, "full", False), (44, "", False)]
stops += [(48, "crash", False), (57, "full", True), (LAST, "", False)]
notices_again, merged_again = run("restarts", stops)
print("Only without restarts:", [x for x in notices if x not in notices_again])
print("Only with restarts:", [x for x in notices_again if x not in notices])
print("As many with restarts:", len(notices) == len(notices_again))
# What comes late can turn up at another place.
print("The same rows with restarts:", sorted(merged.splitlines()) == sorted(merged_again.splitlines()))

# @TEST-START-FILE run.py
import os
import resource
import sys

import learn

if sys.argv[1] == "crash":
    learn.State.save = lambda *_: os._exit(2)
if sys.argv[1] == "full":
    # No file can get larger. That is much like a full disk.
    resource.setrlimit(resource.RLIMIT_FSIZE, (1, resource.RLIM_INFINITY))
sys.argv[1:2] = []
learn.main()
# @TEST-END-FILE
