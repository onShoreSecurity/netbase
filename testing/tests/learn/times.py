# @TEST-DOC: The time of a Notice is that of the traffic, even if a process is hours behind the others.
# @TEST-EXEC: python3 %INPUT >output 2>&1
# @TEST-EXEC: btest-diff output

import argparse
import json
import sys

import learn

sys.stderr = sys.stdout
HOUR = 3600
DAY = 24 * HOUR
BEGIN = 20000 * DAY
learn.Seen.SIZE = 1 << 10
LOGS = [kind + "-%s.log" % process for kind in ("parts", "conn") for process in "ab"]
args = argparse.Namespace(parts=LOGS[:2], conn=LOGS[2:], state=":memory:", notices="notice.log", rows=None, suppressions=None)
args.__dict__.update(max_hosts=100, max_pairs=1000, notices_per_day=10, learn_days=0, once=True)
run = learn.Run(args)


def write(process, at, host, port=443, country="US", duration=0):
    """A process sees that a host contacted a server until then."""
    with open("conn-%s.log" % process, "a") as conn, open("parts-%s.log" % process, "a") as parts:
        row = {"ts": at - duration, "duration": duration, "uid": "C1", "id.orig_h": host, "id.orig_p": 50000, "id.resp_h": "8.8.1.1", "id.resp_p": port}
        conn.write(json.dumps({**row, "proto": "tcp", "conn_state": "SF", "local_orig": True, "local_resp": False}) + "\n")
        start = at // 300 * 300
        row = {"address": host, "starttime": at, "endtime": at, "counts": ["out_orig_conns=1"], "more": [], "stats": []}
        for row in {**row, "values": ["ext_countries=" + country]}, {"done_until": start + 300}:
            parts.write(json.dumps({"peer": "zeek", "obs_interval": 300, **row}) + "\n")


for hour in range(10 * 24 + 1):
    for i, process in enumerate("ab"):
        write(process, BEGIN + hour * HOUR, "10.1.0.%d" % (i + 1))
run.read(BEGIN + 11 * DAY)
# The second process gets no further for six hours, while the first one goes on.
for hour in range(1, 7):
    write("a", BEGIN + 10 * DAY + hour * HOUR, "10.1.0.1")
run.read(BEGIN + 11 * DAY)
write("b", BEGIN + 10 * DAY + HOUR, "10.1.0.2", 22, "IS", duration=30 * 60)
run.read(BEGIN + 11 * DAY)
write("a", BEGIN + 10 * DAY + 8 * HOUR, "10.1.0.1", 23, "IE")
run.read(BEGIN + 11 * DAY)
for log in run.habits:
    run.tell(log, BEGIN + 11 * DAY)

args.max_hosts = 4
run = learn.Run(args)
habits = run.habits["parts"]
habits.WAITING = 2
for day, hosts, countries in (0, 1, ["US"]), (1, 1, ["US"]), (2, 4, ["DK", "FI", "IS", "NO", "SE"]):
    row = {"starttime": 0, "endtime": 0, "counts": ["out_orig_conns=1"], "more": [], "stats": []}
    row["values"] = ["ext_countries=" + country for country in countries]
    run.learn([((BEGIN + day * DAY, 300), {"10.1.0.%d" % i: learn.Observation(row) for i in range(hosts)})])
print("There is room for 8 countries to wait. 4 hosts contact 5 new ones each in one interval, and %d wait at the end of it." % habits.waiting)

with open("notice.log") as log:
    for notice in map(json.loads, log):
        print("Day %.3f:" % ((notice["ts"] - BEGIN) / DAY), notice["msg"])
