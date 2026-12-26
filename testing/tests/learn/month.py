# @TEST-DOC: In the weeks after the learning, there are about as many Notices about new things as wanted. Those that matter are among them, unless the host does something new all the time.
# @TEST-EXEC: python3 %INPUT
# @TEST-EXEC: netbase-learn run --conn conn.log --parts netbase_parts.log --once --notices-per-day 2 --state state.db >notice.log
# @TEST-EXEC: python3 output.py >output
# @TEST-EXEC: btest-diff output

import json
import random

DAY = 86400
BEGIN = 1700006400
random.seed(1)

# Host, day, port, and what makes it special
EVENTS = [
    (5, 9, 4444, "while learning"),
    (6, 20, 4444, "a quiet host"),
    (7, 27, 6667, "another one"),
    (31, 23, 4444, "a host with some new ports every day"),
    (40, 24, 4444, "a host in a peer-to-peer network"),
] + [(host, 30, 8123, "all hosts on the same day") for host in range(1, 41)]
EVENTS.append((8, 31, 5555, "the day after that"))

rows, parts = [], {}


def connect(at, host, port, uid="C", ts=None):
    row = {"ts": ts or at, "uid": uid, "id.orig_h": "10.1.0.%d" % host, "id.orig_p": 50000, "id.resp_h": "8.8.1.1", "id.resp_p": port}
    row.update({"proto": "tcp", "conn_state": "SF", "local_orig": True, "local_resp": False})
    rows.append((at, json.dumps(row)))
    # Every port in an autonomous system and a country of its own
    start = (ts or at) // 3600 * 3600
    parts.setdefault((at // 3600, start, host), set()).update(["ext_asns=%d" % port, "ext_countries=%d" % (port % 200)])


for day in range(42):
    for host in range(1, 41):
        # How many new ones there are a day: many use the same few, and few use the others.
        rate = 60 if host == 40 else 2 if host > 30 else 0.05
        for _ in range(3):
            connect(BEGIN + day * DAY + random.randrange(DAY), host, 443)
        while random.random() < rate / (1 + rate):
            connect(BEGIN + day * DAY + random.randrange(DAY), host, 1000 + int(random.paretovariate(0.5)) % 60000)
for host, day, port, what in EVENTS:
    connect(BEGIN + day * DAY + 40000 + host, host, port, what)
connect(BEGIN + 25 * DAY, 9, 7777, "with a time in 1970", ts=100000)

with open("conn.log", "w") as f:
    f.writelines(row + "\n" for _, row in sorted(rows))
with open("netbase_parts.log", "w") as f:
    for (hour, start, host), values in sorted(parts.items()):
        row = {"peer": "zeek", "obs_interval": 3600, "address": "10.1.0.%d" % host, "starttime": start, "endtime": start + 9}
        row.update({"counts": ["out_orig_conns=1"], "values": sorted(values), "more": [], "stats": []})
        f.write(json.dumps(row) + "\n")
        f.write(json.dumps({"peer": "zeek", "obs_interval": 3600, "done_until": hour * 3600}) + "\n")
    f.write(json.dumps({"peer": "zeek", "obs_interval": 3600, "done_until": BEGIN + 42 * DAY}) + "\n")

# @TEST-START-FILE output.py
import collections
import json

a_week = collections.defaultdict(collections.Counter)
for line in open("notice.log"):
    notice = json.loads(line)
    day = int(notice["ts"] - 1700006400) // 86400
    a_week[notice["note"]][day // 7] += 1
    if notice.get("uid", "C") != "C":
        print("day %d, %s: %s" % (day, notice["uid"], notice["msg"]))
print("Notices in each of the weeks:")
for note, weeks in sorted(a_week.items()):
    print("  %-32s" % note, *(weeks[week] for week in range(6)))
# @TEST-END-FILE
