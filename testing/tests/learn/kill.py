# @TEST-DOC: Whenever the program is killed, nothing is lost. Only the last rows, and some of the last Notices, can be there twice.
# @TEST-EXEC: python3 %INPUT >output 2>&1
# @TEST-EXEC: btest-diff output

import argparse
import collections
import json
import math
import os
import random
import shutil
import sys

import learn

sys.stderr = sys.stdout
HOUR = 3600
BEGIN = 1700006400
random.seed(1)
# Everything new is reported.
learn.RARE = -math.inf
learn.Limits.now = lambda *_: -math.inf


def parts():
    """The rows of three processes, with the time they are written. One of them is an hour behind, and another one
    so far that nobody waits for it."""
    for hour in range(34):
        at = BEGIN + hour * HOUR
        for process, behind in enumerate((0, 1, 15)):
            written = at + (behind + 1) * HOUR
            row = {"peer": "zeek", "obs_interval": HOUR, "starttime": at + 1, "endtime": at + 9, "more": [], "stats": []}
            for host in range(4):
                counts = ["out_orig_conns=1", "out_orig_bytes_sent=%d" % 10 ** (9 if random.random() < 0.1 else 4)]
                values = ["ext_countries=%d" % hour] if hour % 4 == host else []
                yield written, process, {**row, "address": "10.1.%d.%d" % (process, host), "counts": counts, "values": values}
            yield written, process, {"peer": "zeek", "obs_interval": HOUR, "done_until": at + HOUR}


def connections():
    """Those of two processes. One of them writes everything an hour later."""
    for n in range(34 * 6):
        at, process, host = BEGIN + n * 600, n % 2, n // 2 % 3
        row = {"ts": at, "uid": "C%d" % n, "id.orig_h": "10.1.%d.%d" % (process, host), "id.orig_p": 50000, "id.resp_h": "8.8.1.1"}
        row.update({"id.resp_p": n if n % 7 < 2 else 443, "proto": "tcp", "conn_state": "SF", "local_orig": True, "local_resp": False})
        yield at + process * HOUR, process, row


logs = {"parts": list(parts()), "conn": list(connections())}


class Killed(BaseException):
    pass


step = last_step = 0


def one_more():
    global step
    step += 1
    if step == last_step:
        raise Killed


def counted(function):
    """It can be killed before it writes anything, and after that."""

    def call(self, *what):
        one_more()
        result = function(self, *what)
        one_more()
        return result

    return call


for owner, name in (learn.Output, "append"), (learn.State, "written"), (learn.State, "save"):
    setattr(owner, name, counted(getattr(owner, name)))


def start(first, until, kill=0):
    """What is written between these hours, and a start of the program after that."""
    global step, last_step
    for name, rows in logs.items():
        for process in range(3):
            with open("now/%d.%s.log" % (process, name), "a") as f:
                f.writelines(json.dumps(row) + "\n" for at, p, row in rows if p == process and first < (at - BEGIN) / HOUR <= until)
    args = argparse.Namespace(parts=["now/*.parts.log"], conn=["now/*.conn.log"], state="now/state.db", rows="now/netbase.log")
    args.__dict__.update(notices="now/notice.log", suppressions=None, once=True, max_hosts=100, max_pairs=1000, notices_per_day=1000, learn_days=0)
    learn.time.time = lambda: BEGIN + until * HOUR
    run = learn.Run(args)
    step, last_step = 0, kill
    try:
        run()
    except Killed:
        pass
    run.state.db.close()
    return step


def killed(kill=0):
    """Kills it during the 29th and the 30th hour, and starts it again. Zeek has written more by then."""
    shutil.copytree("begin", "now")
    steps = start(28, 30, kill)
    start(30, 34)
    # What is new to a host at about the same time is in one Notice. What is the same time can be different after a kill.
    notices = collections.Counter()
    for x in map(json.loads, open("now/notice.log")):
        notices.update((x["note"][9:], x["src"], what, x["ts"] if "unusual" in what else "") for what in x["sub"].split(", "))
    rows = collections.Counter(open("now/netbase.log"))
    os.rename("now", "killed-%d" % kill)
    return steps, {"things in Notices": notices, "rows": rows}


os.mkdir("now")
start(-1, 28)
os.rename("now", "begin")
steps, right = killed()
print("Never killed: %s" % ", ".join("%d %s" % (sum(found.values()), what) for what, found in right.items()))
print("  of these kinds:", *sorted({x[0] for x in right["things in Notices"]}))
results, twice = set(), collections.Counter()
for kill in range(1, steps + 1):
    _, found = killed(kill)
    for what in right:
        lost, more = right[what] - found[what], sum((found[what] - right[what]).values())
        results.add("%s of the %s lost %s" % (sum(lost.values()) or "None", what, list(lost) or ""))
        twice[what] = max(twice[what], more)
print("Killed at every step:", "enough of them" if steps > 30 else steps, *sorted(results), sep="\n  ")
print("  Twice, at most:", ", ".join("%d %s" % (n, what) for what, n in sorted(twice.items())))
