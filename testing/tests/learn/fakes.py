# @TEST-DOC: Beacons with made-up addresses do not hide that of a real host, however many of them there are. What waits for a Notice is in the table of a fixed size.
# @TEST-EXEC: python3 %INPUT >output 2>&1
# @TEST-EXEC: btest-diff output

import argparse
import heapq
import json
import os
import sys

import learn

sys.stderr = sys.stdout
HOUR = 3600
DAY = 24 * HOUR
BEGIN = 20000 * DAY
learn.Seen.SIZE = 1 << 20
FAKES = 500  # new ones every 13,000 seconds. No more than 50 hosts an hour are reported.


def usual():
    """These hosts are there from the beginning, some of them with an IPv6 address that is another one every day."""
    for day in range(4):
        for i in range(1, 100):
            address = "10.1.0.%d" % i if i < 50 else "2003:0:0:%d:a1b2:c3d4:e5f6:%d" % (i, day)
            yield BEGIN + day * DAY + i, address, "8.7.1.1", True


def made_up(established):
    """From the second day on, new addresses begin to contact a server of their own, again and again."""
    for k in range(int(3 * DAY / 1000)):
        for i in range(FAKES):
            n = k // 13 * FAKES + i
            yield BEGIN + DAY + k * 1000 + i, "10.2.%d.%d" % divmod(n, 256), "9.1.%d.%d" % divmod(n, 256), established


def real(source, server, hour, established):
    """This begins so many hours after them."""
    for k in range(6 * 24):
        yield BEGIN + DAY + hour * HOUR + k * 600, source, server, established


def find(what, established=False, **options):
    args = argparse.Namespace(parts=[], conn=["none"], state=":memory:", notices="notice.log", rows=None, suppressions=None, once=True)
    args.__dict__.update({"max_hosts": 20000, "max_pairs": 20000, "notices_per_day": 1, "learn_days": 0, **options})
    run = learn.Run(args)
    begin = {
        "10.1.0.7": ("8.8.1.1", 20, True),
        "2003:0:0:77:a1b2:c3d4:e5f6:1": ("8.8.2.1", 22, False),
        "10.3.0.1": ("8.8.3.1", 24, True),
        "10.3.0.2": ("8.8.4.1", 24, False),
    }
    waited = most = 0
    for at, source, server, came_about in heapq.merge(usual(), made_up(established), *(real(source, *x) for source, x in begin.items())):
        uid = "C%.1f" % ((at - BEGIN - DAY) / HOUR)
        run.connect(at, at, source, "50000", (server, "443", "tcp"), uid, "-", True, False, came_about)
        if run.beacons.now // HOUR > run.beacons.looked // HOUR:
            waited = max(waited, run.look())
            most = max(most, len(run.beacons.series))
    print("%s: %d hosts are known, at most %d others waited at a time, and %d pairs were watched" % (what, len(run.habits["conn"].hosts), waited, most))
    with open("notice.log") as log:
        notices = [json.loads(line) for line in log]
    for source, (server, hour, _) in begin.items():
        found = [notice for notice in notices if server + ":443" in notice["sub"]]
        hours = [(notice["ts"] - BEGIN - DAY) / HOUR - hour for notice in found]
        uid = found[0].get("uid", "none") if found else ""
        print("  %s: %s" % (source, "after %.1f hours, uid: %s" % (hours[0], uid) if hours else "not reported"))


find("Two hosts are known, one opens its first connection then, and the last one is as unknown as the made-up ones")
os.remove("notice.log")
find("There is only room for some of these", max_pairs=2000)
os.remove("notice.log")
find("The made-up ones have connections that come about", established=True)
