# @TEST-DOC: How many hosts there are does not matter for how many Notices there are about new things, even if half of them are gone.
# @TEST-EXEC: python3 %INPUT >output 2>&1
# @TEST-EXEC: btest-diff output

import argparse
import collections
import json
import random
import sys

import learn

sys.stderr = sys.stdout
DAY = 86400
BEGIN = 20000 * DAY
random.seed(1)
args = argparse.Namespace(parts=[], conn=["conn.log"], state=":memory:", notices="notice.log", rows=None, suppressions=None)
args.__dict__.update(max_hosts=1000, max_pairs=1000, notices_per_day=3, learn_days=14, once=True)
run = learn.Run(args)


def connect(at, host, port):
    run.connect(at, at, "10.1.0.%d" % host, "50000", ("8.8.1.1", str(port), "tcp"), "C", "-", True, False, True)


for day in range(15 * 7):
    hosts = 200 if day < 5 * 7 else 100
    for host in range(hosts):
        connect(BEGIN + day * DAY + host, host, 443)
    # Some of them do something that no other host ever did.
    for i, host in enumerate(random.sample(range(hosts), 9)):
        connect(BEGIN + day * DAY + 50000 + i, host, 1000 + 9 * day + i)
weeks = collections.Counter((int(json.loads(line)["ts"]) - BEGIN) // DAY // 7 for line in open("notice.log"))
print("Half of the hosts are gone after 5 weeks, and forgotten after 10. Notices in each of the weeks:")
print(*(weeks[week] for week in range(15)))
print("As many as are wanted a week: %d of 63" % (7 * run.limits.per_day))
