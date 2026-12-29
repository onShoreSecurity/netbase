# @TEST-DOC: A host is what opens connections. There is a limit, and hosts that are away for long are forgotten. The limits for reports follow from what there was in the last weeks.
# @TEST-EXEC: python3 %INPUT >output 2>&1
# @TEST-EXEC: netbase-learn run --once --max-hosts 1 --parts parts.log 2>>output
# @TEST-EXEC: echo "What is new at the end of a log is reported at once:" >>output && netbase-learn run --once --learn-days 1 --conn last.log >>output
# @TEST-EXEC: btest-diff output

import argparse
import sys

import learn

sys.stderr = sys.stdout
HOUR = 3600
DAY = 24 * HOUR
TODAY = 20000
FIELD = "out_orig_bytes_sent"
row = {"out_orig_conns": 1, FIELD: 10**6}


def judge(at, rows, length=HOUR):
    return [str(j) for j in volumes.judge((TODAY * DAY + at, length), rows)]


def hosts():
    return " ".join(address[7:] for address in volumes.hosts)


volumes = learn.Volumes(max_hosts=3)
judge(0, {"10.1.0.1": row, "10.1.0.2": {"int_orig_conns": 1}, "10.1.0.3": {"int_resp_conns": 9, "int_client_cnt": 1}})
print("Not the one that only had connections opened to it:", hosts())
judge(HOUR, {"10.1.0.3": row, "10.1.0.4": row})
print("No more than three:", hosts())
judge(DAY, {"10.1.0.1": row})
judge(2 * DAY, {"10.1.0.1": row, "10.1.0.5": row, "10.1.0.6": row})
print("Those make room that were away for longer than they were here:", hosts())
for day in range(3, 90):
    before = hosts()
    there = {"10.1.0.1": True, "10.1.0.5": day < 5, "10.1.0.6": day < 45}
    judge(day * DAY, {address: row for address in there if there[address]})
    if hosts() != before:
        print("Day %d:" % day, hosts())
print("Learned", volumes.days, "days, and after a break of 40 days", end=" ")
judge(130 * DAY, {"10.1.0.1": row})
print(volumes.days, "days of:", hosts())

volumes = learn.Volumes()
for hour in range(20 * 24):
    there = {"10.1.0.1": True, "10.1.0.2": hour // 24 < 12 or hour // 24 > 17}
    judge(hour * HOUR, {address: row for address in there if there[address]})
for address, host in volumes.hosts.items():
    usual = host.usual[FIELD]
    print(address, "was learned for %d days, and usually sends" % (host.days + 1), end=" ")
    print(*sorted({learn.amount(FIELD, learn.unscaled(FIELD, y)) for y in usual.mean}))

late = 19 * DAY + 5 * HOUR
before = usual.mean.tobytes(), usual.drift, volumes.until, volumes.days
print("Late:", *judge(late, {"10.1.0.2": {FIELD: 10**9}}))
print("What is expected remains:", before == (usual.mean.tobytes(), usual.drift, volumes.until, volumes.days))
volumes.reported([learn.Judgement("10.1.0.2", FIELD, 0, 0, 0, 0, 0)])
print("The same again, once it was reported:", *judge(late, {"10.1.0.2": {FIELD: 10**9}}))
print("Of an address that no host has:", *judge(late, {"10.1.0.9": {"int_resp_conns": 1}}), hosts())
print("A day late:", *judge(19 * DAY, {"10.1.0.2": {FIELD: 10**12}}))
print("Even later, and from 1970:", *judge(19 * DAY - HOUR, {"10.1.0.2": {FIELD: 10**12}}), *judge(-TODAY * DAY, {"10.1.0.2": {FIELD: 10**12}}))

print("Rows with another interval:")
for hours in 1, 23, 24, 25:
    judge(20 * DAY + hours * HOUR, {"10.1.0.3": row}, length=300)
    print("  after %d hours:" % hours, *volumes.hosts, volumes.length)


class Fake:
    field = FIELD

    def __init__(self, address, score):
        self.address = address
        self.score = lambda: score


limits = learn.Limits(1)


def reached(day, *scores):
    limits.begin([FIELD], day)
    limit = limits.now(FIELD)
    found = [j.score() for j in limits.reached([Fake(i, score) for i, score in enumerate(scores)])]
    return "  day %2d: %.2f %s reached by %s" % (day, limit, scores, found)


print("Limits for one report a day, and what scores there were:")
print(reached(1, 4, 3, 2))
print(reached(1, 2.5))
for day in range(2, 36):
    line = reached(day, 1)
    if day < 7 or day > 34:
        print(line)
print(reached(36, 1, 1.5))
print("Many hosts do the same on one day:")
print(reached(37, *[5] * 20))
print(reached(37, *[5] * 20))
print(reached(37, 6))
print("The next day, and later:")
print(reached(38, 0.9, 2))
print(reached(43, 0.9, 2))
print("Learning has started over:")
print(reached(1, 0.9))
for address, score in enumerate([3, 9, 5, 4, 8, 2, 7, 6, 1, 10]):
    limits.add(FIELD, address, score)
print("Only the highest scores of a day count:", *sorted(limits.scores[FIELD][1].values()))
limits = learn.Limits(1)


def exceeded(day, *scores):
    limits.begin(["ext_port"], day)
    print("  day %2d:" % day, *("%g %s %.2f" % (score, limits.exceeds("ext_port", i, score), limits.now("ext_port")) for i, score in scores))


print("New ports are judged at once, by how far below the highest score there can be theirs is. Whether they were reported, and the limit after that:")
exceeded(1, *enumerate((-7, -6, -5, -6.5, -3, -4, -2.5, -5.5, -2, -1.5, -1)))
exceeded(2, *enumerate((-5, -3, -1.5, -2)))
exceeded(3, (1, -3), (1, -0.5), (1, 0.05), (1, -1), (2, -1.5))
exceeded(35, (1, -0.4))
exceeded(38, (1, -4))

limits = learn.Limits(2)
for day in range(1, 16):
    limits.begin([FIELD, "ext_port"], day)
    for name, scores in (FIELD, 14 if day == 1 else 0), ("ext_port", 7):
        for i in range(scores):
            limits.add(name, i, 1 + i / 10)
print("If both can have one a day, a day with 14 counts like 7. After two weeks, the limits are: %.2f, %.2f" % (limits.now(FIELD), limits.now("ext_port")))

print("What some have no use for goes to the others. If 10 a day are wanted, there can be on one day:")
limits = learn.Limits(10)
for day in 1, 2, 3, 4, 5, 6, 7, 8, 9:
    limits.begin(learn.PORTS, day)
    if day > 2:
        # The other log and the volumes begin later. Before, nobody knows what they need.
        limits.begin(learn.SETS.values(), day - 2)
        limits.begin(learn.FIELDS, day - 2)
    if day < 5 or day == 9:
        print("  day %d:" % day, ", ".join("%s %d" % x for x in limits.most.items() if limits.today[x[0]] and (x[0] == FIELD or x[0] in learn.KINDS)))
    for name, scores in ("ext_port", 100), ("int_port", 4), ("ext_asn", 2), (FIELD, 1):
        for i in range(scores if limits.today[name] else 0):
            limits.add(name, i, i)

with open("conn.log", "w") as log:
    for i, host in enumerate(("1.1", "1.2", "1.3", "2.1", "3.1", "3.2", "3.3")):
        # Those with 3 open connections. The others only answer.
        opens = host[0] == "3"
        row = {"ts": 1700000100 + i, "uid": "C1", "id.orig_p": 50000, "id.resp_p": 443, "proto": "tcp", "conn_state": "SF"}
        row.update({"id.orig_h": "8.8.1.1", "id.resp_h": "8.8.1.1", "local_orig": opens, "local_resp": not opens})
        row["id.orig_h" if opens else "id.resp_h"] = "10.1." + host
        log.write(learn.json.dumps(row) + "\n")
with open("parts.log", "w") as log:
    for host, counts, values in (
        ("1.1", "int_resp_conns=1", ["software=HTTP::SERVER_A_1.0"]),
        ("1.2", "int_resp_conns=1", ["software=HTTP::SERVER_A_1.0"]),
        ("1.3", "int_resp_conns=1", ["software=HTTP::SERVER_A_1.0"]),
        ("2.1", "int_resp_conns=1", []),
        ("3.1", "out_orig_conns=1", []),
        ("3.2", "int_orig_conns=1", []),
        ("3.3", "out_orig_conns=1", []),
    ):
        part = {"peer": "a", "obs_interval": 300, "address": "10.1." + host, "starttime": 1700000100, "endtime": 1700000200}
        part.update({"counts": [counts], "values": values, "more": [], "stats": []})
        log.write(learn.json.dumps(part) + "\n")
args = argparse.Namespace(parts=["parts.log"], conn=["conn.log"], state=":memory:", notices=None, rows=None, suppressions=None)
args.__dict__.update(once=True, max_pairs=1000, notices_per_day=100, learn_days=0)
for args.max_hosts in 4, 2:
    run = learn.Run(args)
    run.read(1700001000)
    run.learn(run.merger.take(learn.math.inf))
    print("There is room for %d hosts, but not only for servers:" % args.max_hosts)
    for name, hosts in [("volumes", run.volumes.hosts)] + [(log, habits.hosts) for log, habits in run.habits.items()]:
        print("  %s:" % name, *hosts)
print("Several new ports of a host on one day are several Notices, and all of them count for the limit:")
run.notices.output.path = "notice.log"
for minutes in 0, 10, 40, 130, 460, 2000:
    at = 1700000400 + 20 * DAY + 60 * minutes
    run.connect(at, at, "10.1.3.1", "50000", ("8.8.1.1", str(8000 + minutes), "tcp"), "C1", "-", True, False, True)
print("  Notices: %d, scores:" % len(open("notice.log").readlines()), *("%.2f" % x for scores in run.limits.scores["ext_port"].values() for x in scores.values()))
run.habits["conn"].max_hosts = 100


def use(day, hosts, port):
    """Some hosts use a port, all the same one or the next one each."""
    before = len(open("notice.log").readlines())
    for i in hosts:
        at = 1700000400 + day * DAY + 600 * i
        run.connect(at, at, "10.1.4.%d" % i, "50000", ("8.8.1.1", port % i if "%" in port else port, "tcp"), "C1", "-", True, False, True)
    run.tell("conn", learn.math.inf)
    for line in open("notice.log").readlines()[before:]:
        print("  " + learn.json.loads(line)["msg"])


use(21, range(10), "443")
print("When many hosts begin to use the same on one day, only the first ones are reported:")
use(41, range(7), "4444")
print("On the next day, it begins again:")
use(42, range(7, 10), "4444")
print("When they begin to use something else each, there is a limit for all of them:")
run.notices.per_day = 1
use(60, range(7), "500%d")
print("What is held back does not count:")
use(61, [0], "6000")
run.limits.limits["ext_port"] = learn.math.inf
use(61, range(1, 7), "6001")
run.limits.limits["ext_port"] = -learn.math.inf
use(61, [7, 8], "6001")
print("The name of a program can be as long as a host wants, but not here:")
part.update({"address": "10.1.3.1", "counts": ["out_orig_conns=1"], "values": ["software=%s" % name + "_." * 5000 for name in ("HTTP::BROWSER", "HTTP::SERVER")]})
run.learn([((1700000400 + 61 * DAY, 300), {"10.1.3.1": learn.Observation(part)})])
print("  Characters:", *sorted(map(len, run.habits["parts"].hosts["10.1.3.1"].used["software"])))
with open("last.log", "w") as log:
    for i in range(61):
        row = {"ts": 1700000100 + i // 20 * DAY + i, "uid": "C1", "id.orig_h": "10.1.0.%d" % (i % 20), "id.orig_p": 50000}
        row.update({"id.resp_h": "8.8.1.1", "id.resp_p": 443 if i < 60 else 4444, "proto": "tcp", "conn_state": "SF"})
        log.write(learn.json.dumps({**row, "local_orig": True, "local_resp": False}) + "\n")
print("As an option of the program:")
