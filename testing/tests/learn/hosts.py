# @TEST-DOC: A host is what opens connections. There is a limit, and hosts that are away for long are forgotten. The limits for reports follow from what there was in the last weeks.
# @TEST-EXEC: python3 %INPUT >output 2>&1
# @TEST-EXEC: netbase-learn run --once --max-hosts 1 --parts two-hosts.log 2>>output
# @TEST-EXEC: btest-diff output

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
for day in range(3, 60):
    before = hosts()
    there = {"10.1.0.1": True, "10.1.0.5": day < 5, "10.1.0.6": day < 30}
    judge(day * DAY, {address: row for address in there if there[address]})
    if hosts() != before:
        print("Day %d:" % day, hosts())
print("Learned", volumes.days, "days, and after a break of 40 days", end=" ")
judge(100 * DAY, {"10.1.0.1": row})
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


limits = learn.Limits(len(learn.FIELDS))


def reached(day, *scores):
    limit = limits.now(day)[FIELD]
    found = [j.score() for j in limits.reached(day, [Fake(i, score) for i, score in enumerate(scores)])]
    return "  day %2d: %.2f %s reached by %s" % (day, limit, scores, found)


print("Limits for one report a day about each field, and what scores there were:")
print(reached(1, 4, 3, 2))
print(reached(1, 2.5))
for day in range(2, 29):
    line = reached(day, 1)
    if day < 7 or day > 27:
        print(line)
print(reached(29, 1, 1.5))
print("Many hosts do the same on one day:")
print(reached(30, *[5] * 20))
print(reached(30, *[5] * 20))
print(reached(30, 6))
print("The next day, and later:")
print(reached(31, 0.9, 2))
print(reached(36, 0.9, 2))
print("Learning has started over:")
print(reached(1, 0.9))
for address, score in enumerate([3, 9, 5, 4, 8, 2, 7, 6, 1, 10]):
    limits.add(FIELD, 2, address, score)
print("Only the highest scores of a day count:", *sorted(limits.scores[FIELD][2].values()))

print("As an option of the program:")
with open("two-hosts.log", "w") as log:
    for address in "10.1.0.1", "10.1.0.2":
        part = {"peer": "a", "obs_interval": 300, "address": address, "starttime": 1700000100, "endtime": 1700000200}
        part.update({"counts": ["out_orig_conns=1"], "values": [], "more": [], "stats": []})
        log.write(learn.json.dumps(part) + "\n")
