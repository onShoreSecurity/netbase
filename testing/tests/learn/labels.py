# @TEST-DOC: A new host is expected to do what the hosts with the same labels do. The longer it is known, the more it is compared with itself.
# @TEST-EXEC: python3 %INPUT >output
# @TEST-EXEC: btest-diff output

import copy

import learn

HOUR = 3600
DAY = 24 * HOUR
MONDAY = 20003 * DAY
SENT = "out_orig_bytes_sent"
LABELS = "role:db", "site:a"


def row(sent=0, long_conns=0, labels=LABELS):
    return {"out_orig_conns": 1, "ip_labels": labels, SENT: sent, "long_conns": long_conns}


def new_host(day, hour, what, labels=LABELS):
    """What a new host would be expected to do, and what it can do before that counts as unusual."""
    interval = MONDAY + day * DAY + hour * HOUR, HOUR
    found = copy.deepcopy(volumes).judge(interval, {"10.1.0.99": row(labels=labels)}, ["10.1.0.99"])
    found = {j.field: j for j in found if j.address == "10.1.0.99"}
    numbers = [learn.amount(field, found[field].takes(x)) for field in (SENT, "long_conns") for x in (-found[field].highest, 0)]
    print("  day %d, %d:00, %s: sends %s, up to %s, with %s long connections, up to %s" % (day, hour, what, *numbers))


print("40 hosts do the same every night. Two of them did more on day 30, and one had long connections:")
volumes = learn.Volumes()
for i in range(46 * 24):
    day, hour = divmod(i, 24)
    rows = {}
    for n in range(40):
        sent = {(30, 0): 10**12, (30, 1): 10**11}.get((day, n), 10**9)
        rows["10.1.0.%d" % n] = row(sent if hour == 2 and day < 35 else 0, day == 30 and n == 2)
    list(volumes.judge((MONDAY + i * HOUR, HOUR), rows))
    if i + 1 in (35 * 24, 46 * 24):
        new_host(day + 1, 2, "a new one")
        new_host(day + 1, 3, "a new one")
        new_host(day + 1, 2, "one with other labels", LABELS[:1])
# This is what a slow process still had to say.
list(volumes.judge((MONDAY + 45 * DAY + 2 * HOUR, HOUR), {"10.1.0.1": row()}))
new_host(46, 2, "after a late row")

print("One of two hosts sends 1 GB every night, and is gone after day 10:")
volumes = learn.Volumes()
for i in range(20 * 24):
    day, hour = divmod(i, 24)
    rows = {"10.1.0.%d" % n: row(10**9 if n == 0 and hour == 2 else 0) for n in (range(2) if day < 10 else [1])}
    list(volumes.judge((MONDAY + i * HOUR, HOUR), rows))
    if i + 1 in (10 * 24, 20 * 24):
        new_host(day + 1, 2, "a new one")

print("Nine hosts send 1 GB every night. The tenth sends 1 MB from day 10 on, and 1 GB from day 25 on:")
for length in HOUR, 300:
    volumes = learn.Volumes()
    for i in range(30 * DAY // length):
        at = i * length
        day, hour = divmod(at // HOUR, 24)
        rows = {"10.1.0.%d" % n: row(10**9 if hour == 2 else 0) for n in range(9)}
        if day >= 10:
            rows["10.1.0.9"] = row(10 ** (6 if day < 25 else 9) if hour == 2 else 0)
        found = list(volumes.judge((MONDAY + at, length), rows, ["10.1.0.9"] if day >= 10 else ()))
        if day in (10, 11, 14, 24, 29) and at % DAY == 2 * HOUR:
            print("  day %d, every %d s: %s" % (day, length, *(learn.amount(SENT, j.takes(-j.highest)) for j in found if j.field == SENT)))
