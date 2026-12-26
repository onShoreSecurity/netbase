# @TEST-DOC: What a host did before does not hide what it does now, however it came about.
# @TEST-EXEC: python3 %INPUT >output
# @TEST-EXEC: btest-diff output

import learn

HOUR = 3600
DAY = 24 * HOUR
MONDAY = 20003 * DAY
SENT = "out_orig_bytes_sent"
MB, GB = 10**6, 10**9


def judge(what, days, value, length=HOUR, first=36, field=SENT):
    """What is above everything before from that day on, if a host sends that much on a day at an hour."""
    print(what + ":")
    volumes = learn.Volumes()
    n = 0
    for i in range(int(days * DAY / length)):
        day, hour = divmod(i * length / HOUR, 24)
        row = {"out_orig_conns": 1, field: value(int(day), hour)}
        for j in volumes.judge((MONDAY + i * length, length), {"10.1.0.1": row}):
            if j.score() > learn.TWICE and day >= first:
                n += 1
                if n < 3 or hour == 23:
                    print("  day %d, %02d:%02d: %s" % (day, hour, hour % 1 * 60, j))
                volumes.reported([j])


def backup(day, hour):
    return 20 * GB if hour == 2 and day != 37 else MB


judge("20 GB every night", 43, lambda day, hour: 20 * GB if hour == 2 else MB)
judge("A night without them, and 50 MB on an afternoon", 43, lambda day, hour: 50 * MB if (day, hour) == (42, 15) else backup(day, hour))
judge("More every hour, but never twice as much as before", 38, lambda day, hour: MB * (1.6**hour if day == 37 else 1))
judge("The same, but the host is only known for three weeks", 22, lambda day, hour: MB * (1.6**hour if day == 21 else 1), first=20)
judge("The same on two days", 39, lambda day, hour: MB * (1.6**hour if day >= 37 else 1))
judge("20 GB in one night, and 200 GB at noon, when it usually is some GB", 38,
      lambda day, hour: {(9, 3): 20 * GB, (37, 12): 200 * GB}.get((day, hour), 5 * GB if hour == 12 else MB))
judge("The same again after 35 days", 74, lambda day, hour: 20 * GB if (day, hour) in ((37, 3), (72, 3)) else MB)
judge("After 36 days", 74, lambda day, hour: 20 * GB if (day, hour) in ((37, 3), (73, 3)) else MB)
for length in 6 * HOUR, 300:
    judge("What it sends every night, but at noon, with an interval of %d minutes" % (length / 60), 47,
          lambda day, hour: 20 * GB if hour < 1 or (day, hour) == (46, 12) else MB, length)
judge("The first long connection, one more on the next days, and then three", 43,
      lambda day, hour: {37: 1, 38: 1, 39: 1, 42: 3}.get(day, 0) if hour == 3 else 0, field="long_conns")
