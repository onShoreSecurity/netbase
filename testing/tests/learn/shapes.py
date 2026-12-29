# @TEST-DOC: How long it takes until beacons of many shapes are found, and with which period. Contacts at random times are none.
# @TEST-EXEC: python3 %INPUT >output
# @TEST-EXEC: btest-diff output

import random

import learn

HOUR = 3600
DAY = 24 * HOUR
BEGIN = 20000 * DAY
SOURCE, SERVER = "10.1.0.1", ("8.8.1.1", "443", "tcp")
learn.Seen.SIZE = 1 << 10  # so that it starts fast, because that happens again for each of them


def found(times, behind=0):
    """What an hourly look finds first: after how many hours, the period, and how many contacts each time. Two
    processes see every other contact, and the logs of the second one are so many seconds *behind*."""
    beacons = learn.Beacons()
    for logged, at in sorted((at + behind * (i % 2), at) for i, at in enumerate(times)):
        beacons.add(BEGIN + logged, BEGIN + at, SOURCE, SERVER, "C1")
        if beacons.now - max(beacons.looked, BEGIN) >= HOUR:
            for (_, _, period, _, _, each), in beacons.look(learning=False).values():
                return round((beacons.now - BEGIN) / HOUR), period, each
    return None


DISTANCES = 1, 5, 10, 20, 31, 40, 60, 110, 180, 300, 600, 1200


def shapes(behind=0):
    """A table with the hours that it takes, and what is wrong with it."""
    table = ["%8s, %2s" % ("Every", "n") + "".join("%6d" % distance for distance in DISTANCES)]
    missed = wrong = number = 0
    for period in 20, 60, 130, 300, 600, 1800, 3600, 7200, 14000:
        for n in 1, 2, 3, 4, 5, 8, 12:
            line = []
            for distance in DISTANCES[: 1 if n == 1 else None]:
                if (n - 1) * distance >= 0.75 * period:
                    break
                times = [start + i * distance for start in range(0, 6 * DAY if period > 1800 else 3 * DAY, period) for i in range(n)]
                hours, usual, _ = found([at + random.random() / 2 for at in times], behind) or ("-", period, 1)
                is_wrong = not 0.8 * period <= usual <= 1.2 * period
                missed, wrong, number = missed + (hours == "-"), wrong + is_wrong, number + 1
                line.append("%5s%s" % (hours, "*" if is_wrong else " "))
            if line:
                table.append(("%6d s, %2d" % (period, n) + "".join(line)).rstrip())
    return table, "%d of %d are not found, and %d with another period (*)." % (missed, number, wrong)


random.seed(1)
print("Hours until a beacon is found that makes n connections each time, by the seconds between these:")
table, summary = shapes()
print(*table, summary, sep="\n")
print("If every other connection is in the logs of a process that is 40 minutes behind:", shapes(behind=2400)[1])


def at_random(mean, days, n, distance):
    """Times that say nothing about the next one. Up to n connections are made each time."""
    at = 0
    while at < days * DAY:
        for i in range(random.randint(1, n)):
            yield at + i * distance
        at += random.expovariate(1 / mean)


print("Of 20 pairs with contacts at random times, so many are taken for beacons:")
for mean, days, n, distance in (60, 1, 1, 0), (600, 2, 1, 0), (3600, 8, 1, 0), (60, 1, 9, 5), (120, 1, 9, 5), (120, 1, 5, 10):
    results = [found(at_random(mean, days, n, distance)) for _ in range(20)]
    print("  every %d s on average, up to %d connections %d s apart: %d" % (mean, n, distance, sum(map(bool, results))))
