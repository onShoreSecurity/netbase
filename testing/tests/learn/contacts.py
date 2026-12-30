# @TEST-DOC: The rules by which contacts count as regular, and when they are reported.
# @TEST-EXEC: { python3 %INPUT 2>&1 || touch failed; } | sed "s,$PWD/,," >output && test ! -e failed
# @TEST-EXEC: btest-diff output

import collections
import random
import sys

import learn

sys.stderr = sys.stdout
MINUTE = 60
HOUR = 60 * MINUTE
DAY = 24 * HOUR
BEGIN = 20000 * DAY
WEB = "8.8.1.1", "443", "tcp"
OTHER = "8.9.1.1", "443", "tcp"
random.seed(1)
learn.Seen.SIZE = 1 << 20  # so that there is less to go through every day


def every(period, first, last, spread=0.0):
    """Times with that much time in between, give or take a part of it."""
    while first < last:
        yield first
        first += period * (1 + spread * (2 * random.random() - 1))


def randomly(mean, first, last):
    """Times that say nothing about the next one."""
    while first < last:
        yield first
        first += random.expovariate(1 / mean)


def at(times, server=WEB, source="10.1.0.1", length=0):
    return [(t + length, t, source, server) for t in times]


def found(what, connections, others=True, learning=0, notices=100, places=500000, **options):
    """Looks for beacons after each hour. No more hosts than *notices* are reported then. The time also goes
    on when nobody but another host does anything."""
    beacons = learn.Beacons(places)
    beacons.seen.key = bytes(16)
    results = []
    if others:
        hours = range(int(max(end for end, *_ in connections) / HOUR) + 1)
        connections += [x for i in hours for x in at([i * HOUR], ("8.7.%d.%d" % divmod(i, 256), "443", "tcp"), "10.1.0.99")]
    for n, (end, start, source, server, *begins) in enumerate(sorted(connections)):
        beacons.add(BEGIN + end, BEGIN + start, source, server, "C%d" % n, *begins)
        if beacons.now // HOUR > beacons.looked // HOUR:
            news = beacons.look(learning=beacons.now < BEGIN + learning, **options)
            for source in list(news)[:notices]:
                servers = [x for x in news[source] if not beacons.is_common(x[0])]
                if not servers:
                    continue
                beacons.reported(source, servers[: learn.SHOWN])
                for (address, *_), uid, gap, spread, lasted, each in servers:
                    often = "every %.0f s" % gap if gap else "all the time"
                    often += ", %d times each" % each if each > 1 else ""
                    results.append("%s to %s %s after %.1f h" % (source, address, often, (beacons.now - BEGIN) / HOUR))
    print(what + ":", ", ".join(results) or "none")
    return beacons


print("How many gaps have to be alike:")
for n, even in (20, 13), (20, 14), (40, 20), (40, 21):
    contacts = learn.Contacts(0)
    for i in range(n):
        contacts.times.append(contacts.times[-1] + (1000 if i < even else 4000 * 1.5 ** (i - even)))
    print("  %d of %d:" % (even, n), learn.Beacons().find(contacts))
contacts = learn.Contacts(0)
for i in range(20):
    contacts.times.append(contacts.times[-1] + 500 + 10 * i)
print("  All between 500 and 690: %d, give or take %.3f, for %d, %d each time" % learn.Beacons().find(contacts))

found("Every 5 minutes", at(every(300, 0, 5 * HOUR)))
found("For less than 3 hours", at(every(300, 0, 2.9 * HOUR)) + at([5 * HOUR]))
for days in 1, 2, 3, 4:
    pause = at(every(900, 0, 2.7 * HOUR)) + at(every(900, days * DAY + 2 * HOUR, days * DAY + 4 * HOUR))
    found("Every 15 minutes, with a pause of %d days" % days, pause)
for hours in 3, 6:
    found("Every %d hours" % hours, at(every(hours * HOUR, 60, 5 * DAY)))
for n in 5, 6:
    found("%d times a day" % n, at(day * DAY + t for day in range(9) for t in every(HOUR, 60, n * HOUR)))
found("The first of 100 connections counts", at(t + i / 10 for t in every(300, 0, 5 * HOUR) for i in range(100)))
found("The first of 20 seconds counts", at(t + i for t in every(200, 0, 5 * HOUR) for i in range(0, 20, 5)))
found("Give or take 50 %", at(every(300, 0, 5 * HOUR, 0.5)))
found("Every 20 seconds", at(every(20, 0, 5 * HOUR, 0.2)))
found("Every 5 seconds", at(every(5, 0, 5 * HOUR)))
seven = at(t + s for t in every(300, 0, 5 * HOUR, 0.2) for s in range(0, 35, 5))
found("Seven each time, and once for 4 minutes", seven + at(every(10, HOUR, HOUR + 4 * MINUTE)))
for last in 30, 29:
    several = at(t + s for t in every(300, 0, 5 * HOUR) for s in (0, 5, 10, 15, 20, 25, 25 + last))
    found("Seven each time, the last one %d seconds after the others" % last, several)
for mean in 5, 40, 60, 300, 1800:
    found("At random times, %d s apart on average" % mean, at(randomly(mean, 0, 40 * HOUR)))
found("Every other one is long, and logged when it ends", at(every(600, 0, 5 * HOUR)) + at(every(600, 300, 5 * HOUR), length=1000))
found("2 hours, a pause of 12, and half an hour", at(every(300, 0, 2 * HOUR)) + at(every(300, 14 * HOUR, 14.5 * HOUR)) + at([15 * HOUR]))
found("2 hours, a pause of 12, and 2 hours", at(every(300, 0, 2 * HOUR)) + at(every(300, 14 * HOUR, 16 * HOUR)) + at([17 * HOUR]))
for last in 205, 235:
    # A pause is anything longer than three times the usual gap.
    pause = at(every(300, 0, 140 * 60)) + at(every(300, 170 * 60, last * 60)) + at([5 * HOUR])
    found("Every 5 minutes for %d minutes in all, with a pause of 35" % (last - 35), pause)
found("Not to hosts", [x for a in ("239.1.1.1", "255.255.255.255", "ff02::1") for x in at(every(60, 0, 5 * HOUR), (a, "9", "udp"))])

three = at(randomly(15, 0, 5 * HOUR)) + at(every(300, 0, 5 * HOUR, 0.5), OTHER) + at(every(300, 0, 5 * HOUR), ("8.9.2.1", *WEB[1:]))
found("The most regular one comes first, and what is there all the time after that", three)
twice = at(every(300, 0, 6 * HOUR)) + at(every(300, 2 * HOUR, 9 * HOUR), OTHER)
found("A host is reported once a day", twice + at([28 * HOUR]))
found("Even if there is nothing regular about the other server any more by then", twice + at(randomly(100, 9 * HOUR, 26 * HOUR), OTHER) + at([28 * HOUR]))
left = found("No host is reported for five days", at(every(300, 0, 5 * HOUR)) + at([5 * DAY]), notices=0)
print("  It still is to be done after that:", *(server for servers in left.look(learning=False).values() for (server, *_), *_ in servers))
found("Not for what is in the suppressions", twice, suppressed=lambda source, server: server == WEB)
found("A server next to it after a day", at(every(300, 0, 5 * HOUR)) + at(every(300, 30 * HOUR, 35 * HOUR), ("8.8.1.99", *WEB[1:])))
for protocol in "tcp", "udp":
    ports = [(WEB[0], port, protocol) for port in ("4000", "5000")]
    found("Another %s port after a day" % protocol, at(every(300, 0, 5 * HOUR), ports[0]) + at(every(300, 30 * HOUR, 35 * HOUR), ports[1]))
for days in 20, 40:
    found("Again after %d days" % days, at(every(300, 0, 5 * HOUR)) + at(every(300, days * DAY, days * DAY + 5 * HOUR)))


def hosts(n, times, first=0):
    """The same from several hosts, one minute after the other."""
    return [x for i in range(first, first + n) for x in at((t + i * 60 for t in times), source="10.1.0.%d" % i)]


print("Many hosts and the same server:")
for n in 3, 4:
    watched = found("  Regularly from %d hosts" % n, hosts(n, [*every(300, 0, 10 * HOUR)])).series
    print("    Watched after that:", sum(server == WEB for _, server in watched))
# Anybody can do that with false addresses, before the first of these hosts begins.
visits = hosts(4, [0, 1])
beacon = [*every(300, 5 * HOUR, 10 * HOUR)]
one = visits + hosts(1, beacon)
found("  4 contacted it twice, then one regularly", one)
later = [t + 5 * DAY for t in beacon]
another = hosts(1, later, 8)
found("  And another one 5 days later", one + another)
found("  On another port", one + [(*x[:3], ("8.8.1.1", "80", "tcp")) for x in hosts(4, later, 8)])
found("  With the first one during the learning", one + another, learning=DAY)
for days in 0, 1:
    # It is known that this one does it. Another one may not.
    what = "  With the first one in the suppressions, and %d days of learning" % days
    found(what, one + another, learning=days * DAY, suppressed=lambda source, server: source == "10.1.0.0")
both = [x for i in (0, 1) for x in at([t - 600 for t in beacon], source="10.1.0.%d" % i)]
after = at([t + 5 * HOUR for t in beacon], OTHER, "10.1.0.1")
found("  Two are found at the same time, and the second one begins with another server after that", visits + both + after)
# The Notice of a host that already had one on that day has to wait. If another host turns up until then, that is reported.
busy = one + at(every(300, 0, 5 * HOUR), OTHER, "10.1.0.0") + at([30 * HOUR])
found("  With the first one reported for something else", list(busy))
found("  And another one 6 hours later", busy + hosts(1, [t + 6 * HOUR for t in beacon], 8))
uneven = visits + at(every(300, 5 * HOUR, 10 * HOUR, 0.2), source="10.1.0.0") + at(beacon, OTHER, "10.1.0.0")
for n in 1, 50:
    learn.SHOWN = n
    found("  With the first one among others, if a Notice lists %d of them" % n, uneven + another)
print("  If one host an hour is reported:")
later_on = at([20 * HOUR])
for n in 3, 4:
    found("    %d hosts" % n, hosts(n, beacon) + later_on, notices=1)
for n in 1, 50:
    learn.SHOWN = n
    what = "    2 hosts, the first one with another server, too, and a Notice lists %d of them" % n
    found(what, uneven + hosts(1, beacon, 3) + later_on, notices=1)
many = hosts(6, [4 * DAY, 4 * DAY + 1])
for days in 0, 1:
    what = "  Both, but only then there are many, and %d days of learning" % days
    found(what, hosts(1, beacon) + many + hosts(2, later), learning=days * DAY)
first = hosts(1, beacon + later)
found("  The first one is learned, and then there are many", first + many + hosts(1, [t + DAY for t in later], 8), learning=6 * DAY)
NEXT = "8.8.1.99", "443", "tcp"
found("  Another one to a server next to it", one + at(later, NEXT, "10.1.0.8"))
found("  Which many contact, too", one + [(*x[:3], NEXT) for x in hosts(4, [DAY, DAY + 1])] + at(later, NEXT, "10.1.0.8"))
for days in 20, 40:
    alone = [x for day in range(1, days, 5) for x in at([day * DAY, day * DAY + 1])]
    found("  Another one after %d days without many" % days, one + alone + hosts(1, [t + days * DAY for t in beacon], 8))
often = [x for day in range(10, 60, 10) for x in hosts(4, [day * DAY, day * DAY + 1])]
found("  After 60 days with many every 10 days", one + often + hosts(1, [t + 60 * DAY for t in beacon], 8))
usual = [x for i in range(10, 30) for x in at(randomly(600, 0, DAY), source="10.1.0.%d" % i)]
found("  Among 20 that contact it at random times", usual + hosts(1, beacon))
for what, address in ("Temporary", "2003:0:0:%d:a1b2:c3d4:e5f6:%d"), ("Assigned", "2003:0:0:%d::%d"):
    days = [x for day in range(3) for x in at(every(300, day * DAY, day * DAY + 5 * HOUR), source=address % (1, day))]
    found(what + " addresses", days + at(every(300, 2 * DAY, 2 * DAY + 5 * HOUR), source=address % (2, 1)))

beacons = learn.Beacons()
for start in 0, 100, 102, 105, 200, 202, 204, 98, 97, 103, 107, 150, 198, 203:
    beacons.add(BEGIN + max(start, 204), BEGIN + start, "10.1.0.1", WEB, "C1")
times = [int(t - BEGIN) for t in beacons.series["10.1.0.1", WEB].times]
print("Contacts from the second one on, those less than 3 s apart as one, even if they are logged late:", *times)

print("For how many seconds there was contact each time, before a pause of 2 minutes. It is known for 4 hours:")
hour, late = range(0, HOUR + 1, 100), random.sample(range(0, HOUR + 1, 100), 37)
for what, times in (
    ("An hour", hour),
    ("An hour, in any order", late),
    ("An hour in the logs of a process that is an hour behind", [t + HOUR for t in hour] + [*hour]),
    ("An hour, two minutes later another one", [*hour, *(t + HOUR + 120 for t in hour)]),
    ("An hour, 109 seconds later another one", [t + 9 for t in (*hour, *(t + HOUR + 109 for t in hour))]),
    ("Five hours", range(0, 5 * HOUR + 1, 100)),
    ("An hour, after that something from four hours ago", [*(t + 4 * HOUR for t in hour), 0]),
    ("An hour, four hours later once more", [*hour, 5 * HOUR]),
):
    contacts = learn.Contacts(times[0])
    for t in times:
        contacts.mark(t)
    print("  %s:" % what, *contacts.runs(120))

found("Every 3 hours, for 2 hours and 50 minutes each time", at(every(3 * HOUR, 60, 5 * DAY), length=170 * MINUTE))

NOW = DAY


def ago(first, last, step=1):
    """From so many minutes ago until so many minutes ago."""
    return [NOW - (first - i * step) * MINUTE for i in range(round((first - last) / step) + 1)]


def by_chance(n, first, last):
    return sorted(random.uniform(*ago(first, first) + ago(last, last)) for _ in range(n))


print("There is room for 22 pairs. When others come, these have to go, one after the other:")
kinds = {
    "6 times until 38 minutes ago": ago(98, 38, 12),
    "6 times until 37 minutes ago": ago(97, 37, 12),
    "6 times until 35 minutes ago": ago(95, 35, 12),
    "Twice, 90 and 8 minutes ago": ago(90, 90) + ago(8, 8),
    "Twice, 60 and 9 minutes ago": ago(60, 60) + ago(9, 9),
    "Twice, 100 and 63 minutes ago, for an hour each time": ago(100, 100) + ago(63, 63),
    "8 times in half a minute": [NOW - 7 * MINUTE + i * 3.5 for i in range(8)],
    "5 times in 40 seconds": [NOW - 10 * MINUTE - 20 + i * 10 for i in range(5)],
    "Twice, 32 minutes ago": [NOW - 32 * MINUTE, NOW - 32 * MINUTE + 30],
    "Twice, 29 minutes ago": [NOW - 29 * MINUTE, NOW - 29 * MINUTE + 30],
    "For 2 hours and a half, every 20 seconds": ago(160, 10, 1 / 3),
    "8 times, 3 connections each time": [at + i * 4 for at in ago(160, 20, 20) for i in range(3)],
    "10 times, 3 connections each time that end in reverse order": [at + 24 + i * 4 for at in ago(181, 1, 20) for i in (2, 1, 0)],
    "6 times, 2 connections each time that end in reverse order": [at + i * 30 for at in ago(101, 1, 20) for i in (1, 0)],
    "11 times, for an hour each time": ago(110, 60, 5),
    "13 times until 2 hours ago, regular": ago(240, 120, 10),
    "13 times, regular, and then at random times until an hour ago": ago(420, 300, 10) + by_chance(60, 240, 60),
    "20 times, found, and then at random times until an hour ago": ago(440, 250, 10) + by_chance(60, 240, 60),
    "At random times all day": by_chance(1440, 1440, 2),
    "5 times until 40 minutes ago, 10 connections each time": [at + i * 4 for at in ago(240, 40, 50) for i in range(10)],
    "At random times for a week until 31 minutes ago": by_chance(900, 7 * 1440, 60) + ago(31, 31),
}
connections = []
for kind, times in kinds.items():
    connections += at([min(times) - 1], source=kind)  # it takes two contacts to have a place
    n = 3 if "3 connections" in kind else 2
    for i, start in enumerate(times):
        end = start + HOUR if "for an hour" in kind else times[i // n * n] + 5 + i % n if "reverse" in kind else start
        connections.append((end, start, kind, WEB))
beacons = learn.Beacons(22)
for end, start, source, server in sorted(connections):
    if end > NOW - 4 * HOUR and not beacons.looked:
        beacons.look(learning=False)
    beacons.add(BEGIN + end, BEGIN + start, source, server, "C1")
beacons.look(learning=False)
left = dict(beacons.series)
for n in range(1, 1000):
    for second in 0, 0.01:
        beacons.add(BEGIN + NOW + n / 30 + second, BEGIN + NOW + n / 30 + second, "Another one (%d)" % n, WEB, "C1")
    for source, server in sorted(left.keys() - beacons.series.keys()):
        print("  %s: when %d others came. The next one begins with %d points." % (source, n, beacons.floor))
        del left[source, server]
print(*("  %s: not at all" % source for source, _ in left), sep="\n")

beacons = learn.Beacons(100)
for day in 0, 1:
    # A hundred hosts have two points, except for the first five of them. Then there is another one.
    contacts = [(host, second) for second in (0, 100, 200) for host in range(100) if second < 200 or host >= 5]
    for host, second in contacts + [(100, 300), (100, 301)]:
        start = BEGIN + day * DAY + second + host / 100
        beacons.add(start, start, "10.%d.0.%d" % (day, host), WEB, "C1")
        if second == 200 and host == 99:
            print("Day %d: %d pairs, and there is no room for more." % (day, len(beacons.series)))
    print("  With one more, there are %d. The next one begins with %d points." % (len(beacons.series), beacons.floor))
    beacons.now += DAY / 2
    beacons.look(learning=False)


def others(n, each):
    """In 5 minutes, another host contacts *n* servers: the same ones each time if it contacts *each* of them
    only once, or new ones."""
    connections = []
    for i, start in enumerate(every(300 / n, 0, 10 * HOUR)):
        server = "9.%d.%d.1" % divmod(i % n if each == 1 else i, 256), "9", "udp"
        connections += at([start + k * 40 for k in range(each)], server, "10.2.0.1")
    return connections


print("There is room for 100 pairs, and each 5 minutes, other hosts contact:")
beacon = at(every(300, HOUR, 10 * HOUR))
for n, each in (80, 1), (120, 1), (80, 2), (120, 2), (40, 3), (60, 3):
    what = "%d servers, the same each time" % n if each == 1 else "%d new servers, %d times each" % (n, each)
    found("  " + what, others(n, each) + beacon, places=100, notices=1)
    if each == 2:
        several = [(end + s, start + s, *x) for end, start, *x in beacon for s in range(-20, 30, 10)]
        found("  The same, but the beacon makes 5 connections in 40 seconds each time", others(n, each) + several, places=100, notices=1)

beacons = learn.Beacons(3)
beacons.known = {(WEB, day): BEGIN + day * DAY for day in (3, 1, 5, 2, 4)}
beacons.now = BEGIN + 6 * DAY
beacons.look(learning=False)
print("There is room for 3 known ones, those that were last found on day", *sorted(day for _, day in beacons.known))

found("There is room for one pair, and nobody else", at(every(300, 0, 5 * HOUR)), others=False, places=1)
found("There is another one", at(every(300, 0, 5 * HOUR)) + at(every(300, 100, 5 * HOUR), OTHER), others=False, places=1)

print("Days of learning:", found("On three days of 20", at([0, HOUR, 10 * DAY, 20 * DAY]), others=False).days)
print("Days of learning:", found("After a break of 40", at([0, 40 * DAY]), others=False).days)
for contacts in found("At random times for a day", at(randomly(60, 0, DAY)), others=False).series.values():
    print("What is remembered of that: the last %d, from minute %d on" % (len(contacts.times), (contacts.times[0] - BEGIN) / 60))
watched = found("Every minute for a day", at(every(60, 0, DAY)), others=False).series
print("Pairs that are watched after that:", len(watched), "from minute", *((contacts.times[0] - BEGIN) // 60 for contacts in watched.values()))
clock = random.Random(2)
# Then the gaps over several contacts are more regular than those from one to the next.
found("Every 5 minutes by the clock, up to 2 minutes early or late", at(sorted(t + clock.uniform(-120, 120) for t in every(300, 300, 5 * HOUR))))

seen = learn.Seen()
print("Contacted before:", *(seen.before("10.1.0.1", WEB, t) for t in (0, 1, DAY + 2, 3 * DAY, 5 * DAY)))
print("If these may be no contacts:", *(seen.before("10.1.0.0", OTHER, 5 * DAY, begins=False) for _ in range(2)), "of", seen.sources(OTHER), "hosts")
for i in range(5):
    print("Of", seen.sources(WEB), "hosts, so popular:", seen.is_popular(WEB))
    seen.before("10.1.0.%d" % i, WEB, 5 * DAY)
for day in 6, 8, 39, 40:
    seen.before("10.1.0.1", OTHER, day * DAY + 1)
    print("Day %d: of %d hosts, popular: %s" % (day, seen.sources(WEB), seen.is_popular(WEB)))

# Whatever is in front of both, these have the same CRC-32.
same = [("198.51.100.100", "10100", "tcp"), ("198.51.178.181", "10074", "tcp")]
places = set()
for i in range(100):
    seen.key = bytes([i] * 16)
    places.add(tuple(map(seen.place, same)))
print("Servers with the same place, for 100 keys: %d. Different places: %d" % (sum(a == b for a, b in places), len(places)))
print("Different keys:", len({learn.Seen().key for _ in range(3)}))
seen = learn.Seen()
for i in range(300):
    seen.before("10.1.%d.%d" % divmod(i, 256), WEB, 0)
print("Of 300 hosts:", seen.sources(WEB))
seen = learn.Seen()
seen.SIZE, seen.key = 1000, bytes(16)
seen.before("10.1.0.1", WEB, 0)
again = 0
for i in range(300):
    again += seen.before("10.1.0.1", ("8.8.%d.%d" % divmod(i, 256), "443", "tcp"), 0)
    if i in (99, 299):
        n, before = (sum(bin(byte).count("1") for byte in pairs) for pairs in seen.pairs)
        print("After a scan of %d servers: %d and %d bits. Taken for known ones: %d" % (i + 1, n, before, again))

print("Once an hour, nothing happens for some minutes:")
for period, minutes in (5, 2.5), (5, 14), (5, 17), (10, 10), (14, 10), (15, 10), (29, 10), (29, 17), (60, 10), (60, 17):
    quick = [t + random.random() for t in every(period, 0, 9 * HOUR) if t % HOUR >= minutes * 60]
    found("  Every %d s, and a pause of %g minutes" % (period, minutes), at(quick))
for mean in 5, 9, 15:
    quick = [t for t in randomly(mean, 0, 9 * HOUR) if t % HOUR >= 10 * 60]
    found("  At random times, %d s apart on average, and a pause of 10 minutes" % mean, at(quick))
quick = [t for t in randomly(15, 0, 9 * HOUR) if not 3.2 <= t / HOUR < 3.4]
found("At random times, 15 s apart on average, and one pause of 12 minutes after 3.2 hours", at(quick))
quick = [0]
while quick[-1] < 5 * HOUR:
    quick.append(quick[-1] + random.choice([20] * 7 + [100]))
found("Every 20 s, and nothing for 100 s after one of eight of them", at(quick))
quick = [0]
while quick[-1] < 5 * HOUR:
    quick.append(quick[-1] + random.expovariate(1 / 70) % 110)
found("At random times, but never more than 110 s apart", at(quick))


def middle(times, **options):
    """Nobody saw how these connections began."""
    return [(*x, False) for x in at(times, **options)]


print("A connection that is quiet for longer than five minutes is another one after that, of which nobody sees the beginning:")
kept = [*every(360, 360, 5 * HOUR)]
found("  Opened by the host", at([0]) + middle(kept))
found("  Not opened by the host", middle(kept))
found("  Another host opened one", at([0], source="10.1.0.2") + middle(kept))
found("  The host opened one to another port", at([0], (WEB[0], "80", "tcp")) + middle(kept))
found("  Opened yesterday", at([0]) + middle([t + 1.7 * DAY for t in kept]))
found("  Opened the day before yesterday", at([0]) + middle([t + 2.1 * DAY for t in kept]))
found("  Opened then, and used every day", at([0]) + middle([t * DAY for t in range(1, 6)]) + middle([t + 6.1 * DAY for t in kept]))
