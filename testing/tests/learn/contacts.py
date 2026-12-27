# @TEST-DOC: The rules by which contacts count as regular, and when they are reported.
# @TEST-EXEC: { python3 %INPUT 2>&1 || touch failed; } | sed "s,$PWD/,," >output && test ! -e failed
# @TEST-EXEC: btest-diff output

import collections
import random
import sys

import learn

sys.stderr = sys.stdout
HOUR = 3600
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


def found(what, connections, others=True, learning=0, notices=100, **options):
    """Looks for beacons after each hour. No more hosts than *notices* are reported then. The time also goes
    on when nobody but another host does anything."""
    beacons = learn.Beacons()
    beacons.seen.key = bytes(16)
    results = []
    if others:
        hours = range(int(max(end for end, *_ in connections) / HOUR) + 1)
        connections += [x for i in hours for x in at([i * HOUR], ("8.7.%d.%d" % divmod(i, 256), "443", "tcp"), "10.1.0.99")]
    for n, (end, start, source, server) in enumerate(sorted(connections)):
        beacons.add(BEGIN + end, BEGIN + start, source, server, "C%d" % n)
        if beacons.now // HOUR > beacons.looked // HOUR:
            beacons.look(learning=beacons.now < BEGIN + learning, **options)
            for i, (source, servers) in enumerate(beacons.due()):
                if i >= notices:
                    continue
                beacons.reported(source, servers[: learn.SHOWN])
                for (address, *_), uid, gap, spread, lasted in servers:
                    often = "every %.0f s" % gap if gap else "all the time"
                    results.append("%s to %s %s after %.1f h" % (source, address, often, (beacons.now - BEGIN) / HOUR))
    print(what + ":", ", ".join(results) or "none")
    return beacons


print("How many gaps have to be alike:")
for n, even in (20, 13), (20, 14), (40, 20), (40, 21):
    contacts = learn.Contacts(0)
    for i in range(n):
        contacts.times.append(contacts.times[-1] + (600 if i < even else 200 if i % 2 else 1700))
    print("  %d of %d:" % (even, n), learn.Beacons().find(contacts))
contacts = learn.Contacts(0)
for i in range(20):
    contacts.times.append(contacts.times[-1] + 500 + 10 * i)
print("  All between 500 and 690: %d, give or take %.3f, for %d" % learn.Beacons().find(contacts))

found("Every 5 minutes", at(every(300, 0, 5 * HOUR)))
found("For less than 3 hours", at(every(300, 0, 2.9 * HOUR)) + at([5 * HOUR]))
for days in 1, 2, 4:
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
for mean in 5, 40, 60, 300, 1800:
    found("At random times, %d s apart on average" % mean, at(randomly(mean, 0, 40 * HOUR)))
found("Every other one is long, and logged when it ends", at(every(600, 0, 5 * HOUR)) + at(every(600, 300, 5 * HOUR), length=1000))
found("2 hours, a pause of 12, and half an hour", at(every(300, 0, 2 * HOUR)) + at(every(300, 14 * HOUR, 14.5 * HOUR)) + at([15 * HOUR]))
found("2 hours, a pause of 12, and 2 hours", at(every(300, 0, 2 * HOUR)) + at(every(300, 14 * HOUR, 16 * HOUR)) + at([17 * HOUR]))
for last in 195, 225:
    # A pause is anything longer than three times the usual gap.
    pause = at(every(300, 0, 140 * 60)) + at(every(300, 160 * 60, last * 60)) + at([5 * HOUR])
    found("Every 5 minutes for %d minutes in all, with a pause of 25" % (last - 25), pause)
found("Not to hosts", [x for a in ("239.1.1.1", "255.255.255.255", "ff02::1") for x in at(every(60, 0, 5 * HOUR), (a, "9", "udp"))])

three = at(randomly(20, 0, 5 * HOUR)) + at(every(300, 0, 5 * HOUR, 0.5), OTHER) + at(every(300, 0, 5 * HOUR), ("8.9.2.1", *WEB[1:]))
found("The most regular one comes first, and what is there all the time after that", three)
twice = at(every(300, 0, 6 * HOUR)) + at(every(300, 2 * HOUR, 9 * HOUR), OTHER)
found("A host is reported once a day", twice + at([28 * HOUR]))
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

print("Room for 1000 servers, half of it for those that are not busy:")
beacons = learn.Beacons(max_series=1000)


def contact(what, *pairs):
    """These hosts contact these servers twice."""
    global clock
    pairs = [("10.1.%d.%d" % divmod(host, 256), ("8.8.%d.%d" % divmod(server, 256), "443", "tcp")) for host, server in pairs]
    for source, server in pairs * 2:
        clock += 1
        beacons.add(clock, clock, source, server, "C1")
    print("  %s: %d of %d" % (what, sum(pair in beacons.series for pair in pairs), len(pairs)))


for day in 0, 1:
    clock = BEGIN + day * DAY
    contact("One host with 101 servers", *((1, i) for i in range(101)))
    contact("40 hosts with the same 10 servers", *((i, j) for i in range(2, 42) for j in range(200, 210)))
    contact("After that, 21 hosts with the same one", *((i, 300) for i in range(50, 71)))
    contact("20 hosts with the same one", *((i, 301) for i in range(50, 70)))
    contact("One host with 3 servers", *((80, i) for i in range(400, 403)))
    contact("The first host with another one", (1, 500))
    contact("479 hosts with one each", *((i, 1000 + i) for i in range(100, 579)))
    clock += 5 * HOUR
    contact("Hours later, one host", (1, 0))
    beacons.look(learning=False)
    print("  Those that are left: %d of %d hosts" % (len(beacons.series), len(beacons.servers)))

print("If others wait for a place, what had 6 hours and is not regular has to go:")
minutes = [0, 10, 70, 80, 140, 150, 210, 220, 280, 290, 350, 360]
kinds = {
    "12 contacts in 6 hours": minutes,
    "11 contacts": minutes[:10] + minutes[-1:],
    "a minute less": minutes[:11] + [359],
    "every 30 minutes": range(0, 361, 30),
}
for n in 499, 500:
    beacons = learn.Beacons(max_series=1000)
    which = {"10.1.%d.%d" % divmod(i, 256): name for i, name in enumerate([*kinds] + ["12 contacts in 6 hours"] * (n - len(kinds)))}
    for minute, source in sorted((minute, source) for source, name in which.items() for minute in [-1, *kinds[name]]):
        beacons.add(BEGIN + minute * 60, BEGIN + minute * 60, source, ("8.8." + source[5:], "443", "tcp"), "C1")
    for when in "after 6 hours", "later, without contacts":
        beacons.look(learning=False)
        left = collections.Counter(which[source] for source, _ in beacons.series)
        print("  %d servers, %s:" % (n, when), ", ".join("%s: %d" % (name, left[name]) for name in kinds))
        beacons.max_series = 2 * len(beacons.series)

print("Days of learning:", found("On three days of 20", at([0, HOUR, 10 * DAY, 20 * DAY]), others=False).days)
print("Days of learning:", found("After a break of 40", at([0, 40 * DAY]), others=False).days)
for contacts in found("Every minute for a day", at(every(60, 0, DAY))).series.values():
    print("What is remembered of that: the last %d, from minute %d on" % (len(contacts.times), (contacts.times[0] - BEGIN) / 60))

seen = learn.Seen()
print("Contacted before:", *(seen.before("10.1.0.1", WEB, t) for t in (0, 1, DAY + 2, 3 * DAY, 5 * DAY)))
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
seen.SIZE = 1000
seen.before("10.1.0.1", WEB, 0)
again = 0
for i in range(300):
    again += seen.before("10.1.0.1", ("8.8.%d.%d" % divmod(i, 256), "443", "tcp"), 0)
    if i in (99, 299):
        n, before = (sum(bin(byte).count("1") for byte in pairs) for pairs in seen.pairs)
        print("After a scan of %d servers: %d and %d pairs. Taken for known ones: %d" % (i + 1, n, before, again))
