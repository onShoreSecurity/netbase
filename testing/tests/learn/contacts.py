# @TEST-DOC: The rules by which contacts count as regular, and when they are reported.
# @TEST-EXEC: python3 %INPUT 2>&1 | sed "s,$PWD/,," >output
# @TEST-EXEC: btest-diff output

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


def found(what, connections, others=True, **options):
    """Looks for beacons after each hour. The time also goes on when nobody but another host does anything."""
    beacons = learn.Beacons()
    results = []
    if others:
        hours = range(int(max(end for end, *_ in connections) / HOUR) + 1)
        connections += [x for i in hours for x in at([i * HOUR], ("8.7.%d.%d" % divmod(i, 256), "443", "tcp"), "10.1.0.99")]
    for n, (end, start, source, server) in enumerate(sorted(connections)):
        beacons.add(BEGIN + end, BEGIN + start, source, server, "C%d" % n)
        if beacons.now // HOUR > beacons.looked // HOUR:
            for source, servers in beacons.look(learning=False, **options):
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

twice = at(every(300, 0, 6 * HOUR)) + at(every(300, 2 * HOUR, 9 * HOUR), OTHER)
found("A host is reported once a day", twice + at([28 * HOUR]))
found("Not for what is in the suppressions", twice, suppressed=lambda source, server: server == WEB)
for what, server in ("Another port of the server", (WEB[0], "8443", "tcp")), ("A server next to it", ("8.8.1.99", *WEB[1:])):
    found(what + " after a day", at(every(300, 0, 5 * HOUR)) + at(every(300, 30 * HOUR, 35 * HOUR), server))
for days in 20, 40:
    found("Again after %d days" % days, at(every(300, 0, 5 * HOUR)) + at(every(300, days * DAY, days * DAY + 5 * HOUR)))
for hosts in 3, 4:
    # They are found one after the other.
    all_hosts = [x for i in range(hosts) for x in at(every(300, i * 60, 10 * HOUR), source="10.1.0.%d" % i)]
    found("The same server from %d hosts" % hosts, all_hosts)
for days in 20, 40:
    visits = [x for i in range(4) for t in (0, 1) for x in at([t], source="10.1.0.%d" % i)]
    found("From 4 hosts, and %d days later" % days, visits + at(every(300, days * DAY, days * DAY + 5 * HOUR)))
temporary = [x for day in range(3) for x in at(every(300, day * DAY, day * DAY + 5 * HOUR), source="2003:0:0:1::%d" % day)]
found("Temporary addresses of a host", temporary + at(every(300, 2 * DAY, 2 * DAY + 5 * HOUR), source="2003:0:0:2::1"))

beacons = learn.Beacons()
for start in 0, 100, 102, 105, 200, 202, 204, 98, 97, 103, 107, 150, 198, 203:
    beacons.add(BEGIN + max(start, 204), BEGIN + start, "10.1.0.1", WEB, "C1")
times = [int(t - BEGIN) for t in beacons.series["10.1.0.1", WEB].times]
print("Contacts from the second one on, those less than 3 s apart as one, even if they are logged late:", *times)

beacons = learn.Beacons(max_series=20)
for when in 0, DAY:
    for i in range(3 * 12 * 2):
        host = i // 3 % 12
        beacons.add(BEGIN + when + i, BEGIN + when + i, "10.1.0.%d" % host, ("8.8.%d.%d" % (host, i % 3), "443", "tcp"), "C1")
    print("Room for 20 servers, 2 for each host:", *(key[0][7:] + ":" + key[1][0][4:] for key in beacons.series))
    beacons.add(BEGIN + when + 5 * HOUR, BEGIN + when + 5 * HOUR, "10.1.0.1", WEB, "C1")
    beacons.look(learning=False)
    print("Hours later:", len(beacons.series), "of", len(beacons.servers), "hosts")

print("Days of learning:", found("On three days of 20", at([0, HOUR, 10 * DAY, 20 * DAY]), others=False).days)
print("Days of learning:", found("After a break of 40", at([0, 40 * DAY]), others=False).days)
for contacts in found("Every minute for a day", at(every(60, 0, DAY))).series.values():
    print("What is remembered of that: the last %d, from minute %d on" % (len(contacts.times), (contacts.times[0] - BEGIN) / 60))

seen = learn.Seen()
print("Contacted before:", *(seen.before("10.1.0.1", WEB, t) for t in (0, 1, DAY + 2, 3 * DAY, 5 * DAY)))
for i in range(5):
    print("Of", seen.sources(WEB), "hosts, so popular:", seen.is_popular(WEB))
    seen.before("10.1.0.%d" % i, WEB, 5 * DAY)
for day in 6, 8, 32, 33:
    seen.before("10.1.0.1", OTHER, day * DAY + 1)
    print("Day %d: of %d hosts, popular: %s" % (day, seen.sources(WEB), seen.is_popular(WEB)))

seen = learn.Seen()
for i in range(300):
    seen.before("10.1.%d.%d" % divmod(i, 256), WEB, 0)
print("Of 300 hosts:", seen.sources(WEB))
seen = learn.Seen()
seen.SIZE = 1000
seen.before("10.1.0.1", WEB, 0)
for i in range(300):
    seen.before("10.1.0.1", ("8.8.%d.%d" % divmod(i, 256), "443", "tcp"), 0)
    if i in (99, 299):
        print("After a scan of %d servers:" % (i + 1), sum(map(bool, seen.pairs[0])), "and", sum(map(bool, seen.pairs[1])), "pairs")

print("What counts in conn.log:")
row = {"ts": 100, "duration": 5.5, "id.orig_h": "10.1.0.1", "id.resp_h": "8.8.1.1", "id.resp_p": 443, "uid": "C1"}
row.update({"proto": "tcp", "service": "ssl", "local_orig": True, "local_resp": False})
for change in {}, {"duration": None}, {"proto": "icmp"}, {"service": "dns"}, {"local_orig": False}, {"local_resp": True}:
    print(" ", change, learn.Connections([]).read(None, learn.json.dumps({**row, **change}).encode()))


def read(*lines, name="conn.log"):
    with open(name, "w") as f:
        f.writelines(line + "\n" for line in lines)
    return [(end, *what) for end, _, _, what in learn.Connections([name]).rows(now=1000)]


print("Not from the future:", *(end for end, *_ in read(*(learn.json.dumps({**row, "ts": ts}) for ts in (100, 4700, 4500, 101)))))
values = {**row, "local_orig": "T", "local_resp": "F", "history": "ShADadFf"}
header, line = ("\t".join([start, *map(str, what)]) for start, what in (("#fields", values), ("", values.values())))
print("As a table, in any order of the columns:", *read("#separator \\x09", header, line[1:], line[1:].replace("5.5", "-")))
print("Without its head:", *read(line[1:], name="headless.log"))
del row["local_orig"]
print("Zeek does not know what is local:", *read(learn.json.dumps(row)))
print("Times in any format:", *map(learn.seconds, ("1700000000.25", "1700000000250", "2023-11-14T22:13:20.250000Z", "2023-11-14T22:13:20Z")))
