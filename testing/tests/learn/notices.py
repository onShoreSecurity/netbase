# @TEST-DOC: What the Notices say. Nothing is lost while the disk is full, and there is a limit for the Notices of a day.
# @TEST-EXEC: { python3 %INPUT 2>&1 || touch failed; } | sed "s,$PWD/,," >output && test ! -e failed
# @TEST-EXEC: btest-diff output

import json
import os
import resource
import sys

import learn

sys.stderr = sys.stdout
HOUR = 3600
DAY = 24 * HOUR
BEGIN = 20000 * DAY


def show(what):
    with open("x.log") as f:
        print(what, f.read().replace("\n", "|"))


def largest(n):
    """How large a file can get. That is much like a full disk."""
    resource.setrlimit(resource.RLIMIT_FSIZE, (n, resource.RLIM_INFINITY))


def write(*rows, what=None):
    output.write(({"n": n} for n in rows), what)


with open("x.log", "w") as f:
    f.write('{"n": 1}\n{"n"')
output = learn.Output("x.log", learn.State("x.db"))
show("Killed in the middle of a line:")
write(2)
show("Another row:")
largest(28)
write(3, 4)
write(5, what="five")
print("Everything written:", output.flush())
show("There is no room:")
os.rename("x.log", "old.log")
largest(resource.RLIM_INFINITY)
print("Everything written:", output.flush())
show("There is, in a new log:")
largest(1)
write(6)
largest(resource.RLIM_INFINITY)
output.state.db.close()
output = learn.Output("x.log", learn.State("x.db"))
write(2)
write(3, 4)
write("five", what="five")
write(4)
write(6)
write(5)
show("Killed, and so it does not know what it did. Only what was written is not written again:")
largest(1)
output.WAITING = len('{"n": 6}|{"n": 7}|{"n": 8}|{"n": 10}|{"n": 11}|')
write(6, 7, 8, 10, 11)
print("All of these can wait. But for one more, the first one has to go:")
write(9)
largest(resource.RLIM_INFINITY)
print("Everything written:", output.flush())
show("The rest is there:")
write(*range(12, 18))
show("But more than that can be written at once:")
output.BATCH = len('{"n": 10}|' * 2)
written, output.write_lines = output.write_lines, lambda lines, what: print("  at once:", lines) or written(lines, what)
write(*range(30, 35))
output.write_lines = written
largest(1)
write(*range(20, 25))
largest(resource.RLIM_INFINITY)
print("If it happens again, it says so again. Everything written:", output.flush())

print("Up to 2 Notices are wanted a day:")
with open("suppressions.tsv", "wb") as f:
    f.write(b"10.1.0.1|unusual=long_conns\nbeacon=8.8.1.2:443/tcp\n")
notices = learn.Notices("notice.log", "suppressions.tsv", 2, learn.State("state.db"))


def unusual(at, *hosts, second="int_host_cnt"):
    judgements = [learn.Judgement("10.1.0.%d" % host, *what, 0, 0, 0, 9) for host in hosts for what in (("long_conns", 4), (second, 5))]
    notices.unusual((BEGIN + at, 300), judgements)


def beacons(at, *hosts, servers=1, lasted=3.5):
    third, second, first = [("8.8.1.1", port, "tcp") for port in ("445", "444", "443")]
    beacons = learn.Beacons()
    beacons.now, seen = BEGIN + at, beacons.seen
    seen.sources, seen.is_popular = lambda _: hosts[0], lambda server: hosts[0] >= 254 and server == first
    found = [(third, "C3", 60, 0, 3 * HOUR, 1), (second, "C2", 700, 0.25, 5 * HOUR, 3), (first, "C1", 0, 0, lasted * HOUR, 0)]
    news = {"10.1.0.%d" % host: found[-servers:] for host in hosts}
    notices.beacons(beacons, news, since=lambda source: 0)


def show_all():
    global shown
    line = None
    with open("notice.log") as f:
        for line in f.readlines()[shown:]:
            shown += 1
            notice = json.loads(line)
            print("  %.2f h: %s [%s]" % ((notice["ts"] - BEGIN) / HOUR, notice["msg"], notice["sub"]))
    return line


shown = 0
unusual(0, 1)
unusual(HOUR, 1, 2, 3, 4, 5)
unusual(HOUR + 300, 2, 3, 4)
unusual(2 * HOUR, 6)
for hour in 3, 4, 5, 6, 7, 24:
    unusual(hour * HOUR, 7)
unusual(25 * HOUR)
beacons(0, 1, servers=3)
beacons(0, 2, servers=2)
beacons(0, 254)
beacons(0, 255, servers=2)
beacons(0, *range(3, 90))
beacons(DAY, 1)
print(show_all(), end="")
print("In the suppressions:", *(notices.suppressed("10.1.0.%d" % i, "unusual=long_conns") for i in (1, 2)))
print("Killed, and so all of that is there again. Only what was not there before is written:")
notices.output.state.db.close()
notices = learn.Notices("notice.log", "suppressions.tsv", 2, learn.State("state.db"))
unusual(0, 1)
unusual(300, 1)
unusual(HOUR, 1, 2, 3, 4, 5)
unusual(HOUR + 300, 2, 3)
unusual(2 * HOUR, 6)
beacons(1, 1, servers=3, lasted=4.1)
beacons(1, 2, servers=1)
beacons(0, 254)
beacons(0, 255, servers=2)
beacons(0, *range(3, 90))
beacons(0, *range(3, 91))
beacons(HOUR, *range(9, 90))
show_all()
print("No more than 5 on each day. A late one from yesterday counts for yesterday, and is not summed up on its own:")
notices = learn.Notices("notice.log", None, 1, learn.State(":memory:"))
for hour in 20, 21, 22, 23, 25, 26, 23.5, 27, 28, 29, 30, 23.6, 30.5, 31, 51:
    unusual(hour * HOUR, 1)
show_all()
print("The clock was a week ahead:")
for hour in 200, 200.1, 200.2, 200.3, 200.4, 200.5, 200.6, 40, 40.1, 40.2, 40.3, 40.4, 40.5, 40.6:
    unusual(hour * HOUR, 1)
show_all()
print("Many hosts contact the second server, but the Notice only lists the first one:")
learn.SHOWN = 1
beacons(DAY, 255, servers=2)
show_all()

print("If a Notice can only list 3 hosts:")
learn.SHOWN = 3
notices = learn.Notices("notice.log", None, 1, learn.State(":memory:"))
unusual(0, *range(1, 5))
unusual(300, *range(1, 6))
unusual(600, 1, 2, second="ext_host_cnt")
unusual(HOUR)
show_all()


def suppress(*entries):
    with open("suppressions.tsv", "w") as f:
        f.writelines(entry + "\n" for entry in entries)


print("Something of that gets into the suppressions before there is a Notice about it:")
notices = learn.Notices("notice.log", "suppressions.tsv", 1, learn.State(":memory:"))
suppress()
unusual(0, 1, 2)
unusual(300, 2, 3, 4, 5)
suppress("10.1.0.3|unusual=long_conns", "10.1.0.4|unusual=long_conns, unusual=int_host_cnt")
unusual(HOUR)
show_all()
print("All that waits does. The next one does not have to wait for another hour then:")
unusual(HOUR + 300, 6, 7)
suppress("unusual=long_conns", "unusual=int_host_cnt")
unusual(2 * HOUR)
suppress()
unusual(2 * HOUR + 300, 8, 9)
show_all()


def several(what, first, others, hours=(0, 1, 2, 24, 25), popular=(), suppressed=(), since=lambda host: 0):
    """12 hosts begin to contact these servers at the same time. The first 5 get their own Notice. An hour
    later, something is in the suppressions."""
    print("%s:" % what)
    notices = learn.Notices("beacons.log", "suppressions.tsv", 1, learn.State(":memory:"))
    beacons = learn.Beacons()
    beacons.seen.is_popular = lambda server: server[0] in popular
    for host in range(1, 13):
        for server in first if host <= 5 else others:
            contacts = learn.Contacts(BEGIN)
            contacts.times = learn.array("d", range(BEGIN - 4 * HOUR, BEGIN + 1, 300))
            contacts.uid = "C1"
            beacons.series["10.1.0.%d" % host, (server.replace("x", str(host)), "443", "tcp")] = contacts
    before = 0
    for hour in hours:
        beacons.now = BEGIN + hour * HOUR
        suppress(*suppressed if hour else ())
        news = beacons.look(learning=False, suppressed=notices.suppressed_beacon)
        wait = notices.beacons(beacons, news, lambda source: since(int(source.split(".")[-1])))
        with open("beacons.log") as f:
            new = [json.loads(line) for line in f.readlines()[before:]]
        before += len(new)
        print("  %d h: %d hosts wait, and there is something left for %d" % (hour, wait, len({source for source, _ in beacons.series})))
        for x in new:
            if hour or "|" in x["sub"] or x["src"] == "10.1.0.5":
                print("    %s [%s]" % (x["msg"], x["sub"]))
    os.remove("beacons.log")


own, other, another, same = "8.8.1.x", "8.8.2.x", "8.8.4.x", "8.8.3.1"
several("Two servers for each host", [own, other], [own, other])
many = [own, other, another, "8.8.5.x", "8.8.6.x"]
several("Five for the last 7 hosts, which is more than a Notice can list", [own], many, hours=[0, 1, 2, 24, 25, 26, 48, 49])
several("Five for the first hosts", many, [own], hours=[0, 1, 2, 24])
several("The first hosts contact it, too, but no Notice about them lists it", [own, other, another, same], [same], hours=[0, 1], popular=[same])
several("The same server for the last 7 hosts", [own, other, another], [same], hours=[0, 1])
several("Many hosts contact that", [own], [same], hours=[0, 1], popular=[same])
several("Another server comes before that", [own], [own, same], popular=[same])
several("Then the server is in the suppressions", [own], [same], hours=[0, 1], suppressed=["beacon=" + same])
several("One of two is", [own], [own, same], hours=[0, 1, 24], suppressed=["beacon=" + same])
several("It is, for some of the hosts", [own], [same], hours=[0, 1], suppressed=["10.1.0.8/30|beacon=" + same])
several("The last hosts are known for longest", [own], [own], hours=[0, 1, 2], since=lambda host: -host)
learn.SHOWN = 50

print("What is new:")
notices = learn.Notices(None, None, 2, learn.State(":memory:"))
habits = learn.Habits(300)
habits.hosts = dict.fromkeys(range(101))
for i, (kind, days, span, *found) in enumerate((
    # A value, how to show it, how many hosts use it, and the server
    ("ext_port", 0, 27 * DAY, ("22/tcp", "22/tcp", 1, ("8.8.1.1", "22", "tcp"))),
    ("int_port", 1, 24 * HOUR, ("32768-65535/udp", "32768-65535/udp", 2, ("10.1.0.9", "40000", "udp"))),
    ("int_port", 0, 5 * HOUR, ("32768-65535/tcp on 10.1.0.9", "49666/tcp", 1, ("10.1.0.9", "49666", "tcp"))),
    ("ext_asn", 12, 11.2 * DAY, ("15169", "15169", 3, None), ("1", "1", 4, None)),
    ("ext_country", 1, 2 * DAY, ("RU", "RU", 101, None), ("CN", "CN", 101, None), ("US", "US", 101, None)),
    ("software", 3, 35 * DAY, ("HTTP::BROWSER_curl", "HTTP::BROWSER_curl_8.5.0", 1, None)),
    ("ext_port", 0, DAY, *[("%d/tcp" % i, "%d/tcp" % i, 0, ("8.8.1.1", str(i), "tcp")) for i in range(100, 160)]),
)):
    news = learn.News("the /64", "2003::1", kind, BEGIN + i, BEGIN + i + 300, ["some"] * days, span)
    for value, shown, users, server in found:
        habits.users[kind, value] = users
        news.found.append((value, shown, server, server and "C1"))
    notices.first(news, habits, is_last=kind == "software")
print("The order does not make it another Notice after a crash, but one more thing does:")
state = learn.State("again.db")
for sub in (["b", "a"], ["a", "b"], ["b", "c", "a"]):
    notices = learn.Notices("again.log", None, 2, state)
    state.before = {what for what, in state.rows("written")}
    notices.write(BEGIN, "Some", "10.1.0.1", " ".join(sub), sub)
print(*("  " + json.loads(line)["msg"] for line in open("again.log")), sep="\n")
print("Next to nothing is 0:", *(learn.amount(*x) for x in (
    ("out_orig_bytes_sent", 99.9), ("out_orig_bytes_sent", 100), ("ext_host_cnt", 0.009), ("ext_host_cnt", 0.6), ("long_conns", 1))))
print("How long things take:", *map(learn.duration, (59.6, 599, 600, 7199, 7200, 86400, 2 * DAY, 9.96 * DAY)))
