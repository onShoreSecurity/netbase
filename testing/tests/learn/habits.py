# @TEST-DOC: How surprising it is that a host uses something new: that depends on how often it has something new, on how many hosts use the same, and on how many used what was new to it before.
# @TEST-EXEC: python3 %INPUT 2>&1 >output
# @TEST-EXEC: btest-diff output

import collections
import random
import sys
import types

import learn

sys.stderr = sys.stdout
HOUR = 3600
DAY = 24 * HOUR
BEGIN = 20000 * DAY
random.seed(1)
# The part of the score that is chance would only make the numbers below harder to understand.
crc32, learn.zlib = learn.zlib.crc32, types.SimpleNamespace(crc32=lambda data: 0)


class Network:
    """Some hosts that use nothing but port 443 every day, and what else is said about them."""

    def __init__(self, hosts=9, **options):
        self.habits = learn.Habits(300, **options)
        self.said = []
        self.hosts = ["10.1.0.%d" % i for i in range(1, hosts + 1)]
        self.at = 0
        self.until(HOUR)

    def until(self, at):
        """Every host does something each hour."""
        while self.at + HOUR <= at:
            self.at += HOUR
            for host in self.hosts:
                self.use(self.at, host, "443/tcp")

    def use(self, at, address, *ports, kind="ext_port", server=None, shown="%s"):
        if self.habits.begin(BEGIN + at):
            self.say()
            host = self.habits.meet(address)
            for port in ports if host else ():
                self.habits.add(BEGIN + at, host, kind, address, port, shown % port, server and (server, port, "tcp"), "C1")
        return self

    def news(self, at=None):
        """What is due by then, and what is said about it. Everything else is left for later."""
        self.say(at)
        said, self.said = self.said, []
        return said

    def say(self, at=None):
        self.said += [
            "%s: %s [%d in %s, once in %.3g days, 1/%.3g of the most]"
            % (n.source, " ".join(x[0] for x in n.found), len(n.before), learn.duration(n.span), 10**score, 10 ** (self.habits.highest() - score))
            for n in self.habits.due(at and BEGIN + at)
            for score in [self.habits.score(n)]
        ]


def after(days, *values, users=1, hosts=9, kind="ext_port"):
    """So many hosts use this after so many days. What is said about the last one of them?"""
    network = Network(hosts)
    network.until(days * DAY)
    network.news(days * DAY)
    for i in range(users):
        network.use(days * DAY + 1 + i, "10.1.0.%d" % (i + 1), *values, kind=kind)
    return " ".join(network.news(days * DAY + HOUR)[-1:])


print("The first new port of 9 hosts, after some days:")
for days in 0.5, 1, 1.5, 2, 2.5, 11, 36, 45:
    print("  %g:" % days, after(days, "22/tcp"))
print("After 11 days, 1 to 9 of them use it:")
for n in 1, 2, 5, 9:
    print("  ", after(11, "22/tcp", users=n))
print("What more than a quarter of the others use is nothing special, unless it is a port:")
for kind in "ext_port", "int_port", "ext_asn", "ext_country", "software":
    print("  %s:" % kind, *(after(11, "x", users=n, kind=kind).split(", ")[1] + ("," if n == 3 else "") for n in (3, 4)))
print("One of 99 hosts:", after(11, "22/tcp", hosts=99))
print("The rarest one comes first:", after(11, "80/tcp", "22/tcp", "443/tcp", "80/tcp"))

print("A host with a new port every day, and what is said about each of them:")
network = Network()
for day in range(45):
    network.until(day * DAY + HOUR)
    network.use(day * DAY + HOUR, "10.1.0.1", "%d/tcp" % day)
    for line in network.news(day * DAY + 2 * HOUR):
        if day < 4 or day in (12, 13, 14, 15, 44):
            print("  day %d:" % day, line)
print("Then it has none for 10, 20 and 30 more days:")
for days in 10, 20, 30:
    network.until((45 + days) * DAY)
    network.use((45 + days) * DAY, "10.1.0.1", "%d/udp" % days)
    print("  ", *network.news((45 + days) * DAY + HOUR))

print("What none or two others use, after 12 that none, two or all others use:")
for before in 0, 2, 8:
    for others in 0, 2:
        network = Network()
        for day in range(1, 13):
            network.until(day * DAY)
            for i in range(before + 1):
                network.use(day * DAY + i, "10.1.0.%d" % (i + 1), "%d/tcp" % day)
        network.news(13 * DAY)
        for i in range(others + 1):
            network.use(13 * DAY + i, "10.1.0.%d" % (others - i + 1), "22/tcp")
        print("  %d after %d:" % (others, before), network.news(14 * DAY)[-1])

print("If there is more and more on the same day, it takes longer and longer until that is reported. It does not get less surprising:")
for wait in 300, 3600:
    network = Network()
    network.habits.wait = wait
    network.until(5 * DAY)
    network.news(5 * DAY)
    for minute in range(0, 48 * 60, 5):
        network.use(5 * DAY + minute * 60, "10.1.0.1", "%d/tcp" % minute)
        news = network.habits.news["10.1.0.1", "ext_port"]
        if news.at == network.habits.now:
            print("  after %.1f h, for %s," % (minute / 60, learn.duration(news.until - news.at)), "before that:", *(x.split(", ")[1] for x in network.news(5 * DAY + minute * 60)))
print("Many new ports in an hour, and one more after some days:")
for days in 0.9, 1, 35, 36:
    network = Network()
    network.until(5 * DAY)
    network.news(5 * DAY)
    for minute in range(60):
        network.use(5 * DAY + minute * 60, "10.1.0.1", *("%d/tcp" % (minute * 100 + i) for i in range(20)))
    n = len(network.news(5 * DAY + 2 * HOUR))
    network.until((5 + days) * DAY)
    network.use((5 + days) * DAY, "10.1.0.1", "22/udp")
    print("  %d times, and after %g days:" % (n, days), *network.news((6 + days) * DAY))

print("What is not used for some days is new again:")
for days in 35, 36:
    network = Network().use(HOUR, "10.1.0.1", "22/tcp")
    network.until(days * DAY)
    network.news()
    network.use(days * DAY, "10.1.0.1", "22/tcp")
    print("  %d:" % days, *network.news(days * DAY + HOUR) or ["not new"])

print("What is new at about the same time is reported together:")
network = Network()
network.until(3 * DAY)
network.news(3 * DAY)
for at, host, port, kind in (
    (0, 2, "2/tcp", "ext_port"),
    (0, 1, "2/tcp", "ext_port"),
    (100, 1, "1/tcp", "ext_port"),
    (150, 1, "3/tcp", "int_port"),
    (200, 1, "1/tcp", "ext_port"),
    (299, 1, "4/tcp", "ext_port"),
    (300, 1, "5/tcp", "ext_port"),
    (301, 1, "6/tcp", "ext_port"),
):
    for line in network.news(3 * DAY + at):
        print("  after %d s:" % at, line)
    network.use(3 * DAY + at, "10.1.0.%d" % host, port, kind=kind)
print(*("  at the end: " + line for line in network.news(4 * DAY)), sep="\n")
(at, value, times), = network.habits.hosts["10.1.0.1"].recent["ext_port"][1:]
print("  All that is one day later on, with the port that the fewest use: after %d s," % (at - BEGIN - 3 * DAY), value, times, "times")

print("What is not to be reported is no news, and does not count as such later:")
network = Network(suppressed=lambda source, what, server: (source, what, server) in (("10.1.0.1", "ext_port=1/tcp", None), ("10.1.0.1", "ext_port=3/tcp", "8.8.1.1")))
network.until(3 * DAY)
network.news(3 * DAY)
for i, server in enumerate((None, None, "8.8.1.1", "8.8.1.2")):
    for address in "10.1.0.1", "10.1.0.2":
        network.use(3 * DAY + i * HOUR, address, "%d/tcp" % (i + 1), server=server)
print(*("  " + line for line in network.news(4 * DAY)), sep="\n")
print("  So many hosts use them:", *(network.habits.users["ext_port", "%d/tcp" % i] for i in (1, 2, 3, 4)))

print("Or it gets into the suppressions before the news is complete:")
suppressed = []
network = Network(suppressed=lambda source, what, server: (source, what, server) in suppressed)
network.until(3 * DAY)
network.news(3 * DAY)
for address in "10.1.0.1", "10.1.0.2":
    network.use(3 * DAY, address, "1/tcp", "2/tcp", server="8.8.1.1").use(3 * DAY + 60, address, "3/tcp", shown="port %s")
suppressed += [("10.1.0.1", "ext_port=1/tcp", "8.8.1.1"), ("10.1.0.2", "ext_port=1/tcp", "8.8.1.1")]
suppressed += [("10.1.0.2", "ext_port=2/tcp", "8.8.1.1"), ("10.1.0.2", "ext_port=3/tcp", None)]
print(*("  " + line for line in network.news(4 * DAY)), sep="\n")

print("Rows that come late, by half a day and by more than a day:")
network = Network()
network.until(3 * DAY)
network.news(3 * DAY)
network.use(2.5 * DAY, "10.1.0.1", "22/tcp").use(2 * DAY - 1, "10.1.0.1", "23/tcp").use(-20000 * DAY, "10.1.0.1", "24/tcp")
print("  day %.1f:" % ((network.habits.now - BEGIN) / DAY), *network.news(4 * DAY))

print("A server that never opened a connection is known, too:")
network = Network()
for day in range(20):
    network.until(day * DAY)
    network.habits.meet("10.1.0.99", opens=False)
network.use(network.at, "10.1.0.98", "22/tcp").use(network.at, "10.1.0.99", "22/tcp")
print(*("  " + line for line in network.news(20 * DAY)[-2:]), sep="\n")

print("There is room for 6 hosts:")
network = Network(hosts=0, max_hosts=6)
habits = network.habits
habits.begin(BEGIN)
print("  Those that only answer:", *(bool(habits.meet("10.1.1.%d" % i, opens=False)) for i in range(5)))
clear, cleared = habits.clear, []
habits.clear = lambda opens: cleared.append(habits.day - BEGIN // DAY) or clear(opens)
for i in range(1, 6):
    network.use(0, "10.1.0.%d" % i, "22/tcp")
print("  All:", *habits.hosts, "Ports:", *habits.users.items())
network.use(3 * DAY, "10.1.0.1", "22/tcp")
print("  A new one after three days makes them go that were here for one:", *network.use(3 * DAY, "10.1.0.4", "22/tcp").habits.hosts, "Ports:", *habits.users.items())
for day in range(4, 8):
    network.use(day * DAY, "10.1.0.1", "22/tcp").use(day * DAY, "10.1.0.4", "80/tcp")
for i in range(5, 10):
    network.use(8 * DAY, "10.1.0.%d" % i, "22/tcp")
print("  Those of the last days stay, with their ports:", *habits.hosts, "Ports:", *habits.users.items())
network.use(12 * DAY, "10.1.0.10", "22/tcp")
print("  Those who were here for longer than they are away, too:", *habits.hosts)
network.use(39 * DAY, "10.1.0.11", "22/tcp")
print("  Nobody has to go if there is room:", *habits.hosts)
network.use(43 * DAY, "10.1.0.11", "22/tcp")
print("  Without that, they go after 35 days:", *habits.hosts, "Learned:", habits.days, "days")
network.use(80 * DAY, "10.1.0.4", "22/tcp")
print("  After a break of 37 days:", *habits.hosts, "Learned:", habits.days, "days, since day", (habits.since - BEGIN) / DAY)
print("  When it looked for hosts that can go, at most once a day:", *cleared)

print("Those that only answer do not make others go, however many of them there are:")
network = Network(hosts=0, max_hosts=6)
network.use(0, "10.1.0.1", "22/tcp").use(0, "10.1.0.2", "22/tcp")
for day in range(0, 5):
    network.habits.begin(BEGIN + day * DAY)
    for i in range(4):
        network.habits.meet("10.1.%d.%d" % (day // 2 + 1, i), opens=False)
    print("  day %d:" % day, *network.habits.hosts)
network.habits.meet("10.1.3.0")
print("  Now one of them does more than that:", *(name for name, host in network.habits.hosts.items() if host.opens))
print("A host has to go before anything is said about it, and comes back:")
network = Network(hosts=0, max_hosts=2)
for at, host in (-60, 1), (-60, 2), (60, 3), (120, 1):
    network.use(DAY + at, "10.1.0.%d" % host, "%d/tcp" % (100 + at))
print(*("  " + line for line in network.news(2 * DAY)), sep="\n")

print("Temporary addresses do not make it another host:")
asked = {}
network = Network(suppressed=lambda source, what, server: asked.update({source: what}))
first, second, third = "2003::a1b2:c3d4:e5f6:1", "2003::9b21:77f0:1c3d:e801", "2003::c4d5:e6f7:8a9b:2"
network.use(HOUR, first, "22/tcp", "23/tcp").use(HOUR, "2003:0:0:1:a1b2:c3d4:e5f6:1", "22/tcp")
network.until(3 * DAY)
network.news(3 * DAY)
network.use(3 * DAY, second, "22/tcp").use(3 * DAY, third, "23/tcp").use(3 * DAY, second, "24/tcp")
network.use(3 * DAY, "2003:0:0:1:a1b2:c3d4:e5f6:1", "23/tcp")
print(*("  " + line for line in network.news(4 * DAY)), sep="\n")
print("  But suppressions can be for one of them:", *("%s|%s" % x for x in asked.items() if ":" in x[0]))
print("  Hosts:", *(name for name in network.habits.hosts if ":" in name))
print("Others are not temporary:")
for address in (
    "10.1.0.1",
    "2003::1",  # set by hand
    "2003::ffff:ffff",
    "2003::192:168:111:255",  # with the IPv4 address
    "2003::1192:168:111:255",
    "2003::1234:56ff:fe78:9abc",  # from the MAC address
    "2003::1234:56ff:fd78:9abc",
    "2003::1234:56fe:fe78:9abc",
    "fe80::a1b2:c3d4:e5f6:1",
):
    print("  %s:" % address, learn.host_of(address))

print("There is a limit for the ports of a host, and those that others do not use go first:")
network = Network()
network.habits.MOST = 20
network.use(DAY, "10.1.0.2", *("%d/udp" % i for i in range(5)))
network.use(DAY, "10.1.0.1", *("%d/udp" % i for i in range(20)))
print("  ", *(x[:-4] for x in network.habits.hosts["10.1.0.1"].used["ext_port"]))
network.use(3 * DAY, "10.1.0.1", *("%d/udp" % i for i in range(6, 10)))
network.use(3 * DAY, "10.1.0.1", *("%d/udp" % i for i in range(20, 32)))
print("  ", *(x[:-4] for x in network.habits.hosts["10.1.0.1"].used["ext_port"]))
network.news(4 * DAY)
network.use(5 * DAY, "10.1.0.1", *("%d/udp" % i for i in range(100, 150)))
print("  After a scan of 50 ports, there is something to say about %d." % len(network.habits.news["10.1.0.1", "ext_port"].found))


def sizes(habits):
    """How many values of each kind the hosts have."""
    return ", ".join(" ".join(str(len(values)) for values in (*host.used.values(), host.asked)) for host in habits.hosts.values())


print("There is also one for all hosts together. Those with the most of a kind forget some, and those that nobody used for longest go first:")
network = Network(4, max_hosts=4)
habits = network.habits
habits.VALUES = 25
print("  Ports of each host, and ports on which others contacted it:", sizes(habits))
for host in habits.hosts.values():
    for i in range(int(host.name[-1]) * 3):
        habits.remember("asked", host.asked, str(5000 + i))
network.use(DAY, "10.1.0.3", *("%d/udp" % i for i in range(20)))
network.use(DAY, "10.1.0.4", *("%d/udp" % i for i in range(20, 40)))
network.use(DAY, "10.1.0.4", *("%d/udp" % i for i in range(20, 23)))
network.use(DAY, "10.1.0.2", *("%d/tcp" % i for i in range(9)), kind="int_port")
network.use(DAY, "10.1.0.1", *("%d/tcp" % i for i in range(17)), kind="int_port")
print("  With these, there is no room for more: %s. In all: %d" % (sizes(habits), habits.total))
network.use(DAY, "10.1.0.1", "17/tcp", kind="int_port")
print("  With one more: %s. In all: %d" % (sizes(habits), habits.total))
print("  Left of the ports of the last host:", *(x[:-4] for x in habits.hosts["10.1.0.4"].used["ext_port"]))
print("  And of those on which others contacted it:", *habits.hosts["10.1.0.4"].asked)

print("What waits to be reported is limited, too. If there is more, the oldest news is complete at once:")
network = Network(4, max_hosts=4)
network.habits.WAITING = 2
network.until(3 * DAY)
network.news(3 * DAY)
for i, n in (1, 2), (2, 3), (3, 3), (4, 5):
    network.use(3 * DAY + i, "10.1.0.%d" % i, *("%d/tcp" % port for port in range(n)))
    print("  after %d s: %d ports wait." % (i, network.habits.waiting), *network.news(3 * DAY + i))
print("  after an hour: %d." % network.habits.waiting, *network.news(3 * DAY + HOUR), "%d are left." % network.habits.waiting)

print("A clock that was wrong:")
network = Network()
network.until(3 * DAY)
network.use(3 * DAY, "10.1.0.1", "22/tcp")
network.habits.set_back(BEGIN + 2 * DAY)
habits = network.habits
print("  day %d," % ((habits.now - BEGIN) // DAY), habits.day - BEGIN // DAY, "news:", len(habits.news), habits.waiting, end=", ")
print("hosts last seen on day", *{host.last - BEGIN // DAY for host in habits.hosts.values()}, end=", ")
print("ports", *{day - BEGIN // DAY for host in habits.hosts.values() for day in host.used["ext_port"].values()}, end=", ")
print("the last new one after %.1f days" % ((habits.hosts["10.1.0.1"].recent["ext_port"][-1][0] - BEGIN) / DAY))
habits.set_back(BEGIN - DAY)
print("  hosts since day", *{(host.since - BEGIN) / DAY for host in habits.hosts.values()}, "and the network since day", (habits.since - BEGIN) / DAY)
network = Network()
for day in range(3, 15):
    network.use(day * DAY, "10.1.0.1", "%d/tcp" % day)
network.habits.set_back(BEGIN + 2 * DAY)
network.news()
print("  all days with something new were at once:", *network.use(2 * DAY, "10.1.0.1", "22/tcp").news(20 * DAY))

print("Whatever happens, the number of hosts that use something is right, and that of all these things:")
habits = learn.Habits(300, max_hosts=30)
habits.MOST, habits.VALUES, learn.warn = 12, 7, lambda *_: None
for i in range(30000):
    # Some days are left out, and some rows are late.
    habits.begin(BEGIN + (i // 100 + i // 2000 * 20 - random.random()) * DAY)
    address = "10.1.0.%d" % (random.expovariate(0.1) + i / 1000)
    host = habits.meet(address, opens=random.random() < 0.8)
    if host:
        habits.add(0, host, random.choice(["ext_port", "int_port"]), address, "%d/tcp" % random.expovariate(0.05), "")
    if i % 7 == 0:
        list(map(habits.score, habits.due()))
    if host and random.random() < 0.3:
        habits.remember("asked", host.asked, str(5000 + int(random.expovariate(0.05))))
    if i % 1000 == 999:
        users = collections.Counter((kind, x) for host in habits.hosts.values() for kind in host.used for x in host.used[kind])
        total = sum(users.values()) + sum(len(host.asked) for host in habits.hosts.values())
        waiting = sum(len(news.found) for news in habits.news.values())
        old = max(habits.day - day for host in habits.hosts.values() for used in host.used.values() for day in used.values())
        most = max(len(used) for host in habits.hosts.values() for used in host.used.values())
        if (users, old <= learn.DAYS, most <= habits.MOST, len(habits.hosts) <= 30) != (habits.users, True, True, True):
            print("  wrong after", i)
        if (total, waiting, total <= 30 * habits.VALUES) != (habits.total, habits.waiting, True):
            print("  wrong numbers after", i)
print("  %d hosts, %d ports, %d in all" % (len(habits.hosts), len(habits.users), total))

print("Nothing scores higher than what is said to be the highest, apart from the part that is chance:")
most = {}
for i in range(300):
    network = Network(random.randrange(1, 12))
    days = random.choice((0.1, 0.5, 1, 1.5, 2, 3, 10, 36)) + random.random() / 9
    for day in range(int(days)):
        network.until(day * DAY)
        for address in random.sample(["10.1.0.%d" % i for i in range(1, 15)], random.randrange(3)):
            network.use(day * DAY + random.randrange(HOUR), address, *(random.choice(["22/tcp", "23/tcp", "80/tcp"]) for _ in range(random.randrange(4))))
    network.until(days * DAY)
    network.news(days * DAY)
    network.use(days * DAY, random.choice(network.hosts), "%d/udp" % random.randrange(3))
    for news in network.habits.due(BEGIN + (days + 1) * DAY):
        most.setdefault(int(days), []).append(network.habits.score(news) - network.habits.highest())
print("  after this many days, one of them is as high:", *(day for day, found in sorted(most.items()) if abs(max(found)) < 1e-9), "of", *sorted(most))

print("Hosts that are equally quiet do not have the same score, but the same host always has:")
learn.zlib.crc32 = crc32
network = Network()
network.until(3 * DAY)
network.news(3 * DAY)
for i in range(1, 9):
    network.use(3 * DAY + i, "10.1.0.%d" % i, "%d/tcp" % i)
news = list(network.habits.due(BEGIN + 4 * DAY))
scores = [network.habits.score(n) for n in news]
print("  %d different ones, at most %.2f apart:" % (len(set(scores)), max(scores) - min(scores)), scores == [network.habits.score(n) for n in news])
network.use(4 * DAY, "10.1.0.9", "9/tcp")
print("  Nobody who does not know everything can predict them:", not set(scores) & {network.habits.score(n) for n in news})
