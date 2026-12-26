# @TEST-DOC: Nothing is lost while the disk is full. There is a limit for the Notices of a day.
# @TEST-EXEC: python3 %INPUT 2>&1 | sed "s,$PWD/,," >output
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


with open("x.log", "w") as f:
    f.write('{"n": 1}\n{"n"')
output = learn.Output("x.log")
show("Killed in the middle of a line:")
print(output.write([{"n": 2}]))
show("Another row:")
largest(28)
print(output.write([{"n": 3}, {"n": 4}]), output.write([{"n": 5}]))
show("There is no room:")
os.rename("x.log", "old.log")
largest(resource.RLIM_INFINITY)
print(output.write([]))
show("There is, in a new log:")
largest(1)
output.WAITING, output.waiting = 3, learn.collections.deque(maxlen=3)
print(output.write({"n": n} for n in range(6, 11)))
largest(resource.RLIM_INFINITY)
print(output.write([]))
show("Not more than 3 wait:")

print("Up to 2 Notices are wanted a day:")
with open("suppressions.tsv", "wb") as f:
    f.write(b"\xff\n10.1.0.1|unusual=long_conns\nbeacon=8.8.1.1:443/tcp\n")
notices = learn.Notices("notice.log", "suppressions.tsv", 2)


def unusual(at, *hosts):
    judgements = [learn.Judgement("10.1.0.%d" % host, "long_conns", n, 0, 0, 0, 9) for host in hosts for n in (4, 5)]
    notices.unusual((BEGIN + at, 300), judgements)


def beacons(at, *hosts, servers=1):
    server = "8.8.1.1", "443", "tcp"
    seen = learn.Seen()
    seen.sources = lambda _: hosts[0]
    # The most regular one comes first, and what is there all the time after that.
    found = [(server, "C1", 0, 0, 4 * HOUR), (server, "C2", 700, 0.25, 5 * HOUR), (server, "C3", 60, 0, 3 * HOUR)]
    notices.beacons(BEGIN + at, [("10.1.0.%d" % host, found[:servers]) for host in hosts], seen)


unusual(0, 1)
unusual(HOUR, 1, 2, 3, 4, 5)
unusual(HOUR + 300, 2, 3, 4)
unusual(2 * HOUR, 6)
for hour in 3, 4, 5, 6, 7, 24:
    unusual(hour * HOUR, 7)
unusual(25 * HOUR)
beacons(0, 1, servers=3)
beacons(0, 2, servers=2)
beacons(0, *range(3, 90))
beacons(DAY, 1)
for line in open("notice.log"):
    notice = json.loads(line)
    print("  %.2f h: %s [%s]" % ((notice["ts"] - BEGIN) / HOUR, notice["msg"], notice["sub"]))
print(line, end="")
print(notices.suppressed("10.1.0.1", "unusual=long_conns"), notices.suppressed("10.1.0.2", "unusual=long_conns"), end=" ")
print(notices.suppressed("10.1.0.2", "beacon=8.8.1.1:443/tcp"))
os.rename("suppressions.tsv", "gone")
print(notices.suppressed("10.1.0.2", "beacon=8.8.1.1:443/tcp"))
print("At the start:")
learn.Notices("notice.log", "none.tsv", 2)
print("How long things take:", *map(learn.duration, (59.6, 599, 600, 7199, 7200, 86400)))
