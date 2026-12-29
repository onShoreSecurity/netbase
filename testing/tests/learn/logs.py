# @TEST-DOC: Every line of a log is read once, whatever happens to the log, and even if the program is started again in between.
# @TEST-EXEC: { python3 %INPUT 2>&1 || touch failed; } | sed "s,$PWD/,,; s/\(RecursionError\).*/\1/" >output && test ! -e failed
# @TEST-EXEC: btest-diff output

import json
import os
import sys

import learn

sys.stderr = sys.stdout
PATH = os.path.abspath("x.log")
tail = learn.Tail(PATH)
log = None


def start():
    global log
    log = open("x.log", "w")


def write(text):
    log.write(text)
    log.flush()


def read(what):
    print(what, [line[-20:].decode(errors="replace").strip() for line in tail.lines()])


def start_again():
    """The program."""
    global tail
    saved = tail.where()
    tail = learn.Tail(PATH)
    tail.go_on(*saved)


read("There is no log:")
start()
write("1\n2\n3")
read("A line is not finished:")
write("3\n4\n")
read("Now it is:")
read("Nothing new:")
write("5\n")
os.rename("x.log", "x.1.log")
read("Rotated:")
start()
write("6\n")
read("A new log:")
start()
write("7\n8\n9\n10\n")
read("Started over by a new Zeek process:")
start()
write("11\n")
read("Again, with less than before:")
start()
read("Again, and nothing in it:")
write("12\n")
read("Now there is:")
os.truncate("x.log", 0)
read("Truncated by logrotate:")
write("13\n14\n")
read("Zeek goes on where it was, after %d zeros:" % open("x.log", "rb").read().count(b"\0"))
longest, learn.Tail.LONGEST = learn.Tail.LONGEST, 100
os.truncate("x.log", 0)
log.seek(1050)
write("y" * 80 + "15\n")
read("The same with a log that was longer than any line:")
write("x" * 250 + "end of a line that is too long\n16\n")
read("After that:")
learn.Tail.LONGEST = longest
start()
# Names that are no text: see parts.zeek. In the log, each byte of these takes five characters.
names = ["%s=%03d%s" % (name, i, r"\xff" * 197) for name in ("software", "updated_software", "dns_ext_rrs", "dns_int_rrs", "tls_sni") for i in range(1000)]
write(json.dumps({"values": names, "end": "of the longest row"}) + "\n")
read("All of it is read:")

print("Started again,")
write("17\n18")
start_again()
read("  while a line is not finished:")
write("8\n")
start_again()
start_again()
read("  twice:")
write("19\n")
os.rename("x.log", "x.2.log")
start_again()
read("  after the log was rotated:")
start()
write("20\n")
read("  and then there is a new one:")
write("21\n")
os.rename("x.log", "x.3.log")
start()
write("22\n")
start_again()
read("  after both:")
start()
write("23\n24\n")
start_again()
read("  after Zeek has started the log over:")

print("  There is something else now, or not even the directory:")
os.mkdir("directory.log")
for path in "directory.log", "gone/x.log":
    tail = learn.Tail(os.path.abspath(path))
    tail.go_on(5, 10, b"18\n", "null")
    print("   ", tail.where())

print("The same log by three names, one that is gone, and one that is none:")
row = {"peer": "a", "obs_interval": 300, "address": "10.1.0.1", "starttime": 600, "endtime": 700}
row.update({"counts": [], "values": [], "more": [], "stats": []})
os.makedirs("logs/1")
os.symlink("1", "logs/current")
for name in "logs/1/parts.log", "logs/2.log":
    with open(name, "w") as f:
        # Not the order of the names, but that of the time in it counts.
        for start in (600, 1200) if "1" in name else (300, 900):
            f.write(json.dumps({**row, "starttime": start}) + "\n")
os.mkdir("logs/3.log")
# One has not been written to for some time, the other one is ahead of the clock.
os.utime("logs/1/parts.log", (5000, 5000))
os.utime("logs/2.log", (20000, 20000))
parts = learn.Parts(["logs/*/parts.log", "logs/current/*.log", "logs/2.log", "logs/3.log", "logs/4.log"])


def rows():
    """The time and the log of each row, and when it was written."""
    for _, path, heard, row in parts.rows(10000):
        print("  %d from %s at %d" % (row["starttime"], os.path.relpath(path), heard))
    files = [os.readlink(x.path) for x in os.scandir("/proc/self/fd") if os.path.lexists(x.path)]
    print("  Open:", sum(path.startswith(os.path.abspath("logs/1")) for path in files))
    print("  Read:", *("%s to %d" % (os.path.relpath(path), tail.where()[1]) for path, tail in sorted(parts.tails.items())), sep="\n    ")


rows()
with open("logs/1/parts.log", "a") as f:
    f.write(json.dumps({**row, "starttime": 1500}) + "\n")
os.rename("logs/1/parts.log", "logs/old")
rows()
rows()

print("Lines that are damaged:")
with open("logs/2.log", "ab") as f:
    for damaged in b"{", b"5", b"[]", b"\xff\xfe", b'{"peer": "a"}', b'{"a":' * 100000, b"":
        f.write(damaged + b"\n")
    f.write(json.dumps({**row, "starttime": 1800}).encode() + b"\n")
rows()
nan, inf = float("nan"), float("inf")
for change in (
    {"peer": 1},
    {"obs_interval": 0},
    {"obs_interval": -300},
    {"obs_interval": inf},
    {"obs_interval": 1e-300},
    {"obs_interval": 86401},
    {"peer": "\ud800"},
    {"values": ["ip_labels=\udfff"]},
    {"endtime": 10**30},
    {"endtime": -1},
    {"counts": ["out_orig_bytes_sent=%d" % (1 << 53)]},
    {"more": ["ext_hosts=" + "9" * 400]},
    {"stats": ["out_dur=1,1e308,1,1"]},
    {"stats": ["out_dur=1e308,1,1,1"]},
    {"stats": ["out_dur=1,1,-1e308,1"]},
    {"address": "10.1.0"},
    {"starttime": "600"},
    {"starttime": -1},
    {"endtime": nan},
    {"endtime": inf},
    {"counts": 5},
    {"counts": [5]},
    {"counts": ["out_orig_conns"]},
    {"counts": ["out_orig_conns=-1"]},
    {"counts": ["ip_labels=1"]},
    {"counts": ["starttime=1"]},
    {"more": ["ext_hosts=1.5"]},
    {"values": [None]},
    {"stats": ["out_dur=1,1,1"]},
    {"stats": ["out_dur=0,0,0,0"]},
    {"stats": ["out_dur=1,nan,1,1"]},
    {"stats": ["out_dur=1,1,2,1"]},
    {"stats": ["out_dur=1,1,1,inf"]},
    {"done_until": "600"},
    {"done_until": nan},
):
    with open("logs/1/parts.log", "w") as f:
        f.write(json.dumps({**row, **change}) + "\n" + json.dumps({"peer": "a", "obs_interval": 300, "done_until": 900}) + "\n")
    print("  %.200s:" % change, *(row for _, _, _, row in learn.Parts(["logs/1/parts.log"]).rows(10000)))
print("These are not:")
for change in {"values": ["ip_labels=\ud83d\ude00"]}, {"counts": ["out_orig_bytes_sent=%d" % ((1 << 53) - 1)]}, {"obs_interval": 1}, {"obs_interval": 86400}:
    with open("logs/1/parts.log", "w") as f:
        f.write(json.dumps({**row, **change}) + "\n")
    print("  %s:" % change, *(row["observation"].fields() for _, _, _, row in learn.Parts(["logs/1/parts.log"]).rows(10000)))
