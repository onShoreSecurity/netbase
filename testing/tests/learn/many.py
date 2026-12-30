# @TEST-DOC: When many hosts begin with a beacon at the same time, all of them are in a Notice sooner or later, or their server is. About volumes, there is one for all others.
# @TEST-EXEC: python3 %INPUT >output 2>&1
# @TEST-EXEC: btest-diff output

import json
import re
import subprocess

MINUTE = 60
HOUR = 60 * MINUTE
BEGIN = 20000 * 24 * HOUR
HOSTS = ["10.1.0.%d" % i for i in range(1, 131)]
SERVERS = {host: ["8.8.1.%d" % i if i < 120 else "8.8.2.1"] for i, host in enumerate(HOSTS)}
for i in 0, 99:
    SERVERS[HOSTS[i]] += ["9.%d.%d.1" % (i, j) for j in range(70)]


def write(first, last):
    """The logs for these hours. The last ten hosts contact the same server, and each of the others its own.
    The first one and the hundredth contact 70 more. After 3 hours and 50 minutes, the others have many long
    connections, and five minutes later, the last ten have even more."""
    with open("parts.log", "a") as parts, open("conn.log", "a") as conn:
        for hour in range(first, last):
            for minute in range(hour * 60, hour * 60 + 60, 5):
                start = BEGIN + minute * MINUTE
                for i, host in enumerate(HOSTS):
                    row = {"address": host, "starttime": start + 1, "endtime": start + 9, "values": [], "more": [], "stats": []}
                    n = 50 if minute == 230 and i < 120 else 500 if minute == 235 and i >= 120 else 0
                    row["counts"] = ["out_orig_conns=1", "long_conns=%d" % n]
                    parts.write(json.dumps({"peer": "zeek", "obs_interval": 5 * MINUTE, **row}) + "\n")
                parts.write(json.dumps({"peer": "zeek", "obs_interval": 5 * MINUTE, "done_until": start + 5 * MINUTE}) + "\n")
            start = BEGIN + hour * HOUR
            for at in range(start, start + HOUR, 10 * MINUTE):
                for i, host in enumerate(HOSTS):
                    for server in SERVERS[host]:
                        row = {"ts": at + i, "uid": "C1", "id.orig_h": host, "id.orig_p": 50000, "id.resp_h": server, "id.resp_p": 443}
                        row.update({"proto": "tcp", "conn_state": "SF", "local_orig": True, "local_resp": False})
                        conn.write(json.dumps(row) + "\n")


def run(*options):
    """What the program finds in these logs. It wants a Notice a day, so there are no more than five of a kind."""
    command = ["netbase-learn", "run", "--once", "--learn-days", "0", "--notices-per-day", "1", *options]
    lines = subprocess.check_output([*command, "--parts", "parts.log", "--conn", "conn.log"], universal_newlines=True).splitlines()
    for notice in map(json.loads, lines):
        kind = notice["note"].split(":")[-1]
        hosts = re.findall(r"([\d.]+)\|", notice["sub"])
        if hosts:
            print("  %.1f h: %s: %s" % ((notice["ts"] - BEGIN) / HOUR, kind, notice["msg"]))
            print("    In the list: %d, from %s to %s" % (len(hosts), hosts[0], hosts[-1]))
        if kind == "Beacon":
            for host, server in re.findall(r"(?:([\d.]+)\|)?beacon=([\d.]+)", notice["sub"]):
                named.update((host or notice["src"], server))
    left = [host for host in HOSTS if host not in named]
    print("  Hosts that are in no Notice about beacons: %d, from %s to %s." % (len(left), left[0], left[-1]), end=" ")
    print("Servers:", len({server for servers in SERVERS.values() for server in servers} - named))


write(0, 4)
print("At the end of the logs:")
named = set()
run()
named = set()
for last in 4, 5, 6, 7:
    if last > 4:
        write(last - 1, last)
    print("With a state, after %d hours:" % last)
    run("--state", "state.db")
