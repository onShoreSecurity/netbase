# @TEST-DOC: What a host never did before is reported. What it does every night is not, and neither is what its peers do for a host that is new.
# @TEST-EXEC: python3 %INPUT
# @TEST-EXEC: TZ=CET-1CEST netbase-learn run --parts '?/netbase_parts.log' --once --rows netbase.log --suppressions suppressions.tsv --notices-per-day 4 >notice.log 2>stderr
# @TEST-EXEC: python3 output.py >output
# @TEST-EXEC: sed "s,$PWD/,,;s/read: .*/read/" stderr >>output
# @TEST-EXEC: TZ=CET-1CEST netbase-learn compare --interval 3600 --notices-per-day 4 netbase.log >compare
# @TEST-EXEC: TZ=CET-1CEST netbase-learn compare --interval 3600 --notices-per-day 1 --learn-days 5 --model usual netbase.log >>compare
# These are not enough days.
# @TEST-EXEC: netbase-learn compare --interval 3600 --learn-days 47 netbase.log >>compare
# If more Notices are wanted, it takes less.
# @TEST-EXEC: python3 busy.py >busy.log
# @TEST-EXEC: for n in 1 3; do netbase-learn compare --interval 21600 --notices-per-day $n --model usual busy.log | grep "out_rej_conns\|Notices" >>compare; done
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: btest-diff compare

import json
import os
import random

HOUR = 3600
MONDAY = 1699225200  # 00:00, in the time zone of the sensor
random.seed(1)


def around(n):
    return int(n * (0.5 + random.random()))


def desktop(hour):
    """What a desktop does between 8 and 18 o'clock on workdays, and what little it does otherwise."""
    busy = hour % 24 in range(8, 18) and hour // 24 % 7 < 5
    return {
        "out_orig_conns": around(200 if busy else 6),
        "out_orig_bytes_sent": around(10e6 if busy else 50e3),
        "dns_as_client": around(100 if busy else 10),
        "ip_labels": ["role:desktop"],
    }


def server(hour):
    """Sends a backup every night."""
    sent = around(20e9) if hour % 24 == 2 else around(1e6)
    return {"int_orig_conns": around(20), "int_orig_bytes_sent": sent, "ip_labels": ["role:server"]}


def day(n, hour):
    return 24 * n + hour


# Host, hour, field and how much of it
EVENTS = [
    ("10.1.0.4", day(10, 15), "dns_txt_queries", 5000),  # still learning
    ("10.1.0.1", day(36, 3), "out_orig_bytes_sent", 2 * 10**9),
    ("10.1.0.1", day(36, 5), "out_orig_bytes_sent", 10**9),  # already reported
    ("10.1.0.1", day(37, 3), "out_orig_bytes_sent", 2 * 10**9),  # not unusual any more
    ("10.1.0.2", day(36, 15), "ssh_auth_fail_recvd", 500),
    ("10.1.0.3", day(36, 15), "dns_nxdomain_rcvd", 1000),  # in the suppressions
    ("10.1.0.21", day(37, 9), "int_host_cnt", 300),  # a new host
    ("10.1.1.1", day(41, 14), "int_orig_bytes_sent", 20 * 10**9),  # as much as every night, but in the afternoon
] + [("10.1.0.%d" % i, day(39, 12), "dns_as_client", 10**5) for i in range(1, 9)]

hosts = {"10.1.0.%d" % i: (desktop, 0) for i in range(1, 9)}
hosts.update({"10.1.1.%d" % i: (server, 0) for i in range(1, 4)})
hosts.update({"10.1.0.20": (desktop, day(37, 8)), "10.1.0.21": (desktop, day(37, 8))})

logs = []
for i in range(2):
    os.mkdir(str(i))
    logs.append(open("%d/netbase_parts.log" % i, "w"))

for hour in range(day(42, 0)):
    start = MONDAY + hour * HOUR
    for host, (what, first) in hosts.items():
        if hour < first:
            continue
        row = what(hour)
        for name, at, field, n in EVENTS:
            if (name, at) == (host, hour):
                row[field] = row.get(field, 0) + n
        labels = row.pop("ip_labels")
        for i, log in enumerate(logs):
            # Both processes have half of it. Neither has the whole number of hosts.
            counts = ["%s=%d" % (k, n // 2 + n % 2 * i) for k, n in row.items() if not k.endswith("_cnt")]
            n = row.get("int_host_cnt", 0)
            values = ["ip_labels=" + label for label in labels]
            values += ["int_hosts=10.2.%d.%d" % divmod(x, 256) for x in range(n // 3 * i, n * 2 // 3 + n // 3 * i)]
            # Not all of them begin at the start of the interval.
            first = start + 1 + i + hour % 7 * int(host[-1])
            part = {"address": host, "starttime": first, "endtime": start + 3000, "counts": counts, "values": values}
            log.write(json.dumps({"peer": "zeek", "obs_interval": HOUR, "more": [], "stats": [], **part}) + "\n")
    for log in logs:
        log.write(json.dumps({"peer": "zeek", "obs_interval": HOUR, "done_until": start + HOUR}) + "\n")
    if hour == 100:
        logs[0].write('{"peer": "zeek", "obs_inter\n')

# @TEST-START-FILE busy.py
import json
import random

random.seed(2)
for i in range(42 * 4):
    for host in range(40):
        row = {"starttime": 1699225200 + i * 6 * 3600, "address": "10.1.0.%d" % host, "out_orig_conns": 1}
        if random.random() < 0.1:
            row["out_rej_conns"] = int(10 ** random.uniform(1, 5))
        print(json.dumps(row))
# @TEST-END-FILE

# @TEST-START-FILE suppressions.tsv
#fields	entry
10.1.0.3|unusual=dns_nxdomain_rcvd
# @TEST-END-FILE

# @TEST-START-FILE output.py
import json

for line in open("notice.log"):
    notice = json.loads(line)
    hour = (notice["ts"] - 1699225200) / 3600
    print("day %d, %02d:00: %s: %s [%s]" % (hour // 24, hour % 24, notice["note"], notice["msg"], notice["sub"]))
# @TEST-END-FILE
