# @TEST-DOC: What the connections in conn.log say about beacons and new ports, whatever the format of the log.
# @TEST-EXEC: { python3 %INPUT 2>&1 || touch failed; } | sed "s,$PWD/,," >output && test ! -e failed
# @TEST-EXEC: btest-diff output

import argparse
import json
import sys

import learn

sys.stderr = sys.stdout
learn.Seen.SIZE = 1 << 10  # so that it starts fast, because that happens again for each case
args = argparse.Namespace(parts=[], state=":memory:", notices=None, rows=None, suppressions=None, once=True)
args.__dict__.update(max_hosts=100, max_pairs=1000, notices_per_day=10, learn_days=14)


def read(*lines, name="conn.log", now=1000):
    """What the program looks at for beacons, whom it knows after that, and what ports they use."""
    with open(name, "w") as f:
        f.writelines(line + "\n" for line in lines)
    args.conn = [name]
    run = learn.Run(args)
    contacts = []
    run.beacons.add = lambda *what: contacts.append(what)
    run.read(now)
    habits = run.habits["conn"]
    return contacts, sorted(habits.hosts), sorted("%s=%s" % x for x in habits.users)


row = {"ts": 100, "duration": 5.5, "id.orig_h": "10.1.0.1", "id.orig_p": 50000, "id.resp_h": "8.8.1.1", "id.resp_p": 443, "uid": "C1"}
row.update({"proto": "tcp", "service": "ssl", "conn_state": "SF", "local_orig": True, "local_resp": False})
print("A contact:", *read(json.dumps(row))[0])


def show(**change):
    contacts, hosts, ports = read(json.dumps({**row, **change}))
    what = ", ".join("%s: %s" % x for x in change.items()) or "The same"
    print("  %s: %s of %s using %s" % (what, "a contact" if contacts else "nothing", " ".join(hosts) or "nobody", " ".join(ports) or "nothing"))


print("What counts:")
show()
show(duration=None)
show(proto="icmp")
show(service="dns")
show(service="ntp")
show(local_resp=True)
show(local_orig=False)
show(local_orig=False, local_resp=True)
show(local_orig=False, local_resp=True, conn_state="S0")
for state in "S0", "S1", "S2", "S3", "RSTO", "RSTR", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH":
    show(conn_state=state)
# See middle.zeek for the ones without a SYN.
for history in "ShADadFf", "SADadFf", "ShADadR", "^hADadFf", "FsHadADf", "HadADf", "DadAFf", "^dDfFa", "", None:
    show(history=history)
# Zeek got the SYN-ACK before the SYN, and has exchanged the sides after that.
show(history="Hs^ADadFf")
for state, history in ("S0", "S"), ("S1", "^hA"), ("SH", "F"):
    show(conn_state=state, history=history)
print("If nobody saw how it began, only the port of the client says that it is one:")
for history in "ShADadFf", "DadAFf", "^dDaAfF":
    for port in 32767, 32768:
        show(**{"history": history, "id.orig_p": port})
# It can be either side then. The first packet was from this one.
show(**{"history": "DadAFf", "id.resp_p": 40000})
print("Somebody outside can make Zeek believe that the host contacts them. It only refuses, or does nothing:")
for state, history in ("RSTO", "^hR"), ("OTH", "^aR"), ("REJ", "Hr"), ("RSTO", "^hadfR"), ("SHR", "^hadf"):
    show(conn_state=state, history=history)
print("With UDP:")
row.update({"proto": "udp"})
for state in "SF", "S0", "S1", "SHR":
    show(conn_state=state)
show(history="Dd")
show(history="D", conn_state="S0")
show(history="^d", conn_state="SHR")
show(history="^dD")
for history in "Dd", "^dD":
    for port in 32767, 32768:
        show(**{"history": history, "id.orig_p": port})
row.update({"service": "-"})
for ports in (53, 40000), (32767, 32768), (40000, 32767), (32768, 65535), (123, 123), (40000, 51820), (51820, 51820):
    show(**dict(zip(("id.orig_p", "id.resp_p"), ports)))
print("From port 5000 to 40000. That can be the late answer of a server:")
answer = {**row, "id.orig_p": 5000, "id.resp_p": 40000}
DAY = 86400
question = {**row, "id.orig_h": "8.8.1.1", "id.resp_h": "10.1.0.1", "id.resp_p": 5000, "local_orig": False, "local_resp": True}


def reply(what, *questions, **change):
    rows = [{**question, **more} for more in questions] + [{**answer, **change}]
    print("  %s: %s" % (what, " ".join(read(*map(json.dumps, rows), now=5 * DAY)[2]) or "nothing new"))


reply("Nobody asked")
reply("And nobody answers", conn_state="S0")
reply("Somebody asked", {})
reply("Another internal host did", {"id.orig_h": "10.1.0.2", "local_orig": True})
reply("It did not answer then", {"conn_state": "S0"})
reply("On another port", {"id.resp_p": 5001})
reply("Another host", {"id.resp_h": "10.1.0.2"})
reply("With TCP", {"proto": "tcp"})
reply("And the answer is with TCP", {}, proto="tcp")
reply("Somebody answered, although nobody asked", {"history": "^dD", "id.orig_p": 53})
from_here = {"history": "D^D", "id.orig_h": "10.1.0.1", "id.resp_h": "8.8.1.1", "local_orig": True, "local_resp": False}
reply("The first message was an answer from that port, too", {**from_here, "id.orig_p": 5000})
reply("The answer goes to a low port", {}, **{"id.resp_p": 32767})
reply("The answer goes to the lowest high port", {}, **{"id.resp_p": 32768})
reply("It goes to 51820", {}, **{"id.resp_p": 51820})
v6 = "2003::a1b2:c3d4:e5f6:1"
reply("With an IPv6 address that has a random end", {"id.resp_h": v6}, **{"id.orig_h": v6})
reply("It is from a high port", {"id.resp_p": 32768}, **{"id.orig_p": 32768})
reply("A day later", {}, ts=100 + DAY)
reply("Two days later", {}, ts=100 + 2 * DAY)
reply("Two days later, asked again in between", {}, {"ts": 100 + DAY}, ts=100 + 2 * DAY)
learn.Habits.MOST = 3
four = [{"id.resp_p": port} for port in (5000, 5001, 5002, 5000, 5003, 40000, 40001)]
for port in 5000, 5001, 5002:
    reply("Asked on 4 ports with room for 3. From %d" % port, *four, **{"id.orig_p": port})
print("If the first message is an answer, the DNS analyzer exchanges the two sides. Before that, they were right:")
row.update({"id.orig_p": 53, "id.resp_p": 50000})
print("  Somebody outside had begun:")
for history in "D^", "D^D", "D^dD", "d^D", "^d^D", "^dD":
    show(history=history)
row.update({"local_orig": False, "local_resp": True})
print("  The host had:")
for history in "D^", "D^D", "D^dD", "d^D", "^d^D", "^dD":
    show(history=history)
for history in "ShAD^aDd", "Hs^AD^aDd", "DA^dD":
    show(proto="tcp", history=history)
print("  Zeek counts the first packet for the wrong side. Without another one, nobody answers:")
for history, state in ("D^", "S0"), ("D^d", "SF"):
    for packets in 1, 2, None:
        show(history=history, conn_state=state, orig_pkts=packets)
show(proto="tcp", history="ShAD^aDd", orig_pkts=1)
print("  Not if they use the same port, because this is how computers answer what one of them asked everybody:")
for inside in False, True:
    for port in 5353, 5354:
        show(**{"history": "D^D", "id.orig_p": 5353, "id.resp_p": port, "local_orig": inside})
row.update({"id.orig_p": 50000, "id.resp_p": 443, "local_orig": True, "local_resp": False})
print("High ports with TCP:")
row.update({"proto": "tcp"})
for inside in False, True:
    for port in 32767, 32768, 51820:
        show(**{"id.resp_p": port, "local_resp": inside})

print("Not from the future:", *(end for end, *_ in read(*(json.dumps({**row, "ts": ts}) for ts in (100, 4700, 4500, 101)))[0]))
print("Not a day later than others:", *(end for end, *_ in read(*(json.dumps({**row, "ts": ts}) for ts in (100900, 14500, 14501)), now=101000)[0]))
values = {**row, "local_orig": "T", "local_resp": "F", "history": "ShADadFf"}


def table(**change):
    what = {name: value for name, value in {**values, **change}.items() if value is not None}
    return "\t".join(["#fields", *what]), "\t".join(map(str, what.values()))


header, line = table()
print("As a table, in any order of the columns:", *read("#separator \\x09", header, line, line.replace("5.5", "-")))
print("Without its head:", *read(line, name="headless.log"))
print("Without a service, a duration and a uid:", *read(*table(service=None, duration=None, uid=None)))
print("Without the state:", *read(*table(conn_state=None), name="stateless.log"))
print("Without a port:", *read(*table(**{"id.orig_p": None}), name="portless.log"))
print("Damaged:")
for change in (
    {"id.orig_h": "10.1.0"},
    {"id.orig_h": "10.1.0.256"},
    {"id.resp_h": "8.8.1.1.1"},
    {"id.resp_h": "2003::1::2"},
    {"id.resp_h": 8},
    {"id.resp_p": 65536},
    {"id.resp_p": -443},
    {"id.resp_p": "4 43"},
    {"id.orig_p": 65536},
    {"id.orig_p": "x"},
    {"local_resp": "X"},
    {"duration": float("nan")},
    {"duration": -100.1},
    {"duration": "5.5.5"},
    {"proto": "udp", "history": "D^", "orig_pkts": "x"},
    {"ts": float("nan")},
    {"ts": "2023-14-11T22:13:20Z"},
):
    print("  %s:" % change, *read(json.dumps({**row, **change}), name="damaged.json"), *read(*table(**change), name="damaged.log"))
print("  With half of a character:", *read(json.dumps({**row, "uid": "\ud800"}), name="damaged.json"))
print("  With the highest port, and with IPv6:", *read(json.dumps({**row, "id.orig_h": "2003::1", "id.resp_h": "2003::ffff:8.8.1.1", "id.resp_p": 65535})))
del row["local_orig"]
print("Zeek does not know what is local:", *read(json.dumps(row), name="unknown.log"))
print("Times in any format:", *map(learn.seconds, ("1700000000.25", "1700000000250", "2023-11-14T22:13:20.250000Z", "2023-11-14T22:13:20Z")))
