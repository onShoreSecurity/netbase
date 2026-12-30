# Netbase Roadmap

This roadmap tracks the work to harden Netbase and grow it from a data-generation
framework into one that closes the loop with tuning and detection workflows.

Legend: ✅ done · 🔜 planned

What is left to do, and in which order: [The plan](#the-plan).

## Deployment models (they drive the design)

A single Zeek process and a live cluster are the simple cases. Beyond those, Netbase has to
support two setups in which the traffic is split up before Zeek sees it:

1. **Parallel processes.** Several standalone Zeek instances, each with its own part of the
   overall stream, from AF_PACKET fanout or through a FIFO. There is no cluster, so there is no
   Broker/proxy tier. Every process takes the `! Cluster::is_enabled()` path, aggregates its own
   slice and writes its own `netbase.log`.
2. **A cluster of pcap readers.** Manager, proxies and workers, but each worker reads its part of
   the stream from pcaps.

What each of them supports now, and what is missing:

| | 1. Parallel processes | 2. Cluster of pcap readers |
|---|---|---|
| Rows | ✅ One per process, host and interval. `netbase-learn` merges them into the row that a single process would have written. | ✅ One per host and interval, the same as those of a single process. |
| Intervals | ✅ In packet time, the same in all processes. | ✅ In packet time, the same for all workers, even if some lag behind or catch up. |
| Detection | ✅ `netbase-learn` reads the logs of all processes on the sensor. | ✅ The same with the logs of the manager or logger. |
| Packets from the far future | ✅ The process raises a Notice and stops observing. What `netbase-learn` knows stays intact. | ✅ The same on the worker that got them. |
| Restarts | ✅ What was learned outlives them. A SIGKILL costs the open interval of that process, a SIGTERM nothing, see the [README](README.md#restarts). | ✅ The same, but a worker only costs the last seconds. The workers have to wait for the proxies. |
| Zeek | 5.0 and later. | The same, with Broker or ZeroMQ. |
| Tests | `tests/processes.zeek` (from FIFOs), `tests/learn`. | `tests/cluster.zeek`, `tests/cluster-quiet.zeek`, `tests/proxy.zeek`, `tests/slow-worker.zeek`. |

Both need a split that keeps the two directions of a connection together. The README has a way
to check that. Starting the processes, splitting the stream and feeding them is not part of
Netbase. `testing/scripts/cluster` shows what it takes to start a cluster of pcap readers, for
which `zeekctl` has no command.

What follows for the design:

- Anything needing a single, consistent cross-worker view cannot live in worker memory.
- **What is normal for a host (Phases 3 and 4)** is the business of `netbase-learn`, one program
  per sensor that reads the logs of all Zeek processes. Nobody else on the sensor has to see what it
  learned, so there is nothing to share, and Zeek never waits for it. With a second machine that takes
  over, there is: see [step 3](#3-state-that-outlives-the-machine-).

---

## Phase 0 — Modernize & package ✅

Foundation work so the package installs and validates cleanly on current Zeek.

- ✅ Migrate `*.bro` → `*.zeek` and `bro_init` → `zeek_init`.
- ✅ `__load__.zeek` now loads every working module (main, labels, flow, software,
  dns, http, ssh, ftp, weird, stats).
- ✅ `zkg.meta` added so the package installs via `zkg install`.
- ✅ `testing/` btest smoke test + `.github/workflows/ci.yml` that parse-checks the
  package on every push (this is the regression gate for the fixes below).

## Phase 1 — Correctness ✅

Repair the modules that were dormant because they did not compile or silently
dropped data.

- ✅ **dns.zeek** — rewritten: valid event handler, real DNS observables
  (client/server roles, authoritative vs recursive answers, NXDOMAIN sent/received,
  rejected queries, internal/external unique-RR cardinality). Previously
  non-compilable.
- ✅ **labels.zeek** — replaced the broken, externally-dependent draft with a
  self-contained static CIDR labeling implementation (`cidr_labels` redef + optional
  `cidr_labels_file` via the Input framework). Emits `ip_labels` per host — the hook
  that peer groups depend on.
- ✅ **ssh.zeek** — fixed field mapping: `ssh_as_client`/`ssh_as_server` now
  increment their own counters instead of the auth-fail counters.
- ✅ **flow.zeek** — wired up three dropped observables (`out_orig_conns`,
  `int_succ_conns`, `inbound_server_conns`) and removed trailing `fallthrough`
  statements at the end of switches.
- ✅ **weird.zeek** — fixed the orig/resp mix-up and added the missing `SEND()`
  calls (weird observables were never delivered before).
- ✅ **http/ssh/ftp/weird** — monitoring gate aligned to `Netbase::is_monitored()`,
  matching flow/dns and preventing proxy-side runtime errors on non-monitored IPs.
- ✅ **stats.zeek** — `CLUSTER_NODE` now falls back to `standalone`.
- ✅ Removed the orphaned, buggy `utils.zeek` (dead duplicate of `numstats`).

## Phase 2 — Enrich observables (worker-local) ✅

Additive, high-signal fields that detection keys on. They aggregate exactly like the
existing observables (no shared state needed) and shipped together:

- ✅ **flow.zeek** — connection **duration** numstats (internal/external,
  `int_dur_*` / `out_dur_*`) + a `long_conns` counter over the `long_conn_threshold`
  (`&redef`, default 1h).
- ✅ **geo.zeek** (new) — cardinality of unique **countries** (`ext_country_cnt`) and
  **ASNs** (`ext_asn_cnt`) for external peers (`lookup_location` /
  `lookup_autonomous_system`; degrades to no-op without GeoIP DBs). Enables
  "new country / new ASN" detection in Phase 3.
- ✅ **ssl.zeek** (new) — **SNI** cardinality (`tls_sni_cnt`), deprecated-TLS-version
  count (`tls_old_version_conns`), and certificate **validation-failure** count
  (`tls_validation_failures`). Base-only (no JA3/JA4 package dependency).
- ✅ **dns.zeek** — query-name **length** stats (`dns_qname_len_*`) and **TXT**-query
  count (`dns_txt_queries`) for DGA / tunneling signal. (NXDOMAIN ratio is derivable
  downstream from the existing `dns_nxdomain_*` counters.)

## Phase 3: First-seen detection ✅

A Notice when a host does something for the first time: `New_External_Port`, `New_Internal_Port`,
`New_External_ASN`, `New_External_Country` and `New_Software`. This is a part of `netbase-learn`, like
everything in Phase 4.

- ✅ **What is a surprise:** the program works out in how many days something like this is to be
  expected once. That takes how often the host had something new lately (on the last 12 such days
  within 35 days), how many of all hosts use the same, and how many use what was new to this host before.
- ✅ **How big a surprise it takes:** the program compares each one with the biggest that is possible at
  that moment. So it does not matter for the limits how many hosts there are, and for how long the
  program has known them. They are set by the number of Notices that are wanted, together with those
  for volumes. Each kind gets the same share of that number, and what one has no use for goes to the
  others.
- ✅ **What counts:** connections that came about, so a scan does not. Only the side that opened one has
  contacted the other. Zeek goes by the ports if it does not see that, and takes a packet from port 443 for
  the answer of a server. So anybody could make a host "contact" them, with a packet that it refuses or that
  one of its services answers. With UDP, whoever sent the first packet is the client, unless that is the late
  answer of a service. Ports come from `conn.log`, for the server and the `uid`. ASNs, countries and software
  come from `netbase_parts.log`.
- ✅ **What Zeek only sees from the middle:** with TCP, neither the ports nor the first packet say who is the
  client then. So such a connection is no new port, and it is only a contact for the search for beacons if the
  host opened one to the same server and port on that day or the day before. That is what is open when Zeek
  starts, and what goes on after five quiet minutes. In the smart home below, it was 16,331 of 110,961 TCP
  connections with servers outside, and 15,884 of these (97 %) count.
- ✅ **What is told once:** all new ports of a host within 5 minutes, and all ASNs, countries or
  software within an hour, are one Notice. With each of these on the same day, the next one takes four
  times as long. If many hosts begin to use the same thing on one day, five of them are reported.
- ✅ **What does not hide the rest:** a day with something new counts once, however much there was. Before
  that, two harmless new ports were enough to hide a third one that mattered.
- ✅ **Suppressions** for everybody, a host or a network, also with a range of ports or for some servers
  only. The file is read again when it changes.
- ✅ **A look ahead:** `netbase-learn run --once` prints what it would have reported from old logs.

What changed against the plan, and why:

- **No Redis, and no detection in Zeek.** The first version (`store.zeek`, `baseline.zeek` and
  `detect.zeek`) kept in Redis what hosts had used. It needed a storage backend that Zeek's packages
  come without, with fixes of our own, built again for every release. `netbase-learn` reads the logs
  of all processes anyway, so it needs none of that, and works with any Zeek from 5.0 on. Redis may come
  back for what two machines have to share, see [step 3](#3-state-that-outlives-the-machine-).
- **Not everything that is new.** The first version reported it all. In the captures below, that
  would have been 93 Notices a day with 37 hosts, and 34,000 with 343.
- **No learning window for each host.** How long a host is known is part of the surprise instead: in
  its first hours, a host has something new all the time.

### What it finds

- **Devices in a smart home:** the [IoT traces of UNSW](https://iotanalytics.unsw.edu.au/iottraces.html)
  have 20 days of a network with 37 devices and computers. After a week of learning, 1,225 values were
  new to a host in 13 days (avg 33 per host, 37 hosts; median 3, 28 had any). With 10 Notices a day
  wanted, there were 10.3 a day: 122 about new things and 13 about volumes. 38 of these 135 came on one
  day, and 17 of these were about a PC that somebody began to use after eleven quiet days. We also asked
  at random moments whether the program would report a random host if it now did one of these things for
  the first time:

  | New to a host | 2 Notices a day wanted | 5 | 10 |
  |---|---|---|---|
  | External port 4444/tcp, which nobody uses | 94 % | 99 % | 99 % |
  | External port 22/tcp | 65 % | 99 % | 99 % |
  | External UDP port from 32768 up | 31 % | 95 % | 95 % |
  | Internal port 3389/tcp | 84 % | 97 % | 99 % |
  | Internal port 22/tcp | 46 % | 92 % | 99 % |
  | Country that no other host contacts | 59 % | 91 % | 95 % |
  | ASN that no other host contacts | 39 % | 66 % | 82 % |
  | Software that no other host has | 63 % | 88 % | 99 % |
  | Notices a day about volumes and new things | 3.0 | 5.9 | 10.3 |

- **An attack on a company:** the [AIT Netflow Data Set](https://zenodo.org/records/13168643)
  (CC BY 4.0) has eight simulated networks with 3 to 23 hosts, and 4 to 6 days of each. Somebody gets
  in through the VPN and opens a reverse shell from the intranet server. After a day of learning,
  there were 46 Notices about new things (avg 5.8 per network, 8 networks), and 22 of them were about
  the attack. The reverse shell was among them in all eight, and in six also the scan of internal
  servers through the VPN, at least half an hour earlier. The attacker's own machine did not count as
  one of the hosts. With two Notices a day wanted, it is the same. With one, the reverse shell is
  missing in three.
- **A network full of peer-to-peer:** in the capture of a university network in
  [CTU-13](https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/), 32,033 values were new to a host in
  2.4 days, after the first day (avg 94 per host, 342 hosts; median 1, 279 had any, one of them 12,913).
  55 Notices were about that. If one of these hosts now contacted 4444/tcp for the first time, the
  program would report it in 23 % of all cases. With 22/tcp and 3389/tcp, which a few others use, it
  would hardly ever do that. It has to know a host for longer than three days to tell that it is a
  quiet one.
- **Hosts that have just turned up:** in a simulated network with 400 hosts and 10 Notices a day, we let
  such a host use a port that nobody else uses. In its first week, that was never reported, after two
  weeks in 17 of 32 cases, and after four weeks always. With a tenth of the new things in the network, it
  was 12 of 32 cases after one week, and always after two. This is what
  [step 4](#4-peer-groups-for-first-seen-values-) is for.

## Phase 4: Learning on the sensor ✅

Unusual volumes, beacons and peer groups. All of it needs the traffic of a host as a whole, so the
first part is about rows that can be merged.

- ✅ **main.zeek**: intervals go by the time in the packets and start at multiples of
  `obs_interval`. The observables carry their time with them. A proxy logs an interval once all
  workers are past its end, with limits on how long it waits and on how much it keeps. The end of
  an interval comes for all hosts at once, so logging them is spread over some time: a tenth of an
  interval for 3,000 hosts.
- ✅ **parts.zeek** (opt-in): `netbase_parts.log`, with the unique values themselves, and with
  the sum, the number, the minimum and the maximum behind every average.
- ✅ **netbase-learn**: a Python program that merges these rows, learns, and writes Notices.
  - *Volumes:* for every field of a host, the mean at each hour of a workday and of a day off, and
    more than that if there was more in the last half hour. The program reports what is further above
    that than anything in the last 35 days. How much further it has to be depends on how many Notices
    are wanted, and it is at least a factor of two.
  - *Peer groups:* a new host starts with the means of the hosts with the same labels. At first, it
    also has to exceed what these exceed at times. That fades out during 35 days.
  - *Beacons:* contacts with the same external server and port for three hours, with half of the
    gaps within 35 % of the usual one, or never more than 110 seconds apart. Contacts at most 20 seconds
    apart only have to fill three of the last four hours, because a pause once an hour hid them otherwise.
    If a beacon makes several connections each time, the gaps from each of these to the second, third, fourth
    or fifth one after it are regular, so the program looks at those, too. What was regular before is left
    out. If four or more hosts contact a server on one day, one of them is reported for all. To leave out
    such servers would be simpler, but then a few packets with faked senders hide a beacon.
  - *Limits:* everything that the program remembers has one, also in bytes where others decide how long
    a value is. So nobody can fill the memory of the sensor or hide a host by making its row too long. The
    README has [what that comes to](README.md#what-it-costs).
- ✅ **Who contacts whom:** what a host does as a client goes by the side that opened the connection. An
  address that sent nothing has no row, whatever others send to it. The bytes that a host sends to external
  ones are in one of two fields, so none are missing if somebody can choose which side it is on.
- ✅ **35 days** are what the program remembers. What happens once a month is not unusual.
- ✅ **flow.zeek**: a few packets with odd sequence numbers no longer count as many GB. A part of a
  connection that the sensor leaves out on purpose still counts.

What changed against the plan, and why:

- **A second log** instead of more fields in `netbase.log`, because nobody needs the values
  themselves in the SIEM. In a test with 3,000 hosts, `conn.log` had 5.6 MB (avg 1.9 kB per host),
  `netbase.log` 2.4 MB (avg 0.8 kB) and `netbase_parts.log` 4.7 MB (avg 1.6 kB).
- **On the sensor instead of downstream.** The plan was to look for unusual volumes and beacons in
  the SIEM. On the sensor, neither all rows nor `conn.log` have to be shipped for that, only the
  Notices.
- **Not "ten times its usual volume".** The plan wanted that to stand out. In real traffic, it is
  nothing special: at one Notice a day per 100 hosts, no model found more than 3 % of these for
  bytes. How much it is in absolute terms tells more (see below).

### Which model, and why not a forest

An Adaptive Random Forest (ARF) can learn on the sensor, too, and it goes along with changes. Does
it know better what to expect of a host? [CESNET-TimeSeries24](https://zenodo.org/records/13382427)
(CC BY 4.0) has the traffic of the addresses of an ISP, in steps of 10 minutes. We let several
models learn from 100 of them. Then we added something to every single interval of 42 days, for 70
of these addresses, and counted how often that would have been reported. The limits were such
that every model had one Notice a day per 100 hosts for the traffic as it was.

| Added to an interval | The most in 35 days, nothing else | And the hour (what `netbase-learn` does) | Linear regression | ARF | Half-space trees |
|---|---|---|---|---|---|
| 100 MB | 57 % | 65 % | 65 % | 63 % | 30 % |
| 1 GB | 96 % | 96 % | 96 % | 96 % | 65 % |
| 100 flows | 55 % | 64 % | 65 % | 63 % | 0 % |
| 300 flows | 80 % | 82 % | 82 % | 81 % | 8 % |
| 30 more peers | 29 % | 39 % | 39 % | 32 % | 3 % |
| 100 more peers | 89 % | 85 % | 84 % | 81 % | 14 % |

The hour helps. A forest does no better than that, not even if each split of its trees can use all
inputs (63 % of the 100 MB, 96 % of the 1 GB). It takes a thousand times as long: 3.5 ms per value
instead of 0.003 ms. For 5,000 hosts with five fields each, that is almost a third of a core. So
`netbase-learn` does without.

Bear in mind that these are 100 addresses of one ISP, with only their external traffic, and that ARF
ran with the default settings of [river](https://riverml.xyz). So
`netbase-learn compare --model arf` repeats the comparison with the rows of your own network.

A forest learns from right answers. The next value of a host is one, but it says little more than
what its habits are, and an average knows those as well. The verdicts of analysts on the Notices are
right answers that no average knows: see [step 6](#6-learning-from-the-analysts-).

### What it finds

- **Beacons in captures of malware:** we tried nine of
  [IoT-23](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/) and three of
  [CTU-13](https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/). All six bots that contact the
  same servers again and again for hours are found, 3 to 4 hours after their first contact. The
  others keep a connection open or hardly come back, or the capture is too short.
- **Beacons in ordinary traffic:** one of these captures is from a university network. With a day of
  learning, there were 24 Notices in the next 43 hours (avg 0.13 per host, 178 hosts; 17 of these had
  one or two, the others none). Three of them stand for all hosts that contact the same server. In 19 of
  them the contacts were an hour or more apart, for which a day of learning is not enough. At the end of
  the logs, `--once` adds five about servers that would have had to wait for the next day. Without
  learning, both smart home devices in IoT-23 that we tried and that have no malware were reported.
  They contact a server every hour and every 26 minutes.
  In the smart home of Phase 3, there were 22 in 13 days after a week of learning (avg 1.7 a day). Five
  of these were about one device, whose cloud service has another address every few days.
- **Beacons in large networks:** we put eight days of the three CTU-13 captures on top of each other,
  which is a day of 1,643 hosts. We added 180 beacons, with a contact every minute to every 90 minutes.
  Some had several connections each time, some gaps that differ by 30 %, and some were from computers
  that are on for less than three hours a day. Then we gave the program less and less room, as if there
  were more hosts:

  | As if there were | Enough room | 20,000 hosts | 33,000 | 66,000 | 131,000 |
  |---|---|---|---|---|---|
  | Hosts of the captures with a beacon | 87 | 86 | 86 | 79 | 62 |
  | Added beacons that were found | 180 | 180 | 179 | 143 | 100 |

  What is missing at 66,000 hosts are contacts an hour or more apart, and computers that are on for less
  than three hours a day.
- **Simulated beacons** with 5 % of the contacts missing, found within a day. Up to 15 minutes, that
  mostly took 3 to 4 hours, and with an hour 9 to 14.

  | A contact every | exactly, or ±20 % | ±50 % | ±80 % | Cobalt Strike, jitter 50 % | jitter 80 % |
  |---|---|---|---|---|---|
  | 5 to 30 seconds | 100 % | 100 % | 100 % | 100 % | 100 % |
  | 1 to 15 minutes | 100 % | 100 % | 85 to 100 % | 100 % | 100 % |
  | hour | 100 % | 88 % | 32 % | 100 % | 88 % |
  | 2 hours | 55 to 62 % | 35 % | 5 % | 95 % | 45 % |

- **Several connections each time:** of 416 patterns with 1 to 12 connections, 1 second to 10 minutes
  apart, four were never found: 12 connections half a minute apart, every half hour or less often.
  `tests/learn/shapes.py` goes through all of them.
- **Contacts at random times** are reported if there is hardly ever a pause of two minutes: every
  20 seconds on average, or more often. From 30 seconds on, it was one pair of host and server in 100
  a day at most. With one to three connections 40 seconds apart each time, and some minutes in between, it
  was up to 6 in 100.
- **Volumes:** the program sets its limits while it goes. With 200 addresses of the same ISP, three
  fields and 0.9 Notices a day per 100 hosts as the goal, there were 1.0 in the first four weeks after
  learning, and 0.8 later. That was enough to find 1 GB in nearly nine of ten intervals, and 100 MB in
  two of five.
- **Many hosts do the same on one day,** as with an update: we made 60 % of these 200 addresses send
  something like 1 GB. That brought as many Notices on that day as there can be, which is five times as
  many as are wanted, and no more than usual in the weeks that followed. But for 35 days, 1 GB is then
  something that these hosts did before, so the program only found it in 44 % of the intervals.

---

## Validation status

| Area | Status |
|---|---|
| Default modules | ✅ btests, on Zeek 9.0, 8.0, 7.2, 7.1, 7.0, 6.2, 6.0 and 5.0 (on 5.0 without those for a cluster of pcap readers). |
| `netbase-learn` | ✅ btests, on Python 3.7 to 3.13 and with the logs of the Zeek versions above. Public data, see Phases 3 and 4. |
| Restarts | ✅ By hand, on Zeek 9.0 and 7.2: each kind of process ended in the middle of an interval, with a SIGKILL and a SIGTERM. `netbase-learn` with a copy of its state on another machine. |
| On a sensor | Still to do ([step 1](#1-some-weeks-on-a-sensor-)): production traffic and packet rates, and real GeoIP databases (the tests used small synthetic ones). |

---

## The plan

In order. Each step can be merged by itself and says what has to be true for it to be done. The
small things at the end only need a test each.

### 1. Some weeks on a sensor 🔜

Whatever the tests and public data say, only a network whose hosts are known shows whether the
Notices are worth looking at.

**Work:** begin with the `conn.log` of the last weeks: `netbase-learn run --once` prints the Notices
about new ports and beacons that there would have been. Then load `netbase/parts` on a sensor and run
the program with `--rows` for six weeks. Note for each Notice whether it was worth a look. Then run
`compare`, also with `--model arf`.

**Done when:** it is known how many Notices a day there were, how many of them were useful, and what
a host has to do in one interval to be noticed. The model, the limits, how they share the Notices and
the list of fields are changed or confirmed by that. The notes are a start for step 6.

### 2. SIEM export 🔜

A documented ECS field mapping for the merged rows and the Notices, so that baselines and Notices
correlate downstream.

**Done when:** a log from the tests can be indexed with the documented mapping without a
conflict, and a row and a Notice of the same host can be found through the same field.

### 3. State that outlives the machine 🔜

What `netbase-learn` knows is in a file on one machine. If another one takes over, it starts to learn
from nothing.

Restarts of Zeek or of the program need nothing that is shared. We ended each kind of process in the middle
of an interval, without a cluster and in one. What was learned was still there, and from the next interval
on, everything was complete. Another machine can take over as well if the program is stopped before the file
is copied. We tried that in the traffic of the smart home, after 10 to 13 of the 20 days. It then wrote all
but two at most of the 116 to 137 Notices that a single one would have written after that moment, and 8 to 44
without the file.

**Work:** a copy of the file while the program runs, because a machine that fails does not stop anything
before that. The program can write one each time it has saved its state, once an hour, and only give it its
name when it is complete. Whatever copies files between the two machines can take it from there. The second
machine then knows everything but the last hour. That takes no server, and the two programs do not have to
reach each other.

**Done when:** a machine takes over with the last copy at any moment, and reports what a single one would
have, except for what the first one learned after that copy.

**To decide:**

- Whether both machines get traffic at the same time. Then each of them only knows a part of what a host does.
  One program can read the logs of both, or they have to share what they know all the time. That is what
  Redis is good for: with a database of its own, and a hard limit on what Netbase stores there, because
  others may use the same server.
- How much a crash may cost. Without a cluster, it is the open interval of that process. Zeek could write its
  part every minute instead of every five, because `netbase-learn` puts all parts of an interval together
  anyway.

### 4. Peer groups for first-seen values 🔜

`netbase-learn` compares the numbers of a new host with those of the hosts with the same labels. For
what is new, it goes by all hosts instead. A port that all domain controllers use is no surprise if
the next one uses it, but it is if a printer does. And how often a new host has something new, it only
learns from this host itself, which takes weeks. What other hosts did in their first days would tell that
sooner.

**Done when:** a test shows both of these, and most ports that nobody else uses are reported if a host
that turned up the day before uses them.

### 5. TLS fingerprints 🔜

The number of unique JA4 fingerprints per host, and a new fingerprint as another first-seen
value. As an optional module that needs FoxIO's Zeek package, so that the core stays free of
dependencies.

**Done when:** a host that uses two TLS clients with different fingerprints has a count of 2 in a
test, and the second one is reported as new.

**To decide:** which fingerprints. JA4 is under a BSD license, the others of the JA4+ family
are under the FoxIO License, which does not cover selling them as part of a service.

### 6. Learning from the analysts 🔜

The limits treat all Notices alike, and the only feedback is a list of suppressions. If the
analysts' verdicts come back from the SIEM (worth a look or not), a model can learn from them which
hosts, fields and amounts matter, and put the Notices in that order. This is a task for which an ARF
is made: it learns from every single verdict and goes along when the network changes. There are few
Notices, so it does not matter how long it takes for each of them. It is best done in one place for
all sensors, because each of them alone has too few verdicts to learn from.

**Done when:** with the verdicts of some months, the order that the model gives to later Notices puts
the useful ones further up than the order by score does.

**To decide:** how a verdict gets from the SIEM to the model.

### Small things, any time

- `netbase-learn` does not see beacons with a period of more than four hours, nor connections that
  stay open for hours, unless a host has more of these than ever (`long_conns`). It only hears of
  them when they are over, also if the port is new.
- A host that begins to accept connections on another port. `conn.log` has what it takes.
- A cloud service that changes its address is another beacon each time. The name of the server, from
  `ssl.log` or `dns.log`, would tell that it is the same.
- A connection of a host to itself counts twice.
- `Netbase::max_open_observations` does not limit the hosts of a single interval. A flood with false internal
  addresses can fill the memory of a Zeek process, with 8 kB for each of them.
- Offer the fixes for Zeek's own Redis backend to the Zeek project. It crashes Zeek if it loses the
  connection at the wrong moment, as of 7.2.2, 8.0.12 and 9.0.2. The patches are in the directory
  `redis-backend` of commit 9797e4b.
