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
| Unusual volumes and beacons | ✅ `netbase-learn` reads the logs of all processes on the sensor. | ✅ The same with the logs of the manager or logger. |
| First-seen detection | ✅ All processes share one baseline in Redis and report a value once between them. | ✅ The proxies do it, and only they need Redis. |
| Redis hangs or is down | ✅ The processes skip their checks until it is back, and make up for them later. If Redis hangs or is slow, a process that reads from a FIFO stands still for 5 to 20 seconds, but no more than once in 5 minutes. | ✅ The proxies skip their checks until it is back, and make up for them later. Nothing stands still. |
| Packets from the far future | ✅ The process raises a Notice and stops observing. The baseline stays intact. | ✅ The same on the worker that got them. |
| Restarts | ✅ The baseline outlives them. A SIGKILL loses the open intervals. | ✅ The same. The workers have to wait for the proxies, see the README. |
| Zeek | 5.0 and later. First-seen detection needs 7.2, because 7.1 has no storage framework. | The same, with Broker or ZeroMQ. |
| Tests | `tests/processes.zeek`, `tests/learn`, `tests/redis/processes.zeek`, and most of the other tests with Redis with packets from a FIFO (`btest -a fifo`). | `tests/cluster.zeek`, `tests/cluster-quiet.zeek`, `tests/proxy.zeek`, `tests/slow-worker.zeek`, `tests/redis/cluster.zeek`. |

Both need a split that keeps the two directions of a connection together. The README has a way
to check that. Starting the processes, splitting the stream and feeding them is not part of
Netbase. `testing/scripts/cluster` shows what it takes to start a cluster of pcap readers, for
which `zeekctl` has no command.

What follows for the design:

- Anything needing a single, consistent cross-worker view cannot live in worker memory.
- **First-seen values (Phase 3)** are in a **Redis**, by default on the same machine.
  `store.zeek` (✅, opt-in) wraps the Redis backend of Zeek's Storage framework so each worker
  opens its own connection to the one Redis dataset. In a cluster, only the proxies do.
- **Numbers and series over time (Phase 4)** are the business of `netbase-learn`, one program
  per sensor that reads the logs of all Zeek processes. Nobody else has to see what it learned,
  so it needs no Redis, and Zeek never waits for it.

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

## Phase 3 — Detection & tuning integration: first-seen ✅

The feedback loop the README describes but never implemented. Ships in
**learning / suppressed mode by default** so it is safe to deploy. Built on the
**Redis shared store** (`store.zeek`) so all parallel workers share one baseline.

All three modules below are **opt-in** — they require a Zeek with the Redis storage
backend, so they are deliberately excluded from `__load__.zeek`. The README tells how to
get the backend. Enable on the sensor with:

```
@load netbase/detect          # pulls in baseline + store
redef Netbase::learning_mode = F;   # only after the baseline has warmed up
```

- ✅ **store.zeek** (foundation) — opt-in wrapper around the Redis backend, giving every
  worker (in a cluster: every proxy) a connection to the one Redis dataset. Zeek starts and
  keeps running without Redis, and connects again after an outage.
- ✅ **baseline.zeek** — Redis-backed **first-seen** state. Uses `Storage::put` with
  `$overwrite=F`, which is an **atomic test-and-set** (Redis SETNX): exactly one
  worker wins the race for a given key, so there is no read-modify-write window and
  a value is reported at most once fleet-wide. Keys carry a `baseline_ttl` (30d
  default) so stale "normal" ages out, with `refresh_ttl_on_hit` sliding the TTL
  forward for activity that stays normal.
- ✅ **detect.zeek** — raises Notices on `log_observation` for first-seen
  categorical values: `New_External_ASN`, `New_External_Country`,
  `New_External_Port`, `New_Internal_Port`, `New_Software`. Bounded by
  `max_checks_per_dimension` (cap is logged via Reporter, never silent).
- ✅ **Tuning loop** — `learning_mode` (default **T** = populate but never alert)
  plus a `learning_window` during which a new baseline does not alert on the world. The
  age of the baseline is kept in Redis, so it survives a restart of Zeek and starts over
  if Redis loses its data. A `Netbase::suppressions` allowlist (redef set or a live-reread
  file) accepts `dim=value` globally or `ip|dim=value` per host. That file is the analyst
  tuning artifact; it composes with Zeek's native Notice suppression via `$identifier`.

First-seen suits a sensor whose traffic is split among workers: it is a set-membership
test where a partial view can only ever *miss* a value (delaying an alert), never
fabricate one.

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
    that than anything in the last 28 days. How much further it has to be depends on how many Notices
    are wanted, and it is at least a factor of two.
  - *Peer groups:* a new host starts with the means of the hosts with the same labels. At first, it
    also has to exceed what these exceed at times. That fades out during 28 days.
  - *Beacons:* contacts with the same external server and port for three hours, with half of the
    gaps within 35 % of the usual one, or never more than two minutes apart. Neither servers with more
    than three clients nor what was regular before.
- ✅ **flow.zeek**: a few packets with odd sequence numbers no longer count as many GB. A part of a
  connection that the sensor leaves out on purpose still counts.

What changed against the plan, and why:

- **A second log** instead of more fields in `netbase.log`, because nobody needs the values
  themselves in the SIEM. In a test with 3,000 hosts, `conn.log` had 5.6 MB (avg 1.9 kB per host),
  `netbase.log` 2.4 MB (avg 0.8 kB) and `netbase_parts.log` 4.7 MB (avg 1.6 kB).
- **On the sensor instead of downstream.** The plan was to look for unusual volumes and beacons in
  the SIEM. On the sensor, neither all rows nor `conn.log` have to be shipped for that, only the
  Notices.
- **Without Redis.** A single program reads the logs of all processes, so there is nothing to
  share.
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

| Added to an interval | The most in 28 days, nothing else | And the hour (what `netbase-learn` does) | Linear regression | ARF | Half-space trees |
|---|---|---|---|---|---|
| 100 MB | 54 % | 63 % | 63 % | 60 % | 31 % |
| 1 GB | 94 % | 96 % | 96 % | 95 % | 67 % |
| 100 flows | 58 % | 64 % | 65 % | 64 % | 0 % |
| 300 flows | 82 % | 84 % | 84 % | 83 % | 6 % |
| 30 more peers | 30 % | 41 % | 39 % | 34 % | 2 % |
| 100 more peers | 90 % | 86 % | 85 % | 82 % | 12 % |

The hour helps. A forest hardly does better than that at best (65 % of the 100 MB and 96 % of the
1 GB if each split of its trees can use all inputs), and it takes a thousand times as long: 3.5 ms
per value instead of 0.003 ms. For 5,000 hosts with five fields each, that is almost a third of a
core. So `netbase-learn` does without.

Bear in mind that these are 100 addresses of one ISP, with only their external traffic, and that ARF
ran with the default settings of [river](https://riverml.xyz). So
`netbase-learn compare --model arf` repeats the comparison with the rows of your own network.

A forest learns from right answers. The next value of a host is one, but it says little more than
what its habits are, and an average knows those as well. The verdicts of analysts on the Notices are
right answers that no average knows: see [step 6](#6-learning-from-the-analysts-).

### What it finds

- **Beacons in captures of malware:** we tried nine of
  [IoT-23](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/) and three of
  [CTU-13](https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/). All five bots that contact the
  same servers again and again for hours are found, 3.5 to 4.1 hours after their first contact. The
  others keep a connection open or hardly come back, or the capture is too short.
- **Beacons in ordinary traffic:** one of these captures is from a university network. With a day of
  learning, there were 22 Notices in the next 43 hours (avg 0.12 per host, 178 hosts; 15 of these had
  one or two, the others none). In 17 of them the contacts were an hour or more apart, for which a day
  of learning is not enough. Without learning, one of two smart home devices in IoT-23 that have no
  malware was reported. It contacts a server every hour.
- **Simulated beacons** with 5 % of the contacts missing, found within a day. Up to 15 minutes, that
  mostly took 3 to 4 hours, and with an hour 9 to 13.

  | A contact every | exactly, or ±20 % | ±50 % | ±80 % | Cobalt Strike, jitter 50 % | jitter 80 % |
  |---|---|---|---|---|---|
  | 5 to 30 seconds | 100 % | 100 % | 100 % | 100 % | 100 % |
  | 1 to 15 minutes | 100 % | 100 % | 30 to 48 % | 100 % | 100 % |
  | hour | 100 % | 88 % | 28 % | 100 % | 72 % |
  | 2 hours | 55 to 62 % | 35 % | 5 % | 95 % | 48 % |

- **Contacts at random times** are reported if there is hardly ever a pause of two minutes: every
  20 seconds on average, or more often. From 30 seconds on, it was one pair of host and server in 300
  a day at most.
- **Volumes:** the program sets its limits while it goes. With 200 addresses of the same ISP, three
  fields and 0.9 Notices a day per 100 hosts as the goal, there were 0.8 in the first three weeks
  after learning, and 0.6 later. That was enough to find 1 GB in four of five intervals, and 100 MB
  in one of three.
- **Many hosts do the same on one day,** as with an update: we made 60 % of these 200 addresses send
  something like 1 GB. That brought 13 Notices on that day (avg 0.07 per address), and no more than
  usual in the weeks that followed. But for 28 days, 1 GB is then something that these hosts did
  before, so the program only found it in 40 % of the intervals.

---

## Validation status

| Area | Status |
|---|---|
| Default modules | ✅ btests, on Zeek 9.0, 8.0, 7.2, 7.1, 7.0, 6.2, 6.0 and 5.0 (on 5.0 without those for a cluster of pcap readers). |
| `netbase-learn` | ✅ btests, on Python 3.7 to 3.13 and with the logs of the Zeek versions above. Public data, see Phase 4. |
| `store.zeek`, `baseline.zeek`, `detect.zeek` | ✅ btests, on 9.0, 8.0 and 7.2 with a real Redis, live and with packets from a FIFO: several processes on one baseline, restarts, outages, lost connections, a Redis that hangs, data loss, expiry. |
| On a sensor | Still to do ([step 1](#1-some-weeks-on-a-sensor-)): production traffic and packet rates, and real GeoIP databases (the tests used small synthetic ones). |

What the first run of the Redis modules brought to light is fixed. Part of it is in Zeek's
own Redis backend, as of 7.2.2, 8.0.12 and 9.0.2. It crashes Zeek if

- it loses the connection while an operation is waiting to be sent, or while a child process
  of Zeek has the same socket open,
- the server accepts a connection and closes it without an answer.

It also expires values by the time in the packets, if at all: in 7.2, one process that gets a
packet from the far future deletes the baseline of all of them, and from 8.0 on, what a process
stores while it reads a trace never expires. The patches in `redis-backend` fix this, and
`redis-backend/build.sh` builds the backend with them.

---

## The plan

In order. Each step can be merged by itself and says what has to be true for it to be done. The
small things at the end only need a test each.

### 1. Some weeks on a sensor 🔜

Whatever the tests and public data say, only a network whose hosts are known shows whether the
Notices are worth looking at.

**Work:** load `netbase/parts` on a sensor and run `netbase-learn` with `--rows` for six weeks. Note
for each Notice whether it was worth a look. Then run `compare`, also with `--model arf`.

**Done when:** it is known how many Notices a day there were, how many of them were useful, and what
a host has to do in one interval to be noticed. The model, the limits and the list of fields are
changed or confirmed by that. The notes are a start for step 6.

### 2. First-seen detection that can be switched on 🔜

`learning_mode = F` works, but some things will make it noisy on a real network, or hard to
rely on:

- A host that turns up after the learning window, such as any new DHCP lease, has everything
  it does reported as new.
- Every port of a scan is a new port, and so is every dynamic one (RPC, passive FTP, WebRTC).
- A Notice has the host and the value, but neither the peer nor a `uid` to find the
  connection by.
- While Redis is down there is no detection, and only `reporter.log` tells.
- A baseline is as local as its Redis. If another machine takes over, it reports whatever it has
  not seen itself.

**Work:** in this order, (a) log what would have been reported while learning, so that the
volume is known beforehand; (b) a learning window per host, kept in Redis like the one of
the baseline; (c) only count established connections, sum up many new ports in one Notice,
and accept port ranges and subnets as suppressions; (d) peer and `uid` in the Notice; (e) a
Notice when Redis goes away and when it is back; (f) a script that copies a baseline to another
Redis. Values are only ever added, so it can run at any time and in both directions, with
`SET NX` and the remaining time to live.

**Done when:** each of these has a test, and (a) shows for a week of real traffic that there would
have been no more Notices per day than somebody can look at.

**To decide:** that number, and where it runs. `netbase_parts.log` has the values of all hosts, so
`netbase-learn` could do this as well: without Redis, without a Zeek backend that has to be built
again for every release, and with any Zeek from 5.0 on. (a) to (e) would be less work there, too. The
price is that a Notice comes at the end of the interval, that each sensor has a baseline of its
own, and that `store.zeek`, `baseline.zeek` and `detect.zeek` would no longer be needed.

### 3. SIEM export 🔜

A documented ECS field mapping for the merged rows and the Notices, so that baselines and Notices
correlate downstream.

**Done when:** a log from the tests can be indexed with the documented mapping without a
conflict, and a row and a Notice of the same host can be found through the same field.

### 4. Peer groups for first-seen values 🔜

`netbase-learn` compares the numbers of a new host with those of the hosts with the same labels. Do
the same for first-seen values: what is known for the group is not news for its newest member.
Refines the learning window per host of step 2, so it comes after that.

**Done when:** a new host with a label only reports what no other host of its group does.

### 5. TLS fingerprints 🔜

The number of unique JA4 fingerprints per host, and a new fingerprint as another first-seen
value. As an optional module that needs FoxIO's Zeek package, so that the core stays free of
dependencies. After step 2, because it adds to the volume.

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
  stay open for hours, unless a host has more of these than ever (`long_conns`).
- What `netbase-learn` knows is in a file on one machine. If another one takes over, that starts to
  learn from nothing. A way to copy the file while the program runs would help.
- `learning_mode` and the other settings of the detection as `option`, to change them
  without a restart.
- A value is recorded without ever being reported if the answer to its check gets lost: if
  Zeek ends or loses the connection before the answer is there, which normally takes less than
  a millisecond, or if Redis hangs with that check when Zeek reads from a FIFO. Storing a token
  in place of the constant would allow the worker to find out later that it was the first.
  Refreshing a value then must not overwrite the token.
- A connection of a host to itself counts twice.
- Offer the patches in `redis-backend` to the Zeek project. Once a release has the fixes, the
  patches and the warning in `store.zeek` can go.
