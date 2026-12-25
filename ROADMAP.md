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
| Rows | One per process, host and interval, to be merged downstream. Counts add up. **Missing:** averages and most numbers of unique values cannot be merged ([step 1](#1-rows-that-go-by-packet-time-and-can-be-merged-)). | ✅ One per host and interval, the same as those of a single process. |
| Intervals | In packet time. **Missing:** they start at a different time in every process (step 1). | **Missing:** by the clock of the proxies, so they do not fit if the workers lag behind or catch up (step 1). |
| First-seen detection | ✅ All processes share one baseline in Redis and report a value once between them. | ✅ The proxies do it, and only they need Redis. |
| Redis hangs or is down | ✅ The processes skip their checks until it is back, and make up for them later. If Redis hangs or is slow, a process that reads from a FIFO stands still for 5 to 20 seconds, but no more than once in 5 minutes. | ✅ The proxies skip their checks until it is back, and make up for them later. Nothing stands still. |
| Packets from the far future | ✅ The process raises a Notice and stops observing. The baseline stays intact. | ✅ The same on the worker that got them. |
| Restarts | ✅ The baseline outlives them. A SIGKILL loses the open intervals. | ✅ The same. The workers have to wait for the proxies, see the README. |
| Zeek | 5.0 and later. Detection needs 7.2, because 7.1 has no storage framework. | The same, with Broker or ZeroMQ. |
| Tests | `tests/redis/processes.zeek`, and most of the other tests with Redis with packets from a FIFO (`btest -a fifo`). | `tests/cluster.zeek`, `tests/redis/cluster.zeek`. |

Both need a split that keeps the two directions of a connection together. The README has a way
to check that. Starting the processes, splitting the stream and feeding them is not part of
Netbase. `testing/scripts/cluster` shows what it takes to start a cluster of pcap readers, for
which `zeekctl` has no command.

What follows for the design:

- Anything needing a single, consistent cross-worker view — **rolling baselines
  (Phase 3)** and **beaconing series (step 5 of the plan)** — cannot live in worker memory.
- The shared store is a **Redis**, by default on the same machine. `store.zeek`
  (✅, opt-in) wraps the Redis backend of Zeek's Storage framework so each worker opens
  its own connection to the one Redis dataset. In a cluster, only the proxies do.
  Note: get/put is a plain key→value interface with no atomic list ops, so series that
  multiple workers append to are designed to avoid read-modify-write races (per-worker
  keys + aggregation, not shared mutable lists).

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
  Phase 3 peer-group comparison depends on.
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

---

## Validation status

| Area | Status |
|---|---|
| Default modules | ✅ btests, on Zeek 9.0, 8.0, 7.2, 7.1, 7.0, 6.2, 6.0 and 5.0. |
| `store.zeek`, `baseline.zeek`, `detect.zeek` | ✅ btests, on 9.0, 8.0 and 7.2 with a real Redis, live and with packets from a FIFO: several processes on one baseline, restarts, outages, lost connections, a Redis that hangs, data loss, expiry. |
| On a sensor | Still to do: production traffic and packet rates, and real GeoIP databases (the tests used small synthetic ones). |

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

### 1. Rows that go by packet time and can be merged 🔜

Everything numeric builds on this, and both deployment models need it.

With parallel processes, the rows cannot be turned into the row that a single process would have
written:

- Fields such as `ext_port_cnt` are the number of unique values one process saw. Two processes
  with 10 each saw between 10 and 20 of them together, and nothing in the rows says how many.
- The `*_avg` fields come without the sum and the count it takes to combine them.
- The interval of a host starts with the first thing a process sees of it, so the rows of
  different processes cover different periods.
- A row does not say which process wrote it.

In a cluster of pcap readers, the rows are complete, but the proxies start and end the intervals
by their own clock. In a test, ten minutes of traffic that the workers read at full speed came
out as the traffic of 17 seconds.

**Work:**

- Decide where a packet is read which interval it belongs to. Intervals start at multiples of
  `obs_interval` in packet time, and their start goes along with the observables.
- Close an interval once the packets have passed its end. A proxy needs to hear that from every
  worker, with a limit on how long it waits for one that has gone quiet.
- Log the unique values, capped per field and with a mark if the cap was reached, the sum and the
  count next to every average, and the name of the process.
- Spread the end of an interval over some seconds, because it now comes for all hosts at the same
  time. With detection, 3,000 hosts with 30 values each keep a process busy for 0.2 s without a
  break, and for 0.8 s if the values are new. A process that reads from a FIFO waits for Redis
  for about 10 s.

**Done when:** a test splits a trace among four processes, merges their rows with a few
lines of script, and gets the rows that one process writes for the whole trace. A cluster that
reads the same trace at full speed writes these rows, too.

**To decide:** how much the log may grow. The `*_cnt` fields of the logs you have tell how
many values there would be. The alternative is a second log with a line per host and value.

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

**To decide:** that number.

### 3. SIEM export 🔜

A documented ECS field mapping for `netbase.log` and the Notices, and an option to write
the log as JSON, so that baselines and Notices correlate downstream. After step 1, because
that changes the fields.

**Done when:** a log from the tests can be indexed with the documented mapping without a
conflict, and a row and a Notice of the same host can be found through the same field.

### 4. Numeric anomalies 🔜

With parallel processes, **no single one sees all of a host's traffic**, so a process's
`total_conns` / `out_orig_bytes_sent` for an interval is a *fraction* of the true value — and
the fraction varies with the way the traffic is split. Computing a z-score against a
per-process value would score noise and generate false positives. In a cluster, the rows of the
proxies are complete, once they go by packet time (step 1).

The numeric path therefore needs a single aggregation point. Options, in preference
order:

1. **Aggregate downstream** (recommended) — merge the rows of the processes per host and
   interval (step 1), then score there, where the merged value lives. Works for both
   deployment models.
2. **Redis-side merge** — workers write per-worker interval keys
   (`agg:<metric>:<ip>:<interval>:<worker>`); a single reader sums them per interval
   and updates the running Welford stats. Avoids the append race because each worker
   owns its own key.

**Done when:** in the rows of a week from a real network, a host that is made to send ten times its
usual volume stands out. Without that change, the same week stays quiet.

### 5. Beaconing 🔜

Find hosts that contact the same peer and port at regular intervals (coefficient of
variation of the inter-arrival times). A split by flow hash scatters these connections, so
no single worker sees the series. Three ways to deal with that:

1. **Downstream, on `conn.log`** (recommended if it is shipped anyway) — the series is
   complete there, and nothing has to run on the sensor.
2. **In the worker**, if a pair of addresses always stays on one worker: with a program that
   splits the stream by address pair, or `FANOUT_QM` and a network card that hashes both
   directions by address only. A small module without Redis, but one busy pair of hosts then
   has to fit on one worker.
3. **In Redis via `store.zeek`** (the original idea) — per-worker contribution keys to avoid
   append races, then score periodicity. Works with any fanout, costs the most.

For 2 and 3, **beacon.zeek** is disabled by default (`Netbase::enable_beaconing = F &redef`)
and has caps on tracked tuples per host and samples per tuple, an idle expiry, and an option
to track external destinations only.

**Done when:** in a trace that mixes beacons of known period and jitter with ordinary
traffic, spread over four workers, the beacons are found and nothing else is.

**To decide:** which of the three. Independent of steps 1 to 4, so it can move up.

### 6. Peer groups 🔜

Use the labels of Phase 1 (role, OS) so that a new host is compared with its peer group until
it has a history of its own. For first-seen values, a value that is known for the group is not
news for its newest member. Refines the learning window per host of step 2 and the scores of
step 4, so it comes after both.

**Done when:** a new host with a label only reports what no other host of its group does.

### 7. TLS fingerprints 🔜

The number of unique JA4 fingerprints per host, and a new fingerprint as another first-seen
value. As an optional module that needs FoxIO's Zeek package, so that the core stays free of
dependencies. After step 2, because it adds to the volume.

**Done when:** a host that uses two TLS clients with different fingerprints has a count of 2 in a
test, and the second one is reported as new.

**To decide:** which fingerprints. JA4 is under a BSD license, the others of the JA4+ family
are under the FoxIO License, which does not cover selling them as part of a service.

### Small things, any time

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
