# Netbase — session handoff

Context transfer from a prior Claude Code session on `onShoreSecurity/netbase`
(a Zeek device-centric network baselining framework). Read this before changing
aggregation, interval, or detection logic.

## 1. Current state

**All of Phase 0–3 is merged to `master`** (PR #1, PR #2). Working modules:
`main, labels, flow, software, dns, http, ssh, ftp, weird, geo, ssl, stats` are
loaded by `__load__.zeek`. **`store.zeek`, `baseline.zeek`, `detect.zeek` are
opt-in and deliberately NOT in `__load__.zeek`.**

What landed:

- **Phase 0** — `.bro`→`.zeek`, `bro_init`→`zeek_init`, `zkg.meta`, btest, CI.
- **Phase 1** — `dns.zeek` and `labels.zeek` were *non-compilable* and were
  rewritten; `ssh.zeek` field-mapping bug (client/server counts hit the auth-fail
  fields); `flow.zeek` had three silently-dropped observables (`out_orig_conns`,
  `int_succ_conns`, `inbound_server_conns`) plus trailing `fallthrough`;
  `weird.zeek` never called `SEND()` at all and swapped orig/resp; monitoring
  gate aligned to `Netbase::is_monitored()`; dead `utils.zeek` removed.
- **Phase 2** — connection duration stats, geo (country/ASN cardinality), TLS
  (SNI cardinality, deprecated versions, validation failures), DNS (qname length,
  TXT count).
- **Phase 3** — `baseline.zeek` first-seen state in Redis; `detect.zeek` raises
  `New_External_ASN/_Country/_Port`, `New_Internal_Port`, `New_Software`;
  `learning_mode` defaults to **T** (populate, never alert) with a
  `learning_window` warm-up and a `Netbase::suppressions` allowlist.

## 2. The deployment (this drives every design decision)

```
pcapdj -> fifo.main -> pcapsplitter (PcapPlusPlus) --fan_out--> fifo.[0-9]+ -> zeek.[0-9]+
```

- **PCAP replay, not live capture.**
- **No Zeek cluster** — every worker takes the `! Cluster::is_enabled()` path and
  aggregates its own slice in-process, writing its own `netbase.log`. Per-host
  rows must be merged downstream.
- **The pcapsplitter split mode VARIES with deployment size and network load.**
  This is the single most important constraint: *correctness must not depend on
  the split mode.*

| Split mode | One worker sees all of a host's traffic? | Both directions of a conn? |
|---|---|---|
| `by-client-ip` / `by-server-ip` | yes (for that role) | yes |
| 2-tuple (src+dst) | no, but whole **pairs** stay together | yes |
| connection / 5-tuple | no — scatters | yes |
| file-size / packet-count | no | **no — splits mid-connection** |

**Mode-independent (safe to build on):** first-seen detection (set membership — a
partial view can only *delay* an alert, never fabricate one); pcap-time bucketing.

**Mode-dependent (do NOT build on):** per-worker numeric z-scoring; per-worker
beaconing; and the choice between sum and union when merging cardinalities.

> Two claims from the earlier session were **mode-conditional and should not be
> relied on**: "beaconing works per-worker" (true for 2-tuple, false for 5-tuple)
> and "summing peer cardinality is correct" (true for 2-tuple/client-ip only).

## 3. Live correctness bug: `netbase.log` is not mergeable

Merging per-worker rows needs a different operator per field class, and two
classes cannot be merged from what is currently logged:

| Field class | Correct merge | Possible today? |
|---|---|---|
| Additive counters (`total_conns`, bytes, pkts, `long_conns`) | sum | yes |
| Min / max (`*_dur_min/max`, `pcr_*_min/max`) | min-of-mins / max-of-maxes | yes |
| Label sets (`ip_labels`, `software`) | union | yes (these are `&log`) |
| **Value cardinality** (`ext_port_cnt`, `ext_asn_cnt`, `ext_country_cnt`, `tls_sni_cnt`) | union **then** count | **no — the sets are not `&log`** |
| **Averages** (`int_dur_avg`, `pcr_*_avg`, `dns_qname_len_avg`) | count-weighted mean | **no — `numstats$cnt` is not `&log`** |

Consequence: **summing those `_cnt` fields downstream inflates them today**, and
averaging the `_avg` fields unweighted is simply wrong. Fix = log the sets (or HLL
sketches) and `numstats` `cnt`/`sum`, then use union + weighted mean only. Because
the split mode varies, the disjointness shortcut is never safe.

## 4. Interval buckets are unaligned

`observations` uses `&create_expire=obs_interval`, so each key's window starts
when *that worker* first saw *that host*. Rows from different workers cover
different windows. Grouping needs flooring to a common bucket.

## 5. Supervisor cluster-pcap migration (the real destination)

`Supervisor::ClusterEndpoint` carries a **per-node `pcap_file`**, so `fifo.N` maps
straight onto it. Cluster mode enables the `Cluster::publish_hrw(proxy_pool, ip, …)`
routing already in `main.zeek`, and every module's accumulator is already gated
`@if … == Cluster::PROXY`. **Netbase was written for this topology.** It makes
per-host rows complete *regardless of split mode* — which is exactly what the
varying mode problem needs.

⚠️ **Landmine:** aggregation moves to **proxies, which have no packet source**, so
`network_time()` there tracks wall clock. That breaks three things in `main.zeek`:

- `start_obs`: `$starttime=network_time()` → wall clock, not pcap time
- `close_obs`: `$endtime=network_time()` → wall clock
- `&create_expire=obs_interval` → fires on wall clock, so a nominal "5-minute"
  observation holds however much pcap time elapsed in 5 wall minutes, varying with
  replay speed and load. Non-reproducible.

**Fix (serves present and future):** key observations by packet time —
`bucket = floor(pkt_time / obs_interval)`, timestamp carried on the observable from
the worker, flush a bucket when a later one appears (plus a grace window). This
keeps pcap-time timestamps, is correct on a packet-less proxy, aligns buckets
across today's workers, and makes output deterministic per corpus.

## 6. Replay-specific gotchas

- **Expiry:** `Storage::expire_interval` means Zeek manages expiration itself when
  reading pcap files rather than delegating to Redis, so `baseline_ttl` is broadly
  sane under replay. Unverified wrinkle: N instances sharing one Redis each run
  their own expiry loop against the shared dataset on their own `network_time`.
- **Re-running the same corpus yields ZERO Notices** — the first-seen keys persist.
  Per run: `redef Netbase::redis_key_prefix = "netbase:run<N>:";`
- **FIFO backpressure:** pcapsplitter blocks on a full FIFO, head-of-line-blocking
  every output. So workers can't drift far in packet time (good), but anything slow
  in the Zeek hot path throttles the whole pipeline. Tune
  `max_checks_per_dimension` down; consider batching.

## 7. Unverified / validation gaps

- **`Storage::STORAGE_BACKEND_REDIS`** — registered from C++, not visible in the
  script docs, so the exact constant name was never confirmed. Exposed as
  `Netbase::redis_backend_tag &redef` as the escape hatch.
- **CI does not cover `store`/`baseline`/`detect`** — the stock `zeek/zeek` image
  is built without the Redis storage backend, so those three are excluded from
  `__load__.zeek` and from CI. **A green CI run does not mean they parse.** First
  real validation is on a sensor with a Redis-enabled Zeek ≥ 7.2.

## 8. Recommended next steps

1. **Pcap-time bucketing** (§4/§5) — unconditionally correct, highest leverage.
2. **Mergeability fix** with conservative operators (§3) — fixes a live bug.
3. **`beacon.zeek` written cluster-native** — publish samples HRW by *pair* so one
   proxy owns the full series; gate the non-cluster path behind an explicit
   `Netbase::fanout_mode` redef (`PAIR_PRESERVING` / `FLOW_SCATTERED` / `UNKNOWN`)
   so it disables itself and says why instead of emitting garbage.
4. **Prioritize the Supervisor migration** — the only configuration correct under
   every split mode.

**Dropped:** Redis-side merge with leader election / watermarks — substantial
machinery the cluster migration makes obsolete.
