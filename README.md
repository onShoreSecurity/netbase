# Background

One of the biggest challenges we face as network traffic analysts is determining whether or not the traffic we are currently looking at is normal.  Normal is inherently difficult to define in a network environment.  What can be considered normal varies widely across devices.  Servers behave differently than workstations, domain controllers behave differently than database systems and so on.  Normal can also vary over time.  What is normal for a given host in the middle of a workday is usually very different than the behavior expected in the middle of the night.  

So as we try to determine if some traffic is normal, we ask oursevles questions like is this normal for this network? for this type of host? for this specific host? for this time of day? for this particular day of the week? Answering these questions requires lots of contextual knowledge, experience in the environment, and access to data that provides the right insights.  Obtaining these things is not trivial.  

One way to accomplish this is to make running observations of things that can then be compared.  A baseline, by definition, is a "minimum or starting point used for comparison".  Perfect, baselining sounds like a great fit, but how do you create one?  

# Netbase 

Netbase, short for Network Baseliner, is a Zeek framework aimed at helping you do just that.  By creating a running record of quantitative observations about network device activity it provides data points that can be compared to one another across several dimensions and analyzed manually, visually or statistically.  

Netbase uses a device-centric approach to capturing observations, specifically, the observations it logs describe activity from the perspective of each active, _monitored_ host (more on monitored hosts below).  When an IP address is active on the network, Netbase begins recording a wide variety of observations over a finite time interval (`Netbase::obs_interval`, 5 minutes).  After the end of the interval, an entry is written to the Netbase log stream containing the metrics that describe the devices activity in that timeframe.  Intervals go by the time in the packets and are the same for all hosts: they start at multiples of their length, such as 10:00 and 10:05.  A connection counts in the interval in which Zeek is finished with it: 5 seconds after a TCP connection ends, or a minute after the last packet of a UDP one.  Hosts that did not send anything, such as the unused addresses a scan runs into, do not get an entry.

Netbase runs on Zeek 5.0 and later.  Only [first-seen detection](#detection-and-tuning) needs more than that: Zeek 7.2 and Redis.

# Netbase Structure 

Netbase is meant to work best in Zeek clusters, although it functions just fine on a stand-alone instance.  In clusters, more than one worker node performs traffic analysis and categorization tasks and records them in the form of observables (more on that below).  

When a worker finishes its analysis of a given connection it sends any recorded observables to the Proxy node(s) using Zeek's data partitioning API, which allows us to evenly spread keys in a table across multiple nodes in the cluster.  The Proxies process observables and associate them with the monitored IP address to which they apply, and regularly (on a set interval) log a summary of observations to the Netbase log stream. 

[Deployment](#deployment) tells what to know about clusters that read pcaps, and about several Zeek processes without a cluster.

High-level depiction of Netbase's structure and data flow. 
<p align="center">
 <img width="auto" height="auto" src="/images/netbase_structure.png">
</p>

# Observables 

Netbase's primary goal is turn interesting network device activity into quantitative metrics that can be analyzed and compared at scale, these metrics are referred to as _observables_.  What is considered _interesting activity_ is highly subjective though.  There are many, many inferences one can make by analyzing any one of Zeek's native logs.  The approach here is simple, try to be comprehensive.  Cover device behaviors that apply to all types of hosts with the understanding that not all observables will apply to every host - and that's ok.  

There are a few fundamental types of observables, they are:
* Counts of specific device behaviors
* Summary statistics describing numerical data properties, e.g. sum, average, mininum and maximum 
* Cardinality (unique) counts of a given value 

Tons of great observables can be extracted from Zeek's Conn events alone, in fact, Netbase currently includes 61 of them (visible in the flow module).  It also includes other protocol-specific observables that can be found in their respective modules.

# Monitored Hosts 

Netbase generates observations for _monitored_ hosts, or hosts the user is specifically concerned with.  In smaller networks it might be practical to apply this methodology to all hosts, but in larger networks its usually prudent to refine things a bit.  

By default, Netbase considers any IP address that belongs to a subnet defined in Zeek's `Site::local_nets` variable a _monitored_ host.  Since version 6.0, Zeek adds the private address space to it by itself.  This is customizable using the `Netbase::monitoring_mode` variable (default = LOCAL_NETS).  Other monitoring mode options include:

* PRIVATE_NETS - Record observations for any IP within `Site::private_address_space`, i.e. the RFC 1918 ranges and other address space that is not globally reachable
* LOCAL_AND_NEIGHBORS - Record observations for any IP within the `Site::local_nets` or `Site::neighbor_nets` subnets

In addition, or alternatively, you can define specific subnets that contain _monitored_ hosts using the `Netbase::critical_assets` variable.  Any IP address belonging to a subnet defined in `Netbase::critical_assets` will always be monitored, regardless of the monitoring mode selected.  Monitored hosts count as internal, even if they are not in `Site::local_nets`.  Multicast and broadcast addresses are not hosts.

# Analyzing Netbase Observations 

There are many ways to work with data generated by Netbase.  Here a few of the most useful approaches:

* Compare new observations for a specific IP to its own historical observations
* Compare new observations for a given IP to historical observations for other, similar hosts
* Compare observations for all monitored hosts at once 
* Compare observations across other categorical dimensions such as OS, service, function and location

# Labeling Hosts

Netbase can attach static labels to monitored hosts so observations carry role, site
or OS context. Labels show up in the `ip_labels` field and make peer-group comparison
possible ("what is normal for a domain controller?").

```
redef Netbase::cidr_labels += {
    [10.1.0.0/16]   = set("site:hq", "role:workstation"),
    [10.9.9.0/24]   = set("role:dc", "os:windows"),
};
```

Labels can also be maintained in a file that is re-read live, so they can be updated
without restarting Zeek:

```
redef Netbase::cidr_labels_file = "/opt/zeek/etc/netbase-labels.tsv";
```

The columns are separated by a tab, also in the first line, which Zeek needs:

```
#fields	cidr	labels
10.1.0.0/16	site:hq,role:workstation
10.9.9.0/24	role:dc,os:windows
```

# Detection and Tuning

Netbase can close the loop and alert on activity a host has never exhibited before.
This is **opt-in** and keeps its baseline in Redis, because the baseline is shared
across processes (see [Deployment](#deployment)).

```
@load netbase/detect
```

Out of the box this runs in **learning mode**: it populates the baseline and raises
nothing. Once the store has seen a representative stretch of normal activity, turn
reporting on:

```
redef Netbase::learning_mode = F;
```

You then get Notices the first time a monitored host contacts a new external ASN or
country, uses a new destination port, or runs new software. The first two need MaxMind's
GeoIP databases. Without them, Netbase only looks for the others.

## Requirements

* **Zeek 7.2 or later with the Redis storage backend.** The official packages and images
  come without it. `redis-backend/build.sh` builds it from the sources of the installed
  release and adds it as a plugin. One machine is enough: the others, if they have the same
  build of Zeek, only need a copy of the directory that the script prints at the end. Do that
  again as part of every Zeek upgrade: Zeek does not start with a plugin that was built for
  another version.
* **Our fixes for the backend**, which `build.sh` includes. Without them, as of Zeek 9.0.2, the
  backend crashes Zeek if it loses its connection at the wrong moment, and that of 7.2 deletes
  the baseline after a single packet from the future. A Zeek you build yourself has the backend
  if hiredis 1.1.0 or later was installed at the time. Apply `redis-backend/zeek-redis.patch` to
  its sources first (`patch -p1`), or `zeek-redis-7.2.patch` for Zeek 7.2. To check that the
  fixes are in, look for `REDIS_FIXED` in the output of `zeek -NN Zeek::Storage_Backend_Redis`.
  Netbase warns at startup if it is missing.
* **Redis 6.0 or later**, by default at 127.0.0.1:6379. Change that with
  `Netbase::redis_server_host` and `Netbase::redis_server_port`. A unix socket is faster and
  does not open a port: `redef Netbase::redis_server_unix_socket = "/run/redis/redis-server.sock";`
* **An instance of its own**, if other software on the machine stops working without Redis. Two
  users of one Redis share its memory, and its fate: with the default settings, it refuses
  everything that is to be written once it cannot save its data, for example because the disk is
  full. On Debian and Ubuntu, `/lib/systemd/system/redis-server@.service` starts with the steps
  to set up a second instance that uses a unix socket.
* **Persistence** should be on in Redis. If it comes back empty, the baseline starts over.
* **No eviction**: leave `maxmemory-policy` at `noeviction`. A value that Redis evicts is
  reported as new the next time. A value takes about 200 bytes, and expires if a host does
  not show it for 30 days (`Netbase::baseline_ttl`).

Zeek does not start if it is to load `netbase/detect` without the backend. If only some of your
machines have it, this loads the detection on those and leaves the others alone:

```
@ifdef ( Storage::STORAGE_BACKEND_REDIS_FIXED )
@load netbase/detect
@endif
```

If Netbase gets a user of its own in Redis (`Netbase::redis_username` and
`Netbase::redis_password`, from Zeek 8.0 on), these are the rights it needs:

```
ACL SETUSER netbase on >PASSWORD ~netbase:* +get +set +info
```

Zeek keeps running while Redis is down, and reconnects when it is back. It reports both,
and how many checks it had to skip. A new value that shows up in the meantime is reported
the next time the host uses it. If Redis hangs, checks of live traffic wait until it answers
again, but no more than 50,000 of them (`Netbase::redis_max_pending`).

## Tuning

Tuning is done by suppressing known-good values, not by turning dimensions off. Add
entries globally or per host:

```
redef Netbase::suppressions += {
    "ext_asn=15169",                  # Google, everywhere
    "10.1.2.3|ext_country=IE",        # this host legitimately talks to Ireland
};
```

Analysts can maintain these in a file that is re-read live, making it the tuning
artifact for the workflow:

```
redef Netbase::suppressions_file = "/opt/zeek/etc/netbase-suppressions.tsv";
```

The first line of the file has to be `#fields`, a tab and `entry`:

```
#fields	entry
ext_asn=15169
10.1.2.3|ext_country=IE
```

Additional safety valves:

* `Netbase::learning_window` (24 hours): a baseline has to be this old before anything is
  reported, by the clock of the machine. Its age is kept in Redis, so a restart of Zeek does
  not matter, but an empty Redis never alerts on the world.
* `Netbase::baseline_ttl` (30 days): how long a value stays known after a host last showed it.
* `Netbase::max_checks_per_dimension` (100): bounds the work a single noisy host can trigger
  in an interval. The others get their turn in the next intervals, if the host still uses them.
* `Netbase::redis_max_pending` (50,000): bounds the operations that wait for Redis while Zeek
  goes on with live traffic. Further checks are skipped, and get their turn later like the ones
  above. If Redis hangs, this keeps the memory of each Zeek process from growing by more than
  about 300 MB.

# Deployment

Netbase works in a single Zeek process, in a cluster, and in several processes that know
nothing of each other. `ROADMAP.md` has a table of what each of them supports so far.

## Installation

Use `zkg install`, or copy this repository to `site/packages/netbase`. In the second case, the
lines to load it are `@load packages/netbase` and, for detection,
`@load packages/netbase/detect`.

The observations go to `netbase.log`, the alerts to `notice.log`. If only selected logs are
shipped to your SIEM, add both to the list.

## Several processes without a cluster

A sensor can run several independent Zeek processes that each get a part of the traffic, from
AF_PACKET fanout or through a FIFO. In that topology each of them sees only a slice of a given
host's traffic and writes a row of its own for it, so the rows have to be **merged downstream**:

* Counts of connections, bytes and packets add up.
* Averages and the numbers of *unique* values (`ext_port_cnt` and the like) do not: two
  processes that each saw 10 external ports saw between 10 and 20 of them together, and the rows
  do not carry what it takes to tell. Only the numbers of unique hosts (`int_host_cnt`,
  `ext_host_cnt`, `int_client_cnt`, `ext_client_cnt`) add up if the traffic is split by pairs of
  addresses.

The intervals are the same in all processes. Making the rest add up is the first step of the plan in
`ROADMAP.md`. Until then, evaluate *numeric* thresholds where the rows have been merged: the counts
of a single process are only a fraction of the host's true totals.

The detection state deliberately lives in Redis rather than in the memory of a process, and
first-seen checks use an atomic test-and-set, so parallel processes share one consistent
baseline and a new value is reported at most once.

Both directions of a connection have to reach the same process, or Zeek takes them for two
connections. This counts those that turned up in more than one process, from logs in Zeek's
own format, and should print 0:

```
for log in zeek-*/conn.log; do
    zeek-cut proto id.orig_h id.orig_p id.resp_h id.resp_p <$log |
        awk '{ a = $2 " " $3; b = $4 " " $5; print $1, (a < b ? a " " b : b " " a) }' | sort -u
done | sort | uniq -d | wc -l
```

## A cluster whose workers read pcaps

The workers of a cluster can read their parts of the traffic from files or FIFOs. The rows are
the same as those of a single process that reads everything. Detection runs on the proxies, so
they are the only nodes that need Redis.

`zeekctl` has no command for this. `zeekctl process` runs a single Zeek, also on a cluster. So
start each node yourself, with its name in `CLUSTER_NODE` and a `cluster-layout.zeek` in Zeek's
path. `testing/scripts/cluster` does that. Zeek's own tests do it, too, for example
`testing/btest/scripts/base/files/x509/log-caching-cluster.test`.

* **Backend:** since Zeek 8.1, a cluster has no default backend any more. This loads the one that
  zeekctl uses. It drops messages when a queue is full, which can happen if a proxy does not keep
  up with workers that read as fast as they can. With the other two lines, the messages wait in
  memory instead. Zeek's documentation recommends them for pcaps.

  ```
  @load frameworks/cluster/backend/zeromq
  redef Cluster::Backend::ZeroMQ::xpub_sndhwm = 0;
  redef Cluster::Backend::ZeroMQ::onloop_queue_hwm = 0;
  ```

* **Start and end:** what the workers send to the proxies, and the proxies to the manager, is lost
  if the other one is not up. So start the manager first, then the proxies, and end them in the
  opposite order. A worker that stops with ten thousand open connections can lose some of its last
  observations if the machine is busy. Up to Zeek 7.1, a node that does not find another one only
  tries again after a minute. Let the workers wait for the proxies (Zeek 6.0 and later):

  ```
  @if ( Cluster::is_enabled() && Cluster::local_node_type() == Cluster::WORKER )
  event zeek_init()
      {
      suspend_processing();
      }

  event Cluster::node_up(name: string, id: string)
      {
      if ( Cluster::get_active_node_count(Cluster::PROXY) == Cluster::get_node_count(Cluster::PROXY) )
          continue_processing();
      }
  @endif
  ```

* **Time:** the rows go by the time in the packets, however fast the workers read them. The
  proxies log an interval once all workers are past its end. They do not wait for one that has
  been quiet for the length of an interval, and for none if there are more than 50,000 open
  observations (`Netbase::max_open_observations`, about 8 kB each). What comes later than that
  goes into further rows of the same interval, which have to be merged like those of several
  processes. A worker of a cluster does not exit at the end of its pcap. Stop the workers then, or
  the last interval is only logged after they have been quiet for that long. The times of
  first-seen Notices are still those of the proxies' clocks.

## Packets from files and FIFOs

* **Zeek 9.0** does not read a FIFO with `-r /path/to/fifo` any more. `-r pcap::/path/to/fifo`
  works with every version.
* **Wrong timestamps:** Zeek takes its time from the packets and never sets it back. After a
  single packet from the far future, Zeek takes every packet for a connection of its own. All of
  its logs are wrong from then on. Netbase notices when packets are more than 5 minutes ahead of
  the clock (`Netbase::max_clock_lead`). It then raises the Notice `Netbase::Clock_Ahead` and makes
  no more observations. It still logs what it saw before that, except for the connections that were
  open at that moment. Correct or drop such packets before they get to Zeek, and restart the
  process. Packets from the past, such as 1970, do less harm: where they begin a connection, each
  of them counts as one.
* **Waiting for Redis:** Zeek stands still until Redis has answered. That takes about 0.1 ms per
  check if Redis runs on the same machine. If it hangs or takes much longer than that, Zeek goes on
  without it after 5 to 20 seconds, and tries again after 5 minutes (`Netbase::redis_reconnect_max`).
* **Quiet FIFOs:** without packets, time stands still for Zeek. An interval is only logged once there
  are packets from after its end, and then a few hosts at a time.
* **Stopping:** Zeek logs the open intervals at the end of its input, and on a SIGTERM while
  packets come in. It does not react to a SIGTERM while it waits for a packet, so end the program
  that writes to the FIFO first. A SIGKILL loses the open interval of every host, and what is not
  logged yet of the one before. The baseline and the Notices raised so far are safe.
* **Old captures:** to learn from them, read them with `learning_mode = T`. Then set
  `learning_mode = F` and `learning_window = 0 secs`, because the baseline is new by the clock.
  Give experiments a `Netbase::redis_key_prefix` of their own, or they change the baseline of
  the sensor.

# Testing

```
cd testing
btest -d                        # all tests
btest -d -a fifo tests/redis    # those with Redis again, with packets from a FIFO
```

The checkout has to be called `netbase`. The tests in `tests/redis` start a Redis server of
their own. They are skipped if there is none, or if Zeek does not have the backend with the
fixes.
