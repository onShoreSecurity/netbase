# Background

One of the biggest challenges we face as network traffic analysts is determining whether or not the traffic we are currently looking at is normal.  Normal is inherently difficult to define in a network environment.  What can be considered normal varies widely across devices.  Servers behave differently than workstations, domain controllers behave differently than database systems and so on.  Normal can also vary over time.  What is normal for a given host in the middle of a workday is usually very different than the behavior expected in the middle of the night.  

So as we try to determine if some traffic is normal, we ask oursevles questions like is this normal for this network? for this type of host? for this specific host? for this time of day? for this particular day of the week? Answering these questions requires lots of contextual knowledge, experience in the environment, and access to data that provides the right insights.  Obtaining these things is not trivial.  

One way to accomplish this is to make running observations of things that can then be compared.  A baseline, by definition, is a "minimum or starting point used for comparison".  Perfect, baselining sounds like a great fit, but how do you create one?  

# Netbase 

Netbase, short for Network Baseliner, is a Zeek framework aimed at helping you do just that.  By creating a running record of quantitative observations about network device activity it provides data points that can be compared to one another across several dimensions and analyzed manually, visually or statistically.  

Netbase uses a device-centric approach to capturing observations, specifically, the observations it logs describe activity from the perspective of each active, _monitored_ host (more on monitored hosts below).  When an IP address is active on the network, Netbase begins recording a wide variety of observations over a finite time interval (`Netbase::obs_interval`, 5 minutes).  After the end of the interval, an entry is written to the Netbase log stream containing the metrics that describe the devices activity in that timeframe.  Intervals go by the time in the packets and are the same for all hosts: they start at multiples of their length, such as 10:00 and 10:05.  A connection counts in the interval in which Zeek is finished with it: 5 seconds after a TCP connection ends, or a minute after the last packet of a UDP one.  Hosts that did not send anything, such as the unused addresses a scan runs into, do not get an entry.

A host only counts as having contacted another one if it opened the connection.  Anybody can send it a packet that looks like the answer of a server, and Zeek can take that for a connection that the host began.  What the host sends back then only counts as traffic: in `total_conns`, in the bytes and, unless the host just refuses, in the packets and durations.  The bytes that a host sends to external ones are in `out_orig_bytes_sent` or, if it was on the side of the server or just refused, in `inbound_server_bytes_sent`.

Netbase runs on Zeek 5.0 and later.  [Detection](#detection-and-tuning) also needs Python 3.7 or later on the sensor.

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

Tons of great observables can be extracted from Zeek's Conn events alone, in fact, Netbase currently includes 63 of them (visible in the flow module).  It also includes other protocol-specific observables that can be found in their respective modules.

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

`netbase-learn` does the first two of these on the sensor, see [Detection and Tuning](#detection-and-tuning).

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

`netbase-learn` is a program that runs next to Zeek on the sensor. It reads what all Zeek
processes log, learns what is normal for each host, and writes a Notice when a host

* does something for the first time: it uses another destination port, contacts another ASN or
  country, or runs other software.
* does far more of something than it usually does at this hour: sends or receives bytes, contacts
  hosts or ports, asks for names that do not exist, fails to log in, and so on. `FIELDS` at the
  top of the program has the whole list.
* begins to contact an external server at regular intervals, or all the time, as malware does that
  asks for commands.

```
Netbase::New_External_Port  10.1.0.3 used a new external destination port: 4444/tcp on 192.0.2.7. None of 411 other hosts uses it. This host had no other new one in the last 35 days.
Netbase::Unusual_Activity   10.1.0.1, in 5 minutes: sent 2 GB to external hosts (expected 46.2 kB at this hour, at most 15 MB in 35 days)
Netbase::Beacon             10.1.0.2 contacts 192.0.2.9 port 8443/tcp every 60 s, for 3.8 hours so far. Half of the gaps are within 26 % of that. No other hosts contact it.
```

It needs Python 3.7 or later and nothing else. `zkg` installs it next to `zeek`. Without `zkg`, it is
in the directory `learn`.

## Setup

In Zeek, load one more script. It writes `netbase_parts.log`, from which the rows of several
processes can be merged. For new ports and beacons, `conn.log` is all it takes. For new ASNs and
countries, Zeek needs MaxMind's GeoIP databases.

```
@load netbase/parts
```

Then start the program, for example with this as `/etc/systemd/system/netbase-learn.service`:

```
[Unit]
Description=Learns what is normal for the hosts that Netbase observes
# The service that runs Zeek. It ends before the program then, see "Restarts" below.
Before=zeek.service

[Service]
ExecStart=/opt/zeek/bin/netbase-learn run \
    --parts /var/log/zeek/*/netbase_parts.log \
    --conn /var/log/zeek/*/conn.log \
    --notices /var/log/netbase-learn/notice.log \
    --rows /var/log/netbase-learn/netbase.log \
    --state /var/lib/netbase-learn/state.db
Restart=on-failure
RestartSec=60
# Enough to finish and to save everything, even if all tables are full
TimeoutStopSec=300
# Any account that can read the logs of Zeek
User=zeek
# These are created for that account. The program writes nowhere else, and needs no network.
LogsDirectory=netbase-learn
StateDirectory=netbase-learn
ProtectSystem=strict
PrivateNetwork=yes

[Install]
WantedBy=multi-user.target
```

* The patterns are for several processes with a directory each. They can match new processes later
  on, but must not match logs that were rotated, or these are read a second time. In a cluster, give
  it the logs of the manager or logger. If you start the program from a shell, put the patterns in
  quotes.
* `--rows` writes the merged rows: one for each host and interval, like the `netbase.log` of a
  single process that sees all packets. If you have several processes, ship this log to your SIEM
  and not theirs. What a process writes more than two intervals later than the others becomes a row
  of its own. Leave out `--rows` if nobody needs it.
* Both logs that it writes have one JSON object per line. The Notices have the fields of Zeek's
  `notice.log`. `logrotate` can move the files at any time. While the disk is full, up to 100 MB of
  each log wait in memory. If there is more, the program warns, and the first rows are lost.
* `--state` is what the program knows. It is saved every hour and when the program stops, and the
  next start goes on from there. After a crash, nothing is missing either, but what was written last can
  be there twice. A Notice can come again with more new things in it, or with other hosts. Without
  `--state`, learning starts over each time. If Zeek has started a new log since then, the program finds
  the old one by itself, but only in the same directory and if it is not compressed yet.
* An update can change what the state consists of. The program then renames the old file, to
  `state.db.v2` for example, warns about that, and starts over: there are no Notices for 14 days, and
  the rows from Zeek's current logs are written a second time. It does not take that long for ports
  and beacons if the program can [learn from old logs](#how-well-it-does-on-your-network). To go back to
  the earlier version, give the file its name back.
* Hours and weekends are those of the time zone of the machine. If the network is somewhere else,
  add `Environment=TZ=America/Chicago`, for example, to the service.
* The program has room for 20,000 hosts (`--max-hosts`), and for 500,000 pairs of a host and a server
  that it contacts again and again (`--max-pairs`). Both also limit its [memory](#what-it-costs).
  Addresses that only answer get no more than half of the room for hosts, because a firewall can answer
  for all addresses of a network. If there is no room, hosts that have been away for longer than they
  were there are forgotten, once a day.
* Earlier versions looked for new things in Zeek itself and kept them in Redis. That is gone, and Zeek
  does not start with what is left of it in your configuration: `@load netbase/detect` (or `baseline`,
  or `store`), and any `redef` of their options, such as `Netbase::learning_mode` or
  `Netbase::redis_server_host`. Nothing is taken over from Redis.

## What to expect

* **Learning:** the first Notice comes after 14 days (`--learn-days`). After about five weeks, the
  program is as sensitive as it gets. What a host did in the last 35 days is not reported again,
  unless it does that at an hour at which it usually does much less.
* **New hosts** are compared with the others that have the same [labels](#labeling-hosts), so that a
  new server does not count as an unusual desktop. That is only about volumes.
* **New things** are reported if they are a surprise. How much of one depends on how often this host
  has something new, and on how many others use the same. For a server that has used the same ports for
  weeks, the next one is a surprise, above all if no other host uses it. For a host in a peer-to-peer
  network, which uses new ones all the time, it is none. What is to be expected of a host every ten days
  is never reported. Neither is an ASN, a country or software that more than a quarter of the others use.
* **Ports** count once a connection has come about, so those of a scan do not. With TCP, Zeek must have
  seen the SYN. If the connection was open during a [restart](#restarts), or goes on after five minutes
  without a packet, it has not, and can take the server for the client. With UDP, the client is whoever
  sent the first packet. Whatever a host sends back to a packet from outside, it brings no new port, country
  or ASN, even if `conn.log` has the host as the originator. All ports that are new to a host within 5
  minutes are one Notice. It has the server and the `uid` of the most unusual one, and in `ts` the time at
  which the first of these connections ended. If there are more on the same day, the next Notice is about 20
  minutes, the one after that about 80, and so on. So there are at most five a day about the external ports
  of a host, and five about the internal ones, but the last of them come hours after the traffic. UDP ports
  from 32768 up count as one, `32768-65535/udp`, because calls and the like use another one each time. Only
  51820, that of WireGuard, counts by itself. TCP ports from 32768 up on an internal server also count as
  one, `32768-65535/tcp on 10.1.0.98`, because Windows gives other ones to its services whenever it starts.
* **ASNs, countries and software** are reported about an hour after the connection, all new ones of a
  host together. Those that follow on the same day take 4 hours, and then 16. The Notice has the start of
  the interval, but no server. `conn.log` tells what this host contacted then. Software counts as new if
  its name is, not its version. Mail programs that Zeek only knows from the headers of a message do not
  count at all, because anybody can have written those.
* **How many Notices:** about 10 a day are about volumes and new things, whatever the size of the
  network (`--notices-per-day`). Each field and each kind of new things gets the same share. What some
  have no use for goes to the others: without GeoIP, for example, there are no new countries. The
  program sets the limits itself, by what the last 35 days would have brought. In the first weeks, there
  can be half as many as that, and from the ninth week on it is as many as are wanted. With fewer than
  7 days of learning, there are fewer for longer, because the first days set the limits for the next five
  weeks, and almost everything is new then.
* **Days with many of them:** when many hosts do something unusual on the same day, such as with an
  update, there are more, but no more than 50 about volumes and 50 about each kind of new things. No
  more than 10 of those about volumes are from the same interval. All other hosts share one Notice an
  hour. It says how many there are, and lists 50 of them with what was unusual. When many hosts begin to
  use the same thing, the first five are reported, and the fifth Notice says that there will be no more
  about that today.
* **Beacons** are reported after three hours and at least 12 contacts. Each gap can be up to 50 % shorter
  or longer than the period if that is no more than 15 minutes. With a period of one hour, 88 % of such
  beacons were found within a day, and with two hours 35 %. There can be several connections each time.
  Contacts that are not regular are reported if there is no pause of more than 110 seconds for three hours,
  or if they are at most 20 seconds apart in three of the last four hours. DNS and NTP are never reported,
  and neither is what was already regular while the program learned. If four or more hosts contact a server
  on the same day, one Notice stands for all of them, and says so. Beacons come on top of the 10 a day. A
  host gets one Notice a day for all of its beacons, with up to 50 servers in it. After the 50th Notice of a
  day, there is one every hour that has 50 servers of as many other hosts as it can. Hosts that the
  program has known for longest come first. Those that are left follow an hour later, and the servers that
  are left a day later.

## What it costs

One core is enough for the program. These figures are from one with 2.1 GHz:

* With 5,000 active hosts in the logs of four Zeek processes, an interval of five minutes takes 0.6 s
  and 230 MB of memory (avg 46 kB per host). With 20,000 hosts, it is 3 to 4 s and 610 MB
  (avg 31 kB).
* A million connections take 14 s in Zeek's own format and 21 s as JSON. If hosts contact the same
  servers again and again, it is 25 and 32 s, and each of these pairs of a host and a server takes
  0.7 to 4.2 kB.
* Once an hour, the program looks for beacons. For 500,000 pairs, that takes 5 s if they had 15 contacts
  each, 19 s with 40, and over 4 minutes with 360, which is as many as it remembers. No other lines are
  read meanwhile.
* A row that `--rows` writes has 0.5 kB on average, and twice as much for some hosts. For 1,000 hosts
  that are active all day, that is 150 to 340 MB a day.

Everything that the program remembers has a limit, also if somebody floods it with packets from false
addresses. This is the most that it takes with the defaults. Then all tables are full, all addresses are
IPv6, and all names of software are as long as they can be:

| | Memory | State file |
|---|---|---|
| 20,000 hosts (`--max-hosts`): what is usual, what they used, and what is not complete yet | 3.6 GB (avg 180 kB per host) | 2.5 GB (avg 125 kB) |
| 500,000 pairs (`--max-pairs`): their contacts, and as many beacons that are known | 2.1 GB (avg 4.2 kB per pair) | 2.1 GB (avg 4.3 kB) |
| Everything else | 0.3 GB | 0.1 GB |
| Together | 6.0 GB | 4.7 GB |

With ordinary addresses and names, full tables take 4.8 GB and 2.9 GB. While the state is saved, it takes
twice the room on the disk, because of SQLite's journal. Up to 1 GB of the memory is for the rows that
wait for a process that is behind. If there are more, the program goes on without it, and what it logs
later is judged by itself. Zeek has no limit for the hosts in one interval. Each of them takes about 8 kB
there.

## What it cannot see

* **What was there before:** a host that already did it during the 14 days of learning.
* **New things of a host that has just turned up:** everything it does is new, so one more port is no
  surprise. In a simulated network with 400 hosts, a port that nobody else used was never reported in
  the first week of a host, in half of all cases after two weeks, and always after four. With a tenth
  of the new things in that network, it was always reported after two. Beacons do not depend on that.
* **Connections that stay open,** because Zeek only logs them when they are over, or after five minutes
  without a packet. A shell that stays open for days turns up as a new port after that. It does not if Zeek
  crashes or gets a SIGKILL meanwhile, because the next process does not see how it began. If something is
  sent every minute, it is a single contact and no beacon, but it counts in `long_conns`. If there is nothing
  for more than five minutes at a time, whatever comes next is another contact, so that can be a beacon. It
  only counts if the host opened a connection to the same server and port, or went on with one, on that day
  or the day before. So one that was already open when the program began to learn does not count until the
  host opens another one.
* **New things among many others:** if a host has something new every day that no other host uses, that
  is what is normal for it. One day with many new things only delays what comes after them.
* **Less of a surprise than others:** the fewer Notices are wanted, the more is left out. In a simulated
  network with 400 hosts, a port that nobody else used was always reported with 10 a day, and in half of
  all cases with one a day.
* **Tunnels over high UDP ports,** except for WireGuard's, from a host that already used one of these
  ports, for calls for example.
* **Services that begin to speak by themselves:** if a host sends UDP from a port below 32768 on which others
  contacted it that day or the day before, that looks like a late answer. It is no new port, whatever port
  it goes to. From a port such as 53 or 443, it is no beacon either.
* **New services:** a host that begins to accept connections on another port. It only counts for those
  who connect to it.
* **Rare contacts:** those more than four hours apart, or more than an hour and a half if the
  computer is off at night.
* **Beacons that use another server or port each time:** a beacon has to come back to the same address,
  port and protocol. Another port each time turns up as new ports, with the limits above, and another
  address only if it brings a new ASN, a new country or an unusual volume.
* **Who else has a beacon to a server that many contact:** the one Notice names the first host only.
  Look in `conn.log` for the others. If one of them already did that while the program learned, as
  with the cloud service of an antivirus program, malware that uses the same service is not reported.
* **Some beacons in very large networks:** the program can watch 500,000 pairs of a host and a server
  that it contacts again and again. In a university network, there are 45 of them for each host, so that
  is enough for 11,000 hosts. If there are more, the pairs go first that had no contact for three times as
  long as usual, and then those with the fewest contacts. Beacons go on, so most of them stay. With the
  hosts of that network and a sixth of the room that they need, the program still found the beacons of 79
  hosts instead of 87. The first ones to be missed have an hour or more between two contacts, or are from
  computers that are on for less than three hours a day. The program warns on each day on which a pair
  has to go.
* **Beacons behind very many other contacts:** if there are more than 3.4 million new pairs of a host
  and a server between two contacts, the second one counts as the first. For a beacon every four hours,
  that takes 230 new pairs a second, and for one every five minutes 11,000. A fast scan of the Internet
  from your network can do that. Contacts of pairs that are not new also hide a beacon if there are more
  than 500,000 of them, real or not, for each of its own. For one every ten minutes, that is 800 a second,
  and no less for one that comes more often.
* **Beacons among many made-up ones:** somebody can send packets from false internal addresses that look
  like beacons. After the 50th Notice of a day, an hourly one lists 50 hosts, and those that the program has
  known for longest come first. So new addresses do not delay the beacon of a host that was there before
  them. A host that turns up after them has to wait: with 500 new ones every 3.6 hours whose connections came
  about, its beacon was named after 49 hours instead of 4. If its own connections never come about, that did
  not happen within a week. Made-up beacons of real hosts that were there for longer come first, too: with
  300 of these, it was 28 hours.
* **Beacons that make many connections each time:** of 416 patterns with 1 to 12 connections each time, four
  were never found. They have 12 connections half a minute apart, every half hour or less often. With
  8 or more that are further apart, it can take twice as long as with one. The period in the Notice can be
  that of the connections then.
* **Fast beacons whose connections are spread over several Zeek processes,** if half of them are in a log
  that is more than two hours behind. With 10 to 25 seconds from one contact to the next, it can then take
  longer than a day until one is reported. With a quarter of them in that log, it was four hours at most.
* **Servers next to known ones:** if a host has a beacon to a server, another one in the same /24
  (IPv6: /64) and on the same port is not new, and neither is another UDP port of the same server. If
  many hosts contact both, one Notice stands for both.
* **Who contacted whom, in some cases with UDP:** Zeek takes the side with a port such as 53 or 443
  (`likely_server_ports`) for the server, whoever sent the first packet. The program puts that right for ports
  and beacons, but there are no new countries and ASNs if a host contacts others from such a port. If the
  answer of a DNS or NTP server gets to the sensor before the question, the host counts as the server.
* **Whether a UDP service is a client:** if it sends something more than a minute after the last packet, Zeek
  takes that for a new connection. So somebody outside who gets a service to do that can cause a Notice about
  a beacon or a new country. Malware that contacts others from the port of its own service looks the same, so
  it counts.
* **A server that answers a SYN with a SYN** instead of a SYN-ACK. Zeek makes two connections of that, and
  its port is not reported as new. A beacon, the country and the bytes still are.
* **Who really sent a packet:** it counts for the host whose address it has. Zeek also looks into tunnels. If
  the sensor sees GRE, VXLAN, Geneve, GTP, Teredo or IP-in-IP packets from outside, their sender can have put
  any internal address in them. A DHCP request from outside can give an address software that it does not
  have. If your network does not use tunnels, this stops Zeek from looking into them (6.0 and later).
  `Tunnel::max_depth = 0` does not.

  ```
  redef Analyzer::disabled_analyzers += {
      PacketAnalyzer::ANALYZER_IPTUNNEL, PacketAnalyzer::ANALYZER_GRE,
      PacketAnalyzer::ANALYZER_VXLAN, PacketAnalyzer::ANALYZER_GENEVE,
      PacketAnalyzer::ANALYZER_GTPV1, PacketAnalyzer::ANALYZER_TEREDO,
      PacketAnalyzer::ANALYZER_AYIYA,
  };
  ```
* **Whoever is not a host** to the program: addresses that never open a connection, and for ports and
  beacons also those that are not in `Site::local_nets`. If you monitor other networks, add them there.
* **The host behind an address:** if another device gets the address, it also gets its past. IPv6
  addresses with a random end, which computers change every day, are one host if they are in the same
  /64. If hosts reach the outside through a proxy, their own contacts are all with the proxy.
* **Bytes that Zeek does not count:** those in a RST, and those of protocols other than TCP, UDP and ICMP,
  such as IPsec without UDP. Of these, at most the packets count.
* **Traffic with a wrong time,** such as 1970. The program does not judge rows that are more than a
  day older than others, and leaves such connections out. If the clock of the sensor was ahead for a
  while, the program goes on with what it knew before. If that was by more than five weeks, or by more
  than the program had learned so far, learning starts over.

Weekends are always Saturday and Sunday. And as the program goes by local time, a job with a fixed
time in UTC moves by an hour when the clocks change, and can be reported then.

## Suppressions

`--suppressions FILE` has what is not to be reported. An entry is what a Notice has in the field
`sub`. It can begin with a host or a network, have a range of ports, and be for the ports of some servers
only. Changes take effect at once, also for what waits for the next Notice.

```
# Google
ext_asn=15169
10.1.2.3|ext_country=IE
10.1.0.0/16|int_port=8000-8099/tcp
int_port=22/tcp on 10.1.1.5
ext_port=1-65535/tcp on 192.0.2.0/24
software=HTTP::BROWSER_curl
beacon=192.0.2.9:8443/tcp
10.1.2.3|beacon=192.0.2.10
10.1.2.3|unusual=out_orig_bytes_sent
```

The names before the `=` are `ext_port`, `int_port`, `ext_asn`, `ext_country` and `software` for what is
new, `beacon` and `unusual`. If a Notice is about several things, `sub` has all of them, separated by a
comma and a space, and an entry can have that, too. The same goes for several hosts, as in
`10.1.2.3|beacon=192.0.2.9:443/tcp, 10.1.2.4|beacon=192.0.2.10:443/tcp`. Ports that count as one can only
be suppressed together, such as `32768-65535/udp`. In the names of software, `?` stands for commas and
for what cannot be printed. The program warns about entries that mean nothing. It goes on learning what
is suppressed, so that is known by the time an entry is taken out again.

## How well it does on your network

After some weeks, this replays the rows and prints for every field how much a host would have had
to do to be reported, and how many Notices a day there would have been:

```
netbase-learn compare /var/log/netbase-learn/netbase.log
```

`--model` compares ways to tell what a host is expected to do: `usual` is what the program uses,
`none` only knows the most that a host did in the last 35 days, and `arf` is an Adaptive Random
Forest, which needs `pip install river`. `ROADMAP.md` has what they found in public data. If
`Netbase::obs_interval` is not 5 minutes, say so with `--interval`.

A million rows take about a minute for each model, but almost two hours for `arf`. These are the
rows of 100 hosts and 35 days, so take only some hosts of a large network.

`compare` only knows volumes. New ports and beacons can be tried with the `conn.log` of the last
weeks, before the program runs on the sensor. This prints the Notices that there would have been in
the time after the first 14 days, or less with `--learn-days`. At the end come those that would have
had to wait for the next hour or day. It takes one file for each Zeek process, in Zeek's own format or
as JSON, with the oldest connections first:

```
zcat /var/log/zeek/1/conn.*.log.gz >1.log
zcat /var/log/zeek/2/conn.*.log.gz >2.log
netbase-learn run --once --notices-per-day 3 --conn 1.log --conn 2.log
```

Here, new ports get all the Notices that are wanted. On the sensor, they share them with everything that
is not in `conn.log`, so a small number such as 3 comes closer to what you would get there.

The service can go on with what the program learned from these logs, on a new sensor as well as after an
update. It then reports new ports and beacons from the first day on, and everything else after 14 days,
or at once if you also have old `netbase_parts.log` files (`--parts`). Start the service once, so that its
directories are there, and put the logs where its account can read them. Then:

```
systemctl stop netbase-learn
rm /var/lib/netbase-learn/state.db
runuser -u zeek -- netbase-learn run --once --state /var/lib/netbase-learn/state.db \
    --conn 1.log --conn 2.log
systemctl start netbase-learn
```

# Deployment

Netbase works in a single Zeek process, in a cluster, and in several processes that know
nothing of each other. `ROADMAP.md` has a table of what each of them supports so far.

## Installation

Use `zkg install`, or copy this repository to `site/packages/netbase`. In the second case, all lines
to load it begin with `packages`: `@load packages/netbase` and `@load packages/netbase/parts`.

The observations go to `netbase.log`, and what `netbase-learn` finds goes to a `notice.log` of its own.
If only selected logs are shipped to your SIEM, add both to the list. Netbase raises only one Notice
in Zeek itself, about [packets with a wrong time](#packets-from-files-and-fifos).

## Several processes without a cluster

A sensor can run several independent Zeek processes that each get a part of the traffic, from
AF_PACKET fanout or through a FIFO. In that topology each of them sees only a slice of a given
host's traffic and writes a row of its own for it. So **merge the rows** before you compare any
numbers, because those of a single process are only a fraction of the host's true totals:

* `netbase-learn run --rows` does that all the time, see
  [Detection and Tuning](#detection-and-tuning). `netbase-learn merge FILE...` does it
  once, with the `netbase_parts.log` of all processes. Counts that are 0 are left out. The rest is
  what a single process would have logged, except for `updated_software`: a process only knows the
  versions that it saw itself, so each of them can report the same update, one later than the other.
* From `netbase.log` alone, only the counts of connections, bytes and packets add up. Averages and
  the numbers of *unique* values (`ext_port_cnt` and the like) do not: two processes that each saw
  10 external ports saw between 10 and 20 of them together. `netbase_parts.log` has the ports
  themselves.

`netbase-learn` reads the logs of all processes, so it knows all that a host does, and reports it once.

Both directions of a connection have to reach the same process, or Zeek takes them for two
connections that never came about. Then there are no Notices about new ports, for example. This
counts those that turned up in more than one process, from logs in Zeek's own format, and should
print 0:

```
for log in zeek-*/conn.log; do
    zeek-cut proto id.orig_h id.orig_p id.resp_h id.resp_p <$log |
        awk '{ a = $2 " " $3; b = $4 " " $5; print $1, (a < b ? a " " b : b " " a) }' | sort -u
done | sort | uniq -d | wc -l
```

## A cluster whose workers read pcaps

The workers of a cluster can read their parts of the traffic from files or FIFOs. The rows are
the same as those of a single process that reads everything. `netbase-learn` reads the logs of the
manager or logger.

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
  tries again after a minute. With `ZEEK_DEFAULT_CONNECT_RETRY=1` in the environment of all nodes, it is a
  second. Let the workers wait for the proxies (Zeek 6.0 and later):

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

* **Time:** the rows go by the time in the packets, however fast the workers read them. The proxies
  log an interval once all workers are past its end. They do not wait for one that has been quiet
  for the length of an interval, and for none if there are more than 50,000 open observations
  (`Netbase::max_open_observations`, about 8 kB each). What comes later than that goes into
  further rows of the same interval, which `netbase-learn merge` puts together. A worker of a cluster
  does not exit at the end of its pcap. Stop the workers then, or the last interval is only logged
  after they have been quiet for that long.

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
* **Quiet FIFOs:** without packets, time stands still for Zeek. An interval is only logged once there
  are packets from after its end, and then a few hosts at a time.
* **Stopping:** Zeek logs the open intervals at the end of its input, and on a SIGTERM while
  packets come in. It does not react to a SIGTERM while it waits for a packet, so end the program
  that writes to the FIFO first. The next section tells what a SIGKILL costs.

## Restarts

What `netbase-learn` knows is in a file of its own, so it outlives every restart. If Zeek ends on a
SIGTERM, all that is missing is what passes until it is back.

A new Zeek process starts the logs in its directory over. The program looks for new lines four times a
second, so it has usually read the old ones by then, even with 20,000 hosts in the open interval. If both
end, such as with the machine, the program has to be the last one, and reads the logs once more. `Before=`
in the service above does that. To rotate the logs does not help, because Zeek writes its last lines after
that.

If something crashes or gets a SIGKILL, this is missing, too:

| | Volumes, ASNs, countries and software | New ports and beacons |
|---|---|---|
| A process without a cluster | What it saw since the interval began, and what it had not logged yet of the one before | Connections that ended in the last 6 seconds |
| A worker | The last 6 seconds | Connections that ended in the last 6 seconds |
| A proxy | What it had of the open interval, which is that of some of the hosts | Nothing |
| The manager or logger | What it got in the last seconds | What it got in the last seconds |
| All of a cluster | The open interval | Connections that ended in the last 6 seconds |
| `netbase-learn` | Nothing | Nothing |

All intervals that begin later are complete.

* **Connections that go on after the restart** are others for the new process, so after a SIGTERM they count
  twice. It does not see how they began, and can take the server for the client. For TCP, Netbase puts that
  right if the port of the server is below 32768 and that of the client is not. `conn.log` still has them the
  wrong way round. They are no new ports in any case. With UDP, `32768-65535/udp` can turn up as a new port
  of the server, if no other connection to it ended on that day or the day before.
* **The program** goes on where it stopped, also in a log that was rotated in the meantime. If it was away for
  more than five weeks, learning starts over.
* **Another machine** can take over with a copy of the state file. Its logs can be in other places. Stop the
  program before you copy the file, because you could otherwise get one that is half written. We tried that
  with 20 days of a smart home, after 10, 11, 12 and 13 of them. The second machine wrote all but two at most
  of the 116 to 137 Notices that a single one would have written after that moment. Without the file, it was 8
  to 44. `ROADMAP.md` has what is missing for
  [two machines that take over from each other](ROADMAP.md#3-state-that-outlives-the-machine-).

# Testing

```
cd testing
btest -d
```

The checkout has to be called `netbase`.
