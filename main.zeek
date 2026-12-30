#! This script defines the core components of Netbase.  

@load base/frameworks/notice
@load base/utils/directions-and-hosts 
# @load user_custom/flow_labels   # Add me later... 

# Define module namespace
module Netbase;

# Declare exports 
export {
    ## The netbase log stream identifier. 
    redef enum Log::ID += { LOG };
    
    ## Add PCR to the conn log (Conn::Info record)
    redef record Conn::Info += {
        pcr: double &log &optional;
    };

    ## The record type that defines the fields in the log stream as well 
    ## the observables that are being tracked for each monitored host. 
    type observation: record {
        address: addr &log &optional;
        ## The interval, by the time in the packets.  It is shorter than obs_interval if the
        ## packets started or ended in the middle of it.
        starttime: time &log &optional;
        endtime: time &log &optional;
    } &redef;

    ## Amount of time observations are tracked before being written to the log, by the time in
    ## the packets.  Intervals start at multiples of it, so that they are the same for all hosts
    ## and in all Zeek processes.
    const obs_interval: interval = 5 mins &redef;

    ## Table for housing running observations for monitored IP addresses.  The observations
    ## table is distributed across proxy nodes in the cluster using the data partitioning API.
    ## This is the table of the interval that the add_observables event at hand belongs to.
    ## There can be several open intervals, for example while some workers of a cluster are ahead
    ## of others in the pcaps they read.
    global observations: table[addr] of observation = table();

    ## The number of observations in all intervals that are still open.
    global open_observations: function(): count;

    ## If there are more open observations than this, a proxy does not wait any longer for the
    ## workers that are behind the others.  What it still gets from them for an interval that it
    ## has already logged goes into further rows.  An observation takes about 8 kB of memory.
    const max_open_observations = 50000 &redef;

    ## Event executed when preparing an observation for logging. 
    global log_observation: event(p: Netbase::observation);

    ## Event executed when an observation is written to the log, e.g. 
    ## by calling the Log::write function.  
    global write_obs_log: event(p: Netbase::observation);

    ## Type for sharing observed attributes and behaviors (observables)
    ## with the aggregation nodes, typcially proxies in a cluster. 
    type observable: record { 
        ## The name of the observable. This is a unique descriptor that 
        ## should match any fields added to the observations record.  The 
        ## observable name is what is used to bind the script logic that makes
        ## the observation with the name of the behavior or attribute that is 
        ## being tracked by netbase.  Everything is in the name, so take care 
        ## to make sure names are concise, easy to understand and follow a 
        ## consistent convention that makes ingest and analysis easier downstream. 
        name: string;
        ## The optional value of the observable.  Optional because not every 
        ## observable is meant to track unique instances of a data point as it relates
        ## to monitored IP addresses.  Use the val field to supply unique instances of 
        ## a thing along with the name of the observable.  Values should be cast as a 
        ## string type for transport and can be later converted back to their original 
        ## type as needed. 
        val: string &optional;
    };
    
    ## Record for calculating and storing number stats
    type numstats: record {
        cnt: count &default=0;
        min: double &optional;
        max: double &optional;
        sum: double &optional;
        avg: double &optional;
    };

    ## Function for updating an numstats record based on the provided value 
    global update_numstats: function(rec: numstats, val: double): numstats;

    ## Function for publishing observables to the proxy pool. Used in Netbase modules
    ## to ensure consistent hanlding of observables.  They belong to the interval that ts is in.
    ## Without ts, that is the time of the current packet, which only a worker knows.
    global SEND: function(ip: addr, obs: set[observable], ts: time &default=double_to_time(0.0));

    ## Reusable table type for temporary storage of observables within event handlers.
    ## The observables table is typically instantiaded as a local variable, then used 
    ## to accumulate all observables for monitored IP's, for a given event.  Once the 
    ## event handler completes, the keys in the table (IP's) and values (set of observables) 
    ## are passed to the SEND function for publishing to the proxy pool. 
    ##
    ## The intent is to minimize overlapping/redundant transmissions of observables
    ## related to a given connection, reducing strain on the Broker comms
    ## and processing load on proxies.  
    type observables: table[addr] of set[observable];

    ## Hook used by netbase modules to customize fields in the observation entry after 
    ## it has been added to the observations table.  This hook is not frequently needed
    ## as observation record fields can be declared with a default initialization value
    ## (e.g. an empty set). 
    global customize_obs: hook(ip: addr, observations: table[addr] of observation);

    ## Event used by publish_hrw to invoke handling on the receiving node.  Handlers that do not
    ## need the time can leave it out, but have to give the other parameters these names.  To raise
    ## this event, call SEND.
    global add_observables: event(ip: addr, obs: set[observable], ts: time);
    global add_observables: event(ip: addr, obs: set[observable]);

    ## Event by which a worker tells the proxies how far it is in its packets, and whether that
    ## was the last one.
    global worker_at: event(name: string, at: time, done: bool, hops: count);

    ## Event executed when the observations of all intervals before this time have been logged.  Only
    ## a worker of a cluster that was quiet for the length of an interval, and then goes on with older
    ## packets than the other workers, can still add to them.
    global intervals_done: event(until: time);

    ## Addresses that never belong to a host, although they might fall within monitored
    ## networks: unspecified, multicast and broadcast.  The broadcast address of a subnet,
    ## such as 10.1.0.255, has to be added here if it should not count as an internal peer.
    const non_host_addrs: set[subnet] = {
        0.0.0.0/32, 224.0.0.0/4, 255.255.255.255/32, [::]/128, [ff00::]/8
    } &redef;

    ## List of subnets that contain critical assets.  Hosts or subnets defined in the list
    ## will be monitored in addition to those that match the monitoring mode. 
    ## Values are of type subnet but individual IP addresses can be 
    ## defined using a /32 mask: ex. 192.168.10.1/32   
    global critical_assets: set[subnet] = set() &redef;

    ## Enum that defines the available monitoring modes.  Observations will be made and 
    ## logged for IP's that match this type.
    type mode: enum {
        ## Make observations for any IP within Site::private_address_space, i.e. the
        ## RFC 1918 ranges and other address space that is not globally reachable.
        PRIVATE_NETS,
        ## Make observations for any IP within a Site::local_nets subnet. 
        LOCAL_NETS,
        ## Make observations for any IP within a Site::local_nets or Site::neighbor_nets subnet.
        LOCAL_AND_NEIGHBORS
    };

    ## The monitoring mode Netbase is using to make and log observations.  Refer to Netbase::mode
    ## for more information. 
    const monitoring_mode: Netbase::mode = LOCAL_NETS &redef;

    ## Function to determine if observations should be made for the given IP address. 
    global is_monitored: function(ip: addr): bool;

    ## Function to determine if one of the two sides of a connection is a monitored host that has sent
    ## something.  Anybody can send a packet to an address that nobody uses: without this check, a
    ## scan of an empty network would create an observation for each address in it.
    global is_active: function(ip: addr, c: connection): bool;

    ## Function to determine if a peer counts as internal. Monitored hosts do, even those
    ## outside of Site::local_nets.
    global is_internal: function(ip: addr): bool;

    ## Whether the originator of a connection looks like its server.  If Zeek does not see how a TCP
    ## connection begins, it takes the side that it sees first for the originator, unless that has a
    ## port in likely_server_ports.  That is so for all that are open when Zeek starts, and for those
    ## that go on after a break of tcp_inactivity_timeout.  Here, a side with a port below 32768 is
    ## the server of one above.  Zeek also exchanges the sides if the first DNS message is an answer.
    global is_reversed: function(c: connection): bool;

    ## Whether the client of a connection contacted the server, as far as that can be seen.  Anybody can
    ## make a host send something, with a packet that it refuses or that one of its services answers.  If
    ## that comes from a port in likely_server_ports, Zeek takes the host for the originator.
    global is_contact: function(c: connection): bool;

    redef enum Notice::Type += {
        ## The time in the packets ran ahead of the clock of the machine, by more than
        ## Netbase::max_clock_lead.
        Clock_Ahead
    };

    ## How far the time in the packets may be ahead of the clock of the machine. Zeek takes its
    ## own time from the packets and never sets it back. After a single packet from the far
    ## future, for example from a damaged capture file, all others seem to be long overdue, and
    ## Zeek takes every one of them for a connection of its own until it is restarted. Netbase
    ## raises a notice as soon as that concerns a monitored host, and makes no more observations
    ## from such packets.
    const max_clock_lead: interval = 5 mins &redef;

    ## Whether the packets are too far ahead of the clock.
    global is_clock_ahead: function(): bool;

    ## The time to log things with: that of the packets, or the clock while they are too far
    ## ahead of it.
    global log_time: function(): time;

    ## Function to calculate PCR using the provided counts which are presumably 
    ## originator bytes (o) and responder bytes (r)
    global calc_pcr: function(o: count, r: count): double;

    ## The payload that one side of a connection sent.  For TCP, Zeek takes it from the sequence
    ## numbers, so that it is right even if packets are missing.  But a few packets with odd numbers
    ## look like many GB.  So it counts only as long as it is not far above what Zeek saw, or knows
    ## that it missed.
    global bytes_sent: function(c: connection, by: endpoint): count;
}

function is_clock_ahead(): bool
    {
    return network_time() - current_time() > max_clock_lead;
    }

function log_time(): time
    {
    return is_clock_ahead() ? current_time() : network_time();
    }

# Set once there was a notice about the clock.
global clock_reported = F;

function report_clock()
    {
    if ( clock_reported )
        return;

    clock_reported = T;
    NOTICE([$note=Clock_Ahead, $ts=current_time(), $identifier=cat(getpid()),
            $msg=fmt("Packets have set Zeek's time to %s UTC, ahead of the clock, and it never goes back. This process now takes every packet for a connection of its own, so Netbase stops observing here. Restart it.",
                     strftime("%Y-%m-%d %H:%M:%S", network_time())),
            $sub=fmt("process %d", getpid())]);

    # Zeek empties its buffers from time to time, but there is no time that passes any more.
    Log::flush(Notice::LOG);
@ifdef ( Broker::flush_logs )
    Broker::flush_logs();
@endif
    }

@if ( Cluster::is_enabled() && Cluster::local_node_type() == Cluster::WORKER )
global tell_time: function(done: bool);

# When this worker last told the proxies how far it is, by the clock.
global told_time = double_to_time(0.0);
@endif

function SEND(ip: addr, obs: set[observable], ts: time)
    {
    if ( is_clock_ahead() )
        {
        report_clock();
        return;
        }

@if ( Cluster::is_enabled() && Cluster::local_node_type() == Cluster::WORKER )
    # It can take longer to read packets from a file than it took to capture them. The proxies must
    # not think that this worker is gone.
    if ( current_time() - told_time > obs_interval / 5 )
        tell_time(F);
@endif

    if ( ts == double_to_time(0.0) )
        ts = network_time();
    else if ( ts - current_time() > max_clock_lead )
        # From a worker whose clock is ahead. It reports that itself.
        return;

    # Software::register runs on a proxy, the one that all other observables of the host go to
    # as well. They have to stay there: publish_hrw never picks the node it is called on, so
    # another proxy would start a second observation of the same host.
    if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::PROXY )
        Cluster::publish_hrw(Cluster::proxy_pool, ip, add_observables, ip, obs, ts);
    else
        event Netbase::add_observables(ip, obs, ts);
    }

# Event called when its time to write an observation to the log stream. 
# Any handlers that need to modify the record before it is logged, should set a higher 
# priority level 
event log_observation(obs: observation) &priority=-10
    {
    # Write the IP observation log entry. Only proxies do this in a cluster   
    @if ( ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::PROXY )
        Log::write(Netbase::LOG, obs);
    @endif
    }

## Function to determine if observations should be made for a given IP
function is_monitored(ip: addr): bool
    {
    if ( ip in non_host_addrs )
        return F;

    switch monitoring_mode {
        case PRIVATE_NETS:
            if ( ip in Site::private_address_space )
                return T;
            break;
        case LOCAL_NETS:
            if ( ip in Site::local_nets)
                return T;
            break;
        case LOCAL_AND_NEIGHBORS:
            if ( ip in Site::local_nets || ip in  Site::neighbor_nets )
                return T;
            break;
    }

    # Now check if its a critical asset  
    if ( ip in critical_assets )
        return T;
    
    return F;
    }

# Zeek marks with a "^" that it has exchanged the sides of a connection.  If it gets the SYN-ACK before the
# SYN, that puts them right.
function get_history(c: connection): string
    {
    return sub(c$history, /^Hs\^/, "Sh");
    }

function is_active(ip: addr, c: connection): bool
    {
    if ( ! is_monitored(ip) )
        return F;

    # Only TCP and UDP have a history.
    local history = get_history(c);
    if ( ip != c$id$orig_h )
        return /[a-z\^]/ in history || (c$resp?$num_pkts && c$resp$num_pkts > 0);

    # The first packet comes from the originator, unless there is a "^".  What the originator sends is in
    # uppercase after that, and in lowercase before it.  An X is not a packet.
    if ( /\^/ !in history || /[a-z].*\^|\^.*[A-W]/ in history )
        return T;

    # No letter is there twice.  If the DNS analyzer has exchanged them, a D before that is from the other
    # side, and hides those of this one.  The packet at which it does that counts for the wrong side, too.
    return get_port_transport_proto(c$id$orig_p) == udp && c$orig?$num_pkts && c$orig$num_pkts > 1;
    }

function is_internal(ip: addr): bool
    {
    return Site::is_local_addr(ip) || is_monitored(ip);
    }

# Whether a program gets a port like this one if it does not care which, and the other one is that of a
# service.
function is_client_port(p: port, other: port): bool
    {
    return port_to_count(p) >= 32768 && port_to_count(other) < 32768;
    }

function is_reversed(c: connection): bool
    {
    # Zeek's DNS analyzer exchanges the sides if the first message is an answer.  Until then, it had them
    # right, unless somebody asked the whole network.  Such answers go from and to the same port.
    local history = get_history(c);
    if ( /.\^/ in history )
        return c$id$orig_p != c$id$resp_p || ! is_internal(c$id$orig_h) || ! is_internal(c$id$resp_h);

    # With a SYN of the originator or a SYN-ACK of the responder, it is not.  A responder that only sent
    # a RST was scanned.
    if ( get_port_transport_proto(c$id$orig_p) != tcp || /[Sh]/ in history || /[adf]/ !in history )
        return F;

    # Zeek 5 leaves it at that if a connection begins with a SYN-ACK.
    return /H/ in history || is_client_port(c$id$resp_p, c$id$orig_p);
    }

# The types in IPv4 and IPv6.  Zeek has them in the place of the port.
const icmp_errors = set(1/icmp, 2/icmp, 3/icmp, 4/icmp, 5/icmp, 11/icmp, 12/icmp);

function is_contact(c: connection): bool
    {
    local proto = get_port_transport_proto(c$id$orig_p);

    if ( proto == icmp )
        return c$id$orig_p !in icmp_errors;

    local history = get_history(c);
    if ( proto == tcp && /S/ in history )
        return T;

    # Otherwise, the client has to have sent the first packet that Zeek saw, and not only to refuse
    # something.  It was the responder if there is a "^".
    local reversed = is_reversed(c);
    if ( /^[\^R]/ in history || (/\^/ in history) != reversed )
        return F;

    # Without the SYN, it can be a scan, or a connection that was idle for so long that Zeek had forgotten
    # it.  Only the ports say which side began that.
    local client = reversed ? c$id$resp_p : c$id$orig_p;
    local server = reversed ? c$id$orig_p : c$id$resp_p;
    return proto != tcp || is_client_port(client, server);
    }

# Update stats for a given number value
function update_numstats(rec: numstats, value: double): numstats
    {
    # increment the sample count
    rec$cnt += 1;

    if ( rec?$sum )
        rec$sum += value;
    else
        rec$sum = value;
    
    # update the running average
    rec$avg = rec$sum / rec$cnt;

    # check if new min
    if ( rec?$min )
        {
        if (value < rec$min)
            {
            rec$min = value;
            }    
        }
    else
        rec$min = value;
    
    # or if new max
    if ( rec?$max )
        {
        if (value > rec$max)
            {
            rec$max = value;
            }
        }
    else 
        rec$max = value;

    return rec;
    }

# Function to calculate PCR given two numbers (presumably byte counts)
# we're not doing any safety checks so caller must ensure valid 
# args are supplied. 
function calc_pcr(o: count, r: count): double
    {
    local n = (o + 0.0) - (r + 0.0);
    local d = (o + 0.0) + (r + 0.0);

    return ( n / d );
    }

function bytes_sent(c: connection, by: endpoint): count
    {
    if ( by?$num_bytes_ip && by$size > 10 * by$num_bytes_ip + c$conn$missed_bytes )
        return by$num_bytes_ip;

    return by$size;
    }

# Add pcr to all connections where data was exchanged 
event connection_state_remove (c: connection) &priority=3 
    {
    if ( ! c$orig?$size || ! c$resp?$size )
        return;

    local from_orig = bytes_sent(c, c$orig);
    local from_resp = bytes_sent(c, c$resp);
    if ( from_orig > 0 || from_resp > 0 )
        c$conn$pcr = calc_pcr(from_orig, from_resp);
    }

@if ( ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::PROXY )
# The observations of all open intervals, by the start of the interval.
global open_intervals: table[time] of table[addr] of observation = table();

# How far the workers are in their packets, and when they said so by the clock of this node. A
# process without a cluster is its own worker.
type progress: record {
    at: time;
    heard: time;
};
global workers: table[string] of progress = table();
global heard_of_workers = F;

# The first and the last time that there were packets.
global first_packet = double_to_time(0.0);
global last_packet = double_to_time(0.0);

# All workers have passed this time.
global passed = double_to_time(0.0);

# Whether there is a log_intervals event on its way.
global logging = F;

# Up to when there was an intervals_done.
global done_until = double_to_time(0.0);

# The start of the interval that a time is in.
function interval_start(t: time): time
    {
    local len = interval_to_double(obs_interval);
    return double_to_time(floor(time_to_double(t) / len) * len);
    }

function open_observations(): count
    {
    local n = 0;
    for ( start, hosts in open_intervals )
        n += |hosts|;
    return n;
    }

function saw_packets(at: time)
    {
    # From a worker that ended before it had any
    if ( at == double_to_time(0.0) )
        return;

    if ( first_packet == double_to_time(0.0) || at < first_packet )
        first_packet = at;
    if ( at > last_packet )
        last_packet = at;
    }

# Function to start observing for the provided IP. 
function start_obs(ip: addr, start: time)
    {
    if ( Netbase::is_monitored(ip) )
        {
        observations[ip] = [$address=ip,$starttime=start];

        # Hook for allowing other scripts to modify the observation 
        # table. Mainly so scripts can initialize any 
        # set fields they are using 
        hook Netbase::customize_obs(ip, observations);
        }
    }

# High priority handler to ensure the IP observation record exists in the table before 
# any new values are stored. 
event Netbase::add_observables(ip: addr, obs: set[observable], ts: time) &priority=100
    {
    local start = interval_start(ts);
    if ( start !in open_intervals )
        open_intervals[start] = table();
    observations = open_intervals[start];

    if ( ip !in observations ) 
        {
        Netbase::start_obs(ip, start);
        }  

    saw_packets(ts);
    }

function close_obs(obs: observation)
    {
    obs$endtime = obs$starttime + obs_interval;
    if ( last_packet < obs$endtime )
        obs$endtime = last_packet;
    if ( first_packet > obs$starttime )
        obs$starttime = first_packet;

    # Event for handling by other scripts to update fields 
    # before the observation is logged 
    event Netbase::log_observation(obs);
    }

# The start of the first open interval. There has to be one.
function first_interval(): time
    {
    local first = last_packet;
    for ( start in open_intervals )
        {
        if ( start < first )
            first = start;
        }
    return first;
    }

# Log the intervals that are over. They end for all hosts at the same time, so this does it bit by
# bit, and Zeek takes care of packets in between. With 3000 hosts, that takes a tenth of an interval,
# with 50000 half of it.
event log_intervals()
    {
    local start = |open_intervals| > 0 ? first_interval() : passed;
    local too_many = |open_intervals| > 1 && open_observations() > max_open_observations;
    if ( start + obs_interval > passed && ! too_many )
        {
        logging = F;
        if ( interval_start(passed) > done_until )
            {
            done_until = interval_start(passed);
            event Netbase::intervals_done(done_until);
            }
        return;
        }

    local hosts = open_intervals[start];
    # With netbase_parts.log, a host takes about 0.2 ms.
    local at_once = |hosts| / 250 + 25;
    local some: vector of addr = vector();
    for ( ip in hosts )
        {
        some += ip;
        if ( |some| == at_once )
            break;
        }

    for ( i in some )
        {
        close_obs(hosts[some[i]]);
        delete hosts[some[i]];
        }

    if ( |hosts| == 0 )
        delete open_intervals[start];

    # No breaks if the next interval is over, too, if there are too many hosts to wait, or if the
    # time does not go on any more.
    if ( start + 2 * obs_interval <= passed || too_many || is_clock_ahead() )
        event log_intervals();
    else
        schedule obs_interval / 1000 { log_intervals() };
    }

# An interval is over once all workers have passed its end. This does not wait for a worker that has
# been quiet for the length of an interval: it may have no packets to read, or be gone.
function look_at_workers()
    {
    # A proxy that has just started can have observations before it knows how far the workers are.
    if ( ! heard_of_workers || last_packet == double_to_time(0.0) )
        return;

    passed = interval_start(last_packet) + obs_interval;
    for ( name, worker in workers )
        {
        if ( worker$at < passed && current_time() - worker$heard <= obs_interval )
            passed = worker$at;
        }

    if ( ! logging )
        {
        logging = T;
        event log_intervals();
        }
    }

event Netbase::worker_at(name: string, at: time, done: bool, hops: count)
    {
    # Observables of software get here by way of up to three more events, because the software
    # framework compares versions on the proxies. This must not overtake them.
    if ( hops < 3 )
        {
        event Netbase::worker_at(name, at, done, hops + 1);
        return;
        }

    if ( ! heard_of_workers )
        {
        # The others may only be about to start.
        heard_of_workers = T;
        for ( node, info in Cluster::nodes )
            {
            if ( info$node_type == Cluster::WORKER )
                workers[node] = [$at=double_to_time(0.0), $heard=current_time()];
            }
        }

    if ( done )
        delete workers[name];
    else
        workers[name] = [$at=at, $heard=current_time()];

    saw_packets(at);
    look_at_workers();
    }

# From a worker that crashed. What it said before can still be on its way, so this gets in line.
event Cluster::node_down(name: string, id: string)
    {
    if ( Cluster::nodes[name]$node_type == Cluster::WORKER )
        event Netbase::worker_at(name, double_to_time(0.0), T, 0);
    }

# Log the observations that are still open when Zeek shuts down, or the last interval of every host
# would be lost.
event zeek_done()
    {
@if ( ! Cluster::is_enabled() )
    if ( ! is_clock_ahead() )
        saw_packets(network_time());
@endif

    while ( |open_intervals| > 0 )
        {
        local start = first_interval();
        for ( ip, obs in open_intervals[start] )
            close_obs(obs);
        delete open_intervals[start];
        }

    if ( last_packet > double_to_time(0.0) )
        {
        done_until = last_packet;
        event Netbase::intervals_done(done_until);
        }
    }
@else
function open_observations(): count
    {
    return 0;
    }
@endif

@if ( ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::WORKER )
# The time of the packets when it was last all right.
global last_good_time = double_to_time(0.0);

# Tells how far this process is in its packets, and whether there will be no more observations.
function tell_time(done: bool)
    {
@if ( Cluster::is_enabled() )
    told_time = current_time();
@endif

    if ( is_clock_ahead() )
        done = T;
    else
        last_good_time = network_time();

@if ( ! Cluster::is_enabled() )
    event Netbase::worker_at(Cluster::node, last_good_time, done, 0);
@else
@ifdef ( Cluster::publish )
    Cluster::publish(Cluster::proxy_topic, Netbase::worker_at, Cluster::node, last_good_time, done, 0);
@else
    Broker::publish(Cluster::proxy_topic, Netbase::worker_at, Cluster::node, last_good_time, done, 0);
@endif
@endif
    }
@endif

# Look at the time whenever an interval ends, and four times in between.
event look_at_time()
    {
@if ( ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::WORKER )
    tell_time(F);
@endif
@if ( Cluster::is_enabled() && Cluster::local_node_type() == Cluster::PROXY )
    look_at_workers();
@endif

    local step = interval_to_double(obs_interval) / 5;
    local now = time_to_double(network_time());
    schedule double_to_interval((floor(now / step) + 1) * step - now) { look_at_time() };
    }

event zeek_init()
    {
    # With the first packet, if there are any
    schedule 1 usec { look_at_time() };
    }

@if ( Cluster::is_enabled() && Cluster::local_node_type() == Cluster::WORKER )
# After everything else that a worker has to say. The proxies do not always notice by themselves that
# it is gone.
event zeek_done() &priority=-10
    {
    tell_time(T);
    }
@endif

# Create the log stream
event zeek_init()
    {
    Log::create_stream(Netbase::LOG, [$columns=observation, $ev=Netbase::write_obs_log, $path="netbase"]);
    }