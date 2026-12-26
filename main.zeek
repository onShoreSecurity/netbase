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
        starttime: time &log &optional;
        endtime: time &log &optional;
    } &redef;

    ## Amount of time observations are tracked before being written to the log 
    const obs_interval: interval = 5 mins &redef;

    ## Function called when an entry expires from the observations table. 
    ## It converts unique lists to counts, prepares the entry for logging
    ## and sends it on to the logging framework.  
    global close_obs: function(data: table[addr] of observation, idx: addr): interval;

    ## Table for housing running observations for monitored IP addresses.  The observations
    ## table is distributed across proxy nodes in the cluster using the data partitioing API. 
    ## Arbitrary time buckets are created using the &create_expire attribute, when a key 
    ## expires from the table the close_obs function is executed to prepare the record for logging. 
    global observations: table[addr] of observation = table() &create_expire=obs_interval &expire_func=close_obs;  # <-- CHANGE ME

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
    ## to ensure consistent hanlding of observables. 
    global SEND: function(ip: addr, obs: set[observable]);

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

    ## Event used by publish_hrw to invoke handling on the receiving node. 
    global add_observables: event(ip: addr, pkg: set[observable]);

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

    ## Function to determine if an endpoint of a connection is a monitored host that took part
    ## in it.  An address that never sent a packet might not even exist: without this check
    ## a scan of an empty network would create an observation for each address in it.
    global is_active: function(ip: addr, ep: endpoint): bool;

    ## Function to determine if a peer counts as internal. Monitored hosts do, even those
    ## outside of Site::local_nets.
    global is_internal: function(ip: addr): bool;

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

function SEND(ip: addr, obs: set[observable])
    {
    if ( is_clock_ahead() )
        {
        report_clock();
        return;
        }

    # Software::register runs on a proxy, the one that all other observables of the host go to
    # as well. They have to stay there: publish_hrw never picks the node it is called on, so
    # another proxy would start a second observation of the same host.
    if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::PROXY )
        Cluster::publish_hrw(Cluster::proxy_pool, ip, add_observables, ip, obs);
    else
        event Netbase::add_observables(ip, obs);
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

function is_active(ip: addr, ep: endpoint): bool
    {
    return ( ! ep?$num_pkts || ep$num_pkts > 0 ) && is_monitored(ip);
    }

function is_internal(ip: addr): bool
    {
    return Site::is_local_addr(ip) || is_monitored(ip);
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

# Function to handle expiring observations
function close_obs(data: table[addr] of observation, idx: addr): interval 
    {
    # Set the endtime 
    data[idx]$endtime = log_time();

    # Event for handling by other scripts to update fields 
    # before the observation is logged 
    event Netbase::log_observation(data[idx]);

    # Expire the entry now
    return 0 secs;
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

# Drop local suppression cache on workers to force HRW key repartitioning.
#   Taking the lead from known_hosts here...  
@if ( ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::WORKER ) 
event Cluster::node_up(name: string, id: string)
    {
    Netbase::observations = table();
    }
@endif

# Drop local suppression cache on workers to force HRW key repartitioning.
#   Taking the lead from known_hosts here again...  
@if ( ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::WORKER ) 
event Cluster::node_down(name: string, id: string)
    {
    Netbase::observations = table();
    }
@endif

@if ( ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::PROXY )
# Function to start observing for the provided IP. 
function start_obs(ip: addr) 
    {
    if ( Netbase::is_monitored(ip) )
        {
        observations[ip] = [$address=ip,$starttime=network_time()];

        # Hook for allowing other scripts to modify the observation 
        # table. Mainly so scripts can initialize any 
        # set fields they are using 
        hook Netbase::customize_obs(ip, observations);
        }
    }

# High priority handler to ensure the IP observation record exists in the table before 
# any new values are stored. 
event Netbase::add_observables(ip: addr, obs: set[observable]) &priority=100
    {
    if ( ip !in observations ) 
        {
        Netbase::start_obs(ip);
        }  
    }

# Log the observations that are still open when Zeek shuts down. Table entries do not
# expire on exit, so without this the last interval of every host would be lost.
event zeek_done()
    {
    for ( ip in observations )
        close_obs(observations, ip);
    }
@endif

# Create the log stream
event zeek_init()
    {
    Log::create_stream(Netbase::LOG, [$columns=observation, $ev=Netbase::write_obs_log, $path="netbase"]);
    }