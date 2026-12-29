@load ./main
@load base/utils/directions-and-hosts

module Netbase;

export {
    redef record Netbase::observation += {
        ## Unique countries (ISO codes) of external hosts this host connected to
        ext_countries: set[string] &optional;
        ## Cardinality of ext_countries
        ext_country_cnt: count &default=0 &log;
        ## Unique autonomous systems (ASNs) of external hosts this host connected to
        ext_asns: set[string] &optional;
        ## Cardinality of ext_asns
        ext_asn_cnt: count &default=0 &log;
    };
}

# Initialize the cardinality sets when an observation record is created.
hook Netbase::customize_obs(ip: addr, obs: table[addr] of observation)
    {
    obs[ip]$ext_countries = set();
    obs[ip]$ext_asns = set();
    }

# The types in IPv4 and IPv6.  Zeek has them in the place of the port.
const icmp_errors = set(1/icmp, 2/icmp, 3/icmp, 4/icmp, 5/icmp, 11/icmp, 12/icmp);

# Whether a connection says whom the originator contacts.  Anybody can make a host refuse something, by
# sending it a packet from any address, and a server goes on for a while when its client is gone.  So if
# there is no SYN, both sides have to send more than a RST.
function is_contact(c: connection): bool
    {
    if ( get_port_transport_proto(c$id$orig_p) == tcp )
        return /S/ in c$history || (/[HADF]/ in c$history && /[hadf]/ in c$history);

    return c$id$orig_p !in icmp_errors;
    }

# For outbound flows, record the GeoIP country and ASN of the external peer.
# Requires Zeek's GeoIP support (libmaxminddb) and configured MMDB databases;
# when unavailable these lookups return records without the fields and nothing is added.
event connection_state_remove(c: connection) &priority=2
    {
    if ( ! c?$id || ! is_contact(c) )
        return;

    local reversed = Netbase::is_reversed(c);
    local orig = reversed ? c$id$resp_h : c$id$orig_h;
    local resp = reversed ? c$id$orig_h : c$id$resp_h;

    if ( ! Netbase::is_active(orig, reversed ? c$resp : c$orig) || Netbase::is_internal(resp) || resp in non_host_addrs )
        return;

    local pkg = observables();
    pkg[orig] = set();

    local loc = lookup_location(resp);
    if ( loc?$country_code && loc$country_code != "" )
        add pkg[orig][[$name="ext_country", $val=loc$country_code]];

    local as_info = lookup_autonomous_system(resp);
    if ( as_info?$number && as_info$number != 0 )
        add pkg[orig][[$name="ext_asn", $val=cat(as_info$number)]];

    if ( |pkg[orig]| > 0 )
        Netbase::SEND(orig, pkg[orig]);
    }

# Convert the unique-value sets to counts before logging.
event Netbase::log_observation(obs: observation)
    {
    if ( obs?$ext_countries )
        obs$ext_country_cnt = |obs$ext_countries|;
    if ( obs?$ext_asns )
        obs$ext_asn_cnt = |obs$ext_asns|;
    }

@if ( ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::PROXY )
event Netbase::add_observables(ip: addr, obs: set[observable])
    {
    for ( o in obs )
        {
        switch o$name
            {
            case "ext_country":
                add observations[ip]$ext_countries[o$val];
                break;
            case "ext_asn":
                add observations[ip]$ext_asns[o$val];
                break;
            }
        }
    }
@endif
