##! Writes netbase_parts.log, for programs on the sensor that merge the rows of several processes.
##!
##! Without a cluster, every Zeek process logs a row of its own for a host and an interval, and
##! netbase.log does not have what it takes to make one row of them: two processes that saw 10 ports
##! each saw between 10 and 20 of them together. A row of netbase_parts.log has the values
##! themselves. All rows with the same address in the same interval are parts of one observation.
##!
##! This script is not loaded by default.

@load ./main

module Netbase;

export {
    redef enum Log::ID += { PARTS };

    type part: record {
        ## The process that wrote the row, as set by peer_description.  In a cluster, a proxy.
        peer: string &log;

        ## Netbase::obs_interval.
        obs_interval: interval &log &default=obs_interval;

        ## The process has written the rows of all intervals before this time, except for what
        ## Netbase::intervals_done mentions.  Such a row has nothing of what follows.
        done_until: time &log &optional;

        ## As in the row of netbase.log.
        address: addr &log &optional;
        starttime: time &log &optional;
        endtime: time &log &optional;

        ## All counts that are not 0, except for those of unique values, in the form name=count.
        ## The counts of all parts add up.
        counts: vector of string &log &optional;

        ## The unique values, in the form name=value.  The name is that of a set of observables,
        ## such as ext_ports.
        values: vector of string &log &optional;

        ## How many more unique values there were than the row has, in the form name=count.
        more: vector of string &log &optional;

        ## What it takes to combine the minimum, maximum and average of a number, in the form
        ## name=samples,sum,minimum,maximum.
        stats: vector of string &log &optional;
    };

    ## A row has no more than this many unique values with the same name.
    const max_part_values = 1000 &redef;

    ## No value has more than this many bytes.  How long the names of software and servers are is up to the
    ## hosts, and netbase-learn leaves out lines with more than 8 MB.
    const max_part_value_size = 200 &redef;
}

# After the modules are finished with the fields, and before the row is written.
event Netbase::log_observation(obs: observation) &priority=-5
    {
    local p = part($peer=peer_description, $address=obs$address, $starttime=obs$starttime, $endtime=obs$endtime,
                   $counts=vector(), $values=vector(), $more=vector(), $stats=vector());

    for ( name, field in record_fields(obs) )
        {
        if ( ! field?$value )
            next;

        switch ( field$type_name )
            {
            case "count":
                local n = field$value as count;
                # The number of values in a set. It does not add up, but the values are there.
                if ( n > 0 && /_cnt$/ !in name )
                    p$counts += fmt("%s=%d", name, n);
                break;

            case "set[string]":
                local values = field$value as set[string];
                local listed = 0;
                for ( v in values )
                    {
                    if ( listed == max_part_values )
                        {
                        p$more += fmt("%s=%d", name, |values| - listed);
                        break;
                        }
                    p$values += name + "=" + sub_bytes(v, 1, max_part_value_size);
                    ++listed;
                    }
                break;

            case "record Netbase::numstats":
                local s = field$value as numstats;
                if ( s$cnt > 0 )
                    p$stats += fmt("%s=%d,%.10g,%.10g,%.10g", name, s$cnt, s$sum, s$min, s$max);
                break;
            }
        }

    Log::write(PARTS, p);
    }

event Netbase::intervals_done(until: time)
    {
    Log::write(PARTS, [$peer=peer_description, $done_until=until]);
    }

event zeek_init()
    {
@ifdef ( Log::default_max_total_container_elements )
    # The rows are not longer than max_part_values allows. Zeek must not cut them any further.
    Log::create_stream(PARTS, [$columns=part, $path="netbase_parts", $max_field_container_elements=0,
                               $max_total_container_elements=0, $max_total_string_bytes=0]);
@else
    Log::create_stream(PARTS, [$columns=part, $path="netbase_parts"]);
@endif

    # Always in the same format, however the other logs are set up.
    local filter = Log::get_filter(PARTS, "default");
    filter$config = table(["use_json"] = "T", ["json_timestamps"] = "JSON::TS_EPOCH");
    Log::add_filter(PARTS, filter);
    }
