##! Redis-backed baseline state for Netbase.
##!
##! Implements "first seen" tracking for categorical observables: has this host ever
##! been seen talking to this ASN / country / port, or running this software?
##!
##! Why this shape: Netbase can run as several independent Zeek workers with no
##! cluster (see store.zeek), and then no worker sees all of a host's
##! traffic. First-seen is well suited to that topology because the test is a single
##! atomic operation against shared state rather than an aggregate over a full series:
##! Storage::put with $overwrite=F is an atomic test-and-set (Redis SETNX). Whichever
##! worker gets there first receives SUCCESS (and reports the new value); every other
##! worker receives KEY_EXISTS. There is no read-modify-write window, so parallel
##! workers cannot corrupt the state or double-report.
##!
##! Requires store.zeek (opt-in). See ROADMAP.md for why numeric z-scores and
##! beaconing need a different mechanism under split traffic.

@load base/frameworks/input
@load ./main
@load ./store

module Netbase;

export {
    ## Master switch. While T, baseline state is populated but nothing is reported.
    ## This is the safe default: let the store fill with normal activity first.
    const learning_mode: bool = T &redef;

    ## Warm-up of a new baseline. Even with learning_mode=F, nothing is reported until
    ## the baseline in Redis is this old, by the clock of the machine and not by the time in
    ## the packets. All workers share its start and it survives a restart of Zeek. It starts
    ## over when Redis loses the baseline, so that an empty Redis does not alert on the world.
    const learning_window: interval = 24 hrs &redef;

    ## How long a learned value stays "known" with no further sightings. Values not
    ## seen again within this window age out and will be reported as new next time.
    const baseline_ttl: interval = 30 days &redef;

    ## Refresh a key's TTL when it is seen again, so continuously-normal activity
    ## does not age out and re-report. Costs one extra Redis write per check of a known
    ## value, see known_value_ttl.
    const refresh_ttl_on_hit: bool = T &redef;

    ## How long a worker takes a value it found in the baseline for granted before it asks
    ## Redis about it again. Has to stay well below baseline_ttl, because a value's TTL is
    ## only refreshed when Redis is asked about it.
    const known_value_ttl: interval = 1 hr &redef;

    ## How often a worker reads the start of the baseline. This is how it notices that another
    ## one had to start over, and that a Redis that did not answer for a while does so again.
    ## Has to stay well below baseline_ttl.
    const baseline_check_interval: interval = 1 min &redef;

    ## Suppression allowlist -- the analyst tuning artifact. Entries take either form:
    ##   "<dimension>=<value>"          suppress everywhere, e.g. "ext_asn=15169"
    ##   "<ip>|<dimension>=<value>"     suppress for one host, e.g. "10.1.2.3|ext_asn=15169"
    global suppressions: set[string] = set() &redef;

    ## Optional TSV file of suppressions, re-read live. Format (Zeek logging header):
    ##   #fields	entry
    ##   ext_asn=15169
    ##   10.1.2.3|ext_country=RU
    const suppressions_file = "" &redef;

    ## Input record for one suppression row.
    type SuppressionLine: record {
        entry: string;
    };

    ## Raised when a host exhibits a categorical value never seen before for it.
    ## detect.zeek turns this into a Notice; other scripts may also hook it.
    global first_seen: event(ip: addr, dimension: string, value: string);

    ## Raised after the first_seen events of all values that turned up at the same time.
    global first_seen_done: event();

    ## Test-and-record: is (ip, dimension, value) new for this host? Returns whether it
    ## took a query to Redis to find out.
    global check_first_seen: function(ip: addr, dimension: string, value: string): bool;

    ## True when reporting is currently enabled (past learning mode and warm-up).
    global reporting_active: function(): bool;
}

global refresh_baseline: event();
global report_new_values: event();

# Entries of suppressions_file. Kept apart from the ones set via redef, so that a line
# taken out of the file is gone here as well.
global file_suppressions: set[string] = set();

# Values this worker recently found in the baseline.
global known_values: set[addr, string, string] &create_expire=known_value_ttl;

# Values that are new and go out with the next report_new_values.
type NewValue: record {
    ip: addr;
    dimension: string;
    value: string;
};
global new_values: vector of NewValue = vector();

# Redis key that holds the time the baseline was started, and what it said last. 0 while
# unknown.
const baseline_start_key = "meta:baseline_start";
global baseline_start = double_to_time(0);

# T while a new start time is on its way to Redis.
global starting_baseline = F;

# When this worker last kept the start time from expiring.
global baseline_start_refreshed = double_to_time(0);

function reporting_active(): bool
    {
    return ! learning_mode && baseline_start != double_to_time(0) &&
           current_time() - baseline_start >= learning_window;
    }

function is_suppressed(ip: addr, dimension: string, value: string): bool
    {
    local everywhere = fmt("%s=%s", dimension, value);
    local for_host = fmt("%s|%s", ip, everywhere);

    return everywhere in suppressions || for_host in suppressions ||
           everywhere in file_suppressions || for_host in file_suppressions;
    }

function start_baseline()
    {
    if ( starting_baseline )
        return;

    starting_baseline = T;
    baseline_start = current_time();
    clear_table(known_values);
    Reporter::warning(fmt("netbase: no baseline in Redis, starting a new one (learning_window: %s)", learning_window));

    # If another worker got here first, its time stands and is picked up with the next read.
    store_put_then([$key=baseline_start_key, $value=fmt("%.6f", time_to_double(baseline_start)),
                    $overwrite=F, $expire_time=baseline_ttl],
        function(r: Storage::OperationResult) { starting_baseline = F; });
    }

# Take in the answer to a read of baseline_start_key.
function got_baseline_start(r: Storage::OperationResult)
    {
    if ( r$code == Storage::SUCCESS )
        {
        local start = double_to_time(to_double(r$value as string));

        # If another worker started over, what this one knows is no longer in the baseline.
        if ( start != baseline_start )
            clear_table(known_values);

        baseline_start = start;
        }
    else if ( r$code == Storage::KEY_NOT_FOUND )
        start_baseline();
    }

event report_new_values()
    {
    for ( i in new_values )
        event Netbase::first_seen(new_values[i]$ip, new_values[i]$dimension, new_values[i]$value);

    new_values = vector();
    event Netbase::first_seen_done();
    }

# Have first_seen raised for a value. Values that turn up at the same time share one event:
# when Zeek exits, it ends all open queries at once, and aborts if more than
# max_event_queue_size (2000) of them raise an event of their own.
function report_new_value(ip: addr, dimension: string, value: string)
    {
    new_values += [$ip=ip, $dimension=dimension, $value=value];
    if ( |new_values| == 1 )
        event Netbase::report_new_values();
    }

function check_first_seen(ip: addr, dimension: string, value: string): bool
    {
    if ( value == "" || [ip, dimension, value] in known_values || is_suppressed(ip, dimension, value) )
        return F;

    if ( ! store_ready )
        {
        ++checks_skipped;
        return F;
        }

    if ( store_pending() >= redis_max_pending )
        {
        store_error(fmt("%d operations are waiting for Redis, skipping first-seen checks until it catches up", store_pending()));
        return F;
        }

    local key = fmt("seen:%s:%s:%s", dimension, ip, value);

    # $overwrite=F makes this an atomic test-and-set: exactly one worker can win the
    # race for a given key, so a value is reported at most once across the fleet.
    store_put_then([$key=key, $value="1", $overwrite=F, $expire_time=baseline_ttl],
        function[ip, dimension, value, key](r: Storage::OperationResult)
            {
            if ( r$code == Storage::SUCCESS )
                {
                # We are the first to record this value for this host. Look up the age of the
                # baseline before reporting it: if somebody just emptied Redis, everything is new.
                if ( ! learning_mode )
                    store_get_then(baseline_start_key,
                        function[ip, dimension, value](start: Storage::OperationResult)
                            {
                            got_baseline_start(start);
                            if ( reporting_active() )
                                report_new_value(ip, dimension, value);
                            });
                }
            else if ( r$code == Storage::KEY_EXISTS )
                {
                # Already known. Optionally slide the TTL forward so activity that stays
                # normal does not expire and re-report.
                if ( refresh_ttl_on_hit )
                    store_put(key, "1", baseline_ttl);
                }
            else
                return;

            add known_values[ip, dimension, value];
            });

    return T;
    }

# Read the start time of the baseline. Every now and then, write it back as well, so that it does
# not expire while the baseline is in use. Not every time: should Redis lose its data in between,
# that would restore the old start time without the baseline, and everything would be reported.
function refresh_baseline_start()
    {
    store_get_then(baseline_start_key, function(r: Storage::OperationResult)
        {
        got_baseline_start(r);

        if ( r$code == Storage::SUCCESS && current_time() - baseline_start_refreshed > baseline_ttl / 10.0 )
            {
            store_put(baseline_start_key, r$value as string, baseline_ttl);
            baseline_start_refreshed = current_time();
            }
        });
    }

event refresh_baseline()
    {
    # When Zeek exits, it raises all scheduled events at once.
    if ( zeek_is_terminating() )
        return;

    if ( store_ready )
        refresh_baseline_start();

    schedule baseline_check_interval { Netbase::refresh_baseline() };
    }

event Netbase::store_opened()
    {
    refresh_baseline_start();
    }

event zeek_init()
    {
    schedule baseline_check_interval { Netbase::refresh_baseline() };

    if ( suppressions_file != "" )
        Input::add_table([$source=suppressions_file,
                          $reader=Input::READER_ASCII,
                          $mode=Input::REREAD,
                          $name="netbase_suppressions",
                          $idx=SuppressionLine,
                          $destination=file_suppressions]);
    }
