##! Redis-backed shared store for Netbase.
##!
##! Netbase is frequently deployed as several independent Zeek worker processes
##! WITHOUT a cluster. The traffic is split between them, by AF_PACKET fanout or by
##! a program that hands each of them packets of its own through a FIFO.
##! In that topology there is no Broker/proxy tier to aggregate state, and each
##! worker only sees a slice of any given host's traffic. Anything that needs a
##! single, consistent view across workers -- rolling baselines (Phase 3) and
##! beaconing series -- must live outside the worker process.
##!
##! This module wraps Zeek's Storage framework (added in Zeek 7.2) with the Redis
##! backend so every worker opens its own connection to the one local Redis
##! instance on the sensor, sharing a single dataset. In a cluster, the proxies do.
##!
##! Requirements:
##!   * Zeek >= 7.2 with the Redis storage backend, built by redis-backend/build.sh. The
##!     official packages and images come without it.
##!   * a reachable Redis server (>= 6.0.0), by default the sensor's localhost
##!
##! Zeek keeps running while Redis is down. It connects at startup and again after every
##! loss; store_ready tells whether the connection is up. With live traffic, all of this
##! happens in the background. If Zeek reads its packets from a file or FIFO, it stands still
##! until Redis has answered.
##!
##! This module is OPT-IN: it is not pulled in by __load__.zeek. Enable it with
##!   @load netbase/store
##! and configure the connection via the redefs below in local.zeek.

@load base/frameworks/storage
@load base/misc/version
@load policy/frameworks/storage/backend/redis

module Netbase;

export {
    ## Redis host. Defaults to the sensor's local instance. Better an address than a name:
    ## Zeek stands still while it asks a DNS server.
    const redis_server_host = "127.0.0.1" &redef;
    ## Redis TCP port.
    const redis_server_port = 6379/tcp &redef;
    ## Optional Redis unix socket. When set, takes precedence over host/port.
    const redis_server_unix_socket = "" &redef;
    ## Prefix applied to every key Netbase writes, to namespace the dataset.
    const redis_key_prefix = "netbase:" &redef;
    ## Optional Redis ACL username. Needs Zeek 8.0 or later.
    const redis_username = "" &redef;
    ## Optional Redis password. Needs Zeek 8.0 or later.
    const redis_password = "" &redef;
    ## Backend tag for the Redis storage backend. Exposed as a redef purely as an
    ## escape hatch in case a future Zeek renames the enum value.
    const redis_backend_tag: Storage::Backend = Storage::STORAGE_BACKEND_REDIS &redef;
    ## How long Redis may leave a read or an attempt to connect without an answer before Netbase
    ## reports it. Writes go on waiting: Redis still carries them out when it gets to them, and
    ## a new value would never be reported otherwise. A Zeek that reads packets from a file or
    ## FIFO stands still until the answer is there. Once it has lost about 5 seconds that way, to
    ## one answer or to many slow ones, it goes on without Redis for redis_reconnect_max.
    const redis_op_timeout = 1 min &redef;
    ## Upper bound on the operations that wait for an answer. While it is reached, first-seen
    ## checks are skipped, so that a Redis that hangs does not fill up Zeek's memory: every
    ## waiting check takes about 5 kB. Does not matter when Zeek reads a file or FIFO.
    const redis_max_pending = 50000 &redef;
    ## Wait before trying to reconnect. Doubles with every attempt, up to
    ## redis_reconnect_max.
    const redis_reconnect_min = 1 sec &redef;
    ## Longest wait between two attempts to reconnect.
    const redis_reconnect_max = 5 mins &redef;

    ## True while the connection to Redis is up.
    global store_ready: bool = F;

    ## Number of operations that Redis has not answered yet.
    global store_pending: function(): count;

    ## Handle to the shared Redis backend. Only valid while store_ready is T.
    global store: opaque of Storage::BackendHandle;

    ## Raised whenever the connection to Redis comes up: at startup and after an outage.
    global store_opened: event();

    ## Asynchronously write key=value with an optional expiry (0 secs = no expiry).
    ## Fire-and-forget: failures are reported but not surfaced to the caller.
    global store_put: function(key: string, value: string, expire: interval);

    ## Write to the store and hand the result to *done*. Failures have been reported by
    ## then, so *done* only needs to tell apart the outcomes it cares about.
    global store_put_then: function(args: Storage::PutArgs, done: function(r: Storage::OperationResult));

    ## Read from the store and hand the result to *done*, like store_put_then.
    global store_get_then: function(key: string, done: function(r: Storage::OperationResult));
}

global open_store: event();
global give_up_opening: event(attempt: count);
global report_store_errors: event();

# Options of the current connection. Storage::backend_lost hands them back, which tells
# our connection apart from those of other users of the Storage framework.
global store_options: Storage::BackendOptions;
global store_opened_at = double_to_time(0);

# Number of attempts to connect so far, and the one that we wait for, 0 for none.
global attempts = 0;
global awaited_attempt = 0;

# The next attempt, by the clock: the time in the packets passes faster when Zeek catches up.
global reconnect_at = double_to_time(0);
global reconnect_delay = redis_reconnect_min;

# Start of the current outage, 0 while there is none, and the first-seen checks it cost.
global outage_start = double_to_time(0);
global checks_skipped = 0;

# How long Zeek has stood still for Redis lately, not counting the 10 ms per operation that it can
# do without.
global time_lost = 0 secs;

# How long Redis takes per operation, going by the last answer that Zeek did not stand still for.
global time_per_answer = 0 secs;

# Failed operations since the last report.
global store_errors = 0;

# Number of operations sent so far, and of the last one that Redis answered. It answers in
# order, so everything sent before that one is done as well.
global ops_sent = 0;
global ops_answered = 0;

function store_pending(): count
    {
    return ops_sent - ops_answered;
    }

function store_name(): string
    {
    return redis_server_unix_socket != "" ? redis_server_unix_socket :
           fmt("%s:%d", redis_server_host, port_to_count(redis_server_port));
    }

# Report a failed operation. Only the first one in a minute is spelled out: when Redis
# refuses writes (disk full, out of memory), every single check fails.
function store_error(msg: string)
    {
    if ( zeek_is_terminating() )
        return;

    if ( ++store_errors == 1 )
        {
        Reporter::warning(fmt("netbase: %s", msg));
        schedule 1 min { Netbase::report_store_errors() };
        }
    }

event report_store_errors()
    {
    if ( store_errors > 1 )
        Reporter::warning(fmt("netbase: %d more Redis operations failed or were skipped within a minute",
                              store_errors - 1));
    store_errors = 0;
    }

# Go on without Redis until the next attempt to connect.
function store_unavailable(reason: string)
    {
    store_ready = F;

    if ( zeek_is_terminating() )
        return;

    if ( outage_start == double_to_time(0) )
        {
        outage_start = current_time();
        Reporter::warning(fmt("netbase: Redis store %s is unavailable (%s); first-seen checks are skipped until it is back",
                              store_name(), reason));
        }

    reconnect_at = current_time() + reconnect_delay;
    schedule reconnect_delay { Netbase::open_store() };
    reconnect_delay = 2 * reconnect_delay;
    if ( reconnect_delay > redis_reconnect_max )
        reconnect_delay = redis_reconnect_max;
    }

event open_store()
    {
    if ( store_ready || zeek_is_terminating() )
        return;

    local too_early = reconnect_at - current_time();
    if ( too_early > 0 secs )
        {
        schedule too_early { Netbase::open_store() };
        return;
        }

    local redis_opts = Storage::Backend::Redis::Options($key_prefix=redis_key_prefix);

    # The backend ignores the socket when it is given a host as well.
    if ( redis_server_unix_socket != "" )
        redis_opts$server_unix_socket = redis_server_unix_socket;
    else
        {
        redis_opts$server_host = redis_server_host;
        redis_opts$server_port = redis_server_port;
        }

@if ( Version::at_least("8.0.0") )
    if ( redis_username != "" )
        redis_opts$username = redis_username;
    if ( redis_password != "" )
        redis_opts$password = redis_password;
@endif

    local opts = Storage::BackendOptions($redis=redis_opts);
    local start = current_time();
    local n = ++attempts;
    awaited_attempt = n;
    schedule redis_op_timeout { Netbase::give_up_opening(n) };

    # String keys and string values; callers serialize their own structure.
    when [opts, n] ( local r = Storage::Async::open_backend(redis_backend_tag, opts, string, string) )
        {
        if ( r$code != Storage::SUCCESS )
            {
            if ( n == awaited_attempt )
                {
                awaited_attempt = 0;
                store_unavailable(r?$error_str ? r$error_str : cat(r$code));
                }
            return;
            }

        # A Redis that hung answers all attempts since then. One connection is enough.
        if ( store_ready )
            {
            Storage::Sync::close_backend(r$value);
            return;
            }

        # The last connection is still there if Redis was just too slow.
        if ( store_opened_at != double_to_time(0) )
            Storage::Sync::close_backend(store);

        awaited_attempt = 0;
        store = r$value;
        store_options = opts;
        store_opened_at = current_time();
        store_ready = T;

        if ( outage_start != double_to_time(0) )
            Reporter::warning(fmt("netbase: Redis store %s is back after %.0f seconds; %d first-seen checks were skipped",
                                  store_name(), interval_to_double(current_time() - outage_start), checks_skipped));

        outage_start = double_to_time(0);
        checks_skipped = 0;
        event Netbase::store_opened();
        }
    timeout 1 day
        {
        # Zeek insists on a timeout, but what comes after it would never be closed. That is why
        # give_up_opening goes on without the answer, and this still waits for it.
        }

    # Zeek has stood still for the attempt if it reads packets from a file or had to ask a DNS
    # server. If that took long, let it read on for as long as possible before the next one.
    local lost = current_time() - start;
    if ( lost > 1 sec )
        reconnect_delay = redis_reconnect_max;
    if ( reading_traces() )
        time_lost = lost;
    }

event give_up_opening(attempt: count)
    {
    if ( attempt != awaited_attempt )
        return;

    awaited_attempt = 0;
    store_unavailable("no answer");
    }

event Storage::backend_lost(tag: Storage::Backend, options: any, reason: string)
    {
    if ( ! store_ready || ! same_object(options, store_options) )
        return;

    # Only a connection that held up for a while earns a quick retry.
    if ( current_time() - store_opened_at > redis_reconnect_max )
        reconnect_delay = redis_reconnect_min;

    store_unavailable(reason);
    }

# Report *r* if it is a failure, then pass it on.
function finish(what: string, r: Storage::OperationResult, done: function(r: Storage::OperationResult))
    {
    if ( r$code != Storage::SUCCESS && r$code != Storage::KEY_EXISTS && r$code != Storage::KEY_NOT_FOUND )
        store_error(fmt("Redis %s failed: %s", what, r?$error_str ? r$error_str : cat(r$code)));

    done(r);
    }

# Whether to stop and wait for the answer to an operation. While Zeek reads packets from files,
# the Storage framework does so in any case, because time stands still for as long as Zeek does
# not read on. And answers that come in once Zeek is shutting down are not looked at any more.
function wait_for_answer(): bool
    {
    return reading_traces() || zeek_is_terminating();
    }

# Zeek stood still since *start* for an answer. Go on without Redis before that adds up to more than
# some seconds, no matter if there was no answer at all or if each of them takes its time.
function stood_still(start: time)
    {
    time_lost += current_time() - start - 10 msecs;
    if ( time_lost < 0 secs )
        time_lost = 0 secs;

    if ( time_lost > 4 secs && store_ready )
        {
        reconnect_delay = redis_reconnect_max;
        store_unavailable("too slow");
        }
    }

# Redis has answered operation *n*, sent at *start* as the last of *waiting* operations.
function answered(n: count, start: time, waiting: count)
    {
    ops_answered = n;
    time_per_answer = (current_time() - start) / (1.0 * waiting);
    }

function store_put_then(args: Storage::PutArgs, done: function(r: Storage::OperationResult))
    {
    local what = fmt("put of %s", args$key);
    local start = current_time();

    if ( wait_for_answer() )
        {
        local answer = Storage::Sync::put(store, args);
        stood_still(start);
        finish(what, answer, done);
        return;
        }

    local n = ++ops_sent;
    local waiting = store_pending();
    when [args, what, start, done, n, waiting] ( local r = Storage::Async::put(store, args) )
        {
        answered(n, start, waiting);
        finish(what, r, done);
        }
    timeout 1 day
        {
        finish(what, [$code=Storage::TIMEOUT], done);
        }
    }

function store_get_then(key: string, done: function(r: Storage::OperationResult))
    {
    local what = fmt("get of %s", key);
    local start = current_time();

    if ( wait_for_answer() )
        {
        local answer = Storage::Sync::get(store, key);
        stood_still(start);
        finish(what, answer, done);
        return;
        }

    local n = ++ops_sent;
    local waiting = store_pending();
    when [key, what, start, done, n, waiting] ( local r = Storage::Async::get(store, key) )
        {
        answered(n, start, waiting);
        finish(what, r, done);
        }
    timeout redis_op_timeout
        {
        finish(what, [$code=Storage::TIMEOUT], done);
        }
    }

function store_put(key: string, value: string, expire: interval)
    {
    if ( store_ready )
        store_put_then([$key=key, $value=value, $overwrite=T, $expire_time=expire],
                       function(r: Storage::OperationResult) { });
    }

event zeek_init()
    {
    # In a cluster, the proxies have the observations, and no other node needs the store. Workers
    # that read packets from files would only have to stop whenever Redis does not answer.
    if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::PROXY )
        return;

@ifndef ( Storage::STORAGE_BACKEND_REDIS_FIXED )
    Reporter::warning("netbase: Zeek's Redis backend lacks the fixes from Netbase's redis-backend directory. Zeek can crash when Redis goes away.");
@endif

@if ( ! Version::at_least("8.0.0") )
    if ( redis_username != "" || redis_password != "" )
        Reporter::warning("netbase: redis_username and redis_password have no effect, they need Zeek 8.0 or later");
@endif

    # Not right now: network_time() can still be 0, and a timeout that starts at 0 is over as
    # soon as Zeek knows the time. This fires after a second, or at the first packet of a trace.
    schedule 1 sec { Netbase::open_store() };
    }

# From here on, Zeek stands still until Redis has answered everything it was sent. If that is going to
# take long, do without the last checks: if it takes too long to exit, Zeek gets killed and loses more.
event zeek_done() &priority=10
    {
    if ( time_per_answer * store_pending() > 4 secs )
        store_ready = F;
    }
