# @TEST-DOC: What a proxy logs waits for the workers: until they say for the first time how far they are, and for software from the very end of an interval. It does not wait for a worker that is gone, nor if there is too much to keep. And it drops software from a worker whose clock is ahead.
# @TEST-PORT: MANAGER_PORT
# @TEST-PORT: PROXY_1_PORT
# @TEST-PORT: PROXY_2_PORT
# @TEST-EXEC: CLUSTER_NODE=proxy-1 zeek %INPUT | sort >output
# @TEST-EXEC: btest-diff output

@load cluster-test
@load netbase

redef Site::local_nets += { 10.0.0.0/8 };
redef Netbase::max_open_observations = 1000;

# An interval ends here.
const end = double_to_time(1700000100.0);

# Steps, a second apart
global n = 0;

# Many hosts in every step
global many: table[count] of count &default=0;

event Netbase::write_obs_log(rec: Netbase::observation)
    {
    if ( rec$address in 10.2.0.0/16 )
        {
        ++many[n];
        return;
        }

    print fmt("%d. %s: %.0f to %.0f, %d connections, %d versions, %d new%s", n, rec$address, rec$starttime, rec$endtime,
              rec$total_conns, |rec$software|, |rec$updated_software|, zeek_is_terminating() ? ", but only when Zeek exits" : "");
    }

event Netbase_stats::log_stats(rec: Netbase_stats::stat_info)
    {
    if ( n == 2 )
        print fmt("%d. %d hosts in the statistics", n, rec$addr_cnt);
    }

function connection_of(ip: addr, ts: time)
    {
    event Netbase::add_observables(ip, set(Netbase::observable($name="total_conns")), ts);
    }

# Only the module itself may raise these events.
module Netbase;

export { global look: function(); }

function look()
    {
    event look_at_time();
    }

module Netbase_stats;

export { global count_hosts: function(); }

function count_hosts()
    {
    event get_stats();
    }

module Software;

export { global software_of: function(ip: addr, major: count, ts: time); }

function software_of(ip: addr, major: count, ts: time)
    {
    event Software::new([$ts=ts, $host=ip, $software_type=HTTP::BROWSER, $name="test", $version=[$major=major]]);
    }

module GLOBAL;

event step()
    {
    switch ( ++n )
        {
        case 1:
            event Cluster::hello("worker-2", "id-2");
            # It was stopped before it got packets, and is there again.
            event Netbase::worker_at("worker-2", double_to_time(0.0), T, 0);
            connection_of(10.1.0.1, end - 50 secs);
            # This worker began earlier.
            connection_of(10.1.0.2, end - 60 secs);
            Netbase::look();
            Software::software_of(10.1.0.9, 1, current_time() + 1 day);
            Software::software_of(10.1.0.1, 1, end - 2 msec);
            Software::software_of(10.1.0.1, 2, end - 1 msec);
            Software::software_of(10.1.0.2, 1, end - 1 msec);
            event Netbase::worker_at("worker-1", end + 1 sec, F, 0);
            event Netbase::worker_at("worker-2", end + 1 sec, F, 0);
            break;
        case 2:
            connection_of(10.1.0.3, end + 100 secs);
            connection_of(10.2.9.9, end + 400 secs);
            event Netbase::worker_at("worker-1", end + 401 secs, F, 0);
            Netbase_stats::count_hosts();
            break;
        case 3:
            print fmt("%d. worker-2 is gone", n);
            event Cluster::node_down("worker-2", "id-2");
            break;
        case 4:
            print fmt("%d. It was there again, and is gone before anybody noticed", n);
            event Cluster::hello("worker-2", "id-2");
            connection_of(10.1.0.4, end + 400 secs);
            event Netbase::worker_at("worker-2", end + 401 secs, F, 0);
            event Cluster::node_down("worker-2", "id-2");
            event Netbase::worker_at("worker-1", end + 601 secs, F, 0);
            break;
        case 5:
            # Again, but it stays behind, and there are too many hosts in the interval that it is in.
            event Netbase::worker_at("worker-2", end + 601 secs, F, 0);
            local i = 0;
            while ( ++i <= 1500 )
                connection_of(counts_to_addr(vector(10 * 16777216 + 2 * 65536 + i)), end + 700 secs);
            connection_of(10.1.0.5, end + 1000 secs);
            event Netbase::worker_at("worker-1", end + 1001 secs, F, 0);
            break;
        case 7:
            terminate();
            return;
        }

    schedule 1 sec { step() };
    }

event zeek_init()
    {
    # Once Zeek's time goes, so that there is a second until the next one.
    schedule 1 msec { step() };
    }

event zeek_done()
    {
    print fmt("5. %d of 1500 hosts at once", many[5]);
    }
