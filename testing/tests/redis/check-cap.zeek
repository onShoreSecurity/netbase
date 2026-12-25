# @TEST-DOC: Netbase checks a limited number of values per interval, but gets through all of them over time.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: with-redis zeek %INPUT >output
# @TEST-EXEC: zeek-cut msg <notice.log | sort >>output
# @TEST-EXEC: btest-diff output

@load redis-test

redef Netbase::max_checks_per_dimension = 3;

global intervals = 0;
global reported = 0;

event Netbase::first_seen(ip: addr, dimension: string, value: string)
    {
    ++reported;
    }

event observe()
    {
    print fmt("%d ports reported after %d intervals", reported, intervals);
    use_ports(10.1.0.1, vector(1/tcp, 2/tcp, 3/tcp, 4/tcp, 5/tcp, 6/tcp, 7/tcp, 8/tcp));
    }

event Netbase::store_opened()
    {
    event observe();
    }

event Netbase::write_obs_log(rec: Netbase::observation)
    {
    # Three rounds of three checks have to do for the eight ports.
    if ( ++intervals < 3 )
        schedule 0.5 sec { observe() };
    else
        schedule 1 sec { finish() };
    }
