# @TEST-DOC: Zeek does not abort when it exits while thousands of queries are open. It reports the values that have turned out to be new, and still makes the last checks.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: with-redis zeek %INPUT >output
# @TEST-EXEC: btest-diff output

@load redis-test

global reports = 0;

event Netbase::first_seen(ip: addr, dimension: string, value: string)
    {
    ++reports;
    }

# Zeek raises scheduled events early when it exits.
event interval_ends()
    {
    Netbase::check_first_seen(10.1.0.1, "ext_port", "3001");
    }

event Netbase::store_opened()
    {
    schedule 30 secs { interval_ends() };

    local i = 0;
    while ( ++i <= 3000 )
        Netbase::check_first_seen(10.1.0.1, "ext_port", cat(i));

    # Redis answers in order. When this one is answered, all of the values have turned out to be
    # new, and none of the queries for the age of the baseline that follow from it is answered.
    Netbase::store_put_then([$key="last", $value="", $overwrite=T],
        function(r: Storage::OperationResult) { terminate(); });
    }

event zeek_done()
    {
    print fmt("%d values reported", reports);
    print fmt("sends another check: %s", Netbase::check_first_seen(10.1.0.1, "ext_port", "3002"));
    }
