# @TEST-DOC: If Zeek exits while Redis is slow and still has many operations to answer, it leaves out the last checks and does not wait until Redis has caught up.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-NOT-ALTERNATIVE: fifo
# @TEST-EXEC: with-redis zeek %INPUT >output
# @TEST-EXEC: btest-diff output

@load redis-test

global exit_started: time;

function check(value: count): bool
    {
    return Netbase::check_first_seen(10.1.0.1, "ext_port", cat(value));
    }

event pause_again()
    {
    # Redis executes this at the end of the first pause.
    system(fmt("redis-cli -p %d client pause 8000 >/dev/null &", port_to_count(Netbase::redis_server_port)));
    }

event exit_now()
    {
    local i = 1;
    while ( ++i <= 20 )
        check(i);
    print fmt("many operations left: %s", Netbase::store_pending() >= 20);
    exit_started = current_time();
    terminate();
    }

event Netbase::store_opened()
    {
    redis_cli("client pause 2000");
    check(1);
    schedule 1 sec { pause_again() };
    schedule 3 secs { exit_now() };
    }

event zeek_done()
    {
    print fmt("sends another check: %s", check(21));
    print fmt("waits for Redis: %s", current_time() - exit_started > 1 sec);
    }
