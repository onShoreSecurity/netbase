# @TEST-DOC: While Redis hangs, only so many checks wait for it (Zeek itself does not, unless it reads packets from a file). When it answers again, new values among them are reported, no matter how long that took, and checks go on.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-NOT-ALTERNATIVE: fifo
# @TEST-EXEC: with-redis zeek %INPUT >output
# @TEST-EXEC: btest-diff output

@load redis-test

redef Netbase::redis_max_pending = 10;
redef Netbase::redis_op_timeout = 1 sec;
redef Netbase::baseline_check_interval = 0.5 sec;

function check(port_number: count): bool
    {
    return Netbase::check_first_seen(10.1.0.1, "ext_port", cat(port_number));
    }

event Netbase::first_seen(ip: addr, dimension: string, value: string)
    {
    print fmt("reported: %s", value);
    }

event hanging()
    {
    print fmt("sends another check while Redis hangs: %s", check(21));
    }

event answering()
    {
    print fmt("sends another check when Redis is back: %s", check(22));
    schedule 1 sec { finish() };
    }

event Netbase::store_opened()
    {
    redis_cli("client pause 3000");

    local i = 0;
    while ( ++i <= 20 )
        check(i);
    print fmt("%d operations are waiting after 20 checks", Netbase::store_pending());

    schedule 1.5 sec { hanging() };
    schedule 4 sec { answering() };
    }
