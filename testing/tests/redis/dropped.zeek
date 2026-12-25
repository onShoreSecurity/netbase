# @TEST-DOC: Zeek gets over the loss of its connection to Redis, even with operations on their way and a child process that inherited the socket. It says so once per loss.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: with-redis zeek %INPUT >output
# @TEST-EXEC: btest-diff output

@load redis-test

redef Netbase::redis_reconnect_min = 0.1 sec;
redef Netbase::redis_reconnect_max = 0.1 sec;

global connections = 0;
global lost = 0;
global back = 0;
global checks = 0;
global reports: table[string] of count &default=0;

event Netbase::first_seen(ip: addr, dimension: string, value: string)
    {
    if ( ++reports[value] == 2 )
        print fmt("%s reported twice", value);
    }

event reporter_warning(t: time, msg: string, location: string)
    {
    if ( /is unavailable/ in msg )
        ++lost;
    else if ( /is back after/ in msg )
        ++back;
    }

event cut()
    {
    local i = 0;
    while ( ++i <= 1000 )
        Netbase::check_first_seen(10.1.0.1, "ext_port", cat(++checks));

    redis_cli("client kill type normal");

    # Zeek does not know yet. If it waits for the answers, it learns from the first one, and the
    # second one fails in another way.
    Netbase::check_first_seen(10.1.0.1, "ext_port", cat(++checks));
    Netbase::check_first_seen(10.1.0.1, "ext_port", cat(++checks));
    }

event reporter_error(t: time, msg: string, location: string)
    {
    print fmt("error: %s", msg);
    }

event Netbase::store_opened()
    {
    # Zeek starts processes like this one when it rotates logs, for example.
    system("sleep 2");

    if ( ++connections < 5 )
        schedule 0.2 sec { cut() };
    else
        {
        Netbase::check_first_seen(10.1.0.1, "ext_port", "last");
        schedule 1 sec { finish() };
        }
    }

event zeek_done()
    {
    print fmt("connected %d times, warned of %d losses and %d returns", connections, lost, back);
    print fmt("the last connection works: %s", "last" in reports);
    }
