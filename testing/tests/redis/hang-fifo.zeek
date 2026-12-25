# @TEST-DOC: A Zeek that reads packets from a file waits for every answer of Redis, so no check is ever left out because too many are on their way. If Redis hangs, Zeek stands still for 5 seconds, but only once in redis_reconnect_max, even though the packets of these 5 seconds then come in all at once. After that, checks work again.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-ALTERNATIVE: fifo
# @TEST-EXEC: with-redis zeek %INPUT >output
# @TEST-EXEC: btest-diff output

@load redis-test

redef Netbase::redis_reconnect_max = 6 secs;
redef Netbase::redis_max_pending = 1;

global connections = 0;

event Netbase::first_seen(ip: addr, dimension: string, value: string)
    {
    print fmt("reported %s", value);
    }

event Netbase::store_opened()
    {
    print fmt("connection %d", ++connections);
    if ( connections == 1 )
        {
        event keep_looking();
        redis_cli("client pause 10000");
        }

    Netbase::check_first_seen(10.1.0.1, "ext_port", "1/tcp");
    Netbase::check_first_seen(10.1.0.1, "ext_port", "2/tcp");

    if ( connections == 2 )
        schedule 1 sec { finish() };
    }
