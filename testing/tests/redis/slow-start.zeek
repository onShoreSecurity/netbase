# @TEST-DOC: If Redis hangs when Zeek starts, Zeek says so and tries to connect several times. Redis answers all of these attempts when it is back, and Zeek keeps only one of the connections.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-NOT-ALTERNATIVE: fifo
# @TEST-EXEC: with-redis zeek %INPUT >output 2>errors
# @TEST-EXEC: grep -o "is unavailable (no answer)" errors >>output
# @TEST-EXEC: grep -vc cmd=client clients >>output
# @TEST-EXEC: btest-diff output

@load redis-test

redef Netbase::redis_op_timeout = 1 sec;
redef Netbase::redis_reconnect_max = 1 sec;

event list_connections()
    {
    piped_exec(fmt("redis-cli -p %d client list >clients", port_to_count(Netbase::redis_server_port)), "");
    event finish();
    }

event Netbase::store_opened()
    {
    print "connected";
    schedule 2 secs { list_connections() };
    }

event zeek_init()
    {
    redis_cli("client pause 7000");
    }
