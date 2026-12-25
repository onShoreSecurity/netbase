# @TEST-DOC: A Zeek that reads packets from a file waits for every answer of Redis, but not for all of them if each takes half a second. After about 5 seconds, it goes on without. Once it has connected again, the old connection is gone.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-ALTERNATIVE: fifo
# @TEST-EXEC: with-redis zeek %INPUT >output 2>errors
# @TEST-EXEC: grep -o "is unavailable (too slow)" errors >>output
# @TEST-EXEC: grep -vc cmd=client clients >>output
# @TEST-EXEC: btest-diff output

@load redis-test

redef Netbase::redis_reconnect_max = 2 secs;

global connections = 0;

event list_connections()
    {
    piped_exec(fmt("redis-cli -p %d client list >clients", port_to_count(Netbase::redis_server_port)), "");
    event finish();
    }

event Netbase::store_opened()
    {
    print fmt("connection %d", ++connections);
    if ( connections == 1 )
        check_values_slowly();
    else
        event list_connections();
    }
