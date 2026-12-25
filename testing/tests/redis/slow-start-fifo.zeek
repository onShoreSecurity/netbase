# @TEST-DOC: If Redis hangs when a Zeek starts that reads packets from a file, Zeek stands still for 5 seconds, says so, and does not try again before redis_reconnect_max is over.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-ALTERNATIVE: fifo
# @TEST-EXEC: with-redis zeek %INPUT >output 2>errors
# @TEST-EXEC: grep -o "is unavailable (Connection lost while opening: Timeout)" errors >>output
# @TEST-EXEC: btest-diff output

@load redis-test

redef Netbase::redis_reconnect_max = 4 secs;

event Netbase::store_opened()
    {
    print "connected";
    schedule 1 sec { finish() };
    }

event zeek_init()
    {
    redis_cli("client pause 8000");
    event keep_looking();
    }
