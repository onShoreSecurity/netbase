# @TEST-DOC: Zeek waits for the answers of Redis when it exits, but not for all of them if each takes half a second. After about 5 seconds, it goes on without.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-NOT-ALTERNATIVE: fifo
# @TEST-EXEC: with-redis zeek %INPUT >output
# @TEST-EXEC: btest-diff output

@load redis-test

event Netbase::store_opened()
    {
    event finish();
    }

event zeek_done()
    {
    check_values_slowly();
    }
