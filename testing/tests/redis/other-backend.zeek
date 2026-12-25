# @TEST-DOC: If another script loses its connection to Redis, Netbase keeps its own.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: with-redis zeek %INPUT >output
# @TEST-EXEC: btest-diff output

@load redis-test

event check()
    {
    print fmt("connected: %s", Netbase::store_ready);
    terminate();
    }

event Netbase::store_opened()
    {
    event Storage::backend_lost(Netbase::redis_backend_tag, Storage::BackendOptions(), "not ours");
    schedule 0.5 sec { check() };
    }
