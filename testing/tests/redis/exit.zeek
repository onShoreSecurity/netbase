# @TEST-DOC: The last interval before Zeek exits is checked like any other.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: with-redis zeek %INPUT
# @TEST-EXEC: zeek-cut msg <notice.log >notices
# @TEST-EXEC: btest-diff notices

@load redis-test

redef Netbase::obs_interval = 5 mins;

event Netbase::store_opened()
    {
    use_ports(10.1.0.1, vector(443/tcp));
    schedule 0.5 sec { finish() };
    }
