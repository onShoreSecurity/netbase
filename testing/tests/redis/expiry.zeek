# @TEST-DOC: Neither a value that keeps occurring nor the start of the baseline expires. A value that no longer occurs does.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: with-redis zeek %INPUT 2>warnings
# @TEST-EXEC: zeek-cut msg <notice.log | sort >notices
# @TEST-EXEC: grep -c "starting a new one" warnings >>notices
# @TEST-EXEC: btest-diff notices

@load redis-test

redef Netbase::baseline_ttl = 4 secs;
redef Netbase::known_value_ttl = 1 sec;
redef Netbase::baseline_check_interval = 1 sec;
redef Netbase::obs_interval = 0.5 sec;

global seconds = 0;

event every_second()
    {
    use_ports(10.1.0.1, vector(1/tcp));
    if ( seconds == 0 || seconds == 7 )
        use_ports(10.1.0.1, vector(2/tcp));

    if ( ++seconds < 9 )
        schedule 1 sec { every_second() };
    else
        schedule 1 sec { finish() };
    }

event Netbase::store_opened()
    {
    event every_second();
    }
