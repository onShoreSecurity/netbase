# @TEST-DOC: If Redis refuses writes, Zeek says so once, not for every value. The values are checked again later.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: with-redis zeek %INPUT 2>warnings
# @TEST-EXEC: grep -c "OOM command not allowed" warnings >output
# @TEST-EXEC: zeek-cut msg <notice.log | sort >>output
# @TEST-EXEC: btest-diff output

@load redis-test

global rounds = 0;

event observe()
    {
    use_ports(10.1.0.1, vector(1/tcp, 2/tcp, 3/tcp, 4/tcp, 5/tcp));
    }

event Netbase::store_opened()
    {
    redis_cli("config set maxmemory 1");
    event observe();
    }

event recover()
    {
    redis_cli("config set maxmemory 0");
    event observe();
    }

event Netbase::write_obs_log(rec: Netbase::observation)
    {
    if ( ++rounds == 1 )
        schedule 0.5 sec { recover() };
    else
        schedule 1 sec { finish() };
    }
