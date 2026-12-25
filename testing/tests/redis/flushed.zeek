# @TEST-DOC: When Redis has lost its data and another process has started a new baseline, this one no longer takes for granted what it knows. It hardly ever writes the start of the baseline itself, because that could bring back the old one.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: with-redis zeek %INPUT
# @TEST-EXEC: zeek-cut msg <notice.log >notices
# @TEST-EXEC: awk -F '[=,]' '/^cmdstat_set:/ { print ($2 < 10 ? "few" : $2), "writes" }' stats >>notices
# @TEST-EXEC: btest-diff notices

@load redis-test

redef Netbase::baseline_check_interval = 0.5 sec;

event observe()
    {
    use_ports(10.1.0.1, vector(443/tcp));
    }

event lose_data()
    {
    redis_cli("flushall");
    # This is what the other process does.
    Netbase::store_put("meta:baseline_start", "1.0", 1 hr);
    schedule 1.5 sec { observe() };
    }

event count_writes()
    {
    piped_exec(fmt("redis-cli -p %d info commandstats >stats", port_to_count(Netbase::redis_server_port)), "");
    event finish();
    }

event Netbase::store_opened()
    {
    event observe();
    # Halfway between two looks at the start of the baseline.
    schedule 2.25 sec { lose_data() };
    schedule 6 secs { count_writes() };
    }
