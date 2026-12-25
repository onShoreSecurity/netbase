# @TEST-DOC: The warm-up is that of the baseline, not of the process: a restarted Zeek reports at once, an empty Redis has to learn first.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: with-redis sh steps.sh %INPUT
# @TEST-EXEC: btest-diff steps

@load redis-test

redef Netbase::learning_window = 5 secs;

event Netbase::store_opened()
    {
    local ports: vector of port;
    for ( i, p in split_string(getenv("USE_PORTS"), / /) )
        ports += to_port(p);
    use_ports(10.1.0.1, ports);
    schedule 2 secs { finish() };
    }

@TEST-START-FILE steps.sh
run() {
    mkdir "$1"
    (cd "$1" && USE_PORTS="$2" zeek "$test")
    echo "$1 reports:" $(cat "$1/notice.log" 2>/dev/null | zeek-cut msg | grep -o '[0-9]*/tcp' | sort) >>steps
}

test=$1
redis="redis-cli -p ${REDIS_PORT%/tcp}"

run new-baseline "1/tcp 2/tcp"
sleep 5
run after-restart "1/tcp 3/tcp"

# Everything that Netbase leaves behind is under its prefix, and has to expire at some point.
$redis keys '*' | grep -v '^netbase:' >>steps
for key in $($redis keys '*'); do $redis ttl "$key"; done | awk '{ print ($1 > 2500000 ? "expires" : $0) }' | uniq >>steps

$redis flushall
run after-data-loss "1/tcp 4/tcp"
@TEST-END-FILE
