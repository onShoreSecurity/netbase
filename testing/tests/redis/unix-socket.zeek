# @TEST-DOC: With a unix socket configured, host and port do not matter. The socket need not be there yet when Zeek starts.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: sh steps.sh %INPUT
# @TEST-EXEC: zeek-cut msg <notice.log >notices
# @TEST-EXEC: btest-diff notices

@load redis-test

redef Netbase::redis_server_unix_socket = "redis.sock";
redef Netbase::redis_server_port = 1/tcp;
redef Netbase::redis_reconnect_max = 1 sec;

event Netbase::store_opened()
    {
    use_ports(10.1.0.1, vector(443/tcp));
    schedule 2 secs { finish() };
    }

@TEST-START-FILE steps.sh
set -e
timeout -k 5 40 zeek "$1" 2>errors &
timeout 15 sh -c 'until grep "is unavailable" errors; do sleep 0.1; done'
REDIS_ARGS="--unixsocket redis.sock" with-redis tail --pid=$! -f /dev/null
wait $!
@TEST-END-FILE
