# @TEST-DOC: Zeek starts without Redis, connects once it is there, and reconnects after it was gone.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: sh steps.sh %INPUT
# @TEST-EXEC: zeek-cut msg <notice.log >notices
# @TEST-EXEC: btest-diff notices

@load redis-test

redef Netbase::redis_reconnect_max = 1 sec;

global connections = 0;

event Netbase::store_opened()
    {
    use_ports(10.1.0.1, vector(count_to_port(++connections, tcp)));
    }

event Notice::log_notice(rec: Notice::Info)
    {
    system(fmt("touch reported.%d", connections));
    if ( connections == 2 )
        terminate();
    }

@TEST-START-FILE steps.sh
set -e
timeout -k 5 40 zeek "$1" 2>errors &
timeout 15 sh -c 'until grep "is unavailable" errors; do sleep 0.1; done'
with-redis timeout 15 sh -c 'until test -e reported.1; do sleep 0.1; done'
with-redis timeout 15 sh -c 'until test -e reported.2; do sleep 0.1; done'
wait $!
@TEST-END-FILE
