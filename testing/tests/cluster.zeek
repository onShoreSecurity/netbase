# @TEST-DOC: A cluster whose workers read their share of the packets as fast as they can, one behind the other, logs the same as a single process that reads them all. If the proxies cannot wait for the slower worker, there is still everything it takes to get these rows.
# Before Zeek 6.0, a worker reads its first packet even if it is told to wait for the proxies.
# @TEST-REQUIRES: zeek -e 'event zeek_init() { if ( Version::number < 60000 ) exit(1); }'
# @TEST-PORT: MANAGER_PORT
# @TEST-PORT: PROXY_1_PORT
# @TEST-PORT: PROXY_2_PORT
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r all.pcap %INPUT
# @TEST-EXEC: sh fields netbase.log >rows
# @TEST-EXEC: btest-diff rows
# @TEST-EXEC: cluster %INPUT
# @TEST-EXEC: sh fields manager/netbase.log | diff rows -
# @TEST-EXEC: mkdir limit && ln -s ../1.pcap ../2.pcap limit
# @TEST-EXEC: sh -c 'cd limit && cluster "$1" Netbase::max_open_observations=1' sh %INPUT
# @TEST-EXEC: test $(sh fields limit/manager/netbase.log | wc -l) -gt $(wc -l <rows)
# @TEST-EXEC: sh fields netbase_parts.log >expected
# @TEST-EXEC: sh fields limit/manager/netbase_parts.log | diff expected -

@load cluster-test
@load netbase
@load netbase/parts

redef Site::local_nets += { 10.0.0.0/8 };

@TEST-START-FILE fields
case $1 in
    *parts.log) netbase-learn merge $1 | sed 's/"endtime": [0-9.]*, //' ;;
    *) rows $1 starttime address total_conns int_host_cnt int_port_cnt ext_host_cnt ext_port_cnt int_resp_conns software ;;
esac
@TEST-END-FILE

@TEST-START-FILE traffic.py
from tracegen import Trace

t = Trace()

for at in 3001, 3301, 3601:
    # Every client talks to every server, and which worker gets that depends on both addresses.
    for i in range(1, 7):
        client, agent = f"10.1.0.{i}", f"curl/8.{i}.0"
        request = f"GET / HTTP/1.1\r\nHost: www\r\nUser-Agent: {agent}\r\n\r\n".encode()
        for j in range(4):
            t.tcp(at + j, (client, 40000 + j), (f"10.1.1.{j}", 80), request, b"HTTP/1.1 204 No Content\r\n\r\n")
            t.tcp(at + j, (client, 41000 + j), (f"8.8.8.{j}", 7000 + j // 2), b"hello")
            if at < 3601:
                # Right before the end of the interval, so that the software gets to the proxies last.
                answer = f"HTTP/1.1 204 No Content\r\nServer: test/1.{j}\r\n\r\n".encode()
                t.tcp(at + 298.9, (client, 42000 + j), (f"10.1.1.{j}", 80), request, answer)

# Time has to go on for the workers to finish with these. Two pairs of addresses, one for each.
for i in range(900):
    t.udp(3000 + i, ("8.8.4.4", 1), (f"8.8.8.{i % 2}", 1), b"tick")

t.write("all.pcap")
t.share(0, 2).write("1.pcap")
t.share(1, 2).write("2.pcap")
@TEST-END-FILE
