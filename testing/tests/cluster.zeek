# @TEST-DOC: A cluster whose workers read their share of the packets from a pipe logs the same as a single process that reads them all.
# @TEST-PORT: MANAGER_PORT
# @TEST-PORT: PROXY_1_PORT
# @TEST-PORT: PROXY_2_PORT
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: cluster %INPUT
# @TEST-EXEC: rows manager/netbase.log address total_conns int_host_cnt int_port_cnt ext_host_cnt ext_port_cnt int_resp_conns software >rows
# @TEST-EXEC: btest-diff rows
# @TEST-EXEC: zeek -C -r all.pcap %INPUT
# @TEST-EXEC: rows netbase.log address total_conns int_host_cnt int_port_cnt ext_host_cnt ext_port_cnt int_resp_conns software | diff rows -

@load cluster-test
@load netbase

redef Site::local_nets += { 10.0.0.0/8 };

@TEST-START-FILE traffic.py
from tracegen import Trace

t = Trace()

# Every client talks to every server, and which worker gets that depends on both addresses.
for i in range(1, 7):
    client, agent = f"10.1.0.{i}", f"curl/8.{i}.0"
    request = f"GET / HTTP/1.1\r\nHost: www\r\nUser-Agent: {agent}\r\n\r\n".encode()
    for j in range(4):
        t.tcp(j, (client, 40000 + j), (f"10.1.1.{j}", 80), request, b"HTTP/1.1 204 No Content\r\n\r\n")
        t.tcp(j, (client, 41000 + j), (f"8.8.8.{j}", 7000 + j // 2), b"hello")

# Time has to go on for the workers to finish with these. Two pairs of addresses, one for each.
for i in range(300):
    t.udp(4 + i / 10, ("8.8.4.4", 1), (f"8.8.8.{i % 2}", 1), b"tick")

t.write("all.pcap")
t.share(0, 2).write("1.pcap")
t.share(1, 2).write("2.pcap")
@TEST-END-FILE
