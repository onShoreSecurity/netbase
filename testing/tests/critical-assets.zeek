# @TEST-DOC: A critical asset outside of Site::local_nets gets the same flow observables as a local host.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: rows netbase.log address out_orig_conns ext_host_cnt int_orig_conns int_host_cnt int_resp_conns int_client_cnt inbound_server_conns ext_client_cnt >rows
# @TEST-EXEC: btest-diff rows

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };
redef Netbase::critical_assets += { 8.8.4.4/32 };

@TEST-START-FILE traffic.py
from tracegen import Trace

ASSET, LOCAL, EXTERNAL = "8.8.4.4", "10.1.0.1", "1.1.1.1"

t = Trace()
t.tcp(1, (ASSET, 40001), (EXTERNAL, 7001), b"out")
t.tcp(2, (ASSET, 40002), (LOCAL, 7002), b"in")
t.tcp(3, (LOCAL, 40003), (ASSET, 7003), b"in")
t.tcp(4, (EXTERNAL, 40004), (ASSET, 7004), b"in")
t.write("traffic.pcap")
@TEST-END-FILE
