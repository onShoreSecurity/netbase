# @TEST-DOC: Observations that are still open when Zeek exits are logged, including what it only finds out then.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: rows netbase.log address total_conns int_orig_conns int_resp_conns software >rows
# @TEST-EXEC: btest-diff rows

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };

@TEST-START-FILE traffic.py
from tracegen import Trace

t = Trace()
t.tcp(1, ("10.1.0.1", 40001), ("10.1.0.9", 7000), b"finished")
t.tcp(2, ("10.1.0.1", 40002), ("10.1.0.9", 7000), b"still open", close=False)

# A browser tells the servers of Omniture what its plugins are.  Zeek only looks at that as it logs the
# request, here because it gives up on the answer.
t.tcp(3, ("10.1.0.2", 40003), ("10.1.0.80", 80), b"GET /b/ss?AQB=1&p=Player%201.0;&AQE=1 HTTP/1.1\r\nHost: www\r\n\r\n",
      b"HTTP/1.1 200 OK\r\nServer: Omniture DC/2.0.0\r\nContent-Length: 9\r\n\r\nHel", close=False)
t.write("traffic.pcap")
@TEST-END-FILE
