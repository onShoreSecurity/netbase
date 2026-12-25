# @TEST-DOC: From packets to notices: a trace that is shorter than an interval, so all checks happen as Zeek exits.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-NOT-ALTERNATIVE: fifo
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: with-redis zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: zeek-cut note msg <notice.log | sort >notices
# @TEST-EXEC: btest-diff notices

@load redis-test

redef exit_only_after_terminate = F;
redef Netbase::obs_interval = 5 mins;

@TEST-START-FILE traffic.py
from tracegen import Trace

t = Trace()
t.tcp(1, ("10.1.0.1", 40001), ("8.8.8.8", 7000), b"hello")
t.tcp(2, ("10.1.0.1", 40002), ("10.1.0.2", 80), b"GET / HTTP/1.1\r\nHost: www\r\nUser-Agent: curl/8.5.0\r\n\r\n",
      b"HTTP/1.1 204 No Content\r\n\r\n")
t.write("traffic.pcap")
@TEST-END-FILE
