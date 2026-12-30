# @TEST-DOC: A peer without an entry in the ASN database, or no database at all, is not an error.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT 2>errors
# @TEST-EXEC-FAIL: grep "field value missing" errors
# @TEST-EXEC: rows netbase.log address out_orig_conns ext_asn_cnt >rows
# @TEST-EXEC: btest-diff rows

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };
redef mmdb_dir = "/nonexistent";
@ifdef ( mmdb_dir_fallbacks )
redef mmdb_dir_fallbacks = vector();
@endif

@TEST-START-FILE traffic.py
from tracegen import Trace

t = Trace()
t.tcp(1, ("10.1.0.1", 40001), ("8.8.8.8", 7000), b"hello")
t.write("traffic.pcap")
@TEST-END-FILE
