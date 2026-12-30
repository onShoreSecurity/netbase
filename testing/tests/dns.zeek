# @TEST-DOC: Refused queries are the ones with response code REFUSED, and replies without an answer count as neither authoritative nor recursive.  An answer that nobody asked for is no question, and one of another kind no answer.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: rows netbase.log address dns_as_client dns_int_rr_cnt dns_ext_rr_cnt dns_as_server dns_auth_answers dns_recur_answers dns_nxdomain_rcvd dns_rej_rcvd dns_rej_sent >rows
# @TEST-EXEC: btest-diff rows

@load netbase

redef Site::local_nets += { 10.0.0.0/8, [fe80::]/10 };

@TEST-START-FILE traffic.py
import struct

from tracegen import Trace

QUERY, REPLY, AUTHORITATIVE = 0x0100, 0x8180, 0x0400
NOERROR, NXDOMAIN, REFUSED = 0, 3, 5

QUESTION = b"\x04host\x07example\0" + struct.pack("!HH", 1, 1)
ANSWER = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([10, 1, 0, 9])
EDNS = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)

t = Trace()
queries = 0


def query(client, flags, answer=b"", edns=b"", server="10.1.0.53"):
    global queries
    queries += 1
    client = (client, 40000 + queries)
    header = struct.pack("!HHHHHH", queries, QUERY, 1, 0, 0, 0)
    t.udp(queries, client, (server, 53), header + QUESTION)
    if flags is not None:
        header = struct.pack("!HHHHHH", queries, REPLY | flags, 1, bool(answer), 0, bool(edns))
        t.udp(queries + 0.01, (server, 53), client, header + QUESTION + answer + edns)


query("10.1.0.1", NOERROR | AUTHORITATIVE, ANSWER)
query("10.1.0.1", NOERROR, ANSWER)
query("10.1.0.1", NOERROR | AUTHORITATIVE, edns=EDNS)  # no such record type
query("10.1.0.2", REFUSED)
query("10.1.0.2", REFUSED, edns=EDNS)
query("10.1.0.3", NOERROR)
query("10.1.0.3", NXDOMAIN)
query("10.1.0.4", None, server="10.1.0.54")  # no such server
query("10.1.0.4", NOERROR, ANSWER, server="8.8.8.8")
query("fe80::4", None, server="ff02::fb")  # asks its neighbors, not an external server
# This one tells its neighbors something.
t.udp(20, ("fe80::5", 5353), ("ff02::fb", 5353), struct.pack("!HHHHHH", 0, REPLY | AUTHORITATIVE, 0, 1, 0, 0) + QUESTION + ANSWER[2:])
# A server does not answer the question, but says that a zone has changed. That is a message with another opcode.
query("8.8.4.4", None, server="10.1.0.55")
t.udp(queries + 0.01, ("10.1.0.55", 53), ("8.8.4.4", 40000 + queries), struct.pack("!HHHHHH", 99, REPLY | 4 << 11, 1, 0, 0, 0) + QUESTION)
t.write("traffic.pcap")
@TEST-END-FILE
