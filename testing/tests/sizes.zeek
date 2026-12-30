# @TEST-DOC: Odd sequence numbers do not count as many GB, but a part of a connection that was left out does count.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: rows conn.log id.orig_h id.resp_h orig_bytes resp_bytes missed_bytes pcr >output
# @TEST-EXEC: rows netbase.log address out_orig_bytes_sent out_orig_bytes_rcvd int_orig_bytes_sent int_orig_bytes_rcvd >>output
# @TEST-EXEC: btest-diff output
# Without data, there is no ratio.
# @TEST-EXEC-FAIL: grep "division by zero" reporter.log

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };

@TEST-START-FILE traffic.py
from tracegen import ACK, FIN, SYN, Trace

def connection(at, client, server, data, end=1, upload=True):
    """One side sends segments of data, each with its sequence number, and ends the connection at number *end*.
    The other one sends 1000 bytes."""
    a, b = (client, 40000), (server, 443)
    steps = [(a, b, SYN, 0, 0, b""), (b, a, SYN | ACK, 0, 1, b""), (a, b, ACK, 1, 1, b"")]
    if not upload:
        a, b = b, a
    for seq, payload in data:
        steps += [(a, b, ACK, seq, 1, payload), (b, a, ACK, 1, seq + len(payload), b"")]
    steps += [(b, a, ACK, 1, end, b"y" * 1000), (a, b, FIN | ACK, end, 1001, b""), (b, a, FIN | ACK, 1001, end + 1, b"")]
    for i, (src, dst, flags, seq, ack, payload) in enumerate(steps):
        t.segment(at + i / 1000, src, dst, flags, seq % 2**32, ack % 2**32, payload)

t = Trace()
for at, server in (1000, "8.8.8.8"), (1100, "10.1.1.1"):
    connection(at, "10.1.0.1", server, [(1, b"x" * 1000), (1001, b"x" * 1000)], 2001)
    # The numbers of 25 bytes go around four times.
    odd = [(1 + i * 2**30, b"x") for i in range(1, 26)]
    connection(at + 10, "10.1.0.2", server, odd)
    connection(at + 15, "10.1.0.4", server, odd, upload=False)
    # What reads the packets for Zeek leaves out the middle of a large transfer.
    connection(at + 20, "10.1.0.3", server, [(1, b"x" * 1000)], 10**9)
    # Zeek sees no packets of the server, and none from the middle either.
    a, b = ("10.1.0.5", 40000), (server, 443)
    for i, (flags, seq, payload) in enumerate([(SYN, 0, b""), (ACK, 1, b"x" * 1000), (FIN | ACK, 5001, b"")]):
        t.segment(at + 30 + i / 1000, a, b, flags, seq, 1, payload)
    t.tcp(at + 40, ("10.1.0.6", 40000), (server, 443))
t.write("traffic.pcap")
@TEST-END-FILE
