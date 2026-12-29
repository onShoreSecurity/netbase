# @TEST-DOC: TLS 1.0 and DTLS 1.0 are old, TLS 1.2 and DTLS 1.2 are not.  A client counts even if the server does not answer.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: zeek-cut id.orig_h version <ssl.log | sort >versions
# @TEST-EXEC: rows netbase.log address tls_old_version_conns tls_sni_cnt | grep -v 10.1.0.44 >>versions
# @TEST-EXEC: btest-diff versions

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };

@TEST-START-FILE traffic.py
from struct import pack

from tracegen import Trace

SERVER = "10.1.0.44"
CIPHER, RANDOM = b"\xc0\x2f", bytes(range(32))


def hellos(version, dtls):
    """The first message of the client and that of the server."""
    client = pack("!H", version) + RANDOM + b"\0" + (b"\0" if dtls else b"") + b"\0\x02" + CIPHER + b"\x01\0"
    server = pack("!H", version) + RANDOM + b"\0" + CIPHER + b"\0"
    for kind, body in (1, client), (2, server):
        size = pack("!I", len(body))[1:]
        body = bytes([kind]) + size + (bytes(5) + size if dtls else b"") + body
        yield b"\x16" + pack("!H", version) + (bytes(8) if dtls else b"") + pack("!H", len(body)) + body


t = Trace()
# Nobody answers this one.
hello, _ = hellos(0x0301, dtls=False)
name = b"\0\x0b\0\0\0\x07\0\x05\0\0\x02hi"
length = len(hello) - 9 + len(name)
hello = hello[:3] + pack("!H", length + 4) + b"\1\0" + pack("!H", length) + hello[9:] + name
t.tcp(1, ("10.1.0.5", 40000), (SERVER, 443), hello)
for i, version in enumerate((0x0301, 0x0303)):
    t.tcp(1, (f"10.1.0.{1 + i}", 40000), (SERVER, 443), *hellos(version, dtls=False))
for i, version in enumerate((0xFEFF, 0xFEFD)):
    client = (f"10.1.0.{3 + i}", 40000)
    client_hello, server_hello = hellos(version, dtls=True)
    t.udp(1, client, (SERVER, 443), client_hello)
    t.udp(1.01, (SERVER, 443), client, server_hello)
t.write("traffic.pcap")
@TEST-END-FILE
