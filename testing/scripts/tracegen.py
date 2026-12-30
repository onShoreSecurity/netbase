"""Builds the traces the tests read: just enough Ethernet, IP, TCP and UDP.

Checksums are left at 0, so Zeek has to read the traces with -C.
"""

import ipaddress
import struct

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

# Big-endian on purpose: in little-endian files, libpcap 1.10.3 takes times after 2038 for negative
# ones, and Zeek drops such packets. The tests need some from the far future.
HEADER = struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def record(at, frame):
    return struct.pack("!IIII", int(at), int(at % 1 * 1000000), len(frame), len(frame)) + frame


class Trace:
    def __init__(self):
        self.frames = []

    def ip(self, at, src, dst, proto, payload, fragment=0):
        src, dst = ipaddress.ip_address(src), ipaddress.ip_address(dst)
        if src.version == 4:
            header = struct.pack("!HBBHHHBBH", 0x0800, 0x45, 0, 20 + len(payload), 0, fragment, 64, proto, 0)
        else:
            header = struct.pack("!HIHBB", 0x86DD, 6 << 28, len(payload), proto, 64)
        self.frames.append((at, bytes(12) + header + src.packed + dst.packed + payload))

    # From here on, src, dst, client and server are pairs of address and port.

    def udp(self, at, src, dst, payload):
        self.ip(at, src[0], dst[0], 17, struct.pack("!HHHH", src[1], dst[1], 8 + len(payload), 0) + payload)

    def segment(self, at, src, dst, flags, seq=0, ack=0, payload=b""):
        header = struct.pack("!HHIIBBHHH", src[1], dst[1], seq, ack, 5 << 4, flags, 65535, 0, 0)
        self.ip(at, src[0], dst[0], 6, header + payload)

    def tcp(self, at, client, server, *data, close=True):
        """A connection in which client and server take turns sending *data*, client first."""
        seq = {client: 1, server: 1}
        steps = [(client, server, SYN, b""), (server, client, SYN | ACK, b""), (client, server, ACK, b"")]
        for i, payload in enumerate(data):
            src, dst = (server, client) if i % 2 else (client, server)
            steps += [(src, dst, PSH | ACK, payload), (dst, src, ACK, b"")]
        if close:
            steps += [(client, server, FIN | ACK, b""), (server, client, FIN | ACK, b""), (client, server, ACK, b"")]

        for i, (src, dst, flags, payload) in enumerate(steps):
            self.segment(at + i / 1000, src, dst, flags, seq[src], seq[dst] if flags & ACK else 0, payload)
            seq[src] += len(payload) + bool(flags & (SYN | FIN))

    def share(self, i, n, ports=False):
        """What the i-th of n processes gets if a program hands out the packets by pair of (IPv4) addresses,
        or by addresses and ports."""
        part = Trace()
        part.frames = [x for x in self.frames if sum(x[1][26:38 if ports else 34]) % n == i]
        return part

    def write(self, path):
        with open(path, "wb") as f:
            f.write(HEADER)
            for at, frame in sorted(self.frames, key=lambda x: x[0]):
                f.write(record(at, frame))
