# @TEST-DOC: Software shows up in every interval a host uses it, and a second browser is not an update of the first.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: rows netbase.log address software updated_software >rows
# @TEST-EXEC: btest-diff rows

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };

@TEST-START-FILE traffic.py
from tracegen import Trace

CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
EDGE = CHROME + " Edg/120.0.0.0"

t = Trace()


def get(at, client, agent):
    request = f"GET / HTTP/1.1\r\nHost: www\r\nUser-Agent: {agent}\r\n\r\n"
    t.tcp(at, (client, 40000 + at), ("10.1.0.80", 80), request.encode(), b"HTTP/1.1 204 No Content\r\n\r\n")


# Three intervals of 5 minutes.
for minute in range(15):
    get(1 + 60 * minute, "10.1.0.1", "curl/8.5.0")

get(1, "10.1.0.2", CHROME)
get(2, "10.1.0.2", EDGE)

# A real update, in the second interval.
get(1, "10.1.0.3", "curl/8.4.0")
get(400, "10.1.0.3", "curl/8.5.0")
t.write("traffic.pcap")
@TEST-END-FILE
