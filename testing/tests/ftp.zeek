# @TEST-DOC: A failed login counts once, however many lines the server uses to say so.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT
# @TEST-EXEC: rows netbase.log address ftp_failed_auth_attempts ftp_auth_failures >rows
# @TEST-EXEC: btest-diff rows

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };

@TEST-START-FILE traffic.py
from tracegen import Trace

FAILURES = {
    "10.1.0.1": b"530 Login incorrect.\r\n",
    "10.1.0.2": b"530-User cannot log in.\r\n Logon failure: unknown user name or bad password.\r\n530 End\r\n",
}

t = Trace()
for client, failure in FAILURES.items():
    t.tcp(1, (client, 40000), ("10.1.0.21", 21), b"USER bob\r\n", b"331 Password required\r\n",
          b"PASS wrong\r\n", failure, b"QUIT\r\n", b"221 Goodbye\r\n")
t.write("traffic.pcap")
@TEST-END-FILE
