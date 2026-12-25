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

# Zeek only looks at the client software as it logs the mail, here because it gives up on it.
t.tcp(3, ("10.1.0.2", 40003), ("10.1.0.25", 25), b"", b"220 ready\r\n", b"HELO client\r\n", b"250 hello\r\n",
      b"MAIL FROM:<a@example.com>\r\n", b"250 ok\r\n", b"RCPT TO:<b@example.com>\r\n", b"250 ok\r\n",
      b"DATA\r\n", b"354 go ahead\r\n", b"X-Mailer: Mailer 1.0\r\nSubject: test\r\n\r\nHel", close=False)
t.write("traffic.pcap")
@TEST-END-FILE
