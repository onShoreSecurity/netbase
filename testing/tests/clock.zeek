# @TEST-DOC: Packets from the far future set Zeek's time ahead for good. There is a notice, the rows end at the right time, and nothing is observed any more, because Zeek takes every packet for a connection from then on.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT >output
# @TEST-EXEC: btest-diff output

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };
redef Netbase::obs_interval = 1 min;

function valid(t: time): string
    {
    return t > double_to_time(999999999) && t <= current_time() ? "valid" : fmt("%D", t);
    }

event Netbase::write_obs_log(rec: Netbase::observation)
    {
    print fmt("%s, start %s, end %s", rec$address, valid(rec$starttime), valid(rec$endtime));
    }

event Notice::log_notice(rec: Notice::Info)
    {
    print fmt("%s, time %s: %s", rec$note, valid(rec$ts), rec$msg);
    }

@TEST-START-FILE traffic.py
from tracegen import HEADER, Trace, record

now, future = 1000000000, 4102444800
t = Trace()
t.tcp(now, ("10.1.0.1", 40001), ("8.8.8.8", 80), b"before")
t.tcp(future, ("10.1.0.2", 40002), ("8.8.8.8", 80), b"wrong time")
t.tcp(now + 1, ("10.1.0.3", 40003), ("8.8.8.8", 80), b"after")
# In this order, not in that of their times
open("traffic.pcap", "wb").write(HEADER + b"".join(record(*x) for x in t.frames))
@TEST-END-FILE
