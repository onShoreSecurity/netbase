# @TEST-DOC: Packets from the far future set Zeek's time ahead for good. There is a notice, the rows end at the right time, and nothing is observed any more, because Zeek takes every packet for a connection from then on.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT | sort | uniq -c >output
# @TEST-EXEC: btest-diff output
# Or there never was a right time.
# @TEST-EXEC: zeek -C -r wrong.pcap %INPUT >never
# @TEST-EXEC: btest-diff never

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };
redef Netbase::obs_interval = 1 min;

function valid(t: time): string
    {
    # The first interval starts right before the first packet.
    return t > double_to_time(999999900) && t <= current_time() ? "valid" : fmt("%D", t);
    }

event Netbase::write_obs_log(rec: Netbase::observation)
    {
    print fmt("row, start %s, end %s%s", valid(rec$starttime), valid(rec$endtime),
              zeek_is_terminating() ? ", but only when Zeek exits" : "");
    }

event Netbase::intervals_done(until: time)
    {
    print fmt("done until %s", valid(until));
    }

event Notice::log_notice(rec: Notice::Info)
    {
    print fmt("%s, time %s: %s", rec$note, valid(rec$ts), rec$msg);
    }

@TEST-START-FILE traffic.py
from tracegen import HEADER, Trace, record

now, future = 1000000000, 4102444800
t = Trace()
# More hosts than are logged at once
for i in range(40):
    t.tcp(now, (f"10.1.1.{i}", 40001), ("8.8.8.8", 80), b"before")
t.tcp(future, ("10.1.0.8", 40002), ("8.8.8.8", 80), b"wrong time")
before = len(t.frames)
t.tcp(now + 1, ("10.1.0.9", 40003), ("8.8.8.8", 80), b"after")

# In this order, not in that of their times
def write(path, frames):
    open(path, "wb").write(HEADER + b"".join(record(*x) for x in frames))

write("traffic.pcap", t.frames)
write("wrong.pcap", [x for x in t.frames if x[0] >= future] + t.frames[before:])
@TEST-END-FILE
