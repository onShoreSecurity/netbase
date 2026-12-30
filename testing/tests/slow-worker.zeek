# @TEST-DOC: A worker that takes longer for its packets than it took to capture them keeps telling the proxies how far it is, so that they do not think that it is gone.
# @TEST-PORT: MANAGER_PORT
# @TEST-PORT: PROXY_1_PORT
# @TEST-PORT: PROXY_2_PORT
# @TEST-EXEC: python3 slowly.py | CLUSTER_NODE=worker-1 zeek -C -r - %INPUT >output
# @TEST-EXEC: btest-diff output

@load cluster-test
@load netbase

redef Site::local_nets += { 10.0.0.0/8 };
redef Netbase::obs_interval = 2 secs;

module Netbase;

event zeek_init() &priority=-10
    {
    # There are no proxies to wait for.
    continue_processing();
    system("touch ready");
    }

global told: set[time] = set();

event new_connection(c: connection)
    {
    SEND(c$id$orig_h, set(observable($name="total_conns")));
    add told[told_time];
    }

event Pcap::file_done(path: string)
    {
    # It took 3 seconds, and it should tell them every 0.4 seconds.
    print |told| >= 4 ? "again and again" : fmt("only %d times", |told|);
    terminate();
    }

@TEST-START-FILE slowly.py
import os, sys, time
from tracegen import HEADER, Trace, record

t = Trace()
for i in range(20):
    t.udp(3000 + i / 100, ("10.1.0.1", 40000 + i), ("8.8.8.8", 9), b"hello")
sys.stdout.buffer.write(HEADER)
sys.stdout.buffer.flush()
while not os.path.exists("ready"):
    time.sleep(0.01)
for frame in t.frames:
    sys.stdout.buffer.write(record(*frame))
    sys.stdout.buffer.flush()
    time.sleep(0.15)
@TEST-END-FILE
