# @TEST-DOC: The proxies log an interval although a worker gets no packets, and as soon as all workers have ended.
# Before Zeek 6.0, a worker reads its first packet even if it is told to wait for the proxies.
# @TEST-REQUIRES: zeek -e 'event zeek_init() { if ( Version::number < 60000 ) exit(1); }'
# @TEST-PORT: MANAGER_PORT
# @TEST-PORT: PROXY_1_PORT
# @TEST-PORT: PROXY_2_PORT
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: cluster %INPUT
# @TEST-EXEC: cat proxy-*/.stdout | sort >quiet
# @TEST-EXEC: btest-diff quiet
# @TEST-EXEC: mkdir ended && ln -s ../1.pcap ../2.pcap ended
# @TEST-EXEC: sh -c 'cd ended && cluster "$1" Netbase::obs_interval=1hr end_workers=T' sh %INPUT
# @TEST-EXEC: cat ended/proxy-*/.stdout | sort >all-ended
# @TEST-EXEC: btest-diff all-ended

@load cluster-test
@load netbase

redef Site::local_nets += { 10.0.0.0/8 };
redef Netbase::obs_interval = 2 secs;
redef linger = 6 secs;

const end_workers = F &redef;

event Pcap::file_done(path: string) &priority=-5
    {
    if ( end_workers && Cluster::local_node_type() == Cluster::WORKER )
        terminate();
    }

event Netbase::write_obs_log(rec: Netbase::observation)
    {
    if ( Cluster::local_node_type() == Cluster::PROXY )
        print fmt("%s, %.0f to %.0f: %d connections", rec$address, rec$starttime, rec$endtime, rec$total_conns);
    }

event Netbase::worker_at(name: string, at: time, done: bool, hops: count)
    {
    # Zeek itself does not always find out that a worker is gone. It does not know the time, either.
    if ( done && hops == 0 && at > double_to_time(0.0) )
        print fmt("%s hears from %s that it is done at %.0f", Cluster::node, name, at);
    }

event Netbase::intervals_done(until: time)
    {
    # Up to the end of the last interval, and not only because the proxy ends.
    if ( until > double_to_time(3679.0) && ! zeek_is_terminating() )
        print fmt("%s is done until %.0f", Cluster::node, until);
    }

@TEST-START-FILE traffic.py
from tracegen import Trace

t = Trace()
for at in 3600, 3602, 3604:
    t.udp(at + 0.5, ("10.1.0.1", 40000 + at), ("8.8.8.8", 9), b"hello")
for i in range(80):
    t.udp(3600 + i, ("8.8.4.4", 1), ("8.8.8.8", 1), b"tick")
t.write("1.pcap")
Trace().write("2.pcap")
@TEST-END-FILE
