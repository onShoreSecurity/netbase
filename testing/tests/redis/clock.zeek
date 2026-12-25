# @TEST-DOC: When packets from the far future set the time of a process ahead, it still reports what it saw before that, with a time that makes sense. It does no harm to the baseline that it shares with others: nothing in there expires early, and it does not start in the future.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-NOT-ALTERNATIVE: fifo
# @TEST-EXEC: with-redis sh steps.sh %INPUT
# @TEST-EXEC: btest-diff notices

@load redis-test

redef exit_only_after_terminate = F;
# The observations are still open when the time jumps.
redef Netbase::obs_interval = 1 hr;

@TEST-START-FILE traffic.py
# traffic.py PORT...: ten seconds of packets for each of these ports, time enough for Zeek to finish with
# a connection. They are from 2020, but from 2100 for "future" in place of a port.
import sys
from tracegen import HEADER, Trace, record

t = Trace()
for i, port in enumerate(sys.argv[1:]):
    start = 10 * i + (4102444800 if port == "future" else 1577836800)
    if port != "future":
        t.tcp(start, ("10.1.0.1", 40000 + int(port)), ("8.8.8.8", int(port)), b"hello")
    for j in range(1, 100):
        t.udp(start + j / 10, ("8.8.4.4", 1), ("8.8.8.8", 1), b"tick")
# In this order, not in that of their times
open("traffic.pcap", "wb").write(HEADER + b"".join(record(*x) for x in t.frames))
@TEST-END-FILE

@TEST-START-FILE steps.sh
run() {
    echo "== ports $*" >>notices
    python3 traffic.py "$@"
    zeek -C -r traffic.pcap "$test"
    zeek-cut ts msg <notice.log |
        awk -F '\t' -v now="$(date +%s)" '{ print ($1 < now + 1 ? "valid" : $1), $2 }' | sort >>notices
    mv notice.log notice.log.old
}

test=$1
# The first one starts the baseline, and the second one gets into the future once it holds values.
run future future 1
run 1 2 future future 3
run 1 2 3
@TEST-END-FILE
