# @TEST-DOC: Two processes that read their share of the packets from a FIFO report every new value once between them, and at once: not even a SIGKILL right after it loses the report. After a restart, they still know what they learned.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-NOT-ALTERNATIVE: fifo
# @TEST-EXEC: with-redis sh steps.sh %INPUT
# @TEST-EXEC: btest-diff notices

@load redis-test

@TEST-START-FILE traffic.py
# traffic.py PORT...: what 10.1.0.1 sends to these ports of two servers, one in each FIFO. The FIFOs
# stay open after that, so that Zeek waits for more.
import sys, time
from tracegen import HEADER, Trace, record

fifos = [open(f"{i}/fifo", "wb", buffering=0) for i in (1, 2)]
start = time.time() - 60
for i, fifo in enumerate(fifos):
    t = Trace()
    for port in map(int, sys.argv[1:]):
        t.tcp(start, ("10.1.0.1", port), (f"8.8.8.{i}", port), b"hello")
        t.tcp(start, ("10.1.0.1", port), (f"8.8.8.{i}", 1000 * port + i), b"hello")
    # Zeek is finished with these 5 seconds later, and with the interval a packet or two after its
    # end. After that, there are no more that make Zeek write out what it has in its buffers.
    for at in (5.5, 20, 20.1, 20.2):
        t.udp(start + at, ("8.8.4.4", 1), ("8.8.8.8", 1), b"tick")
    fifo.write(HEADER + b"".join(record(*x) for x in sorted(t.frames, key=lambda x: x[0])))
time.sleep(60)
@TEST-END-FILE

@TEST-START-FILE steps.sh
# run NAME NOTICES PORT...: until there are that many notices, then kill everything
run() {
    name=$1 expected=$2; shift 2
    mkdir "$name" "$name/1" "$name/2"
    cd "$name"
    mkfifo 1/fifo 2/fifo
    python3 ../traffic.py "$@" & feeder=$!
    (cd 1 && exec zeek -C -r pcap::fifo "$test") & one=$!
    (cd 2 && exec zeek -C -r pcap::fifo "$test") & two=$!

    n=0
    until [ "$(cat [12]/notice.log 2>/dev/null | grep -c 10.1.0.1)" -ge "$expected" ] || [ $n -gt 100 ]; do
        n=$((n + 1))
        sleep 0.1
    done
    # A moment for reports that should not come.
    sleep 1
    kill -9 $one $two $feeder
    wait $one $two $feeder
    cd ..

    echo "== $name" >>notices
    cat "$name"/[12]/notice.log | zeek-cut msg | sort >>notices
}

test=$1
run new-baseline 6 11 12
run after-restart 3 11 12 13
@TEST-END-FILE
