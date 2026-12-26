# @TEST-DOC: What a process writes to netbase_parts.log: no fields without a value, no numbers of unique values, and as many values as max_part_values allows, whatever the format and the limits of other logs are.
# @TEST-EXEC: python3 traffic.py
# @TEST-EXEC: zeek -C -r traffic.pcap %INPUT LogAscii::json_timestamps=JSON::TS_ISO8601
# @TEST-EXEC: python3 show.py >rows
# @TEST-EXEC: btest-diff rows

@load netbase
@load netbase/parts

redef Site::local_nets += { 10.0.0.0/8 };
redef Netbase::max_part_values = 3;

# Since 9.0, Zeek limits what goes into a row of a log.
@ifdef ( Log::default_max_total_container_elements )
redef Log::default_max_field_container_elements = 2;
redef Log::default_max_total_container_elements = 2;
redef Log::default_max_total_string_bytes = 10;
@endif

@TEST-START-FILE traffic.py
from tracegen import Trace

t = Trace()
for i in range(5):
    t.tcp(3000 + 10 * i, ("10.1.0.1", 40000 + i), ("8.8.8.8", 7000 + i), b"x" * i, b"y")
t.udp(3100, ("8.8.4.4", 1), ("8.8.8.8", 1), b"tick")
t.write("traffic.pcap")
@TEST-END-FILE

@TEST-START-FILE show.py
import json

for line in open("netbase_parts.log"):
    for name, value in json.loads(line).items():
        if name == "values":
            # Which ones there are is up to chance.
            names = [x.split("=")[0] for x in value]
            value = [f"{x}: {names.count(x)}" for x in sorted(set(names))]
        print(name, sorted(value) if isinstance(value, list) else value)
    print()
@TEST-END-FILE
