# What the tests with a Redis server have in common: short intervals, no warm-up, and functions
# to observe something without traffic and to give commands to the server.

@load netbase/detect

redef Netbase::redis_server_port = to_port(getenv("REDIS_PORT"));
redef Netbase::learning_mode = F;
redef Netbase::learning_window = 0 secs;
redef Netbase::obs_interval = 1 sec;
redef table_expire_interval = 0.1 sec;
redef exit_only_after_terminate = T;
# Otherwise Zeek would hide it if a process reports the same value twice.
redef Notice::default_suppression_interval = 0 secs;
# No databases, whatever is installed.
redef mmdb_dir = "/nonexistent";
redef mmdb_dir_fallbacks = vector();

global finish: event();

event finish()
    {
    terminate();
    }

# Have the Redis server execute a command, and wait until it has done so.
function redis_cli(command: string)
    {
    piped_exec(fmt("redis-cli -p %d %s >/dev/null", port_to_count(Netbase::redis_server_port), command), "");
    }

# Let *ip* connect to these external ports.
function use_ports(ip: addr, ports: vector of port)
    {
    local obs: set[Netbase::observable] = set();
    for ( i in ports )
        add obs[[$name="ext_ports", $val=cat(ports[i])]];
    Netbase::SEND(ip, obs);
    }

# Print it whenever Zeek stands still for more than a second.
global keep_looking: event();
global last_look = current_time();

event keep_looking()
    {
    local seconds = interval_to_double(current_time() - last_look);
    if ( seconds > 1 )
        print fmt("stood still for %s seconds", seconds > 4.9 && seconds < 6 ? "5" : cat(seconds));
    last_look = current_time();
    schedule 0.1 sec { keep_looking() };
    }

# Check 100 new values while Redis takes half a second for every answer, and print how long it took.
function check_values_slowly()
    {
    redis_cli("client pause 500");
    # Each of these has to wait for the end of the last pause as well. Stops with a file "fast".
    system(fmt("until [ -e fast ]; do redis-cli -p %d client pause 500 || break; done >/dev/null 2>&1 &",
               port_to_count(Netbase::redis_server_port)));

    local start = current_time();
    local i = 0;
    while ( ++i <= 100 )
        Netbase::check_first_seen(10.1.0.1, "ext_port", fmt("%d/tcp", i));

    local seconds = interval_to_double(current_time() - start);
    print fmt("the checks took %s seconds", seconds > 4 && seconds < 10 ? "about 5" : cat(seconds));
    system("touch fast");
    }
