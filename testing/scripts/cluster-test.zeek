# What the tests with a cluster have in common. It ends once the proxies have everything that the
# workers saw. Without a cluster, this does nothing.

@load base/misc/version

@if ( Cluster::is_enabled() )
redef Log::default_rotation_interval = 0 secs;
redef exit_only_after_terminate = T;

# The backend that zeekctl uses by default.
@if ( Version::at_least("8.1.0") )
@load frameworks/cluster/backend/zeromq

function endpoint_at(p: string): string
    {
    return fmt("tcp://127.0.0.1:%d", port_to_count(to_port(getenv(p))));
    }

redef Cluster::Backend::ZeroMQ::listen_xpub_endpoint = endpoint_at("PROXY_1_PORT");
redef Cluster::Backend::ZeroMQ::listen_xsub_endpoint = endpoint_at("PROXY_2_PORT");
redef Cluster::Backend::ZeroMQ::connect_xpub_endpoint = endpoint_at("PROXY_2_PORT");
redef Cluster::Backend::ZeroMQ::connect_xsub_endpoint = endpoint_at("PROXY_1_PORT");
@endif

# How long the proxies go on after that.
const linger = 1 sec &redef;

global worker_done: event();
global stop_node: event();

event stop_node()
    {
    terminate();
    }

global proxies_up = 0;
global proxies_down = 0;
global workers_done = 0;

# What a node sends to another one that it has not found yet gets lost. So the workers read no
# packets until they have found the proxies, and the script "cluster" does not even start them until
# the manager has, to which the rows go.
event Cluster::node_up(name: string, id: string)
    {
    if ( /^proxy/ !in name || ++proxies_up < 2 )
        return;

    if ( Cluster::local_node_type() == Cluster::MANAGER )
        system("touch found-proxies");
    else
        continue_processing();
    }

@if ( Cluster::local_node_type() == Cluster::WORKER )
event zeek_init()
    {
    suspend_processing();
    }

event Pcap::file_done(path: string)
    {
@if ( Version::at_least("7.1.0") )
    Cluster::publish(Cluster::proxy_topic, worker_done);
@else
    Broker::publish(Cluster::proxy_topic, worker_done);
@endif
    }
@endif

event worker_done()
    {
    if ( ++workers_done == 2 )
        schedule linger { stop_node() };
    }

event Cluster::node_down(name: string, id: string)
    {
    if ( /^proxy/ !in name || ++proxies_down < 2 )
        return;

    if ( Cluster::local_node_type() == Cluster::MANAGER )
        # Their logs can still be on the way.
        schedule 1 sec { stop_node() };
    else
        # The time of a worker does not go on after its last packet.
        terminate();
    }
@endif
