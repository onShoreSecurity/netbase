# @TEST-DOC: Values in the suppressions file are not reported. Without the line, they are.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: with-redis zeek %INPUT
# @TEST-EXEC: zeek-cut msg <notice.log | sort >notices
# @TEST-EXEC: btest-diff notices

@load redis-test

redef Netbase::suppressions_file = "suppressions.tsv";
redef Netbase::suppressions += { "ext_port=1/tcp" };

global rounds = 0;

function next_round()
    {
    # The first round needs the file and Redis, in whatever order they come. The second one
    # follows as the file has changed.
    if ( ++rounds < 2 )
        return;

    print open_for_append("rounds"), rounds;
    use_ports(10.1.0.1, vector(1/tcp, 2/tcp, 3/tcp, 4/tcp));
    use_ports(10.1.0.2, vector(1/tcp, 2/tcp, 3/tcp));
    }

event Netbase::store_opened()
    {
    next_round();
    }

event Input::end_of_data(name: string, source: string)
    {
    next_round();
    }

event Notice::log_notice(rec: Notice::Info)
    {
    if ( rounds == 2 && rec$msg == "10.1.0.1 used a new external destination port: 4/tcp" )
        system("mv suppressions.new suppressions.tsv");
    if ( rounds == 3 )
        schedule 1 sec { finish() };
    }

@TEST-START-FILE suppressions.tsv
#fields	entry
ext_port=2/tcp
10.1.0.1|ext_port=3/tcp
@TEST-END-FILE

@TEST-START-FILE suppressions.new
#fields	entry
10.1.0.1|ext_port=3/tcp
@TEST-END-FILE
