# @TEST-DOC: The first observations after a start have the labels from the file, and a label taken out of the file is gone from the next ones.
# @TEST-EXEC: btest-bg-run zeek zeek %INPUT
# @TEST-EXEC: btest-bg-wait 30
# @TEST-EXEC: btest-diff zeek/.stdout

@load netbase

redef Site::local_nets += { 10.0.0.0/8 };
redef Netbase::cidr_labels_file = "../labels.tsv";
redef Netbase::cidr_labels += { [10.1.0.0/24] = set("env:lab") };
redef Netbase::obs_interval = 1 sec;
redef table_expire_interval = 0.1 sec;
redef exit_only_after_terminate = T;

global rows = 0;

event observe()
    {
    # In the next interval, because this one can end before Zeek has read the file.
    Netbase::SEND(10.1.0.1, set(Netbase::observable($name="total_conns")), current_time() + Netbase::obs_interval);
    }

event Netbase::write_obs_log(rec: Netbase::observation)
    {
    local labels: vector of string;
    for ( l in rec$ip_labels )
        labels += l;
    print sort(labels, strcmp);

    if ( ++rows == 2 )
        terminate();
    else
        system("mv ../labels.new ../labels.tsv");
    }

event Input::end_of_data(name: string, source: string)
    {
    # Zeek has read the file for the second time.
    if ( rows == 1 )
        event observe();
    }

event zeek_init()
    {
    # The file has not been read yet.
    event observe();
    }

@TEST-START-FILE labels.tsv
#fields	cidr	labels
10.1.0.0/16	site:hq, role:workstation
10.1.0.0/16	os:windows
@TEST-END-FILE

@TEST-START-FILE labels.new
#fields	cidr	labels
10.1.0.0/16	site:hq
@TEST-END-FILE
