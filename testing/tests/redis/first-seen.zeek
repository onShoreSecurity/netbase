# @TEST-DOC: Of several Zeek processes that see the same new values, exactly one reports each value.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: with-redis sh -c 'for i in 1 2 3 4; do (mkdir $i; cd $i; exec zeek %INPUT) & done; wait'
# @TEST-EXEC: cat ?/notice.log | zeek-cut note msg | sort | uniq -c >notices
# @TEST-EXEC: btest-diff notices

@load redis-test

event Netbase::store_opened()
    {
    for ( ip in set(10.1.0.1, 10.1.0.2) )
        Netbase::SEND(ip, set(Netbase::observable($name="ext_ports", $val="443/tcp"),
                              Netbase::observable($name="int_ports", $val="445/tcp"),
                              Netbase::observable($name="ext_asn", $val="15169"),
                              Netbase::observable($name="ext_country", $val="US"),
                              Netbase::observable($name="software", $val="HTTP::BROWSER_curl_8.5.0")));
    schedule 3 secs { finish() };
    }
