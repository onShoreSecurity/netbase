# @TEST-DOC: Zeek gets over a server that accepts its connections only to close them, as a proxy without a Redis behind it does.
# @TEST-REQUIRES: have-redis
# @TEST-PORT: REDIS_PORT
# @TEST-EXEC: python3 refuse.py zeek %INPUT >output
# @TEST-EXEC: btest-diff output

@load redis-test

redef Netbase::redis_reconnect_min = 0.1 sec;
redef Netbase::redis_reconnect_max = 0.1 sec;

event wait()
    {
    schedule 2 secs { finish() };
    }

# If Zeek reads packets, its time is still 0 here, so this goes off with the first of them.
event zeek_init()
    {
    schedule 1 sec { wait() };
    }

@TEST-START-FILE refuse.py
import os, socket, subprocess, sys, threading

server = socket.create_server(("127.0.0.1", int(os.environ["REDIS_PORT"].split("/")[0])))
refused = 0

def refuse():
    global refused
    while True:
        server.accept()[0].close()
        refused += 1

threading.Thread(target=refuse, daemon=True).start()
code = subprocess.run(sys.argv[1:], timeout=40).returncode
print("refused more than 3 connections:", refused > 3)
sys.exit(code)
@TEST-END-FILE
