# @TEST-DOC: What an earlier version of the program knew is set aside, and learning starts over. Other files stay as they are.
# @TEST-EXEC: { python3 %INPUT 2>&1 || touch failed; } | sed "s,$PWD/,," >output && test ! -e failed
# @TEST-EXEC: btest-diff output

import glob
import os
import signal
import sys

import learn

sys.stderr = sys.stdout
VERSION = learn.State.VERSION
connect = learn.sqlite3.connect
learn.sqlite3.connect = lambda *args, **options: connect(*args, **options, timeout=0)


def make(path, version, knows):
    """What that version of the program knew."""
    state = learn.State(path)
    state.db.execute("INSERT INTO written VALUES (?)", (knows,))
    state.db.execute("PRAGMA user_version = %d" % version)
    state.db.close()


def start(path):
    try:
        state = learn.State(path)
    except learn.sqlite3.DatabaseError as e:
        print("  Cannot use %s:" % path, e)
    else:
        state.db.close()


def show(*paths):
    for path in paths:
        db = connect(path)
        version = db.execute("PRAGMA user_version").fetchone()[0]
        which = "this version" if version == VERSION else "version %d" % version
        print("  %s of %s knows:" % (path, which), *(what for what, in db.execute("SELECT * FROM written")))
        db.close()


print("The last start:")
make("state.db", VERSION, "something")
start("state.db")
show("state.db")
print("Earlier versions:")
again = (2, "a little"), (1, "less"), (2, "more"), (2, "most"), (3, "even more"), (4, "almost everything"), (5, "all of it")
for version, knows in (*again, (6, "nearly the same"), (7, "all but one thing")):
    make("state.db", version, knows)
    start("state.db")
show(*sorted(glob.glob("state.db*")))

print("Version %d has these tables. With others, it has to be another version:" % VERSION)
for name, columns in learn.State.TABLES.items():
    print("  %s:" % name, columns)
print("It also knows where these fields are in conn.log, so the same goes for them:")
print(" ", *learn.Connections.FIELDS)

print("Killed while it was saving:")
make("killed.db", 2, "something")
pid = os.fork()
if not pid:
    db = connect("killed.db", isolation_level=None)
    db.execute("PRAGMA cache_size = 1")
    db.execute("BEGIN")
    db.execute("DELETE FROM written")
    for i in range(10000):
        db.execute("INSERT INTO written VALUES (?)", (i,))
    os.kill(os.getpid(), signal.SIGKILL)
os.waitpid(pid, 0)
print("  Files:", *sorted(glob.glob("killed.db*")))
start("killed.db")
show(*sorted(glob.glob("killed.db*")))

print("Files that it must not touch:")
make("used.db", 2, "something")
make("later.db", VERSION + 1, "something")
connect("other.db").execute("CREATE TABLE written (what)")
db = connect("numbered.db")
db.execute("PRAGMA user_version = 2")
db.execute("CREATE TABLE written (what)")
db.close()
with open("text.db", "w") as f:
    f.write("This is no database, but it has some lines of text.\n" * 100)
earlier = connect("used.db", isolation_level=None)
earlier.execute("BEGIN IMMEDIATE")
paths = "used.db", "later.db", "other.db", "numbered.db", "text.db"
before = [open(path, "rb").read() for path in paths]
for path in paths:
    start(path)
print("  Still the same:", before == [open(path, "rb").read() for path in paths])
print("  Files:", *sorted(x for path in paths for x in glob.glob(path + "*")))
