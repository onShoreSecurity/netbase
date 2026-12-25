# @TEST-DOC: The README's way to load the detection only where Zeek has the backend for it. Zeek does not start if it is to load it without.
# @TEST-EXEC: zeek %INPUT >loaded
# @TEST-EXEC: if have-redis; then grep -x detection loaded; else grep -x "no detection" loaded; fi

@ifdef ( Storage::STORAGE_BACKEND_REDIS_FIXED )
@load netbase/detect
@endif

event zeek_init()
    {
@ifdef ( Netbase::check_first_seen )
    print "detection";
@else
    print "no detection";
@endif
    }
