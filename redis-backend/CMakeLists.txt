# Builds Zeek's own Redis storage backend as a plugin. See build.sh.
cmake_minimum_required(VERSION 3.15 FATAL_ERROR)
project(ZeekStorageBackendRedis LANGUAGES C CXX)
include(ZeekPlugin)

# hiredis becomes a part of the plugin, which keeps it to itself.
set(HIREDIS hiredis/alloc.c hiredis/async.c hiredis/hiredis.c hiredis/net.c hiredis/read.c hiredis/sds.c)
set_source_files_properties(${HIREDIS} PROPERTIES COMPILE_OPTIONS -fvisibility=hidden)

zeek_add_plugin(
    Zeek Storage_Backend_Redis
    INCLUDE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}
    SOURCES Plugin.cc Redis.cc ${HIREDIS})
