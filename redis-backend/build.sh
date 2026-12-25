#!/bin/bash
# Adds the Redis storage backend to an installed Zeek 7.2 or later whose build came without it,
# as is the case with the official packages and images. Takes the source of the backend from
# the release of the Zeek that is installed, applies our fixes, builds it as a plugin and
# installs that. To be repeated after every upgrade of Zeek.
#
# Needs curl, patch, cmake, a C and C++ compiler and the headers of the libraries Zeek itself
# uses. On Debian 12 and 13 and Ubuntu 24.04:
#   apt-get install curl patch cmake make g++ libssl-dev libpcap-dev zlib1g-dev libmaxminddb-dev
# If Zeek comes from its official packages, also the one with its own headers, for example
# zeek-8.0-core-dev.
#
# hiredis, the Redis client library, is compiled into the plugin. Other machines with the same
# build of Zeek only need a copy of the directory that is printed at the end.

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
backend=$(zeek -NN Zeek::Storage_Backend_Redis 2>/dev/null || true)
version=$(zeek-config --version)

if [[ $backend == *REDIS_FIXED* ]]; then
    echo "Nothing to do, Zeek has the backend."
    exit
fi

case $version in
    [3-6].* | 7.[01].*)
        echo "Zeek $version has no storage framework, detection needs Zeek 7.2 or later." >&2
        exit 1 ;;
    7.2.*) # The source of the last 7.2 release fits all of them.
        source=7.2.2 patch=zeek-redis-7.2.patch ;;
    *)
        source=$version patch=zeek-redis.patch ;;
esac

if [[ $backend == *built-in* ]]; then
    echo "This Zeek was built with the backend. Apply $patch to its source and build it again." >&2
    exit 1
fi

hiredis=https://deb.debian.org/debian/pool/main/h/hiredis/hiredis_1.2.0.orig.tar.gz
hiredis_sha256=82ad632d31ee05da13b537c124f819eb88e18851d9cb0c30ae0552084811588c

dir=$(mktemp -d)
curl -sSfL "https://download.zeek.org/zeek-$source.tar.gz" |
    tar -xzC "$dir" --strip-components=5 "zeek-$source/src/storage/backend/redis"
curl -sSfL "$hiredis" -o "$dir/hiredis.tar.gz"
sha256sum --quiet -c <<<"$hiredis_sha256  $dir/hiredis.tar.gz"
mkdir "$dir/hiredis"
tar -xzf "$dir/hiredis.tar.gz" -C "$dir/hiredis" --strip-components=1

if ! patch -d "$dir" -p5 --fuzz=0 <"$here/$patch"; then
    echo "$patch does not fit Zeek $version. See if that release needs it at all." >&2
    exit 1
fi

cp "$here/CMakeLists.txt" "$dir"
cmake -S "$dir" -B "$dir/build" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_MODULE_PATH="$(zeek-config --cmake_dir)" -DCMAKE_INSTALL_PREFIX="$(zeek-config --prefix)"
cmake --build "$dir/build" -j "$(nproc)"
cmake --install "$dir/build"

zeek -NN Zeek::Storage_Backend_Redis | grep REDIS_FIXED
echo "The backend is in $(zeek-config --plugin_dir)/Zeek_Storage_Backend_Redis"
