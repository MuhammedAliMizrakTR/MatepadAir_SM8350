#!/bin/sh
# p1canary build: host (gcc) + arm64 static (zig, pip install ziglang)
set -e
cd "$(dirname "$0")"

gcc -O2 -Wall -Wextra -std=c99 -o p1canary p1canary.c
echo "host build OK -> ./p1canary --selftest"

if python3 -m ziglang version >/dev/null 2>&1; then
    python3 -m ziglang cc -target aarch64-linux-musl -static -O2 -Wall \
        -Wl,--strip-all -o p1canary-arm64 p1canary.c
    echo "arm64 build OK -> p1canary-arm64"
else
    echo "ziglang yok (pip install ziglang) - arm64 atlandi"
fi
