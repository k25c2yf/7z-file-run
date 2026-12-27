#!/bin/bash
# build_rt2.sh - build the onramadv runtime DLL (rt2.dll) with LZMA support.
# Two-stage: LzmaDec.c compiled in host mode (needs <string.h>), rt2.c compiled
# freestanding (no CRT). LzmaDec.o only references _memcpy, which rt2.o provides.
set -e
cd "$(dirname "$0")"
ZIG="${ZIG:-$HOME/.local/lib/python3.12/site-packages/ziglang/zig}"
OUT="${1:-rt2.dll}"

echo "[1/3] compile lzma/LzmaDec.c (host mode)..."
"$ZIG" cc -target x86-windows-gnu -c -fno-stack-protector -O2 lzma/LzmaDec.c -o /tmp/lzmdec.o

DBGFLAGS=""
if [ "${ZBOX_DEBUG:-0}" = "1" ]; then DBGFLAGS="-DZBOX_DEBUG"; echo "    (debug build: ZBOX_DEBUG)"; fi
echo "[2/3] compile rt2.c (freestanding)..."
"$ZIG" cc -target x86-windows-gnu -c -ffreestanding -nostdlib -fno-sanitize=all \
    -Wno-unused-command-line-argument $DBGFLAGS rt2.c -o /tmp/rt2.o

echo "[3/3] link -> $OUT ..."
"$ZIG" cc -target x86-windows-gnu -shared -nostdlib -fno-sanitize=all \
    -Wl,--entry=DllMain /tmp/rt2.o /tmp/lzmdec.o -o "$OUT"

echo "OK: $OUT ($(stat -c%s "$OUT") bytes)"