#!/bin/bash
# build_rt2.sh - build the onramadv runtime DLL (rt2) with LZMA support.
# Builds both 32-bit and 64-bit freestanding DLLs by default.
set -e
cd "$(dirname "$0")"

CC32="${CC32:-i686-w64-mingw32-gcc}"
CC64="${CC64:-x86_64-w64-mingw32-gcc}"
if ! command -v "$CC32" >/dev/null 2>&1; then
  ZIG="${ZIG:-$HOME/.local/lib/python3.12/site-packages/ziglang/zig}"
  if [ -x "$ZIG" ]; then
    CC32="$ZIG cc -target x86-windows-gnu"
    CC64="$ZIG cc -target x86_64-windows-gnu"
  fi
fi

DBGFLAGS=""
if [ "${ZBOX_DEBUG:-0}" = "1" ]; then DBGFLAGS="-DZBOX_DEBUG"; echo "(debug build: ZBOX_DEBUG)"; fi

build_one() {
  local bits="$1" out="$2" cc="$3" entry="$4" image_base="$5"
  local tmp="/tmp/zbox_rt2_${bits}"
  mkdir -p "$tmp"
  echo "[$bits] compile lzma/LzmaDec.c (host mode)..."
  $cc -c -fno-stack-protector -O2 lzma/LzmaDec.c -o "$tmp/lzmdec.o"
  echo "[$bits] compile rt2.c (freestanding)..."
  $cc -c -ffreestanding -nostdlib -fno-stack-protector -O2 $DBGFLAGS rt2.c -o "$tmp/rt2.o"
  echo "[$bits] link -> $out ..."
  $cc -shared -nostdlib -fno-stack-protector \
      -Wl,--entry=$entry -Wl,--image-base,$image_base \
      "$tmp/rt2.o" "$tmp/lzmdec.o" -o "$out"
  echo "OK: $out ($(wc -c < "$out") bytes)"
}

MODE="${1:-all}"
case "$MODE" in
  x86|32) build_one 32 rt2_release.dll "$CC32" _DllMain@12 0x10000000 ;;
  x64|64) build_one 64 rt2_release64.dll "$CC64" DllMain 0x180000000 ;;
  all|*)
    build_one 32 rt2_release.dll "$CC32" _DllMain@12 0x10000000
    build_one 64 rt2_release64.dll "$CC64" DllMain 0x180000000
    ;;
esac
