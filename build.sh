#!/bin/sh
# 7zbox M1 build (Linux dev box).
# NOTE: this gcc resolves its standard include/lib dirs via the RELATIVE
# path "../lib/gcc/..." from cwd, so under /home/... they vanish.
# Workarounds baked in below: -B + -idirafter + -L + COMPILER_PATH.
set -e
cd "$(dirname "$0")"
GCCDIR=/usr/lib/gcc/x86_64-linux-gnu/13
COMPILER_PATH=/usr/libexec/gcc/x86_64-linux-gnu/13:/usr/bin \
gcc -O2 -Wall \
    -B"$GCCDIR/" \
    -idirafter "$GCCDIR/include" \
    -o 7zbox 7zbox.c
echo "built: $(pwd)/7zbox"
