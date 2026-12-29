#!/bin/sh
# Build 7zBox GUI on the dev box (requires a mingw-w64 cross compiler).
# On the Windows host use build_gui.bat instead.
set -e
cd "$(dirname "$0")"
CC=${CC:-x86_64-w64-mingw32-gcc}
"$CC" -O2 -s -mwindows -o 7zboxgui64.exe gui.c onramadv/lzma/LzmaDec.c -lcomdlg32 -lshell32 -lgdi32 -luser32
echo "Built: 7zboxgui64.exe"
