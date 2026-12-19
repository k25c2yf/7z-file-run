#!/bin/bash
# Build 7zBox loader stub on dev box (Linux native, for testing extraction logic).
# The Win32-specific parts are behind #ifdef _WIN32; on Linux the loader just prints info.
# For Windows builds, see build_loader.bat (host).
set -e
cd /tmp/lzma2606

export COMPILER_PATH=/usr/libexec/gcc/x86_64-linux-gnu/13:/usr/bin
GB="-B/usr/lib/gcc/x86_64-linux-gnu/13/"
CINC="-IC -ICPP -ICPP/Common -ICPP/7zip -ICPP/Windows"
CXXINC="$CINC -idirafter /usr/include/c++/13 -idirafter /usr/include/x86_64-linux-gnu/c++/13 -idirafter /usr/include/c++/13/backward"
LDFLAGS="-L/usr/lib/gcc/x86_64-linux-gnu/13 -L/usr/lib/x86_64-linux-gnu"

mkdir -p obj_loader

CFILES="7zCrc 7zCrcOpt CpuArch Alloc LzmaDec Sha256 Sha256Opt Bra Bra86 Bcj2 Bcj2Enc Delta Threads Lzma2Dec Lzma2DecMt MtDec MtCoder 7zStream SwapBytes"
for f in $CFILES; do
  gcc $GB -O2 -w $CINC -c C/$f.c -o obj_loader/C_$f.c.o
done

# GUIDs: one TU with INITGUID
g++ $GB -O2 -w -fno-rtti -fexceptions $CXXINC -DINITGUID -c CPP/7zip/Archive/7z/guids.cpp -o obj_loader/guids.o

CPPFILES="
CPP/Common/MyVector
CPP/Common/MyString
CPP/Common/CRC
CPP/Common/IntToString
CPP/Common/StringToInt
CPP/Common/StringConvert
CPP/Common/UTFConvert
CPP/Common/MyWindows
CPP/Windows/PropVariantConv
CPP/Windows/PropVariant
CPP/7zip/Common/CreateCoder
CPP/7zip/Common/StreamObjects
CPP/7zip/Common/LimitedStreams
CPP/7zip/Common/ProgressUtils
CPP/7zip/Common/StreamUtils
CPP/7zip/Common/InBuffer
CPP/7zip/Common/MethodId
CPP/7zip/Common/MethodProps
CPP/7zip/Common/FilterCoder
CPP/7zip/Common/OffsetStream
CPP/7zip/Common/CWrappers
CPP/7zip/Common/StreamBinder
CPP/7zip/Common/VirtThread
CPP/7zip/Archive/Common/CoderMixer2
CPP/7zip/Archive/7z/7zIn
CPP/7zip/Archive/7z/7zDecode
CPP/7zip/Compress/LzmaDecoder
CPP/7zip/Compress/Lzma2Decoder
CPP/7zip/Compress/CopyCoder
CPP/7zip/Compress/DeltaFilter
CPP/7zip/Compress/Bcj2Coder
CPP/7zip/Compress/BcjCoder
CPP/7zip/Compress/BranchMisc
CPP/7zip/Compress/ByteSwap
"
for f in $CPPFILES; do
  b=$(echo $f | tr '/' '_')
  g++ $GB -O2 -w -fno-rtti -fexceptions $CXXINC -c $f.cpp -o obj_loader/$b.cpp.o
done

# codec registers (extract-only)
for f in Lzma Lzma2 Copy Bcj Bcj2 Branch; do
  g++ $GB -O2 -w -fno-rtti -fexceptions $CXXINC -DZ7_EXTRACT_ONLY -c CPP/7zip/Compress/${f}Register.cpp -o obj_loader/reg_${f}Register.o
done

# loader stub — copy into SDK tree so relative includes work
LOADER_SRC="/home/openclaw/.nanobot/workspace/generated/evb7z/src/loader.cpp"
cp "$LOADER_SRC" CPP/7zip/Archive/7z/loader.cpp
g++ $GB -O2 -w -fno-rtti -fexceptions $CXXINC -c CPP/7zip/Archive/7z/loader.cpp -o obj_loader/loader.o

g++ $GB obj_loader/*.o $LDFLAGS -o loader
echo BUILD_OK
ls -lh loader
