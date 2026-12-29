@echo off
REM Build 7zBox loader stub for Windows (MinGW-w64).
REM Requires: LZMA SDK 26.06 extracted to %LZMA_DIR% (default: %USERPROFILE%\lzma2606).
REM Requires: MinGW-w64 toolchain (see install-mingw.bat).
REM
REM Usage: build_loader.bat [x64|x86|both]
REM   x64  - build 64-bit loader only (default)
REM   x86  - build 32-bit loader only
REM   both - build both

setlocal enabledelayedexpansion

if "%~1"=="" (set ARCH=x64) else (set ARCH=%~1)

REM Set up MinGW environment
call "%USERPROFILE%\tools\mingw-env.bat"
if errorlevel 1 (
    echo ERROR: failed to set up MinGW environment
    echo Run install-mingw.bat first.
    exit /b 1
)

REM LZMA SDK location
if "%LZMA_DIR%"=="" set LZMA_DIR=%USERPROFILE%\lzma2606
if not exist "%LZMA_DIR%\C" (
    echo ERROR: LZMA SDK not found at %LZMA_DIR%
    echo Extract lzma2606.7z to %LZMA_DIR% first.
    exit /b 1
)

REM Copy loader source into SDK tree (so relative includes work)
copy /Y "%~dp0loader.cpp" "%LZMA_DIR%\CPP\7zip\Archive\7z\loader.cpp"
if errorlevel 1 (
    echo ERROR: failed to copy loader.cpp into SDK tree
    exit /b 1
)
REM Verify the copy actually landed (guard against stale SDK-tree copy)
findstr /c:"for (wchar_t *p = nameWide" "%LZMA_DIR%\CPP\7zip\Archive\7z\loader.cpp" >nul
if errorlevel 1 (
    echo ERROR: SDK tree loader.cpp still looks stale after copy.
    echo Check that %~dp0loader.cpp is the new version:
    echo   findstr /n /c:"for (wchar_t *p" "%~dp0loader.cpp"
    exit /b 1
)

REM Object file directory
set OBJ_DIR=%LZMA_DIR%\obj_loader_win
if not exist "%OBJ_DIR%" mkdir "%OBJ_DIR%"

REM Compiler selection
if "%ARCH%"=="x86" (
    REM 32-bit toolchain lives in its own bin dir, NOT on PATH (mingw-env only
    REM puts the x64 gcc on PATH). Prepend it so gcc/g++ resolve to the 32-bit ones.
    set "PATH=%USERPROFILE%\tools\mingw32\bin;%PATH%"
    set CC=gcc
    set CXX=g++
    set OUT=loader32.exe
) else (
    set CC=x86_64-w64-mingw32-gcc
    set CXX=x86_64-w64-mingw32-g++
    set OUT=loader64.exe
)

echo Building %OUT% with %CC%...

REM Compile C files
set CINC=-I"%LZMA_DIR%\C" -I"%LZMA_DIR%\CPP" -I"%LZMA_DIR%\CPP\Common" -I"%LZMA_DIR%\CPP\7zip" -I"%LZMA_DIR%\CPP\Windows"
set CXXINC=%CINC%

for %%f in (7zCrc 7zCrcOpt CpuArch Alloc LzmaDec Sha256 Sha256Opt Bra Bra86 Bcj2 Bcj2Enc Delta Threads Lzma2Dec Lzma2DecMt MtDec MtCoder 7zStream SwapBytes) do (
    %CC% -O2 -w %CINC% -c "%LZMA_DIR%\C\%%f.c" -o "%OBJ_DIR%\C_%%f.c.o"
    if errorlevel 1 exit /b 1
)

REM GUIDs: one TU with INITGUID
%CXX% -O2 -w -fno-rtti -fexceptions %CXXINC% -DINITGUID -c "%LZMA_DIR%\CPP\7zip\Archive\7z\guids.cpp" -o "%OBJ_DIR%\guids.o"
if errorlevel 1 exit /b 1

REM Compile C++ files
for %%f in (MyVector MyString CRC IntToString StringToInt StringConvert UTFConvert MyWindows) do (
    %CXX% -O2 -w -fno-rtti -fexceptions %CXXINC% -c "%LZMA_DIR%\CPP\Common\%%f.cpp" -o "%OBJ_DIR%\CPP_Common_%%f.cpp.o"
    if errorlevel 1 exit /b 1
)

for %%f in (PropVariantConv PropVariant) do (
    %CXX% -O2 -w -fno-rtti -fexceptions %CXXINC% -c "%LZMA_DIR%\CPP\Windows\%%f.cpp" -o "%OBJ_DIR%\CPP_Windows_%%f.cpp.o"
    if errorlevel 1 exit /b 1
)

for %%f in (CreateCoder StreamObjects LimitedStreams ProgressUtils StreamUtils InBuffer MethodId MethodProps FilterCoder OffsetStream CWrappers StreamBinder VirtThread) do (
    %CXX% -O2 -w -fno-rtti -fexceptions %CXXINC% -c "%LZMA_DIR%\CPP\7zip\Common\%%f.cpp" -o "%OBJ_DIR%\CPP_7zip_Common_%%f.cpp.o"
    if errorlevel 1 exit /b 1
)

%CXX% -O2 -w -fno-rtti -fexceptions %CXXINC% -c "%LZMA_DIR%\CPP\7zip\Archive\Common\CoderMixer2.cpp" -o "%OBJ_DIR%\CoderMixer2.o"
if errorlevel 1 exit /b 1

%CXX% -O2 -w -fno-rtti -fexceptions %CXXINC% -c "%LZMA_DIR%\CPP\7zip\Archive\7z\7zIn.cpp" -o "%OBJ_DIR%\7zIn.o"
if errorlevel 1 exit /b 1

%CXX% -O2 -w -fno-rtti -fexceptions %CXXINC% -c "%LZMA_DIR%\CPP\7zip\Archive\7z\7zDecode.cpp" -o "%OBJ_DIR%\7zDecode.o"
if errorlevel 1 exit /b 1

for %%f in (LzmaDecoder Lzma2Decoder CopyCoder DeltaFilter Bcj2Coder BcjCoder BranchMisc ByteSwap) do (
    %CXX% -O2 -w -fno-rtti -fexceptions %CXXINC% -c "%LZMA_DIR%\CPP\7zip\Compress\%%f.cpp" -o "%OBJ_DIR%\%%f.o"
    if errorlevel 1 exit /b 1
)

REM Codec registers (extract-only)
for %%f in (Lzma Lzma2 Copy Bcj Bcj2 Branch) do (
    %CXX% -O2 -w -fno-rtti -fexceptions %CXXINC% -DZ7_EXTRACT_ONLY -c "%LZMA_DIR%\CPP\7zip\Compress\%%fRegister.cpp" -o "%OBJ_DIR%\reg_%%fRegister.o"
    if errorlevel 1 exit /b 1
)

REM Loader stub
%CXX% -O2 -w -fno-rtti -fexceptions %CXXINC% -c "%LZMA_DIR%\CPP\7zip\Archive\7z\loader.cpp" -o "%OBJ_DIR%\loader.o"
if errorlevel 1 exit /b 1

REM Embed the matching VFS hook DLL as RT_RCDATA (id 1) so no DLL sits next to
REM the container EXE. The DLL must match the loader bitness: a 64-bit loader
REM injects into a 64-bit program and can only load a 64-bit DLL. The resource
REM object is removed first so a stale one from the other bitness cannot leak
REM into this link.
if exist "%OBJ_DIR%\vfs_res.o" del "%OBJ_DIR%\vfs_res.o"
if "%ARCH%"=="x86" (
    set HOOKDLL=vfs_hook.dll
) else (
    set HOOKDLL=vfs_hook64.dll
)
if exist "%~dp0vfs\%HOOKDLL%" (
    echo Embedding %HOOKDLL% into %OUT%...
    copy /Y "%~dp0vfs\%HOOKDLL%" "%OBJ_DIR%\vfs_hook.dll" >nul
    if errorlevel 1 exit /b 1
    REM 32-bit hook imports MinGW's shared libgcc and winpthread. Embed them
    REM (RCDATA 2 and 3) so the loader can extract them to the temp dir and the
    REM game directory stays clean. The 64-bit hook is linked without them.
    echo 1 RCDATA "vfs_hook.dll" > "%OBJ_DIR%\vfs_hook_build.rc"
    if "%ARCH%"=="x86" (
        copy /Y "%USERPROFILE%\tools\mingw32\bin\libgcc_s_dw2-1.dll" "%OBJ_DIR%\libgcc_s_dw2-1.dll" >nul
        if errorlevel 1 exit /b 1
        copy /Y "%USERPROFILE%\tools\mingw32\bin\libwinpthread-1.dll" "%OBJ_DIR%\libwinpthread-1.dll" >nul
        if errorlevel 1 exit /b 1
        echo 2 RCDATA "libgcc_s_dw2-1.dll" >> "%OBJ_DIR%\vfs_hook_build.rc"
        echo 3 RCDATA "libwinpthread-1.dll" >> "%OBJ_DIR%\vfs_hook_build.rc"
    )
    pushd "%OBJ_DIR%"
    windres -O coff -i "%OBJ_DIR%\vfs_hook_build.rc" -o "%OBJ_DIR%\vfs_res.o"
    if errorlevel 1 (
        popd
        exit /b 1
    )
    popd
) else (
    echo WARNING: %~dp0vfs\%HOOKDLL% not found, %OUT% will have no VFS hook.
    echo Build it first with build_vfs.bat.
)

REM Link (-s strips DWARF debug sections; 7-Zip needs this to open the container)
REM -mwindows = SUBSYSTEM:WINDOWS, no console window for the loader
%CXX% -O2 -static -s -mwindows -o "%~dp0%OUT%" "%OBJ_DIR%\*.o" -loleaut32 -lole32
if errorlevel 1 (
    echo ERROR: link failed
    exit /b 1
)

echo Built: %~dp0%OUT%
dir "%~dp0%OUT%" | findstr "%OUT%"

endlocal
