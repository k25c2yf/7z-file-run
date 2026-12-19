@echo off
REM Build the 7zBox VFS hook DLL.
REM   build_vfs.bat        -> vfs_hook.dll    (32-bit, default)
REM   build_vfs.bat x64    -> vfs_hook64.dll  (64-bit)
REM A hook DLL must match the bitness of the program it is injected into, so a
REM 64-bit tool needs the 64-bit DLL and a 32-bit one needs the 32-bit DLL.
REM Requires: 32-bit gcc at %USERPROFILE%\tools\mingw32\bin, and the x64 gcc
REM that mingw-env.bat puts on PATH.
setlocal

if "%~1"=="x64" (set ARCH=x64) else (set ARCH=x86)

set SRC=%~dp0
set MH=%SRC%minhook

if "%ARCH%"=="x64" (
    call "%USERPROFILE%\tools\mingw-env.bat"
    if errorlevel 1 (
        echo ERROR: failed to set up MinGW environment
        exit /b 1
    )
    set CC=x86_64-w64-mingw32-gcc
    set BITS=
    set HDE=hde64.c
    set OUT=%SRC%vfs_hook64.dll
) else (
    set "PATH=%USERPROFILE%\tools\mingw32\bin;%PATH%"
    set CC=gcc
    set BITS=-m32
    set HDE=hde32.c
    set OUT=%SRC%vfs_hook.dll
)

echo Building %OUT% (%ARCH%)...
%CC% -shared %BITS% -O2 -s -o "%OUT%" "%SRC%vfs_hook.c" "%MH%\hook.c" "%MH%\trampoline.c" "%MH%\buffer.c" "%MH%\hde\%HDE%" -I"%SRC%include" -I"%MH%" -Wl,--kill-at
if errorlevel 1 (
    echo ERROR: build failed
    exit /b 1
)
echo Built: %OUT%
dir "%OUT%" | findstr "vfs_hook"
endlocal
