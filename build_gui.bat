@echo off
REM Build 7zBox GUI (Win32, single EXE with the packer integrated).
REM Requires: MinGW-w64 toolchain (see install-mingw.bat).
REM
REM Usage: build_gui.bat [x64|x86]
REM   x64  - build 64-bit GUI only (default)
REM   x86  - build 32-bit GUI only

setlocal

if "%~1"=="" (set ARCH=x64) else (set ARCH=%~1)

call "%USERPROFILE%\tools\mingw-env.bat"
if errorlevel 1 (
    echo ERROR: failed to set up MinGW environment
    exit /b 1
)

if "%ARCH%"=="x86" (
    set "PATH=%USERPROFILE%\tools\mingw32\bin;%PATH%"
    set CC=gcc
    set OUT=7zboxgui32.exe
) else (
    set CC=x86_64-w64-mingw32-gcc
    set OUT=7zboxgui64.exe
)

echo Building %OUT% with %CC%...
%CC% -O2 -s -mwindows -o "%~dp0%OUT%" "%~dp0gui.c" -lcomdlg32 -lshell32 -lgdi32 -luser32 -lole32
if errorlevel 1 (
    echo ERROR: build failed
    exit /b 1
)

echo Built: %~dp0%OUT%
dir "%~dp0%OUT%" | findstr "%OUT%"

endlocal
