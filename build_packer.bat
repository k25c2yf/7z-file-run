@echo off
REM Build 7zBox packer for Windows (MinGW-w64).
REM The packer is pure C, shells out to 7z CLI for archive creation.
REM
REM Usage: build_packer.bat [x64|x86]
REM   x64  - build 64-bit packer (default)
REM   x86  - build 32-bit packer

setlocal

if "%~1"=="" (set ARCH=x64) else (set ARCH=%~1)

call "%USERPROFILE%\tools\mingw-env.bat"
if errorlevel 1 (
    echo ERROR: failed to set up MinGW environment
    exit /b 1
)

if "%ARCH%"=="x86" (
    REM 32-bit toolchain lives in its own bin dir, NOT on PATH (mingw-env only
    REM puts the x64 gcc on PATH). Prepend it so gcc/g++ resolve to the 32-bit ones.
    set "PATH=%USERPROFILE%\tools\mingw32\bin;%PATH%"
    set CC=gcc
    set OUT=7zbox32.exe
) else (
    set CC=x86_64-w64-mingw32-gcc
    set OUT=7zbox64.exe
)

echo Building %OUT%...

%CC% -O2 -static -o "%~dp0%OUT%" "%~dp07zbox.c"
if errorlevel 1 (
    echo ERROR: build failed
    exit /b 1
)

echo Built: %~dp0%OUT%
dir "%~dp0%OUT%" | findstr "%OUT%"

endlocal
