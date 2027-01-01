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

REM winlibs toolchains ship lib/default-manifest.o, which the gcc link spec
REM auto-links via if-exists and collides with our gui.manifest (RT_MANIFEST
REM id 1): ".rsrc merge failure: multiple non-default manifests"
REM (binutils bug ld/34362; no linker flag suppresses it).
REM Rename it once so only our complete gui.manifest is embedded.
if exist "%USERPROFILE%\tools\mingw64\x86_64-w64-mingw32\lib\default-manifest.o" (
    ren "%USERPROFILE%\tools\mingw64\x86_64-w64-mingw32\lib\default-manifest.o" default-manifest.o.disabled
    echo [build_gui] disabled toolchain default-manifest.o - x64
)
if exist "%USERPROFILE%\tools\mingw32\i686-w64-mingw32\lib\default-manifest.o" (
    ren "%USERPROFILE%\tools\mingw32\i686-w64-mingw32\lib\default-manifest.o" default-manifest.o.disabled
    echo [build_gui] disabled toolchain default-manifest.o - x86
)

if "%ARCH%"=="x86" (
    set "PATH=%USERPROFILE%\tools\mingw32\bin;%PATH%"
    set CC=gcc
    set OUT=7zboxgui32.exe
) else (
    set CC=x86_64-w64-mingw32-gcc
    set OUT=7zboxgui64.exe
)

REM Both loader stubs are embedded so the GUI is a single portable EXE.
if not exist "%~dp0loader32.exe" (
    echo ERROR: %~dp0loader32.exe missing - run build_loader.bat x86 first
    exit /b 1
)
if not exist "%~dp0loader64.exe" (
    echo ERROR: %~dp0loader64.exe missing - run build_loader.bat x64 first
    exit /b 1
)

REM Bundle a private 7-Zip (7z.exe + 7z.dll) so no install is needed.
set "SEVENZ=%ProgramFiles%\7-Zip"
if not exist "%SEVENZ%\7z.exe" (
    echo ERROR: %SEVENZ%\7z.exe not found - install 7-Zip to build the GUI
    exit /b 1
)

REM windres treats backslash as an escape, so the .rc uses forward slashes.
set "SRC=%~dp0"
set "SRC=%SRC:\=/%"
set "SZ=%SEVENZ%"
set "SZ=%SZ:\=/%"
echo 32 RCDATA "%SRC%loader32.exe" > "%~dp0gui_res.rc"
echo 64 RCDATA "%SRC%loader64.exe" >> "%~dp0gui_res.rc"
echo 71 RCDATA "%SZ%/7z.exe" >> "%~dp0gui_res.rc"
echo 72 RCDATA "%SZ%/7z.dll" >> "%~dp0gui_res.rc"
if not exist "%~dp0THIRD_PARTY_7ZIP.txt" (
    echo ERROR: %~dp0THIRD_PARTY_7ZIP.txt missing
    exit /b 1
)
echo 73 RCDATA "%SRC%THIRD_PARTY_7ZIP.txt" >> "%~dp0gui_res.rc"
if not exist "%~dp0onramadv\rt2_release.dll" (
    echo ERROR: %~dp0onramadv\rt2_release.dll missing - build the ONRAMADV runtime or copy it from the dev box
    exit /b 1
)
if not exist "%~dp0onramadv\rt2_release64.dll" (
    echo ERROR: %~dp0onramadv\rt2_release64.dll missing - build the ONRAMADV x64 runtime
    exit /b 1
)
echo 80 RCDATA "%SRC%onramadv/rt2_release.dll" >> "%~dp0gui_res.rc"
echo 81 RCDATA "%SRC%onramadv/rt2_release64.dll" >> "%~dp0gui_res.rc" 
if not exist "%~dp0gui_icon.ico" (
    echo ERROR: %~dp0gui_icon.ico missing
    exit /b 1
)
echo 100 ICON "%SRC%gui_icon.ico" >> "%~dp0gui_res.rc"
if not exist "%~dp0gui.manifest" (
    echo ERROR: gui.manifest missing
    exit /b 1
)
echo 1 24 "%SRC%gui.manifest" >> "%~dp0gui_res.rc"
windres -O coff -o "%~dp0gui_res.o" "%~dp0gui_res.rc"
if errorlevel 1 (
    echo ERROR: windres failed
    exit /b 1
)

echo Building %OUT% with %CC%...
%CC% -O2 -s -mwindows -o "%~dp0%OUT%" "%~dp0gui.c" "%~dp0onramadv\lzma\LzmaDec.c" "%~dp0gui_res.o" -lcomdlg32 -lshell32 -lgdi32 -luser32 -lole32 -lcomctl32 -luxtheme
if errorlevel 1 (
    echo ERROR: build failed
    exit /b 1
)
del "%~dp0gui_res.rc" "%~dp0gui_res.o"

echo Built: %~dp0%OUT%
dir "%~dp0%OUT%" | findstr "%OUT%"

endlocal
