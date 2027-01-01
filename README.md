# 7zBox

English | [繁體中文](README.zh-tw.md)

A single-file packer for Windows applications, in the spirit of Enigma
Virtual Box / MoleBox: pack a program folder into **one self-contained
EXE** with a high-compression 7z payload appended to the PE file.

- **Container layout:** `[PE][meta @ pe_end][trailing data][7z archive @ EOF]`
  — the 7z archive is a real, valid 7z appended at the end of the file, so
  7-Zip itself can open and list the container.
- **Compression:** non-solid 7z (LZMA2), default level 7 (`--level 0..9`).
- **Modes:**
  - *disk mode* — the loader extracts the payload to `<stem>_data\` next to
    the container EXE and runs the main program from there.
  - *ONRAM mode* (`--onram`) — zero disk footprint: the payload is served
    straight from memory through an injected VFS hook DLL; only the main
    EXE is briefly written to disk and removed on exit.
  - *Extraction behavior* (`--extract once|always|hash`, disk mode):
    `once` (default) extracts only when the data dir is missing; `always`
    re-extracts every run; `hash` skips per-file when size and CRC32 match.
- **ONRAM-adv prototype** (`onramadv/`, experimental): an EVB-style
  single-container in-process model (PE32 and PE32+) — the runtime is injected as a TLS
  callback that serves the payload from memory before the original entry
  point runs (no extraction, no child process). Static imports of DLLs that
  are inside the archive are deferred until after the runtime hooks are up,
  then loaded from a temp spill (EVB-style), so 64-bit apps like Firefox can
  ship `mozglue.dll` inside the container. Containers are
  self-describing: each one embeds a marker pointing at this repository
  and a copy of the Python unpacker, which `unpack` / `7zboxgui unpack`
  extracts alongside the payload. See `onramadv/`.
- **VFS hook** (Windows): a MinHook-based DLL injected into the packed
  program redirects file opens to the in-memory payload, so the app reads
  its data files without them ever touching the disk.
- **Icons:** the packer injects the main EXE's `RT_ICON` / `RT_GROUP_ICON`
  and a manifest into the container's own `.rsrc`, so Explorer shows the
  app icon on the container EXE.
- **Bitness:** x86 and x64 (the hook DLL must match the packed app's
  bitness; the loader embeds the matching hook DLL as `RT_RCDATA`).

## Usage

```
7zbox64.exe pack <main.exe> <folder> -o <output.exe> [--loader <loader.exe>] [--onram] [--level N] [--delete-on-exit] [--no-aslr] [--extract once|always|hash]
7zbox64.exe info <container.exe>
```

The packer shells out to the 7-Zip CLI (`7z.exe` must be on `PATH`).

## Building

### Windows (host)

Requires MinGW-w64 (x64 + 32-bit) and the LZMA SDK 26.06 extracted to
`%USERPROFILE%\lzma2606` (see `build_loader.bat` for the exact file list).

```bat
build_packer.bat x64      REM -> 7zbox64.exe (packer)
build_packer.bat x86      REM -> 7zbox32.exe
build_vfs.bat             REM -> vfs\vfs_hook.dll   (32-bit hook)
build_vfs.bat x64         REM -> vfs\vfs_hook64.dll (64-bit hook)
build_loader.bat x86      REM -> loader32.exe (embeds vfs\vfs_hook.dll)
build_loader.bat x64      REM -> loader64.exe (embeds vfs\vfs_hook64.dll)
```

Note: `build_loader.bat` and `build_packer.bat` share one object directory
and never clean it — delete it before switching bitness.

### Linux (dev box)

```sh
./build.sh                # packer (7zbox.c, pure C)
./build_loader.sh         # loader stub (needs LZMA SDK in /tmp/lzma2606)
```

## Repository layout

```
7zbox.c            packer (pure C; shells out to 7z CLI)
loader.cpp         loader stub (C++ against the LZMA SDK; extracts / serves payload)
vfs/
  vfs_hook.c       MinHook-based VFS hook DLL (ONRAM file serving)
  vfs_hook.rc      resource script embedding the hook DLL into the loader
  include/         MinHook.h
  minhook/         vendored MinHook (+ HDE disassembler)
onramadv/          experimental in-process runtime (rt2.c + packer + LZMA decoder + tests)
build*.sh/.bat     build scripts (Linux dev box / Windows host)
tests/             small test programs (DLL dependency, config persistence)
SPEC.md            design specification
```

## Known limitations

- **Protected / packed main EXEs** (VMProtect, Themida, and similar integrity
  checkers) are **not supported**. Packing changes the PE (extra section, TLS
  callback). Those protectors treat that as tampering and abort — Enigma
  Virtual Box hits the same wall. DiskGenius 6.x is one confirmed example.
- ONRAM-adv is experimental. Prefer disk / ONRAM mode for production packs
  unless you specifically need the in-process model.

## Dependencies

- [LZMA SDK](https://www.7-zip.org/sdk.html) 26.06 (loader build)
- [MinHook](https://github.com/TsudaKageyu/minhook) (vendored under `vfs/minhook`)
- 7-Zip CLI. The GUI embeds `7z.exe` and `7z.dll` from the 7-Zip 24.09 Windows build, so it packs without a separate 7-Zip install. The CLI packer still uses `7z.exe` on `PATH`.

## License

7zBox itself is licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) — permissive MIT-style terms for everyone except Anthropic, PBC and its automated systems. SPDX identifier: `LicenseRef-MITNC-1.0`.

The bundled 7-Zip binaries are **not** MIT. `7z.dll` is mostly GNU LGPL 2.1 or later, with BSD-3, BSD-2, and unRAR-restricted portions; the other bundled 7-Zip files are GNU LGPL. Their copyright and license text is reproduced in [THIRD_PARTY_7ZIP.txt](THIRD_PARTY_7ZIP.txt), and the GUI shows the same text from its About button.
