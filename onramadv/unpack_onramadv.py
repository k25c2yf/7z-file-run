#!/usr/bin/env python3
"""unpack_onramadv.py - extract files from a 7zBox ONRAMADV container EXE.

The ONRAMADV container (built by pack_onramadv.py) embeds its payload as a
custom archive inside a '.7zrt' PE section instead of appending a standard 7z
at EOF, so 7-Zip cannot open it. The embedded archive is either:

  - '7ZBA' : flat uncompressed table
             '7ZBA' + count(u32) + table[count x (name_off,name_len,
             data_off,data_size)] + names(UTF-16LE) + data
  - '7ZCL' : '7ZCL' + uncomp_size(u64) + comp_len(u32)
             + LZMA(FORMAT_ALONE) blob that wraps a '7ZBA' archive

All offsets inside the table are archive-relative. This tool locates the
archive inside '.7zrt' (falling back to a whole-file scan), parses the flat
table, and writes the files back to a folder.

Since container format v1 the packer also embeds, after the archive:

  - a '7ZPY' blob: magic + len(u32) + UTF-8 bytes of this very script, so a
    recipient can recover the unpacker from the container itself. Extraction
    writes it to <outdir>/unpack_onramadv.py.
  - a NUL-terminated ASCII marker string (MARKER_PREFIX) naming the upstream
    repository, so tools like `strings` can point analysts at the source.

Usage:
  unpack_onramadv.py <container.exe> [outdir] [options]

Options:
  --list          list the archive contents (name + size) without extracting
  --scan-whole    scan the whole file instead of only the '.7zrt' section

Examples:
  unpack_onramadv.py game_onramadv.exe --list
  unpack_onramadv.py game_onramadv.exe extracted/
"""
import lzma
import os
import struct
import sys

MAGIC_PLAIN = b'7ZBA'
MAGIC_LZMA = b'7ZCL'
MAGIC_PY = b'7ZPY'
MARKER_PREFIX = b'7ZBOX-ONRAMADV'
# Single source of truth for the marker text: gen_unpack_embed.py extracts
# this constant into onramadv/unpack_embed.h for the C packer/unpacker.
MARKER_TEXT = ('7ZBOX-ONRAMADV-1 | unpack source: '
               'https://github.com/k25c2yf/7z-file-run/blob/main/onramadv/unpack_onramadv.py | '
               'embedded unpacker: 7ZPY blob (magic + u32 len + utf-8)')
MAX_ENTRIES = 1_000_000
MAX_UNPACKER = 4 * 1024 * 1024


def pe_sections(data):
    """Yield (name, vaddr, vsize, raddr, rsize) for every PE section."""
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    pe = e_lfanew
    if data[pe:pe + 4] != b'PE\0\0':
        raise SystemExit('ERROR: not a PE file')
    nsections = struct.unpack_from('<H', data, pe + 6)[0]
    sohdr = struct.unpack_from('<H', data, pe + 20)[0]
    sect = pe + 24 + sohdr
    for i in range(nsections):
        o = sect + i * 40
        name = data[o:o + 8].rstrip(b'\0').decode('latin1')
        vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', data, o + 8)
        yield name, vaddr, vsize, raddr, rsize


def parse_7zba(buf, off, end):
    """Parse a '7ZBA' archive starting at buf[off].

    Returns a list of (name, data) tuples, or None if the structure is invalid.
    """
    if off + 8 > end or buf[off:off + 4] != MAGIC_PLAIN:
        return None
    count = struct.unpack_from('<I', buf, off + 4)[0]
    if count == 0 or count > MAX_ENTRIES:
        return None
    header_size = 8 + 16 * count
    if off + header_size > end:
        return None
    entries = []
    for i in range(count):
        no, nl, do, ds = struct.unpack_from('<IIII', buf, off + 8 + i * 16)
        npos, dpos = off + no, off + do
        if npos + nl > end or dpos + ds > end:
            return None
        try:
            name = buf[npos:npos + nl].decode('utf-16-le')
        except UnicodeDecodeError:
            return None
        entries.append((name, bytes(buf[dpos:dpos + ds])))
    return entries


def try_parse_at(data, idx, end):
    """Try to parse an archive at data[idx]. Returns (entries, fmt) or None."""
    if data[idx:idx + 4] == MAGIC_LZMA:
        if idx + 16 > end:
            return None
        uncomp = struct.unpack_from('<Q', data, idx + 4)[0]
        complen = struct.unpack_from('<I', data, idx + 12)[0]
        if idx + 16 + complen > end:
            return None
        blob = data[idx + 16:idx + 16 + complen]
        try:
            arch = lzma.decompress(blob, format=lzma.FORMAT_ALONE)
        except Exception:
            return None
        if len(arch) != uncomp:
            return None
        entries = parse_7zba(arch, 0, len(arch))
        if entries is not None:
            return entries, '7ZCL (LZMA-compressed)'
    elif data[idx:idx + 4] == MAGIC_PLAIN:
        entries = parse_7zba(data, idx, end)
        if entries is not None:
            return entries, '7ZBA (uncompressed)'
    return None


def find_archive(data, scan_whole=False):
    """Locate the embedded archive. Returns (entries, fmt, file_offset)."""
    regions = []
    if not scan_whole:
        for name, _vaddr, _vsize, raddr, rsize in pe_sections(data):
            if name == '.7zrt':
                regions.append((raddr, raddr + rsize))
    if not regions:
        regions.append((0, len(data)))
    for start, end in regions:
        for magic in (MAGIC_LZMA, MAGIC_PLAIN):
            pos = start
            while True:
                idx = data.find(magic, pos, end)
                if idx < 0:
                    break
                result = try_parse_at(data, idx, end)
                if result is not None:
                    return result[0], result[1], idx
                pos = idx + 1
    raise SystemExit(
        'ERROR: no 7ZBA/7ZCL archive found.\n'
        '       If this is a disk/ONRAM (not ONRAMADV) container, its payload is\n'
        '       a standard 7z appended at EOF - open it with 7-Zip instead.')


def find_unpacker(data, scan_whole=False):
    """Locate the embedded unpacker ('7ZPY' blob).

    Returns (script_bytes, file_offset) or None. The first structurally valid
    hit wins; the blob's own payload contains the literal '7ZPY' too, but it
    sits after the real magic, so scanning from the region start is safe."""
    regions = []
    if not scan_whole:
        for name, _vaddr, _vsize, raddr, rsize in pe_sections(data):
            if name == '.7zrt':
                regions.append((raddr, raddr + rsize))
    if not regions:
        regions.append((0, len(data)))
    for start, end in regions:
        pos = start
        while True:
            idx = data.find(MAGIC_PY, pos, end)
            if idx < 0:
                return None
            if idx + 8 > end:
                return None
            pylen = struct.unpack_from('<I', data, idx + 4)[0]
            if 0 < pylen <= MAX_UNPACKER and idx + 8 + pylen <= end:
                return data[idx + 8:idx + 8 + pylen], idx
            pos = idx + 1
    return None


def find_marker(data):
    """Return the container's self-description marker string, or None."""
    idx = data.find(MARKER_PREFIX)
    if idx < 0:
        return None
    end = data.find(b'\0', idx)
    if end < 0 or end - idx > 512:
        end = min(idx + 512, len(data))
    try:
        return data[idx:end].decode('ascii')
    except UnicodeDecodeError:
        return None


def safe_relpath(name):
    """Normalize an archive-internal name to a safe relative OS path."""
    n = name.replace('\\', '/')
    if n.startswith('/') or (len(n) >= 2 and n[1] == ':'):
        raise SystemExit(f'ERROR: absolute path in archive: {name!r}')
    parts = [p for p in n.split('/') if p not in ('', '.')]
    if any(p == '..' for p in parts):
        raise SystemExit(f'ERROR: path traversal in archive: {name!r}')
    if not parts:
        return None
    return os.path.join(*parts)


def main(argv):
    args = [a for a in argv[1:] if not a.startswith('--')]
    flags = set(a for a in argv[1:] if a.startswith('--'))
    if not args:
        sys.stdout.write(__doc__)
        return 2
    container = args[0]
    outdir = args[1] if len(args) > 1 else '.'

    with open(container, 'rb') as fh:
        data = fh.read()

    scan_whole = '--scan-whole' in flags
    entries, fmt, arch_off = find_archive(data, scan_whole=scan_whole)

    print(f'container : {container} ({len(data):,} bytes)')
    print(f'archive   : {fmt} @ file offset 0x{arch_off:X}, {len(entries)} file(s)')
    marker = find_marker(data)
    if marker:
        print(f'marker    : {marker}')
    unpacker = find_unpacker(data, scan_whole=scan_whole)
    if unpacker:
        print(f'unpacker  : embedded copy of unpack_onramadv.py '
              f'({len(unpacker[0]):,} bytes) @ file offset 0x{unpacker[1]:X}')

    if '--list' in flags:
        total = 0
        for name, blob in entries:
            print(f'  {len(blob):>12,}  {name}')
            total += len(blob)
        if unpacker:
            print(f'  {"":>12}  unpack_onramadv.py (embedded unpacker)')
        print(f'  {"":>12}  {"-" * 20}')
        print(f'  {total:>12,}  total (uncompressed)')
        return 0

    os.makedirs(outdir, exist_ok=True)
    count = 0
    for name, blob in entries:
        rel = safe_relpath(name)
        if rel is None:
            continue
        dest = os.path.join(outdir, rel)
        parent = os.path.dirname(dest)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(dest, 'wb') as fh:
            fh.write(blob)
        print(f'  extracted {rel} ({len(blob):,} bytes)')
        count += 1
    if unpacker:
        already = any(n.replace('\\', '/').rsplit('/', 1)[-1] == 'unpack_onramadv.py'
                      for n, _ in entries)
        if not already:
            dest = os.path.join(outdir, 'unpack_onramadv.py')
            with open(dest, 'wb') as fh:
                fh.write(unpacker[0])
            print(f'  extracted unpack_onramadv.py ({len(unpacker[0]):,} bytes) '
                  f'[embedded unpacker]')
            count += 1
    print(f'OK: {count} file(s) -> {outdir}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
