#!/usr/bin/env python3
"""pack_onramadv.py - inject a freestanding runtime into a PE32 EXE (C packer also supports PE32+) so its
TLS callback runs in-process before the entry point (EVB-style single container).

Usage: pack_onramadv.py <in.exe> <runtime.dll> <out.exe>
"""
import os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from unpack_onramadv import MARKER_TEXT, MAGIC_PY  # single source of truth

def align_up(v, a): return (v + a - 1) & ~(a - 1)

CFG_MAGIC = 0x315A4243

def build_archive(folder):
    """Walk folder -> uncompressed '7ZBA' archive bytes.
    Layout: '7ZBA' + count(4) + table[count x (name_off,name_len,data_off,data_size)]
            + names(UTF-16LE) + data. Offsets are archive-relative."""
    entries = []
    for root, dirs, files in os.walk(folder):
        dirs.sort(); files.sort()
        for f in files:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, folder).replace(os.sep, '\\')
            with open(full, 'rb') as fh:
                entries.append((rel, fh.read()))
    header_size = 8 + 16 * len(entries)
    names_blob = b''
    name_offs = []
    for rel, data in entries:
        nb = rel.encode('utf-16-le')
        name_offs.append((header_size + len(names_blob), len(nb)))
        names_blob += nb
    data_off = header_size + len(names_blob)
    data_offs = []
    for rel, data in entries:
        data_offs.append((data_off, len(data)))
        data_off += len(data)
    out = bytearray()
    out += b'7ZBA'
    out += struct.pack('<I', len(entries))
    for (no, nl), (do, ds) in zip(name_offs, data_offs):
        out += struct.pack('<IIII', no, nl, do, ds)
    out += names_blob
    for rel, data in entries:
        out += data
    return bytes(out)

class PE:
    def __init__(self, data):
        self.d = bytearray(data)
        self.e_lfanew = struct.unpack_from('<I', self.d, 0x3C)[0]
        pe = self.e_lfanew
        assert self.d[pe:pe+4] == b'PE\0\0', 'not a PE'
        self.nsections = struct.unpack_from('<H', self.d, pe+6)[0]
        self.sohdr = struct.unpack_from('<H', self.d, pe+20)[0]
        self.opt = pe + 24
        self.magic = struct.unpack_from('<H', self.d, self.opt)[0]
        assert self.magic == 0x10B, 'PE32 supported in this script; use onramadv_pack.c / 7zbox for PE32+'
        self.imagebase = struct.unpack_from('<I', self.d, self.opt+28)[0]
        self.sectionalign = struct.unpack_from('<I', self.d, self.opt+32)[0]
        self.filealign = struct.unpack_from('<I', self.d, self.opt+36)[0]
        self.sizeofimage = struct.unpack_from('<I', self.d, self.opt+56)[0]
        self.dllchars_off = self.opt + 70
        self.datadir = self.opt + 96
        self.sect = pe + 24 + self.sohdr
        self.sections = []
        for i in range(self.nsections):
            o = self.sect + i*40
            name = self.d[o:o+8].rstrip(b'\0').decode('latin1')
            vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', self.d, o+8)
            self.sections.append(dict(name=name, vsize=vsize, vaddr=vaddr,
                                      rsize=rsize, raddr=raddr, off=o))
    def rva_to_off(self, rva):
        for s in self.sections:
            if s['vaddr'] <= rva < s['vaddr'] + max(s['vsize'], s['rsize']):
                return s['raddr'] + (rva - s['vaddr'])
        return None
    def get(self, rva, n):
        o = self.rva_to_off(rva)
        return bytes(self.d[o:o+n]) if o is not None else b''
    def cstr(self, rva):
        o = self.rva_to_off(rva)
        if o is None: return b''
        e = self.d.index(b'\0', o)
        return bytes(self.d[o:e])
    def export_func_rva(self, prefix):
        """Find an exported function whose name starts with prefix; return its RVA."""
        exp_rva = struct.unpack_from('<I', self.d, self.datadir)[0]
        if not exp_rva: return None
        eo = self.rva_to_off(exp_rva)
        num_names = struct.unpack_from('<I', self.d, eo+24)[0]
        funcs_rva = struct.unpack_from('<I', self.d, eo+28)[0]
        names_rva = struct.unpack_from('<I', self.d, eo+32)[0]
        ords_rva  = struct.unpack_from('<I', self.d, eo+36)[0]
        names = struct.unpack_from('<%dI'%num_names, self.get(names_rva, 4*num_names), 0)
        ords  = struct.unpack_from('<%dH'%num_names, self.get(ords_rva, 2*num_names), 0)
        funcs = struct.unpack_from('<%dI'%num_names, self.get(funcs_rva, 4*num_names), 0)
        for i, nr in enumerate(names):
            nm = self.cstr(nr)
            if nm.startswith(prefix):
                return funcs[ords[i]]
        return None

def build(inpath, rtpath, outpath, arch_folder=None, compress=False):
    exe = PE(open(inpath,'rb').read())
    rt  = PE(open(rtpath,'rb').read())

    # --- 1. runtime memory image (sections at their RVAs; skip .reloc) ---
    buf = bytearray(rt.sizeofimage)
    for s in rt.sections:
        if s['name'] == '.reloc':
            continue
        raw = rt.get(s['vaddr'], s['rsize'])
        buf[s['vaddr']:s['vaddr']+len(raw)] = raw

    # --- 2. injection address + apply runtime relocations ---
    last = max(s['vaddr'] + align_up(s['vsize'], exe.sectionalign) for s in exe.sections)
    r7zrt_rva = align_up(last, exe.sectionalign)
    inject_addr = exe.imagebase + r7zrt_rva
    delta = (inject_addr - rt.imagebase) & 0xFFFFFFFF
    reloc = [s for s in rt.sections if s['name'] == '.reloc']
    if reloc:
        rs = reloc[0]
        rdata = rt.get(rs['vaddr'], rs['rsize'])
        off = 0
        while off + 8 <= len(rdata):
            page_rva, block_size = struct.unpack_from('<II', rdata, off)
            if page_rva == 0 and block_size == 0:
                break
            for i in range((block_size - 8) // 2):
                e = struct.unpack_from('<H', rdata, off+8+i*2)[0]
                if (e >> 12) == 3:  # HIGHLOW
                    tgt = page_rva + (e & 0xFFF)
                    if tgt + 4 <= len(buf):
                        cur = struct.unpack_from('<I', buf, tgt)[0]
                        struct.pack_into('<I', buf, tgt, (cur + delta) & 0xFFFFFFFF)
            off += block_size

    # --- 3. EXE's existing TLS callback array ---
    tls_rva = struct.unpack_from('<I', exe.d, exe.datadir + 9*8)[0]
    existing_cbs, tls_dir_off = [], None
    if tls_rva:
        tls_dir_off = exe.rva_to_off(tls_rva)
        cb_va = struct.unpack_from('<I', exe.d, tls_dir_off+12)[0]
        arr = exe.get(cb_va - exe.imagebase, 256)
        for i in range(0, len(arr)-3, 4):
            c = struct.unpack_from('<I', arr, i)[0]
            if c == 0: break
            existing_cbs.append(c)

    # --- 4. our TLS callback VA ---
    my_cb_rva = rt.export_func_rva(b'zbox_tls_cb')
    assert my_cb_rva is not None, 'zbox_tls_cb export not found'
    my_cb_va = (inject_addr + my_cb_rva) & 0xFFFFFFFF

    # --- 5. merged callback array appended after runtime image ---
    cb_off = align_up(rt.sizeofimage, 16)
    merged = [my_cb_va] + existing_cbs + [0]  # runtime first so deferred IAT is ready
    cb_bytes = b''.join(struct.pack('<I', c) for c in merged)
    buf.extend(bytearray(cb_off + len(cb_bytes) - len(buf)))
    buf[cb_off:cb_off+len(cb_bytes)] = cb_bytes
    new_cb_va = (inject_addr + cb_off) & 0xFFFFFFFF

    # --- 5a. create a TLS directory when the EXE has none ---
    # The runtime is invoked as a TLS callback, so the loader needs a TLS
    # directory to find it. Old EXEs (e.g. BGI) ship without one; we build a
    # callbacks-only IMAGE_TLS_DIRECTORY32 inside .7zrt and point data dir 9
    # at it. Start/EndAddressOfRawData -> a zeroed template (TLS data size 0),
    # AddressOfIndex -> a zeroed DWORD the loader writes the TLS index into.
    new_tls_dir_off = None
    if tls_dir_off is None:
        new_tls_dir_off = align_up(len(buf), 16)
        tmpl_off = new_tls_dir_off + 24      # zeroed data template (size 0)
        idx_off  = tmpl_off + 16             # DWORD for AddressOfIndex
        buf.extend(bytearray(idx_off + 4 - len(buf)))
        tmpl_va = (inject_addr + tmpl_off) & 0xFFFFFFFF
        idx_va  = (inject_addr + idx_off) & 0xFFFFFFFF
        buf[new_tls_dir_off:new_tls_dir_off+24] = struct.pack('<IIIIII',
            tmpl_va,    # StartAddressOfRawData
            tmpl_va,    # EndAddressOfRawData (size 0)
            idx_va,     # AddressOfIndex
            new_cb_va,  # AddressOfCallBacks
            0,          # SizeOfZeroFill
            0)          # Characteristics

    # --- 5b. embed archive (optional) + patch runtime cfg ---
    if arch_folder:
        arch = build_archive(arch_folder)
        if compress:
            import lzma
            comp = lzma.compress(arch, format=lzma.FORMAT_ALONE)
            # Wrapper: '7ZCL' + uncomp_size(u64) + comp_len(u32) + FORMAT_ALONE blob.
            # Runtime skips the blob's 13-byte header (props 5 + size 8) before the
            # range-coded stream; see decompress_and_load() in rt2.c.
            blob = b'7ZCL' + struct.pack('<Q', len(arch)) + struct.pack('<I', len(comp)) + comp
        else:
            blob = arch
        arch_off = align_up(len(buf), 16)
        buf.extend(bytearray(arch_off + len(blob) - len(buf)))
        buf[arch_off:arch_off + len(blob)] = blob
        arch_va = (inject_addr + arch_off) & 0xFFFFFFFF
        cfg_rva = rt.export_func_rva(b'g_cfg')
        assert cfg_rva is not None, 'g_cfg export not found in runtime'
        assert struct.unpack_from('<I', buf, cfg_rva)[0] == CFG_MAGIC, 'g_cfg magic mismatch'
        struct.pack_into('<II', buf, cfg_rva + 4, arch_va, len(blob))
        mode = f"LZMA {len(arch)}->{len(blob)}" if compress else f"uncompressed {len(blob)}"
        print(f"   archive: {mode} bytes at VA 0x{arch_va:08X} (g_cfg @.7zrt+0x{cfg_rva:X})")

    # --- 5c. embed the unpacker script + discoverability marker ---
    # Layout after the archive: NUL-terminated ASCII marker (found by `strings`),
    # then '7ZPY' + len(u32) + UTF-8 bytes of unpack_onramadv.py so a recipient
    # can recover the unpacker from the container itself.
    marker = (MARKER_TEXT + '\0').encode('ascii')
    m_off = align_up(len(buf), 16)
    buf.extend(bytearray(m_off + len(marker) - len(buf)))
    buf[m_off:m_off + len(marker)] = marker
    py_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'unpack_onramadv.py')
    with open(py_path, 'rb') as fh:
        pyblob = fh.read()
    py_off = align_up(len(buf), 16)
    buf.extend(bytearray(py_off + 8 + len(pyblob) - len(buf)))
    buf[py_off:py_off + 4] = MAGIC_PY
    struct.pack_into('<I', buf, py_off + 4, len(pyblob))
    buf[py_off + 8:py_off + 8 + len(pyblob)] = pyblob
    print(f"   marker: {len(marker)} bytes @.7zrt+0x{m_off:X}; "
          f"embedded unpacker: {len(pyblob)} bytes @.7zrt+0x{py_off:X}")

    # --- 6. append .7zrt section ---
    raw_off = align_up(max(s['raddr']+s['rsize'] for s in exe.sections), exe.filealign)
    new_sect_off = exe.sect + exe.nsections*40
    if new_sect_off + 40 > raw_off:
        raise SystemExit('no room for section header; need file rebuild')
    hdr = bytearray(40)
    hdr[0:8] = b'.7zrt\0\0\0'
    struct.pack_into('<I', hdr, 8, len(buf))
    struct.pack_into('<I', hdr, 12, r7zrt_rva)
    struct.pack_into('<I', hdr, 16, align_up(len(buf), exe.filealign))
    struct.pack_into('<I', hdr, 20, raw_off)
    struct.pack_into('<I', hdr, 36, 0xE0000060)  # CNT_CODE|CNT_INIT_DATA|MEM_EXECUTE|MEM_READ|MEM_WRITE
    exe.d[new_sect_off:new_sect_off+40] = hdr
    struct.pack_into('<H', exe.d, exe.e_lfanew+6, exe.nsections+1)
    struct.pack_into('<I', exe.d, exe.opt+56, align_up(r7zrt_rva+len(buf), exe.sectionalign))
    exe.d += bytearray(raw_off + align_up(len(buf), exe.filealign) - len(exe.d))
    exe.d[raw_off:raw_off+len(buf)] = buf

    # --- 7. wire up TLS AddressOfCallBacks ---
    if tls_dir_off is not None:
        # EXE already had a TLS directory: repoint its callback array.
        struct.pack_into('<I', exe.d, tls_dir_off+12, new_cb_va)
    else:
        # We created a fresh TLS directory in .7zrt: point data dir 9 at it.
        tls_dir_rva = r7zrt_rva + new_tls_dir_off
        struct.pack_into('<I', exe.d, exe.datadir + 9*8, tls_dir_rva)
        struct.pack_into('<I', exe.d, exe.datadir + 9*8 + 4, 24)

    # --- 8. clear DYNAMIC_BASE ---
    dc = struct.unpack_from('<H', exe.d, exe.dllchars_off)[0]
    struct.pack_into('<H', exe.d, exe.dllchars_off, dc & ~0x0040)

    # --- 8b. make every section that holds an IAT (firstThunk) writable ---
    # The runtime hooks imported functions by overwriting their IAT slots from a
    # TLS callback. Some EXEs (e.g. BGI) place the IAT in a read-only .rdata and
    # do not import VirtualProtect, so a direct slot write raises an access
    # violation and aborts the TLS callback. Marking those sections MEM_WRITE at
    # pack time lets the loader map them writable for the life of the process.
    imp_rva = struct.unpack_from('<I', exe.d, exe.datadir + 1*8)[0]
    writable_secs = []
    if imp_rva:
        io = exe.rva_to_off(imp_rva)
        seen = set()
        while io is not None and io + 20 <= len(exe.d):
            oft, _tds, _fc, _name, ft = struct.unpack_from('<IIIII', exe.d, io)
            if oft == 0 and ft == 0:
                break
            iat_rva = ft if ft else oft
            for s in exe.sections:
                if s['vaddr'] <= iat_rva < s['vaddr'] + max(s['vsize'], s['rsize']):
                    if s['off'] not in seen:
                        seen.add(s['off'])
                        ch = struct.unpack_from('<I', exe.d, s['off']+36)[0]
                        if not (ch & 0x80000000):
                            struct.pack_into('<I', exe.d, s['off']+36, ch | 0x80000000)
                            writable_secs.append((s['name'], ch))
                    break
            io += 20
    for nm, ch in writable_secs:
        print(f"   IAT section '{nm}' Char 0x{ch:08X} -> 0x{ch|0x80000000:08X} (added MEM_WRITE)")

    open(outpath,'wb').write(bytes(exe.d))
    print(f"OK .7zrt RVA=0x{r7zrt_rva:X} inject=0x{inject_addr:08X} delta=0x{delta:08X}")
    print(f"   existing_cbs={[hex(c) for c in existing_cbs]} my_cb=0x{my_cb_va:08X}")
    if new_tls_dir_off is not None:
        print(f"   created TLS dir @.7zrt+0x{new_tls_dir_off:X} (RVA 0x{r7zrt_rva+new_tls_dir_off:X}, data dir 9)")
    print(f"   merged array @.7zrt+0x{cb_off:X} (VA 0x{new_cb_va:08X}); DYN_BASE 0x{dc:04X}->0x{dc&~0x40:04X}")

if __name__ == '__main__':
    pos = [a for a in sys.argv[1:] if not a.startswith('--')]
    flags = set(a for a in sys.argv[1:] if a.startswith('--'))
    if len(pos) < 3:
        raise SystemExit('usage: pack_onramadv.py <in.exe> <runtime.dll> <out.exe> [archive_folder] [--lzma]')
    build(pos[0], pos[1], pos[2], pos[3] if len(pos) > 3 else None, compress='--lzma' in flags)
