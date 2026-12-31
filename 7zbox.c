/*
 * 7zbox — Enigma Virtual Box 型 EXE 打包器 (M1: container format + CLI pack)
 *
 * Container layout:
 *   [PE image][metadata block 512B][7z archive (non-solid), ends at EOF]
 *
 * 7-Zip compatibility: verified 2026-12-13 that 7-Zip 23.01 opens
 * PE+7z and PE+meta+7z layouts (signature found regardless of offset).
 *
 * Build:  gcc -O2 -o 7zbox 7zbox.c
 * Usage:
 *   7zbox pack <main.exe> <folder> -o <out.exe> [--delete-on-exit] [--onram] [--no-aslr] [--level N]
 *   7zbox info <out.exe>
 *
 * M1 note: archive creation shells out to the system `7z` CLI
 * (7-Zip is a hard dependency of this toolchain anyway).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef _WIN32
#include <windows.h>
#endif

#define META_MAGIC   "7ZBX"
#define META_SIZE    512
#define META_VERSION 1
#define MAPPING_DEFAULT_FOLDER 1
#define FLAG_DELETE_ON_EXIT    0x01u
#define FLAG_ONRAM             0x02u
#define FLAG_EXTRACT_ALWAYS    0x04u
#define FLAG_EXTRACT_HASH      0x08u

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd16(const unsigned char *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static void wr32(unsigned char *p, uint32_t v) {
    p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF; p[2] = (v >> 16) & 0xFF; p[3] = (v >> 24) & 0xFF;
}
static void wr64(unsigned char *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (v >> (8 * i)) & 0xFF;
}
static uint64_t rd64(const unsigned char *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

/* ---- platform helpers (temp dir / unique path / file ops) ---- */
#ifdef _WIN32
static void get_temp_dir(char *out, size_t n) {
    DWORD r = GetTempPathA((DWORD)n, out);
    if (r == 0 || r >= (DWORD)n) { snprintf(out, n, "."); return; }
    size_t l = strlen(out);
    if (l == 0) { snprintf(out, n, "."); return; }
    if (out[l - 1] != '\\' && out[l - 1] != '/') { out[l] = '\\'; out[l + 1] = 0; }
}
static void make_unique_path(char *out, size_t n, const char *tmpdir, const char *prefix) {
    snprintf(out, n, "%s%s%lu_%d", tmpdir, prefix,
             (unsigned long)GetTickCount(), (int)(rand() & 0xFFFF));
}
static int copy_file_to(const char *src, const char *dst) { return CopyFileA(src, dst, FALSE) ? 0 : -1; }
static void del_file(const char *p) { DeleteFileA(p); }

/* ---- wide-path helpers for --manifest mode (CJK-safe) ---- */
static int utf8_to_wide(wchar_t *out, size_t nout, const char *s) {
    return MultiByteToWideChar(CP_UTF8, 0, s, -1, out, (int)nout) ? 0 : -1;
}
static int ensure_dir_w(const wchar_t *path) {
    wchar_t buf[MAX_PATH * 2];
    wcsncpy(buf, path, MAX_PATH * 2 - 1);
    buf[MAX_PATH * 2 - 1] = 0;
    for (wchar_t *p = buf + 1; *p; p++) {
        if (*p == L'\\' || *p == L'/') { *p = 0; CreateDirectoryW(buf, NULL); *p = L'\\'; }
    }
    if (CreateDirectoryW(buf, NULL)) return 0;
    return (GetLastError() == ERROR_ALREADY_EXISTS) ? 0 : -1;
}
static int copy_tree_w(const wchar_t *src, const wchar_t *dst) {
    DWORD attr = GetFileAttributesW(src);
    if (attr == INVALID_FILE_ATTRIBUTES) return -1;
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY))
        return CopyFileW(src, dst, FALSE) ? 0 : -1;
    if (ensure_dir_w(dst) != 0) return -1;
    wchar_t pat[MAX_PATH * 2];
    size_t l = wcslen(src);
    if (l + 3 >= sizeof pat / sizeof pat[0]) return -1;
    wcscpy(pat, src);
    if (l && pat[l - 1] != L'\\' && pat[l - 1] != L'/') wcscat(pat, L"\\");
    wcscat(pat, L"*");
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int rc = 0;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        wchar_t sp[MAX_PATH * 2], dp[MAX_PATH * 2];
        swprintf(sp, MAX_PATH * 2, L"%s\\%s", src, fd.cFileName);
        swprintf(dp, MAX_PATH * 2, L"%s\\%s", dst, fd.cFileName);
        if (copy_tree_w(sp, dp) != 0) rc = -1;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return rc;
}
static void del_tree_w(const wchar_t *path) {
    wchar_t pat[MAX_PATH * 2];
    size_t l = wcslen(path);
    if (l + 3 >= sizeof pat / sizeof pat[0]) return;
    wcscpy(pat, path);
    wcscat(pat, L"\\*");
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            wchar_t sp[MAX_PATH * 2];
            swprintf(sp, MAX_PATH * 2, L"%s\\%s", path, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) del_tree_w(sp);
            else DeleteFileW(sp);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(path);
}
/* Run 7z.exe directly (no cmd.exe shell): avoids a console-window flash when
 * the packer runs inside the GUI (a process with no console), and avoids
 * shell quoting issues. 7z's own output is discarded, as with ">nul". */
/* Optional: a directory holding a private 7z.exe + 7z.dll (set by the GUI,
 * which carries its own embedded copy). When set, that 7z.exe is used instead
 * of whatever 7z.exe is on PATH, so no 7-Zip install is required. */
static char g_7z_dir[MAX_PATH];
static int run_7z(const char *folder, int level, const char *arcp) {
    char exe[MAX_PATH];
    if (g_7z_dir[0])
        snprintf(exe, sizeof exe, "%s\\7z.exe", g_7z_dir);
    else
        snprintf(exe, sizeof exe, "7z.exe");
    char cmdline[4096];
    snprintf(cmdline, sizeof cmdline,
             "\"%s\" a -t7z -ms=off -mx=%d \"%s\" .", exe, level, arcp);
    HANDLE nul = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, 0, NULL);
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = (nul != INVALID_HANDLE_VALUE) ? nul : GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = (nul != INVALID_HANDLE_VALUE) ? nul : GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, CREATE_NO_WINDOW,
                        NULL, folder, &si, &pi)) {
        if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
        return -1;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD rc = 1;
    GetExitCodeProcess(pi.hProcess, &rc);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    return (int)rc;
}
#else
static void get_temp_dir(char *out, size_t n) { snprintf(out, n, "/tmp/"); }
static void make_unique_path(char *out, size_t n, const char *tmpdir, const char *prefix) {
    snprintf(out, n, "%s%sXXXXXX", tmpdir, prefix);
    int fd = mkstemp(out);
    if (fd >= 0) { close(fd); unlink(out); }
}
static int copy_file_to(const char *src, const char *dst) {
    char c[4096]; snprintf(c, sizeof c, "cp \"%s\" \"%s\"", src, dst);
    int r = system(c);
    return r == 0 ? 0 : -1;
}
static void del_file(const char *p) {
    char c[4096]; snprintf(c, sizeof c, "rm -f \"%s\"", p);
    int r = system(c); (void)r;
}
#endif

/* End of PE image in file = max(PointerToRawData + SizeOfRawData) over sections. */
static uint64_t pe_image_end(const unsigned char *buf, size_t len) {
    if (len < 0x40 || buf[0] != 'M' || buf[1] != 'Z') return 0;
    uint32_t lfanew = rd32(buf + 0x3C);
    if ((size_t)lfanew + 24 + 40 > len) return 0;
    if (buf[lfanew] != 'P' || buf[lfanew + 1] != 'E') return 0;
    uint16_t nsec     = rd16(buf + lfanew + 6);
    uint16_t optsize  = rd16(buf + lfanew + 20);
    uint64_t end = 0;
    for (uint16_t i = 0; i < nsec; i++) {
        size_t off = (size_t)lfanew + 24 + optsize + (size_t)40 * i;
        if (off + 40 > len) break;
        uint32_t praw = rd32(buf + off + 20);
        uint32_t sraw = rd32(buf + off + 16);
        uint64_t e = (uint64_t)praw + sraw;
        if (e > end) end = e;
    }
    return end;
}

static int file_size(const char *path, uint64_t *out) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    *out = (uint64_t)st.st_size;
    return 0;
}

static unsigned char *slurp(const char *path, uint64_t *len) {
    uint64_t sz;
    if (file_size(path, &sz) != 0) return NULL;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    unsigned char *buf = malloc(sz ? sz : 1);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, sz, f) != sz) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *len = sz;
    return buf;
}

/* Clear the DYNAMIC_BASE (ASLR) flag in a PE's DllCharacteristics field.
 * Some legacy EXEs contain code thunks that load absolute static VAs with no
 * matching .reloc entries; when the OS relocates such an image under ASLR the
 * thunks jump to garbage and the app crashes (e.g. Itsusora's $9290 gaiden
 * error dialog).  Clearing DYNAMIC_BASE pins the image to its preferred base.
 * DllCharacteristics lives at optional-header offset 0x46 in both PE32/PE32+.
 * Returns 0 on success (also when the flag was already clear), -1 on error. */
static int clear_dynamic_base(const char *path) {
    uint64_t len = 0;
    unsigned char *buf = slurp(path, &len);
    if (!buf) { fprintf(stderr, "no-aslr: cannot read %s\n", path); return -1; }
    if (len < 0x40 || buf[0] != 'M' || buf[1] != 'Z') {
        fprintf(stderr, "no-aslr: %s is not a PE (bad DOS header)\n", path);
        free(buf); return -1;
    }
    uint32_t lfanew = rd32(buf + 0x3C);
    if ((size_t)lfanew + 24 + 0x48 > len) {
        fprintf(stderr, "no-aslr: %s has truncated PE headers\n", path);
        free(buf); return -1;
    }
    if (buf[lfanew] != 'P' || buf[lfanew + 1] != 'E') {
        fprintf(stderr, "no-aslr: %s is not a PE (bad signature)\n", path);
        free(buf); return -1;
    }
    uint16_t optsize = rd16(buf + lfanew + 20);
    if (optsize < 0x48) {
        fprintf(stderr, "no-aslr: %s optional header too small (%u bytes)\n", path, optsize);
        free(buf); return -1;
    }
    size_t dc = (size_t)lfanew + 24 + 0x46;   /* DllCharacteristics */
    uint16_t val = rd16(buf + dc);
    if (!(val & 0x0040)) {
        fprintf(stderr, "no-aslr: %s DYNAMIC_BASE already clear (DllCharacteristics=0x%04X)\n", path, val);
        free(buf); return 0;
    }
    uint16_t nv = (uint16_t)(val & ~0x0040u);
    buf[dc]     = (unsigned char)(nv & 0xFF);
    buf[dc + 1] = (unsigned char)((nv >> 8) & 0xFF);
    FILE *f = fopen(path, "r+b");
    if (!f) { fprintf(stderr, "no-aslr: cannot open %s for writing\n", path); free(buf); return -1; }
    if (fseek(f, (long)dc, SEEK_SET) != 0 || fwrite(buf + dc, 1, 2, f) != 2) {
        fprintf(stderr, "no-aslr: failed to write patch to %s\n", path);
        fclose(f); free(buf); return -1;
    }
    fclose(f);
    fprintf(stderr, "no-aslr: cleared DYNAMIC_BASE in %s (0x%04X -> 0x%04X)\n", path, val, nv);
    free(buf);
    return 0;
}

static void build_meta(unsigned char *m, uint32_t flags, uint64_t pe_end,
                       uint64_t arch_off, uint64_t arch_sz) {
    memset(m, 0, META_SIZE);
    memcpy(m, META_MAGIC, 4);
    wr32(m + 4,  META_VERSION);
    wr32(m + 8,  flags);
    wr32(m + 12, MAPPING_DEFAULT_FOLDER);
    wr64(m + 16, pe_end);
    wr64(m + 24, arch_off);
    wr64(m + 32, arch_sz);
}

/* ================= resource injection (icon sync) =================
 * The container's outer PE is the loader, so Explorer shows the loader's icon.
 * To make the container show the packed app's icon we build a fresh .rsrc
 * image that merges the app's R_ICON/R_GROUP_ICON with the loader's existing
 * R_MANIFEST, append it after the loader PE, and repoint the loader's .rsrc
 * section header at it. */
#define R_ICON        3
#define R_RCDATA      10
#define R_GROUP_ICON 14
#define R_MANIFEST   24

typedef struct { const unsigned char *p; uint32_t len; } rblob;

/* locate a section header by name; returns header ptr, fills fields */
static const unsigned char *sec_hdr(const unsigned char *b, size_t l, const char *name,
                                    uint32_t *va, uint32_t *vs, uint32_t *rs, uint32_t *rp) {
    if (l < 0x40 || b[0] != 'M' || b[1] != 'Z') return NULL;
    uint32_t lfanew = rd32(b + 0x3C);
    if ((size_t)lfanew + 24 + 40 > l) return NULL;
    uint16_t nsec = rd16(b + lfanew + 6), os = rd16(b + lfanew + 20);
    for (uint16_t i = 0; i < nsec; i++) {
        size_t o = (size_t)lfanew + 24 + (size_t)os + 40 * i;
        if (o + 40 > l) break;
        char nm[9]; memcpy(nm, b + o, 8); nm[8] = 0;
        if (!strcmp(nm, name)) {
            *vs = rd32(b + o + 8); *va = rd32(b + o + 12);
            *rs = rd32(b + o + 16); *rp = rd32(b + o + 20);
            return b + o;
        }
    }
    return NULL;
}

/* Resource-directory parsing notes (observed on real MinGW/MSVC PEs):
 *  - Every directory offset field's low 31 bits are a SECTION-RELATIVE offset
 *    (relative to the start of .rsrc), NOT an absolute RVA.
 *  - Some toolchains set the 0x80000000 bit on TYPE/ID-level directory
 *    pointers even though the target is a directory; the LANGUAGE-level
 *    (data-entry) pointers leave it clear. So the high bit alone cannot tell
 *    a data entry from a directory.
 *  - A data entry's own rva field (+0) IS an absolute RVA; sz at +4.
 * Robust rule: treat low 31 bits as a section offset, try to read it as a
 * data entry (sz>0 and rva resolves in-section); if that fails it's a dir. */

/* find entry with id==want in the directory at SECTION-RELATIVE offset doff.
 * Returns the RAW offdata field (low 31 bits = section offset of sub-entry).
 * 0 if none. */
static uint32_t dir_find(const unsigned char *base, uint32_t doff, uint16_t want) {
    uint16_t nn = rd16(base + doff + 12), ni = rd16(base + doff + 14);
    for (uint16_t i = 0; i < nn + ni; i++) {
        uint32_t nameid = rd32(base + doff + 16 + 8 * i);
        uint32_t offdata = rd32(base + doff + 16 + 8 * i + 4);
        if (nameid & 0x80000000u) continue;              /* named entry: skip */
        if ((uint16_t)(nameid & 0xFFFF) == want) return offdata;
    }
    return 0;
}

/* list the id entries under the directory at SECTION-RELATIVE offset doff.
 * Named entries are skipped. Returns the number of ids written to out[]. */
static int dir_list_ids(const unsigned char *base, uint32_t doff, uint16_t *out, int max) {
    uint16_t nn = rd16(base + doff + 12), ni = rd16(base + doff + 14);
    int n = 0;
    for (uint16_t i = 0; i < nn + ni && n < max; i++) {
        uint32_t nameid = rd32(base + doff + 16 + 8 * i);
        if (nameid & 0x80000000u) continue;              /* named entry: skip */
        out[n++] = (uint16_t)(nameid & 0xFFFF);
    }
    return n;
}

/* Resolve an offdata field (low 31 bits = section offset) to a data blob.
 * Returns 1 + fills out when the field is a coherent data entry; 0 when it is
 * a subdirectory (or invalid), so the caller can traverse it instead. */
static int resolve_data(const unsigned char *base, uint32_t va, size_t rs,
                        uint32_t offdata, rblob *out) {
    uint32_t de = offdata & 0x7FFFFFFFu;          /* section offset of entry */
    if (de + 16 > rs) return 0;
    uint32_t rva = rd32(base + de), sz = rd32(base + de + 4);
    if (sz == 0) return 0;
    uint32_t data_off;
    if (rva >= va && (size_t)(rva - va) + sz <= rs) data_off = rva - va;  /* absolute rva */
    else if ((size_t)rva + sz <= rs) data_off = rva;                      /* section-relative */
    else return 0;
    out->p = base + data_off; out->len = sz;
    return 1;
}

/* first data blob under type->id. Directory offsets are section-relative; the
 * high bit may be spuriously set on directory pointers, so each field is
 * validated as a data entry and falls back to directory traversal. */
static rblob rsrc_get(const unsigned char *base, uint32_t va, size_t rs, uint16_t type, uint16_t id) {
    rblob out = { NULL, 0 };
    uint32_t t = dir_find(base, 0, type);            /* root dir at section offset 0 */
    if (!t) return out;
    if (resolve_data(base, va, rs, t, &out)) return out;   /* collapsed type (rare) */
    uint32_t tdir = t & 0x7FFFFFFFu;
    uint32_t i = dir_find(base, tdir, id);
    if (!i) return out;
    if (resolve_data(base, va, rs, i, &out)) return out;   /* collapsed id */
    /* id or language directory: iterate entries, first valid data entry wins */
    uint32_t loff = i & 0x7FFFFFFFu;
    if (loff + 16 > rs) return out;
    uint16_t nn = rd16(base + loff + 12), ni = rd16(base + loff + 14);
    for (uint16_t k = 0; k < nn + ni; k++) {
        uint32_t nameid = rd32(base + loff + 16 + 8 * k);
        uint32_t offdata = rd32(base + loff + 16 + 8 * k + 4);
        if (nameid & 0x80000000u) continue;
        rblob d;
        if (resolve_data(base, va, rs, offdata, &d)) return d;
    }
    return out;
}

/* one leaf resource to emit */
typedef struct { uint16_t type, id; const unsigned char *data; uint32_t len; } leaf;

/* Build a .rsrc image (RVAs relative to `va`) from leaves. Returns malloc'd buf. */
static unsigned char *build_rsrc(const leaf *leaves, int nleaves, uint32_t va, size_t *out_len) {
    leaf tmp[64];
    if (nleaves < 1 || nleaves > 64) return NULL;
    memcpy(tmp, leaves, sizeof(leaf) * nleaves);
    for (int i = 1; i < nleaves; i++)
        for (int j = i; j > 0 && (tmp[j].type < tmp[j-1].type ||
             (tmp[j].type == tmp[j-1].type && tmp[j].id < tmp[j-1].id)); j--) {
            leaf t = tmp[j]; tmp[j] = tmp[j-1]; tmp[j-1] = t;
        }
    uint16_t types[8]; int ntypes = 0;
    for (int i = 0; i < nleaves; i++) {
        int f = 0; for (int k = 0; k < ntypes; k++) if (types[k] == tmp[i].type) f = 1;
        if (!f && ntypes < 8) types[ntypes++] = tmp[i].type;
    }
    size_t cap = 1 << 16;
    unsigned char *buf = calloc(1, cap);
    size_t cur = 0;
    #define ENSURE(n) do{ if(cur+(n)>cap){cap=(cur+(n))*2; buf=realloc(buf,cap);} }while(0)
    #define W16(v) do{ ENSURE(2); buf[cur]=(v)&0xFF; buf[cur+1]=((v)>>8)&0xFF; cur+=2; }while(0)
    #define W32(v) do{ ENSURE(4); wr32(buf+cur,(v)); cur+=4; }while(0)
    /* IMAGE_RESOURCE_DIRECTORY is 16 bytes (MS PE spec): Characteristics(4)
     * TimeDateStamp(4) MajorVersion(2) MinorVersion(2) NumberOfNamedEntries(2)
     * NumberOfIdEntries(2). All our entries are ID entries, so
     * NumberOfNamedEntries=0, NumberOfIdEntries=nid.
     * NOTE: Windows' resource loader reads the entry counts at +12/+14. A
     * 20-byte header that puts the count at +18 is read as an EMPTY root, so
     * the icon never shows in Explorer (verified via EnumResourceTypes on
     * real Windows: 20-byte hdr -> 0 types; 16-byte hdr -> all types). */
    #define DIRHDR(nid) do{ W32(0);W32(0);W16(0);W16(0);W16(0);W16((uint16_t)(nid)); }while(0)

    /* Resource tree (3 directory levels, per MS PE spec):
     *   root dir  --[type id]-->      type dir
     *   type dir  --[res id]-->       id dir
     *   id dir    --[lang id]-->      data entry (leaf)
     * Each directory entry is 8 bytes: [name/id u32][offdata u32]. Directory
     * offdata = section-relative offset | 0x80000000; data-entry offdata =
     * section-relative offset (high bit clear); data entry rva = absolute. */
    const uint32_t LANG_ID = 0x409;   /* en-US; icons/manifest resolve fine */

    /* root */
    DIRHDR(ntypes);
    size_t root_ent = cur; ENSURE(8 * ntypes); cur += 8 * ntypes;
    size_t tdir_off[8];
    for (int t = 0; t < ntypes; t++) {
        tdir_off[t] = cur;
        int nids = 0; uint16_t ids[64];
        for (int i = 0; i < nleaves; i++) if (tmp[i].type == types[t]) {
            int f = 0; for (int k = 0; k < nids; k++) if (ids[k] == tmp[i].id) f = 1;
            if (!f && nids < 64) ids[nids++] = tmp[i].id;
        }
        DIRHDR(nids);
        size_t t_ent = cur; ENSURE(8 * nids); cur += 8 * nids;
        for (int a = 0; a < nids; a++) {
            size_t idir = cur;
            int nlang = 0;
            for (int i = 0; i < nleaves; i++) if (tmp[i].type == types[t] && tmp[i].id == ids[a]) nlang++;
            DIRHDR(nlang);
            size_t i_ent = cur; ENSURE(8 * nlang); cur += 8 * nlang;
            int li = 0;
            for (int i = 0; i < nleaves; i++) if (tmp[i].type == types[t] && tmp[i].id == ids[a]) {
                size_t dent = cur;
                W32(0); W32(tmp[i].len); W32(0); W32(0);   /* data entry: rva,size,cp,res */
                size_t data = cur;
                ENSURE((tmp[i].len + 7) & ~7u);
                memcpy(buf + cur, tmp[i].data, tmp[i].len);
                cur += (tmp[i].len + 7) & ~7u;
                wr32(buf + dent,        va + (uint32_t)data);   /* data entry rva: ABSOLUTE */
                wr32(buf + i_ent + 8*li + 0, LANG_ID);          /* id-dir entry name = lang id */
                wr32(buf + i_ent + 8*li + 4, (uint32_t)dent);   /* -> data entry, high bit clear */
                li++;
            }
            wr32(buf + t_ent + 8*a + 0, ids[a]);                /* type-dir entry name = res id */
            wr32(buf + t_ent + 8*a + 4, 0x80000000u | (uint32_t)idir);
        }
    }
    for (int t = 0; t < ntypes; t++) {
        wr32(buf + root_ent + 8*t + 0, types[t]);               /* root entry name = type id */
        wr32(buf + root_ent + 8*t + 4, 0x80000000u | (uint32_t)tdir_off[t]);
    }
    *out_len = cur;
    return buf;
    #undef DIRHDR
    #undef W16
    #undef W32
    #undef ENSURE
}

/* Extract the app's icon (group + referenced R_ICON images) and the loader's
 * manifest, then build a merged .rsrc mapped at `new_va`. Returns malloc'd
 * image or NULL. */
static unsigned char *make_merged_rsrc(const unsigned char *loader, size_t llen,
                                       const unsigned char *mainexe, size_t mlen,
                                       uint32_t new_va, size_t *out_len) {
    uint32_t lva, lvs, lrs, lrp, mva, mvs, mrs, mrp;
    const unsigned char *lh = sec_hdr(loader, llen, ".rsrc", &lva, &lvs, &lrs, &lrp);
    if (!lh) return NULL;
    const unsigned char *lbase = loader + lrp;

    leaf leaves[64]; int n = 0;

    /* loader manifest (type 24, id 1) */
    rblob man = rsrc_get(lbase, lva, lrs, R_MANIFEST, 1);
    if (man.p && man.len) { leaves[n].type = R_MANIFEST; leaves[n].id = 1; leaves[n].data = man.p; leaves[n].len = man.len; n++; }

    /* loader's embedded VFS hook DLL (R_RCDATA id 1) plus the optional MinGW
     * runtime DLLs it imports (ids 2 and 3). All must survive the icon merge,
     * or the packed container loses its virtual file system. */
    for (uint16_t rid = 1; rid <= 3 && n < 63; rid++) {
        rblob rc = rsrc_get(lbase, lva, lrs, R_RCDATA, rid);
        if (rc.p && rc.len) { leaves[n].type = R_RCDATA; leaves[n].id = rid; leaves[n].data = rc.p; leaves[n].len = rc.len; n++; }
    }

    /* app icon: pick the app's primary group icon. Most apps have a single
     * group icon (id 1); some (e.g. Notepad2) ship several. Choose the one with
     * the most embedded images (the full multi-resolution icon); tie-break the
     * lowest id. Keep the original group/icon ids so the GRPICONDIR references
     * stay consistent. */
    if (mlen >= 0x40 && mainexe[0] == 'M' && mainexe[1] == 'Z') {
        const unsigned char *mh = sec_hdr(mainexe, mlen, ".rsrc", &mva, &mvs, &mrs, &mrp);
        if (mh) {
            const unsigned char *mbase = mainexe + mrp;
            uint32_t gtype = dir_find(mbase, 0, R_GROUP_ICON);
            if (gtype) {
                uint16_t gids[64];
                int ng = dir_list_ids(mbase, gtype & 0x7FFFFFFFu, gids, 64);
                int best = -1; uint16_t bestcnt = 0;
                for (int gi = 0; gi < ng; gi++) {
                    rblob g = rsrc_get(mbase, mva, mrs, R_GROUP_ICON, gids[gi]);
                    if (!g.p || g.len < 6) continue;
                    uint16_t cnt = rd16(g.p + 4);
                    if (cnt > bestcnt || (cnt == bestcnt && best >= 0 && gids[gi] < gids[best])) {
                        bestcnt = cnt; best = gi;
                    }
                }
                if (best >= 0) {
                    uint16_t gid = gids[best];
                    rblob grp = rsrc_get(mbase, mva, mrs, R_GROUP_ICON, gid);
                    if (grp.p && grp.len >= 6) {
                        /* GRPICONDIR: reserved,type,count then 14-byte entries; idIcon at +12 */
                        uint16_t cnt = rd16(grp.p + 4);
                        for (int i = 0; i < cnt && n < 62; i++) {
                            const unsigned char *e = grp.p + 6 + 14 * i;
                            if (e + 14 > grp.p + grp.len) break;
                            uint16_t icon_id = rd16(e + 12);
                            rblob ic = rsrc_get(mbase, mva, mrs, R_ICON, icon_id);
                            if (ic.p && ic.len) {
                                leaves[n].type = R_ICON; leaves[n].id = icon_id;
                                leaves[n].data = ic.p; leaves[n].len = ic.len; n++;
                            }
                        }
                        if (n > (man.p ? 1 : 0)) {
                            leaves[n].type = R_GROUP_ICON; leaves[n].id = gid;
                            leaves[n].data = grp.p; leaves[n].len = grp.len; n++;
                        }
                    }
                }
            }
        }
    }
    if (n == 0) return NULL;
    return build_rsrc(leaves, n, new_va, out_len);
}

/* ---- --manifest mode: pack an explicit file list instead of a folder ----
 * Manifest: UTF-8 text, one entry per line: virtual_path<TAB>source_path.
 * virtual_path is relative to the container root (backslashes); source_path
 * is an absolute path to a file or directory (directories are copied
 * recursively). Entries are staged into a temp dir, which is then packed
 * exactly like a folder. Used by the GUI's file-list tab. */
#ifdef _WIN32
static int build_stage_from_manifest(const char *manifest, const char *stage_dir) {
    uint64_t len = 0;
    unsigned char *buf = slurp(manifest, &len);
    if (!buf) { fprintf(stderr, "cannot read manifest %s\n", manifest); return -1; }
    wchar_t wstage[MAX_PATH * 2];
    if (utf8_to_wide(wstage, MAX_PATH * 2, stage_dir) != 0) { free(buf); return -1; }
    int rc = 0;
    const char *p = (const char *)buf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t linelen = nl ? (size_t)(nl - p) : strlen(p);
        char *line = (char *)malloc(linelen + 1);
        if (!line) { rc = -1; break; }
        memcpy(line, p, linelen);
        line[linelen] = 0;
        p = nl ? nl + 1 : p + linelen;
        size_t ll = strlen(line);
        while (ll && (line[ll - 1] == '\r' || line[ll - 1] == ' ')) line[--ll] = 0;
        char *tab = strchr(line, '\t');
        if (!tab || !line[0] || !tab[1]) { free(line); continue; }
        *tab = 0;
        wchar_t wvirt[MAX_PATH * 2], wsrc[MAX_PATH * 2];
        if (utf8_to_wide(wvirt, MAX_PATH * 2, line) == 0 &&
            utf8_to_wide(wsrc, MAX_PATH * 2, tab + 1) == 0) {
            wchar_t dst[MAX_PATH * 2];
            swprintf(dst, MAX_PATH * 2, L"%s\\%s", wstage, wvirt);
            if (copy_tree_w(wsrc, dst) != 0) {
                fprintf(stderr, "manifest: failed to stage [%ls] from [%ls]\n", wvirt, wsrc);
                rc = -1;
            }
        } else {
            fprintf(stderr, "manifest: bad line (encoding?)\n");
            rc = -1;
        }
        free(line);
        if (rc) break;
    }
    free(buf);
    return rc;
}
#else
static int build_stage_from_manifest(const char *manifest, const char *stage_dir) {
    FILE *fp = fopen(manifest, "rb");
    if (!fp) { fprintf(stderr, "cannot read manifest %s\n", manifest); return -1; }
    char line[8192];
    int rc = 0;
    while (fgets(line, sizeof line, fp)) {
        char *nl = strchr(line, '\n'); if (nl) *nl = 0;
        nl = strchr(line, '\r'); if (nl) *nl = 0;
        char *tab = strchr(line, '\t');
        if (!tab || !line[0] || !tab[1]) continue;
        *tab = 0;
        const char *virt = line, *src = tab + 1;
        char vdir[4096];
        snprintf(vdir, sizeof vdir, "%s", virt);
        char *slash = strrchr(vdir, '/');
        if (slash) *slash = 0; else strcpy(vdir, ".");
        char cmd[8192];
        struct stat st;
        if (stat(src, &st) == 0 && S_ISDIR(st.st_mode))
            snprintf(cmd, sizeof cmd, "mkdir -p \"%s/%s\" && cp -r \"%s/.\" \"%s/%s/\"",
                     stage_dir, virt, src, stage_dir, virt);
        else
            snprintf(cmd, sizeof cmd, "mkdir -p \"%s/%s\" && cp \"%s\" \"%s/%s\"",
                     stage_dir, vdir, src, stage_dir, virt);
        if (system(cmd) != 0) {
            fprintf(stderr, "manifest: failed to stage %s\n", src);
            rc = -1;
            break;
        }
    }
    fclose(fp);
    return rc;
}
#endif

#include "onramadv_pack.c"

static int cmd_pack(int argc, char **argv) {
    const char *main_exe = NULL, *folder = NULL, *out = NULL, *loader = NULL;
    const char *manifest = NULL;
    const char *onramadv_rt = NULL;
    int onramadv = 0;
    uint32_t flags = 0;
    int level = 9;
    int no_aslr = 0;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "-o") && i + 1 < argc) out = argv[++i];
        else if (!strcmp(argv[i], "--loader") && i + 1 < argc) loader = argv[++i];
        else if (!strcmp(argv[i], "--manifest") && i + 1 < argc) manifest = argv[++i];
        else if (!strcmp(argv[i], "--delete-on-exit")) flags |= FLAG_DELETE_ON_EXIT;
        else if (!strcmp(argv[i], "--onram")) flags |= FLAG_ONRAM;
        else if (!strcmp(argv[i], "--onramadv")) onramadv = 1;
        else if (!strcmp(argv[i], "--onramadv-runtime") && i + 1 < argc) { onramadv_rt = argv[++i]; onramadv = 1; }
        else if (!strcmp(argv[i], "--no-aslr")) no_aslr = 1;
        else if (!strcmp(argv[i], "--extract") && i + 1 < argc) {
            const char *mode = argv[++i];
            if (!strcmp(mode, "once")) { /* default: no flag */ }
            else if (!strcmp(mode, "always")) flags |= FLAG_EXTRACT_ALWAYS;
            else if (!strcmp(mode, "hash")) flags |= FLAG_EXTRACT_HASH;
            else { fprintf(stderr, "unknown --extract mode: %s (once|always|hash)\n", mode); return 2; }
        }
        else if (!strcmp(argv[i], "--level") && i + 1 < argc) level = atoi(argv[++i]);
        else if (argv[i][0] != '-') {
            if (!main_exe) main_exe = argv[i];
            else if (!folder) folder = argv[i];
        }
    }
    if (!main_exe || !out || (!folder && !manifest)) {
        fprintf(stderr, "usage: 7zbox pack <main.exe> <folder|--manifest <file>> -o <out.exe> [--loader <loader.exe> | --onramadv --onramadv-runtime <rt2.dll>] [--delete-on-exit] [--onram] [--no-aslr] [--extract once|always|hash] [--level N]\n");
        return 2;
    }
    if (onramadv && !onramadv_rt) {
        fprintf(stderr, "error: --onramadv requires --onramadv-runtime <rt2.dll>\n");
        return 2;
    }
    if (onramadv && (flags & FLAG_ONRAM)) {
        fprintf(stderr, "error: --onramadv and --onram are mutually exclusive\n");
        return 2;
    }
    if (!loader && !onramadv) {
        fprintf(stderr, "error: --loader <path> is required (M2: loader stub is the outer PE)\n");
        return 2;
    }
    if (level < 0 || level > 9) { fprintf(stderr, "level must be 0..9\n"); return 2; }

    /* 1. build non-solid 7z of folder contents + main exe (as __7zbox_main.exe).
     *    Single 7z invocation, no reopen: stage the main exe into the folder as
     *    __7zbox_main.exe, pack the folder once, then remove the staged copy.
     *    Rationale: Windows 7za under wine fails to REOPEN an existing archive
     *    (reports "file not found" for a file that demonstrably exists), so a
     *    two-step create-then-update pack breaks there; a single create-only
     *    invocation works on wine and real Windows alike. */
    char tmpdir[512];
    get_temp_dir(tmpdir, sizeof tmpdir);
    char arcp[1024];
    make_unique_path(arcp, sizeof arcp, tmpdir, "7zbox_arc_");
    strncat(arcp, ".7z", sizeof arcp - strlen(arcp) - 1);   /* 7z appends .7z itself */
#ifndef _WIN32
    char cmd[4096];
#endif

    /* manifest mode: stage the listed files into a temp dir and pack that */
    char *stage_dir = NULL;
    if (manifest) {
        stage_dir = (char *)malloc(1024);
        if (!stage_dir) { fprintf(stderr, "out of memory\n"); return 1; }
        make_unique_path(stage_dir, 1024, tmpdir, "7zbox_stage_");
#ifdef _WIN32
        { wchar_t ws[MAX_PATH * 2]; if (utf8_to_wide(ws, MAX_PATH * 2, stage_dir) == 0) CreateDirectoryW(ws, NULL); }
#else
        { char c[1024]; snprintf(c, sizeof c, "mkdir -p \"%s\"", stage_dir); if (system(c) != 0) { free(stage_dir); return 1; } }
#endif
        if (build_stage_from_manifest(manifest, stage_dir) != 0) {
#ifdef _WIN32
            { wchar_t ws[MAX_PATH * 2]; if (utf8_to_wide(ws, MAX_PATH * 2, stage_dir) == 0) del_tree_w(ws); }
#else
            { char c[1024]; snprintf(c, sizeof c, "rm -rf \"%s\"", stage_dir); if (system(c)) {} }
#endif
            free(stage_dir);
            return 1;
        }
        del_file(manifest);   /* one-shot: the GUI's temp manifest is consumed */
        folder = stage_dir;
    }

    /* ONRAMADV mode: the main exe becomes the outer PE with the runtime
     * injected (TLS callback -> in-memory VFS -> original EP in-process).
     * No loader, no 7z archive. The folder is walked directly for the
     * 7ZBA archive embedded in the .7zrt section. */
    if (onramadv) {
        if (getenv("ZBOX_DEBUG"))
            fprintf(stderr, "onramadv: main=[%s] rt=[%s] folder=[%s] out=[%s]\n",
                    main_exe, onramadv_rt, folder, out);
        int orc = oap_pack(main_exe, onramadv_rt, out, folder, 0);
        if (stage_dir) {
#ifdef _WIN32
            { wchar_t ws[MAX_PATH * 2]; if (utf8_to_wide(ws, MAX_PATH * 2, stage_dir) == 0) del_tree_w(ws); }
#else
            { char c[1024]; snprintf(c, sizeof c, "rm -rf \"%s\"", stage_dir); if (system(c)) {} }
#endif
            free(stage_dir);
        }
        return orc;
    }

    /* stage main exe into the folder as __7zbox_main.exe */
    char staged[1024];
    {
        size_t fl = strlen(folder);
        int need_sep = (fl == 0 || (folder[fl - 1] != '\\' && folder[fl - 1] != '/'));
#ifdef _WIN32
        const char *sep = need_sep ? "\\" : "";
#else
        const char *sep = need_sep ? "/" : "";
#endif
        snprintf(staged, sizeof staged, "%s%s__7zbox_main.exe", folder, sep);
    }
    if (copy_file_to(main_exe, staged) != 0) {
        fprintf(stderr, "cannot stage main exe into folder (%s)\n", staged);
        return 1;
    }
    if (no_aslr) {
        if (clear_dynamic_base(staged) != 0) {
            fprintf(stderr, "error: --no-aslr: failed to patch staged main exe\n");
            del_file(staged);
            return 1;
        }
    }

#ifdef _WIN32
    int rc = run_7z(folder, level, arcp);
    if (getenv("ZBOX_DEBUG")) fprintf(stderr, "7z folder=[%s] level=%d arc=[%s] rc=%d\n",
                                      folder, level, arcp, rc);
#else
    snprintf(cmd, sizeof cmd,
             "cd \"%s\" && 7z a -t7z -ms=off -mx=%d \"%s\" . >/dev/null",
             folder, level, arcp);
    int rc = system(cmd);
    if (getenv("ZBOX_DEBUG")) fprintf(stderr, "cmd=[%s] rc=%d\n", cmd, rc);
#endif
    del_file(staged);
    if (stage_dir) {
#ifdef _WIN32
        { wchar_t ws[MAX_PATH * 2]; if (utf8_to_wide(ws, MAX_PATH * 2, stage_dir) == 0) del_tree_w(ws); }
#else
        { char c[1024]; snprintf(c, sizeof c, "rm -rf \"%s\"", stage_dir); if (system(c)) {} }
#endif
        free(stage_dir);
    }
    if (rc != 0) { fprintf(stderr, "7z archive failed\n"); return 1; }

    uint64_t arch_sz;
    if (file_size(arcp, &arch_sz) != 0) { fprintf(stderr, "no archive produced\n"); return 1; }

    /* 2. read loader exe, compute PE image end */
    uint64_t pe_len;
    unsigned char *pe = slurp(loader, &pe_len);
    if (!pe) { fprintf(stderr, "cannot read loader %s\n", loader); return 1; }
    uint64_t pe_end = pe_image_end(pe, pe_len);
    if (pe_end == 0) { fprintf(stderr, "%s is not a PE (or bad headers)\n", loader); return 1; }
    if (pe_end < pe_len)
        fprintf(stderr, "note: loader %s has %llu bytes after PE image (will be kept, meta placed at PE end)\n",
                loader, (unsigned long long)(pe_len - pe_end));

    /* 2b. icon sync: merge app icon + loader manifest into a new .rsrc,
     *     append it after the loader PE, and repoint the .rsrc section header.
     *     Real Windows' PE loader (PeFmtCreateSection) requires sections to be
     *     CONTIGUOUS: each section's VirtualAddress must equal the previous
     *     section's SectionAlignment-aligned end, else ERROR_BAD_EXE_FORMAT.
     *     So we keep .rsrc at its ORIGINAL VA, enlarge it in place, and push
     *     every section that sits after .rsrc (in VA order) up to stay
     *     contiguous, updating their data-directory RVAs and SizeOfImage.
     *     The loader's pe_image_end (max RawPtr+RawSize) then equals the new
     *     end, so the meta block stays findable. */
    unsigned char *rsrc = NULL; size_t rsrc_len = 0;
    uint64_t final_pe_end = pe_end;
    {
        uint32_t rva, rvs, rrs, rrp;
        const unsigned char *sh = sec_hdr(pe, (size_t)pe_len, ".rsrc", &rva, &rvs, &rrs, &rrp);
        uint64_t mlen; unsigned char *mexe = slurp(main_exe, &mlen);
        if (sh && mexe) {
            uint32_t lfanew = rd32(pe + 0x3C);
            uint32_t opt_off = lfanew + 24;
            uint16_t omagic = rd16(pe + opt_off);
            uint32_t secalign = rd32(pe + opt_off + 32);
            if (secalign == 0) secalign = 0x1000;
            uint32_t filealign = rd32(pe + opt_off + 36);
            if (filealign == 0) filealign = 0x200;
            uint32_t dd = opt_off + (omagic == 0x20b ? 112 : 96);

            /* build the merged .rsrc mapped at the ORIGINAL .rsrc VA */
            size_t rl = 0;
            unsigned char *r = make_merged_rsrc(pe, (size_t)pe_len, mexe, (size_t)mlen, rva, &rl);
            free(mexe);
            if (r) {
                uint32_t aligned = (uint32_t)((rl + filealign - 1) / filealign * filealign);
                /* .rsrc's new SectionAlignment-aligned end (rva is aligned) */
                uint32_t new_rsrc_end = rva + (uint32_t)((rl + secalign - 1) / secalign * secalign);

                /* repoint .rsrc: keep VA, grow VirtualSize/SizeOfRawData, point
                 * raw data at the appended blob */
                unsigned char *hdr = (unsigned char *)sh;
                wr32(hdr + 8,  (uint32_t)rl);        /* VirtualSize    */
                wr32(hdr + 12, rva);                 /* VirtualAddress (unchanged) */
                wr32(hdr + 16, aligned);             /* SizeOfRawData  */
                wr32(hdr + 20, (uint32_t)pe_end);    /* PointerToRawData */

                /* push every section after .rsrc (in VA order) up so the image
                 * stays contiguous with the enlarged .rsrc */
                uint16_t nsec = rd16(pe + lfanew + 6);
                uint16_t osz  = rd16(pe + lfanew + 20);
                size_t sectab = (size_t)lfanew + 24 + osz;
                uint32_t next_va = new_rsrc_end;
                for (uint16_t i = 0; i < nsec; i++) {
                    size_t o = sectab + (size_t)40 * i;
                    uint32_t sva = rd32(pe + o + 12);
                    uint32_t svs = rd32(pe + o + 8);
                    if (sva > rva) {                 /* section after .rsrc */
                        uint32_t oldva = sva;
                        wr32(pe + o + 12, next_va);
                        /* repoint any data-directory entry that referenced it */
                        for (int d = 0; d < 16; d++)
                            if (rd32((unsigned char *)pe + dd + (size_t)d * 8) == oldva)
                                wr32((unsigned char *)pe + dd + (size_t)d * 8, next_va);
                        next_va += (svs + secalign - 1) / secalign * secalign;
                    }
                }

                /* grow SizeOfImage to cover the pushed sections */
                if (next_va > rd32(pe + opt_off + 56)) wr32(pe + opt_off + 56, next_va);

                /* point the resource data-directory entry (index 2) at .rsrc */
                wr32((unsigned char *)pe + dd + 2 * 8 + 0, rva);        /* data dir RVA  */
                wr32((unsigned char *)pe + dd + 2 * 8 + 4, (uint32_t)rl); /* data dir size */

                /* Re-sort the section table by VirtualAddress. Real Windows' PE
                 * loader is strict about a VA-ordered section table (wine is
                 * lenient). Insertion-sort the 40-byte headers by VirtualAddress
                 * (offset +12). */
                for (uint16_t i = 1; i < nsec; i++) {
                    unsigned char tmp[40];
                    memcpy(tmp, pe + sectab + (size_t)40 * i, 40);
                    uint32_t tva = rd32(tmp + 12);
                    int j = (int)i - 1;
                    while (j >= 0 && rd32(pe + sectab + (size_t)40 * (size_t)j + 12) > tva) {
                        memcpy(pe + sectab + (size_t)40 * (size_t)(j + 1),
                               pe + sectab + (size_t)40 * (size_t)j, 40);
                        j--;
                    }
                    memcpy(pe + sectab + (size_t)40 * (size_t)(j + 1), tmp, 40);
                }

                rsrc = r; rsrc_len = rl;
                final_pe_end = pe_end + aligned;
                if (getenv("ZBOX_DEBUG"))
                    fprintf(stderr, "icon injected: rsrc=%zu aligned=%u va=0x%x new_end=0x%x new_pe_end=%llu\n",
                            rl, aligned, rva, new_rsrc_end, (unsigned long long)final_pe_end);
            }
        } else if (mexe) {
            free(mexe);
        }
    }

    /* 3. write out = loader PE image [+ new rsrc] + meta + trailing + archive
     *    meta sits exactly at the (possibly extended) PE end so the loader can
     *    find it deterministically from the PE headers. */
    FILE *fo = fopen(out, "wb");
    if (!fo) { fprintf(stderr, "cannot write %s\n", out); return 1; }
    fwrite(pe, 1, pe_end, fo);
    if (rsrc) {
        fwrite(rsrc, 1, rsrc_len, fo);
        /* pad the .rsrc up to its FileAlignment-aligned SizeOfRawData so the
         * meta block lands exactly at final_pe_end (== pe_image_end). */
        uint64_t pad = (final_pe_end - pe_end) - rsrc_len;
        while (pad) {
            unsigned char z[1024]; uint64_t c = pad < sizeof z ? pad : sizeof z;
            memset(z, 0, (size_t)c); fwrite(z, 1, (size_t)c, fo); pad -= c;
        }
    }
    unsigned char meta[META_SIZE];
    build_meta(meta, flags, final_pe_end, final_pe_end + META_SIZE + (pe_len - pe_end), arch_sz);
    fwrite(meta, 1, META_SIZE, fo);
    fwrite(pe + pe_end, 1, pe_len - pe_end, fo);
    FILE *fa = fopen(arcp, "rb");
    unsigned char buf[1 << 20];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, fa)) > 0) fwrite(buf, 1, n, fo);
    fclose(fa);
    fclose(fo);
    del_file(arcp);

    printf("packed: %s\n", out);
    printf("  loader=%s  main=%s  folder=%s\n", loader, main_exe, folder);
    printf("  pe_end=%llu  archive=%llu bytes  level=%d  delete_on_exit=%s  onram=%s  extract=%s\n",
           (unsigned long long)pe_end, (unsigned long long)arch_sz, level,
           (flags & FLAG_DELETE_ON_EXIT) ? "yes" : "no",
           (flags & FLAG_ONRAM) ? "yes" : "no",
           (flags & FLAG_EXTRACT_ALWAYS) ? "always" : (flags & FLAG_EXTRACT_HASH) ? "hash" : "once");
    return 0;
}

static int cmd_info(int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "usage: 7zbox info <out.exe>\n"); return 2; }
    uint64_t len;
    unsigned char *buf = slurp(argv[0], &len);
    if (!buf) { fprintf(stderr, "cannot read %s\n", argv[0]); return 1; }
    uint64_t pe_end = pe_image_end(buf, len);
    if (pe_end == 0) { fprintf(stderr, "not a PE\n"); return 1; }
    if (pe_end + META_SIZE > len) { fprintf(stderr, "file too small for metadata\n"); return 1; }
    const unsigned char *m = buf + pe_end;
    if (memcmp(m, META_MAGIC, 4) != 0) {
        printf("no 7zbox metadata at PE end (plain PE? or packed by another tool)\n");
        return 0;
    }
    uint32_t ver = rd32(m + 4), flags = rd32(m + 8), rule = rd32(m + 12);
    uint64_t mpe = rd64(m + 16), aoff = rd64(m + 24), asz = rd64(m + 32);
    printf("7zbox container v%u\n", ver);
    printf("  mapping rule      : %u (%s)\n", rule,
           rule == MAPPING_DEFAULT_FOLDER ? "DEFAULT FOLDER" : "?");
    printf("  delete_on_exit    : %s\n", (flags & FLAG_DELETE_ON_EXIT) ? "yes" : "no");
    printf("  onram             : %s\n", (flags & FLAG_ONRAM) ? "yes" : "no");
    printf("  extract           : %s\n",
           (flags & FLAG_EXTRACT_ALWAYS) ? "always" : (flags & FLAG_EXTRACT_HASH) ? "hash" : "once");
    printf("  pe_end            : %llu\n", (unsigned long long)mpe);
    printf("  archive offset    : %llu (size %llu)\n",
           (unsigned long long)aoff, (unsigned long long)asz);
    printf("  file size         : %llu\n", (unsigned long long)len);
    int ok = (mpe == pe_end) && (aoff >= pe_end + META_SIZE) &&
             (aoff + asz == len);
    printf("  consistency       : %s\n", ok ? "OK" : "MISMATCH");
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "7zbox — EVB-style EXE packer (M2)\n"
                        "usage: 7zbox pack <main.exe> <folder|--manifest <file>> -o <out.exe> [--loader <loader.exe> | --onramadv --onramadv-runtime <rt2.dll>] [--delete-on-exit] [--onram] [--no-aslr] [--level N]\n"
                        "       7zbox info <out.exe>\n");
        return 2;
    }
    if (!strcmp(argv[1], "pack")) return cmd_pack(argc - 2, argv + 2);
    if (!strcmp(argv[1], "info")) return cmd_info(argc - 2, argv + 2);
    fprintf(stderr, "unknown command: %s\n", argv[1]);
    return 2;
}
