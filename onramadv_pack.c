/* onramadv_pack.c - ONRAMADV (EVB-style in-process) container packer.
 * C port of onramadv/pack_onramadv.py; #included by 7zbox.c so the CLI and
 * the GUI (which #includes 7zbox.c) share one implementation.
 *
 * Injects the freestanding runtime (rt2_release.dll / rt2_release64.dll) into
 * a PE32 or PE32+ EXE so its TLS callback runs in-process before the entry
 * point, with an embedded in-memory VFS archive. Runtime bitness must match
 * the main EXE.
 *
 * First iteration: uncompressed '7ZBA' archive only. LZMA ('7ZCL') is a
 * follow-up (onramadv/lzma/ ships only the decoder, no encoder).
 *
 * 7ZBA layout (all offsets archive-relative, from archive start):
 *   '7ZBA' (4B) + count (u32) + table[count x 16B]
 *   table entry: name_off u32 | name_len u32 (bytes) | data_off u32 | data_size u32
 *   then name blob (UTF-16LE relative paths, backslash separators)
 *   then data blob.
 */

#ifndef OAP_CFG_MAGIC
#define OAP_CFG_MAGIC 0x315A4243u   /* 'CZB1' little-endian; rt2.c g_cfg magic */
#endif

/* Generated from onramadv/unpack_onramadv.py (see gen_unpack_embed.py):
 * OAP_MARKER_TEXT + oap_unpack_py[] embedded into every container. */
#include "onramadv/unpack_embed.h"

#ifndef _WIN32
#include <dirent.h>
#include <sys/stat.h>
#endif

static uint32_t oap_align_up(uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); }

/* ---- UTF-8 -> UTF-16LE (archive names on non-Windows) ---- */
static size_t oap_u8len_to_u16len(const unsigned char *s, size_t slen) {
    size_t n = 0, i = 0;
    while (i < slen) {
        unsigned char c = s[i];
        uint32_t cp;
        if (c < 0x80)        { cp = c;         i += 1; }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1Fu; i += 2; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0Fu; i += 3; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07u; i += 4; }
        else                 { cp = c;         i += 1; }
        n += (cp > 0xFFFF) ? 2 : 1;
    }
    return n;
}
/* writes UTF-16LE; out must hold oap_u8len_to_u16len(slen) code units */
static void oap_u8_to_u16le(const unsigned char *s, size_t slen, unsigned char *out) {
    size_t i = 0, o = 0;
    while (i < slen) {
        unsigned char c = s[i];
        uint32_t cp;
        if (c < 0x80) { cp = c; i += 1; }
        else if ((c & 0xE0) == 0xC0) {
            cp = c & 0x1Fu; if (i + 1 < slen) cp = (cp << 6) | (s[i+1] & 0x3F); i += 2;
        } else if ((c & 0xF0) == 0xE0) {
            cp = c & 0x0Fu; if (i + 1 < slen) cp = (cp << 6) | (s[i+1] & 0x3F);
            if (i + 2 < slen) cp = (cp << 6) | (s[i+2] & 0x3F);
            i += 3;
        } else if ((c & 0xF8) == 0xF0) {
            cp = c & 0x07u; if (i + 1 < slen) cp = (cp << 6) | (s[i+1] & 0x3F);
            if (i + 2 < slen) cp = (cp << 6) | (s[i+2] & 0x3F);
            if (i + 3 < slen) cp = (cp << 6) | (s[i+3] & 0x3F);
            i += 4;
        } else { cp = c; i += 1; }
        if (cp > 0xFFFF) {
            uint32_t v = cp - 0x10000;
            uint32_t hi = 0xD800 + (v >> 10), lo = 0xDC00 + (v & 0x3FF);
            out[o++] = hi & 0xFF; out[o++] = (hi >> 8) & 0xFF;
            out[o++] = lo & 0xFF; out[o++] = (lo >> 8) & 0xFF;
        } else {
            out[o++] = cp & 0xFF; out[o++] = (cp >> 8) & 0xFF;
        }
    }
}

/* ---- PE parsing (PE32 + PE32+) ---- */
typedef struct {
    char name[9];
    uint32_t vsize, vaddr, rsize, raddr, off;
} oap_sect;

typedef struct {
    unsigned char *d;
    size_t len;
    uint32_t e_lfanew, nsections, sohdr, opt, magic;
    uint64_t imagebase;
    uint32_t sectionalign, filealign, sizeofimage, dllchars_off, datadir, sect;
    int is64;                 /* 1 if PE32+ (magic 0x20B) */
    oap_sect *sections;
} oap_pe;

static int oap_pe_load(const char *path, oap_pe *pe) {
    uint64_t len = 0;
    memset(pe, 0, sizeof *pe);
    unsigned char *d = slurp(path, &len);
    if (!d) { fprintf(stderr, "onramadv: cannot read %s\n", path); return -1; }
    pe->d = d; pe->len = (size_t)len;
    if (len < 0x40 || d[0] != 'M' || d[1] != 'Z') {
        fprintf(stderr, "onramadv: %s is not a PE\n", path); return -1;
    }
    uint32_t lfanew = rd32(d + 0x3C);
    if (lfanew + 4 > len || memcmp(d + lfanew, "PE\0\0", 4) != 0) {
        fprintf(stderr, "onramadv: %s has bad PE signature\n", path); return -1;
    }
    pe->e_lfanew = lfanew;
    pe->nsections = rd16(d + lfanew + 6);
    pe->sohdr = rd16(d + lfanew + 20);
    pe->opt = lfanew + 24;
    pe->magic = rd16(d + pe->opt);
    if (pe->magic == 0x10B) {
        pe->is64 = 0;
        pe->imagebase = rd32(d + pe->opt + 28);
        pe->datadir = pe->opt + 96;
    } else if (pe->magic == 0x20B) {
        pe->is64 = 1;
        pe->imagebase = rd64(d + pe->opt + 24);
        pe->datadir = pe->opt + 112;
    } else {
        fprintf(stderr, "onramadv: %s has unsupported optional-header magic 0x%03X\n",
                path, pe->magic);
        return -1;
    }
    pe->sectionalign = rd32(d + pe->opt + 32);
    pe->filealign = rd32(d + pe->opt + 36);
    pe->sizeofimage = rd32(d + pe->opt + 56);
    pe->dllchars_off = pe->opt + 70;
    pe->sect = pe->opt + pe->sohdr;
    if (pe->nsections == 0 || pe->nsections > 96) {
        fprintf(stderr, "onramadv: %s has implausible section count %u\n", path, pe->nsections);
        return -1;
    }
    pe->sections = (oap_sect *)calloc(pe->nsections, sizeof(oap_sect));
    if (!pe->sections) { free(d); return -1; }
    for (uint32_t i = 0; i < pe->nsections; i++) {
        uint32_t o = pe->sect + i * 40;
        if (o + 40 > len) { fprintf(stderr, "onramadv: %s section table truncated\n", path); return -1; }
        oap_sect *s = &pe->sections[i];
        memcpy(s->name, d + o, 8); s->name[8] = 0;
        for (int j = 0; j < 8; j++) if ((unsigned char)s->name[j] == 0) { s->name[j] = 0; break; }
        s->vsize = rd32(d + o + 8);
        s->vaddr = rd32(d + o + 12);
        s->rsize = rd32(d + o + 16);
        s->raddr = rd32(d + o + 20);
        s->off = o;
    }
    return 0;
}

static void oap_pe_free(oap_pe *pe) {
    free(pe->d); free(pe->sections);
    memset(pe, 0, sizeof *pe);
}

static int oap_rva_to_off(oap_pe *pe, uint32_t rva, uint32_t *off) {
    for (uint32_t i = 0; i < pe->nsections; i++) {
        oap_sect *s = &pe->sections[i];
        uint32_t span = s->vsize > s->rsize ? s->vsize : s->rsize;
        if (rva >= s->vaddr && rva < s->vaddr + span) {
            *off = s->raddr + (rva - s->vaddr);
            return 0;
        }
    }
    return -1;
}

/* read n bytes at rva into out; returns bytes read (0 if unmapped) */
static uint32_t oap_pe_get(oap_pe *pe, uint32_t rva, uint32_t n, unsigned char *out) {
    uint32_t o;
    if (oap_rva_to_off(pe, rva, &o) != 0) return 0;
    if (o + n > pe->len) n = (uint32_t)pe->len - o;
    memcpy(out, pe->d + o, n);
    return n;
}

/* read NUL-terminated string at rva; returns length or (size_t)-1 */
static size_t oap_pe_cstr(oap_pe *pe, uint32_t rva, char *out, size_t outsz) {
    uint32_t o;
    if (oap_rva_to_off(pe, rva, &o) != 0) return (size_t)-1;
    size_t n = 0;
    while (o + n < pe->len && pe->d[o + n] != 0 && n + 1 < outsz) n++;
    memcpy(out, pe->d + o, n);
    out[n] = 0;
    return (o + n < pe->len && pe->d[o + n] == 0) ? n : (size_t)-1;
}

/* find an exported symbol whose name starts with prefix; return its RVA */
static int oap_pe_export_rva(oap_pe *pe, const char *prefix, uint32_t *out_rva) {
    uint32_t exp_rva = rd32(pe->d + pe->datadir);          /* data dir 0 */
    if (!exp_rva) return -1;
    uint32_t eo;
    if (oap_rva_to_off(pe, exp_rva, &eo) != 0) return -1;
    if (eo + 40 > pe->len) return -1;
    uint32_t num_names = rd32(pe->d + eo + 24);
    uint32_t funcs_rva = rd32(pe->d + eo + 28);
    uint32_t names_rva = rd32(pe->d + eo + 32);
    uint32_t ords_rva  = rd32(pe->d + eo + 36);
    if (num_names == 0 || num_names > 65535) return -1;
    unsigned char *names = (unsigned char *)malloc(num_names * 4);
    unsigned char *ords  = (unsigned char *)malloc(num_names * 2);
    unsigned char *funcs = (unsigned char *)malloc(num_names * 4);
    if (!names || !ords || !funcs) { free(names); free(ords); free(funcs); return -1; }
    int rc = -1;
    if (oap_pe_get(pe, names_rva, num_names * 4, names) == num_names * 4 &&
        oap_pe_get(pe, ords_rva,  num_names * 2, ords)  == num_names * 2 &&
        oap_pe_get(pe, funcs_rva, num_names * 4, funcs) == num_names * 4) {
        size_t plen = strlen(prefix);
        for (uint32_t i = 0; i < num_names; i++) {
            char nm[256];
            if (oap_pe_cstr(pe, rd32(names + i * 4), nm, sizeof nm) == (size_t)-1) continue;
            if (strncmp(nm, prefix, plen) == 0) {
                uint16_t ord = (uint16_t)(ords[i * 2] | (ords[i * 2 + 1] << 8));
                if ((uint32_t)ord < num_names) { *out_rva = rd32(funcs + ord * 4); rc = 0; }
                break;
            }
        }
    }
    free(names); free(ords); free(funcs);
    return rc;
}
/* ---- file list collection (archive entries) ---- */
typedef struct {
    unsigned char *rel16;      /* UTF-16LE relative path, backslash sep, no NUL */
    uint32_t rel16_len;        /* bytes */
    uint32_t name_off, name_len;
    uint32_t data_off, data_size;
    uint64_t size;
#ifdef _WIN32
    wchar_t *full;             /* full path for reading (wide) */
#else
    char *full;                /* full path for reading (UTF-8) */
#endif
} oap_entry;

typedef struct {
    oap_entry *e;
    int n, cap;
} oap_list;

#ifdef _WIN32
static int oap_list_add(oap_list *L, const unsigned char *rel16, uint32_t rel16_len,
                        const wchar_t *full, uint64_t size) {
#else
static int oap_list_add(oap_list *L, const unsigned char *rel16, uint32_t rel16_len,
                        const char *full, uint64_t size) {
#endif
    if (L->n == L->cap) {
        int nc = L->cap ? L->cap * 2 : 64;
        oap_entry *ne = (oap_entry *)realloc(L->e, (size_t)nc * sizeof(oap_entry));
        if (!ne) return -1;
        L->e = ne; L->cap = nc;
    }
    oap_entry *e = &L->e[L->n++];
    memset(e, 0, sizeof *e);
    e->rel16 = (unsigned char *)malloc(rel16_len ? rel16_len : 1);
    if (!e->rel16) return -1;
    memcpy(e->rel16, rel16, rel16_len);
    e->rel16_len = rel16_len;
    e->size = size;
#ifdef _WIN32
    e->full = _wcsdup(full);
#else
    e->full = strdup(full);
#endif
    if (!e->full) return -1;
    return 0;
}

static void oap_list_free(oap_list *L) {
    for (int i = 0; i < L->n; i++) {
        free(L->e[i].rel16);
        free(L->e[i].full);
    }
    free(L->e);
    L->e = NULL; L->n = L->cap = 0;
}

#ifdef _WIN32
static int oap_cmp_w(const void *a, const void *b) {
    /* dirs/files are wchar_t[MAX_PATH] elements, not wchar_t*. */
    return wcscmp((const wchar_t *)a, (const wchar_t *)b);
}
/* recursive walk mirroring os.walk(folder) with dirs.sort()/files.sort():
 * files of this level first (sorted), then each subdir (sorted) depth-first. */
static int oap_walk_w(const wchar_t *folder, const wchar_t *relprefix, oap_list *L) {
    wchar_t pat[MAX_PATH * 2];
    size_t fl = wcslen(folder);
    if (fl + 3 >= MAX_PATH * 2) return -1;
    wcscpy(pat, folder); wcscat(pat, L"\\*");
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    wchar_t (*dirs)[MAX_PATH] = NULL;
    wchar_t (*files)[MAX_PATH] = NULL;
    int nd = 0, nf = 0, dcap = 0, fcap = 0;
    int rc = 0;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (nd == dcap) { dcap = dcap ? dcap * 2 : 16; wchar_t (*t)[MAX_PATH] = realloc(dirs, dcap * sizeof *dirs); if (!t) { rc = -1; goto done; } dirs = t; }
            wcscpy(dirs[nd++], fd.cFileName);
        } else {
            if (nf == fcap) { fcap = fcap ? fcap * 2 : 32; wchar_t (*t)[MAX_PATH] = realloc(files, fcap * sizeof *files); if (!t) { rc = -1; goto done; } files = t; }
            wcscpy(files[nf++], fd.cFileName);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    qsort(dirs, nd, sizeof *dirs, oap_cmp_w);
    qsort(files, nf, sizeof *files, oap_cmp_w);
    for (int i = 0; i < nf && !rc; i++) {
        wchar_t full[MAX_PATH * 2], rel[MAX_PATH * 2];
        /* MinGW swprintf L"%s" expects char*; use wcscpy/wcscat for wchar paths. */
        if (wcslen(folder) + 1 + wcslen(files[i]) + 1 > MAX_PATH * 2) { rc = -1; break; }
        wcscpy(full, folder); wcscat(full, L"\\"); wcscat(full, files[i]);
        if (relprefix[0]) {
            if (wcslen(relprefix) + wcslen(files[i]) + 1 > MAX_PATH * 2) { rc = -1; break; }
            wcscpy(rel, relprefix); wcscat(rel, files[i]);
        } else {
            wcscpy(rel, files[i]);
        }
        /* wchar_t is UTF-16LE on Windows: rel bytes ARE the archive name encoding */
        uint32_t rlen = (uint32_t)(wcslen(rel) * 2);
        uint64_t sz = 0;
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (GetFileAttributesExW(full, GetFileExInfoStandard, &fad)) {
            ULARGE_INTEGER u; u.LowPart = fad.nFileSizeLow; u.HighPart = fad.nFileSizeHigh;
            sz = u.QuadPart;
        }
        if (oap_list_add(L, (const unsigned char *)rel, rlen, full, sz) != 0) rc = -1;
    }
    for (int i = 0; i < nd && !rc; i++) {
        wchar_t sub[MAX_PATH * 2], pre[MAX_PATH * 2];
        if (wcslen(folder) + 1 + wcslen(dirs[i]) + 1 > MAX_PATH * 2) { rc = -1; break; }
        wcscpy(sub, folder); wcscat(sub, L"\\"); wcscat(sub, dirs[i]);
        if (relprefix[0]) {
            if (wcslen(relprefix) + wcslen(dirs[i]) + 2 > MAX_PATH * 2) { rc = -1; break; }
            wcscpy(pre, relprefix); wcscat(pre, dirs[i]); wcscat(pre, L"\\");
        } else {
            if (wcslen(dirs[i]) + 2 > MAX_PATH * 2) { rc = -1; break; }
            wcscpy(pre, dirs[i]); wcscat(pre, L"\\");
        }
        if (oap_walk_w(sub, pre, L) != 0) rc = -1;
    }
done:
    free(dirs); free(files);
    return rc;
}
#else
static int oap_cmp_s(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}
static int oap_walk_u(const char *folder, const char *relprefix, oap_list *L) {
    DIR *dp = opendir(folder);
    if (!dp) return -1;
    char **dirs = NULL, **files = NULL;
    int nd = 0, nf = 0, dcap = 0, fcap = 0;
    int rc = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != 0) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char full[4096];
        snprintf(full, sizeof full, "%s/%s", folder, de->d_name);
        struct stat st;
        if (stat(full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (nd == dcap) { dcap = dcap ? dcap * 2 : 16; char (**t) = realloc(dirs, dcap * sizeof *dirs); if (!t) { rc = -1; goto done; } dirs = t; }
            dirs[nd++] = strdup(de->d_name);
        } else if (S_ISREG(st.st_mode)) {
            if (nf == fcap) { fcap = fcap ? fcap * 2 : 32; char (**t) = realloc(files, fcap * sizeof *files); if (!t) { rc = -1; goto done; } files = t; }
            files[nf++] = strdup(de->d_name);
        }
    }
    closedir(dp);
    qsort(dirs, nd, sizeof *dirs, oap_cmp_s);
    qsort(files, nf, sizeof *files, oap_cmp_s);
    for (int i = 0; i < nf && !rc; i++) {
        char full[4096], rel[4096];
        snprintf(full, sizeof full, "%s/%s", folder, files[i]);
        if (relprefix[0]) snprintf(rel, sizeof rel, "%s%s", relprefix, files[i]);
        else              snprintf(rel, sizeof rel, "%s", files[i]);
        /* UTF-8 rel -> UTF-16LE with backslash separators */
        size_t ulen = oap_u8len_to_u16len((const unsigned char *)rel, strlen(rel));
        unsigned char *u16 = (unsigned char *)malloc((ulen ? ulen : 1) * 2);
        if (!u16) { rc = -1; break; }
        oap_u8_to_u16le((const unsigned char *)rel, strlen(rel), u16);
        for (size_t j = 0; j < ulen; j++) if (u16[j*2] == '/') u16[j*2] = '\\';
        struct stat st2; uint64_t sz = 0;
        if (stat(full, &st2) == 0) sz = (uint64_t)st2.st_size;
        if (oap_list_add(L, u16, (uint32_t)(ulen * 2), full, sz) != 0) rc = -1;
        free(u16);
    }
    for (int i = 0; i < nd && !rc; i++) {
        char sub[4096], pre[4096];
        snprintf(sub, sizeof sub, "%s/%s", folder, dirs[i]);
        if (relprefix[0]) snprintf(pre, sizeof pre, "%s%s/", relprefix, dirs[i]);
        else              snprintf(pre, sizeof pre, "%s/", dirs[i]);
        if (oap_walk_u(sub, pre, L) != 0) rc = -1;
    }
done:
    for (int i = 0; i < nd; i++) free(dirs[i]);
    for (int i = 0; i < nf; i++) free(files[i]);
    free(dirs); free(files);
    return rc;
}
#endif

/* walk folder -> 7ZBA archive bytes (uncompressed). Returns 0 on success. */
static int oap_build_archive(const char *folder, unsigned char **out, size_t *out_len) {
    oap_list L; memset(&L, 0, sizeof L);
#ifdef _WIN32
    wchar_t wfolder[MAX_PATH * 2];
    if (utf8_to_wide(wfolder, MAX_PATH * 2, folder) != 0) {
        fprintf(stderr, "onramadv: bad folder path encoding: %s\n", folder); return -1;
    }
    if (oap_walk_w(wfolder, L"", &L) != 0) {
        fprintf(stderr, "onramadv: cannot walk folder %s\n", folder);
        oap_list_free(&L); return -1;
    }
#else
    if (oap_walk_u(folder, "", &L) != 0) {
        fprintf(stderr, "onramadv: cannot walk folder %s\n", folder);
        oap_list_free(&L); return -1;
    }
#endif
    if (L.n == 0) { fprintf(stderr, "onramadv: folder %s has no files\n", folder); oap_list_free(&L); return -1; }

    /* layout: header 8 + 16n, then names blob, then data blob */
    size_t header_size = 8 + (size_t)16 * L.n;
    size_t names_size = 0;
    for (int i = 0; i < L.n; i++) names_size += L.e[i].rel16_len;
    size_t data_size = 0;
    for (int i = 0; i < L.n; i++) data_size += (size_t)L.e[i].size;
    size_t total = header_size + names_size + data_size;

    unsigned char *buf = (unsigned char *)malloc(total ? total : 1);
    if (!buf) {
        fprintf(stderr, "onramadv: out of memory building archive (%llu bytes, %d files)\n",
                (unsigned long long)total, L.n);
        oap_list_free(&L); return -1;
    }
    memset(buf, 0, total);
    buf[0] = '7'; buf[1] = 'Z'; buf[2] = 'B'; buf[3] = 'A';
    wr32(buf + 4, (uint32_t)L.n);
    size_t noff = header_size, doff = header_size + names_size;
    for (int i = 0; i < L.n; i++) {
        L.e[i].name_off = (uint32_t)noff;
        L.e[i].name_len = L.e[i].rel16_len;
        L.e[i].data_off = (uint32_t)doff;
        L.e[i].data_size = (uint32_t)L.e[i].size;
        wr32(buf + 8 + (size_t)i * 16, (uint32_t)noff);
        wr32(buf + 8 + (size_t)i * 16 + 4, L.e[i].rel16_len);
        wr32(buf + 8 + (size_t)i * 16 + 8, (uint32_t)doff);
        wr32(buf + 8 + (size_t)i * 16 + 12, (uint32_t)L.e[i].size);
        memcpy(buf + noff, L.e[i].rel16, L.e[i].rel16_len);
        noff += L.e[i].rel16_len;
        doff += (size_t)L.e[i].size;
    }
    /* read each file's data into place */
    int rc = 0;
    for (int i = 0; i < L.n && !rc; i++) {
        oap_entry *e = &L.e[i];
        uint64_t got = 0;
#ifdef _WIN32
        HANDLE hf = CreateFileW(e->full, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf == INVALID_HANDLE_VALUE) {
            char u8[MAX_PATH * 4];
            int nu = WideCharToMultiByte(CP_UTF8, 0, e->full, -1, u8, (int)sizeof u8, NULL, NULL);
            fprintf(stderr, "onramadv: cannot open %s (GetLastError=%lu)\n",
                    nu ? u8 : "(path)", (unsigned long)GetLastError());
            rc = -1; break;
        }
        while (got < e->size) {
            DWORD chunk = (DWORD)((e->size - got > (16u << 20)) ? (16u << 20) : e->size - got);
            DWORD rd = 0;
            if (!ReadFile(hf, buf + e->data_off + got, chunk, &rd, NULL) || rd == 0) {
                fprintf(stderr, "onramadv: read failed at %ls\n", e->full); rc = -1; break;
            }
            got += rd;
        }
        CloseHandle(hf);
#else
        FILE *f = fopen(e->full, "rb");
        if (!f) { fprintf(stderr, "onramadv: cannot open %s\n", e->full); rc = -1; break; }
        got = fread(buf + e->data_off, 1, e->size, f);
        fclose(f);
        if (got != e->size) { fprintf(stderr, "onramadv: short read %s\n", e->full); rc = -1; }
#endif
        if (got != e->size && rc == 0) rc = -1;
    }
    oap_list_free(&L);
    if (rc != 0) { free(buf); return -1; }
    *out = buf; *out_len = total;
    return 0;
}
/* ---- main pack: port of pack_onramadv.py build() ----
 * main_exe: PE32 or PE32+ EXE to inject into (becomes the container).
 * runtime_dll: matching-bitness rt2 (exports zbox_tls_cb + g_cfg).
 * out_exe: output container path.
 * archive_folder: folder whose files are embedded as the in-memory VFS archive
 *   (relative paths become archive names); NULL = no archive.
 * compress: reserved for LZMA (7ZCL); must be 0 in this iteration.
 * Returns 0 on success, -1 on error. */
int oap_pack(const char *main_exe, const char *runtime_dll, const char *out_exe,
             const char *archive_folder, int compress) {
    if (compress) {
        fprintf(stderr, "onramadv: LZMA compression not implemented yet in C (use uncompressed)\n");
        return -1;
    }
    oap_pe exe, rt;
    if (oap_pe_load(main_exe, &exe) != 0) return -1;
    if (oap_pe_load(runtime_dll, &rt) != 0) { oap_pe_free(&exe); return -1; }
    if (exe.is64 != rt.is64) {
        fprintf(stderr, "onramadv: bitness mismatch: main is %s but runtime is %s\n",
                exe.is64 ? "PE32+" : "PE32", rt.is64 ? "PE32+" : "PE32");
        oap_pe_free(&exe); oap_pe_free(&rt); return -1;
    }

    int rc = -1;
    unsigned char *buf = NULL;          /* .7zrt section content (runtime image + extras) */
    size_t buf_len = 0, buf_cap = 0;

    /* --- 1. runtime memory image (sections at their RVAs; skip .reloc) --- */
    buf_cap = rt.sizeofimage;
    buf = (unsigned char *)calloc(buf_cap ? buf_cap : 1, 1);
    if (!buf) goto done;
    buf_len = rt.sizeofimage;
    for (uint32_t i = 0; i < rt.nsections; i++) {
        oap_sect *s = &rt.sections[i];
        if (!strncmp(s->name, ".reloc", 6)) continue;
        uint32_t o;
        if (oap_rva_to_off(&rt, s->vaddr, &o) != 0) continue;
        uint32_t n = s->rsize;
        if (o + n > rt.len) n = (uint32_t)rt.len - o;
        if (s->vaddr + n > buf_len) { fprintf(stderr, "onramadv: runtime section overruns image\n"); goto done; }
        memcpy(buf + s->vaddr, rt.d + o, n);
    }

    /* --- 2. injection address + apply runtime relocations --- */
    uint32_t last = 0;
    for (uint32_t i = 0; i < exe.nsections; i++) {
        oap_sect *s = &exe.sections[i];
        uint32_t end = s->vaddr + oap_align_up(s->vsize, exe.sectionalign);
        if (end > last) last = end;
    }
    uint32_t r7zrt_rva = oap_align_up(last, exe.sectionalign);
    uint64_t inject_addr = exe.imagebase + r7zrt_rva;
    uint64_t delta64 = inject_addr - rt.imagebase;
    uint32_t delta32 = (uint32_t)(delta64 & 0xFFFFFFFFu);
    for (uint32_t i = 0; i < rt.nsections; i++) {
        oap_sect *s = &rt.sections[i];
        if (strncmp(s->name, ".reloc", 6) != 0) continue;
        uint32_t o;
        if (oap_rva_to_off(&rt, s->vaddr, &o) != 0) continue;
        uint32_t off = 0;
        while (off + 8 <= s->rsize && o + off + 8 <= rt.len) {
            uint32_t page_rva = rd32(rt.d + o + off);
            uint32_t block_size = rd32(rt.d + o + off + 4);
            if (page_rva == 0 && block_size == 0) break;
            if (block_size < 8) break;
            for (uint32_t j = 8; j + 2 <= block_size; j += 2) {
                uint16_t e = rd16(rt.d + o + off + j);
                uint16_t typ = e >> 12;
                uint32_t tgt = page_rva + (e & 0xFFF);
                if (typ == 3) {
                    if (tgt + 4 <= buf_len) {
                        uint32_t cur = rd32(buf + tgt);
                        wr32(buf + tgt, (cur + delta32) & 0xFFFFFFFFu);
                    }
                } else if (typ == 10) {
                    if (tgt + 8 <= buf_len) {
                        uint64_t cur = rd64(buf + tgt);
                        wr64(buf + tgt, cur + delta64);
                    }
                }
            }
            off += block_size;
        }
        break;
    }

    /* --- 3. EXE's existing TLS callback array --- */
    uint32_t tls_rva = rd32(exe.d + exe.datadir + 9 * 8);
    unsigned char existing_cbs[1024];
    int n_existing = 0;
    uint32_t tls_dir_off = 0;
    int have_tls_dir = 0;
    uint32_t ptr_size = exe.is64 ? 8u : 4u;
    if (tls_rva) {
        uint32_t tdo;
        if (oap_rva_to_off(&exe, tls_rva, &tdo) != 0) {
            fprintf(stderr, "onramadv: TLS data directory RVA unmapped\n"); goto done;
        }
        have_tls_dir = 1;
        tls_dir_off = tdo;
        uint64_t cb_va = exe.is64 ? rd64(exe.d + tls_dir_off + 24)
                                 : (uint64_t)rd32(exe.d + tls_dir_off + 12);
        if (cb_va < exe.imagebase) {
            fprintf(stderr, "onramadv: TLS AddressOfCallBacks below ImageBase\n"); goto done;
        }
        uint32_t arr_rva = (uint32_t)(cb_va - exe.imagebase);
        unsigned char arr[512];
        uint32_t got = oap_pe_get(&exe, arr_rva, 512, arr);
        for (uint32_t i = 0; i + ptr_size <= got; i += ptr_size) {
            uint64_t c = exe.is64 ? rd64(arr + i) : (uint64_t)rd32(arr + i);
            if (c == 0) break;
            if (n_existing >= 126) { fprintf(stderr, "onramadv: too many existing TLS callbacks\n"); goto done; }
            if (exe.is64) wr64(existing_cbs + n_existing * 8, c);
            else wr32(existing_cbs + n_existing * 4, (uint32_t)c);
            n_existing++;
        }
    }

    /* --- 4. our TLS callback VA --- */
    uint32_t my_cb_rva = 0;
    if (oap_pe_export_rva(&rt, "zbox_tls_cb", &my_cb_rva) != 0) {
        fprintf(stderr, "onramadv: zbox_tls_cb export not found in runtime\n"); goto done;
    }
    uint64_t my_cb_va = inject_addr + my_cb_rva;

    /* --- 5. merged callback array appended after runtime image --- */
    uint32_t cb_off = oap_align_up((uint32_t)buf_len, 16);
    uint32_t cb_bytes_len = (uint32_t)(n_existing + 2) * ptr_size;
    {
        uint32_t need = cb_off + cb_bytes_len;
        if (need > buf_cap) {
            buf_cap = need;
            unsigned char *nb = (unsigned char *)realloc(buf, buf_cap);
            if (!nb) { fprintf(stderr, "onramadv: out of memory growing runtime image for TLS callbacks\n"); goto done; }
            buf = nb;
            memset(buf + buf_len, 0, buf_cap - buf_len);
        }
    }
    for (int i = 0; i < n_existing; i++) {
        if (exe.is64) wr64(buf + cb_off + i * 8, rd64(existing_cbs + i * 8));
        else wr32(buf + cb_off + i * 4, rd32(existing_cbs + i * 4));
    }
    if (exe.is64) {
        wr64(buf + cb_off + n_existing * 8, my_cb_va);
        wr64(buf + cb_off + (n_existing + 1) * 8, 0);
    } else {
        wr32(buf + cb_off + n_existing * 4, (uint32_t)my_cb_va);
        wr32(buf + cb_off + (n_existing + 1) * 4, 0);
    }
    buf_len = cb_off + cb_bytes_len;
    uint64_t new_cb_va = inject_addr + cb_off;

    /* --- 5a. create a TLS directory when the EXE has none --- */
    uint32_t new_tls_dir_off = 0;
    int created_tls_dir = 0;
    uint32_t tls_dir_size = exe.is64 ? 40u : 24u;
    if (!have_tls_dir) {
        new_tls_dir_off = oap_align_up((uint32_t)buf_len, 16);
        uint32_t tmpl_off = new_tls_dir_off + tls_dir_size;
        uint32_t idx_off = tmpl_off + 16;
        uint32_t need = idx_off + 4;
        if (need > buf_cap) {
            buf_cap = need;
            unsigned char *nb = (unsigned char *)realloc(buf, buf_cap);
            if (!nb) { fprintf(stderr, "onramadv: out of memory creating TLS directory\n"); goto done; }
            buf = nb;
            memset(buf + buf_len, 0, buf_cap - buf_len);
        }
        uint64_t tmpl_va = inject_addr + tmpl_off;
        uint64_t idx_va = inject_addr + idx_off;
        if (exe.is64) {
            wr64(buf + new_tls_dir_off + 0, tmpl_va);
            wr64(buf + new_tls_dir_off + 8, tmpl_va);
            wr64(buf + new_tls_dir_off + 16, idx_va);
            wr64(buf + new_tls_dir_off + 24, new_cb_va);
            wr32(buf + new_tls_dir_off + 32, 0);
            wr32(buf + new_tls_dir_off + 36, 0);
        } else {
            wr32(buf + new_tls_dir_off + 0, (uint32_t)tmpl_va);
            wr32(buf + new_tls_dir_off + 4, (uint32_t)tmpl_va);
            wr32(buf + new_tls_dir_off + 8, (uint32_t)idx_va);
            wr32(buf + new_tls_dir_off + 12, (uint32_t)new_cb_va);
            wr32(buf + new_tls_dir_off + 16, 0);
            wr32(buf + new_tls_dir_off + 20, 0);
        }
        buf_len = need;
        created_tls_dir = 1;
    }

    /* --- 5b. embed archive + patch runtime cfg --- */
    unsigned char *arch = NULL;
    size_t arch_len = 0;
    uint64_t arch_va = 0;
    if (archive_folder) {
        if (oap_build_archive(archive_folder, &arch, &arch_len) != 0) {
            fprintf(stderr, "onramadv: archive build failed for folder %s\n", archive_folder);
            goto done;
        }
        uint32_t arch_off = oap_align_up((uint32_t)buf_len, 16);
        uint32_t need = arch_off + (uint32_t)arch_len;
        if (need > buf_cap) {
            buf_cap = need;
            unsigned char *nb = (unsigned char *)realloc(buf, buf_cap);
            if (!nb) {
                fprintf(stderr, "onramadv: out of memory embedding archive (%llu bytes)\n",
                        (unsigned long long)buf_cap);
                goto done;
            }
            buf = nb;
            memset(buf + buf_len, 0, buf_cap - buf_len);
        }
        memcpy(buf + arch_off, arch, arch_len);
        buf_len = need;
        arch_va = inject_addr + arch_off;
        uint32_t cfg_rva = 0;
        if (oap_pe_export_rva(&rt, "g_cfg", &cfg_rva) != 0) {
            fprintf(stderr, "onramadv: g_cfg export not found in runtime\n"); goto done;
        }
        if (cfg_rva + 12 > buf_len) {
            fprintf(stderr, "onramadv: g_cfg past end of runtime image\n"); goto done;
        }
        uint32_t cfg_magic = rd32(buf + cfg_rva);
        if (exe.is64) {
            if (cfg_magic != 0x325A4243u) {
                fprintf(stderr, "onramadv: g_cfg magic mismatch for PE32+ (got 0x%08X, want CZB2)\n", cfg_magic);
                goto done;
            }
            if (cfg_rva + 16 > buf_len) { fprintf(stderr, "onramadv: g_cfg CZB2 truncated\n"); goto done; }
            wr32(buf + cfg_rva + 4, (uint32_t)arch_len);
            wr64(buf + cfg_rva + 8, arch_va);
        } else {
            if (cfg_magic != 0x315A4243u) {
                fprintf(stderr, "onramadv: g_cfg magic mismatch for PE32 (got 0x%08X, want CZB1)\n", cfg_magic);
                goto done;
            }
            wr32(buf + cfg_rva + 4, (uint32_t)arch_va);
            wr32(buf + cfg_rva + 8, (uint32_t)arch_len);
        }
        fprintf(stderr, "onramadv: archive %u bytes at VA 0x%llX (g_cfg @.7zrt+0x%X)\n",
                (uint32_t)arch_len, (unsigned long long)arch_va, cfg_rva);
    }

    /* --- 5c. embed the unpacker script + discoverability marker ---
     * Layout after the archive: NUL-terminated ASCII marker (found by
     * `strings`, points analysts at the upstream repository), then
     * '7ZPY' + len(u32) + UTF-8 bytes of unpack_onramadv.py so a recipient
     * can recover the unpacker from the container itself. */
    {
        uint32_t m_off = oap_align_up((uint32_t)buf_len, 16);
        uint32_t m_len = (uint32_t)sizeof(OAP_MARKER_TEXT "\0");
        uint32_t py_off = oap_align_up(m_off + m_len, 16);
        uint32_t need = py_off + 8 + OAP_UNPACK_PY_LEN;
        if (need > buf_cap) {
            buf_cap = need;
            unsigned char *nb = (unsigned char *)realloc(buf, buf_cap);
            if (!nb) { fprintf(stderr, "onramadv: out of memory embedding unpacker\n"); goto done; }
            buf = nb;
            memset(buf + buf_len, 0, buf_cap - buf_len);
        }
        memcpy(buf + m_off, OAP_MARKER_TEXT "\0", m_len);
        wr32(buf + py_off, 0x59505A37u); /* '7ZPY' little-endian */
        wr32(buf + py_off + 4, OAP_UNPACK_PY_LEN);
        memcpy(buf + py_off + 8, oap_unpack_py, OAP_UNPACK_PY_LEN);
        buf_len = need;
        fprintf(stderr, "onramadv: marker %u bytes @.7zrt+0x%X; embedded unpacker %u bytes @.7zrt+0x%X\n",
                m_len, m_off, OAP_UNPACK_PY_LEN, py_off);
    }

    /* --- 6. append .7zrt section --- */
    uint32_t raw_end = 0;
    uint32_t first_raw = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < exe.nsections; i++) {
        uint32_t end = exe.sections[i].raddr + exe.sections[i].rsize;
        if (end > raw_end) raw_end = end;
        if (exe.sections[i].raddr != 0 && exe.sections[i].raddr < first_raw)
            first_raw = exe.sections[i].raddr;
    }
    if (first_raw == 0xFFFFFFFFu) first_raw = (uint32_t)exe.len;
    uint32_t new_sect_off = exe.sect + exe.nsections * 40;
    if (new_sect_off + 40 > first_raw) {
        uint32_t shift = exe.filealign ? exe.filealign : 0x200;
        while (new_sect_off + 40 > first_raw + shift)
            shift += exe.filealign ? exe.filealign : 0x200;
        fprintf(stderr, "onramadv: expanding headers by 0x%X (section table full)\n", shift);
        uint64_t new_len = (uint64_t)exe.len + shift;
        unsigned char *nd = (unsigned char *)realloc(exe.d, (size_t)new_len);
        if (!nd) { fprintf(stderr, "onramadv: out of memory expanding PE headers\n"); goto done; }
        memmove(nd + first_raw + shift, nd + first_raw, (size_t)(exe.len - first_raw));
        memset(nd + first_raw, 0, shift);
        exe.d = nd;
        exe.len = (size_t)new_len;
        for (uint32_t i = 0; i < exe.nsections; i++) {
            if (exe.sections[i].raddr != 0) {
                exe.sections[i].raddr += shift;
                wr32(exe.d + exe.sections[i].off + 20, exe.sections[i].raddr);
            }
        }
        first_raw += shift;
        raw_end += shift;
        uint32_t soh = rd32(exe.d + exe.opt + 60);
        wr32(exe.d + exe.opt + 60, soh + shift);
        if (have_tls_dir) {
            uint32_t tdo;
            if (oap_rva_to_off(&exe, tls_rva, &tdo) == 0) tls_dir_off = tdo;
        }
    }
    uint32_t raw_off = oap_align_up(raw_end, exe.filealign);
    if (new_sect_off + 40 > first_raw) {
        fprintf(stderr, "onramadv: still no room for section header after expand\n");
        goto done;
    }
    {
        unsigned char hdr[40];
        memset(hdr, 0, 40);
        memcpy(hdr, ".7zrt\0\0\0", 8);
        wr32(hdr + 8, (uint32_t)buf_len);                              /* VirtualSize */
        wr32(hdr + 12, r7zrt_rva);                                     /* VirtualAddress */
        wr32(hdr + 16, oap_align_up((uint32_t)buf_len, exe.filealign));/* SizeOfRawData */
        wr32(hdr + 20, raw_off);                                       /* PointerToRawData */
        wr32(hdr + 36, 0xE0000060u); /* CNT_CODE|CNT_INIT_DATA|MEM_EXECUTE|MEM_READ|MEM_WRITE */
        memcpy(exe.d + new_sect_off, hdr, 40);
    }
    exe.d[exe.e_lfanew + 6] = (unsigned char)((exe.nsections + 1) & 0xFF);
    exe.d[exe.e_lfanew + 7] = (unsigned char)(((exe.nsections + 1) >> 8) & 0xFF);
    wr32(exe.d + exe.opt + 56, oap_align_up(r7zrt_rva + (uint32_t)buf_len, exe.sectionalign));
    {
        uint64_t new_len = (uint64_t)raw_off + oap_align_up((uint32_t)buf_len, exe.filealign);
        if (new_len > exe.len) {
            unsigned char *nd = (unsigned char *)realloc(exe.d, (size_t)new_len);
            if (!nd) {
                fprintf(stderr, "onramadv: out of memory writing .7zrt section (%llu bytes)\n",
                        (unsigned long long)new_len);
                goto done;
            }
            memset(nd + exe.len, 0, (size_t)(new_len - exe.len));
            exe.d = nd;
            exe.len = (size_t)new_len;
        }
        memcpy(exe.d + raw_off, buf, buf_len);
    }

    /* --- 7. wire up TLS AddressOfCallBacks --- */
    if (have_tls_dir) {
        if (exe.is64) wr64(exe.d + tls_dir_off + 24, new_cb_va);
        else wr32(exe.d + tls_dir_off + 12, (uint32_t)new_cb_va);
    } else {
        uint32_t tls_dir_rva = r7zrt_rva + new_tls_dir_off;
        wr32(exe.d + exe.datadir + 9 * 8, tls_dir_rva);
        wr32(exe.d + exe.datadir + 9 * 8 + 4, tls_dir_size);
    }

    /* --- 7b. clear Authenticode certificate table ---
     * Firefox / Tor Browser / many signed EXEs keep a SECURITY data directory
     * pointing at an overlay past the last section. We overwrite that overlay
     * with .7zrt; leaving the directory set makes the image look "signed" with
     * garbage and can confuse loaders / SmartScreen. */
    wr32(exe.d + exe.datadir + 4 * 8, 0);
    wr32(exe.d + exe.datadir + 4 * 8 + 4, 0);

    /* --- 8. clear DYNAMIC_BASE --- */
    {
        uint32_t dc = rd16(exe.d + exe.dllchars_off);
        exe.d[exe.dllchars_off] = (unsigned char)((dc & ~0x0040u) & 0xFF);
        exe.d[exe.dllchars_off + 1] = (unsigned char)(((dc & ~0x0040u) >> 8) & 0xFF);
    }

    /* --- 8b. make every section that holds an IAT (firstThunk) writable --- */
    {
        uint32_t imp_rva = rd32(exe.d + exe.datadir + 1 * 8);
        if (imp_rva) {
            uint32_t io = 0;
            int have_io = (oap_rva_to_off(&exe, imp_rva, &io) == 0);
            while (have_io && io + 20 <= exe.len) {
                uint32_t oft = rd32(exe.d + io);
                uint32_t ft = rd32(exe.d + io + 16);
                if (oft == 0 && ft == 0) break;
                uint32_t iat_rva = ft ? ft : oft;
                for (uint32_t si = 0; si < exe.nsections; si++) {
                    oap_sect *s = &exe.sections[si];
                    uint32_t span = s->vsize > s->rsize ? s->vsize : s->rsize;
                    if (iat_rva >= s->vaddr && iat_rva < s->vaddr + span) {
                        uint32_t ch = rd32(exe.d + s->off + 36);
                        if (!(ch & 0x80000000u)) {
                            wr32(exe.d + s->off + 36, ch | 0x80000000u);
                            fprintf(stderr, "onramadv: IAT section '%s' Char 0x%08X -> 0x%08X (added MEM_WRITE)\n",
                                    s->name, ch, ch | 0x80000000u);
                        }
                        break;
                    }
                }
                io += 20;
            }
        }
    }

    /* --- write output --- */
    {
        FILE *f = fopen(out_exe, "wb");
        if (!f) { fprintf(stderr, "onramadv: cannot write %s\n", out_exe); goto done; }
        size_t w = fwrite(exe.d, 1, exe.len, f);
        fclose(f);
        if (w != exe.len) { fprintf(stderr, "onramadv: short write %s\n", out_exe); goto done; }
    }
    fprintf(stderr, "OK .7zrt RVA=0x%X inject=0x%llX delta=0x%llX\n", r7zrt_rva,
            (unsigned long long)inject_addr, (unsigned long long)(exe.is64 ? delta64 : (uint64_t)delta32));
    fprintf(stderr, "   existing_cbs=%d my_cb=0x%llX%s\n", n_existing, (unsigned long long)my_cb_va,
            created_tls_dir ? " (created TLS dir)" : "");
    rc = 0;

done:
    free(arch);
    free(buf);
    oap_pe_free(&exe);
    oap_pe_free(&rt);
    return rc;
}