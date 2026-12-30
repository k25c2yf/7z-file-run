/*
 * 7zBox virtual file system hook (injected into the packed app).
 *
 * The packed app is launched from exeDir, so its module directory is exeDir
 * (the BGI/Ethornell engine resolves .arc archives and saves relative to the
 * module dir). This DLL redirects a read of an exeDir path to dataDir ONLY
 * when that exact file exists in dataDir (a packed loose file), so nothing is
 * materialised into exeDir. The external .arc, saves and newly created files
 * stay in exeDir, matching the Enigma Virtual Box layout. dataDir's directory
 * tree is mirrored into exeDir as empty folders at startup so new saves have a
 * parent directory to land in.
 *
 * Config comes from the environment variables the loader sets:
 *   ZBOX_DATADIR, ZBOX_EXEDIR  (no trailing backslash).
 *
 * Build (32-bit, matches the packed app): see build_vfs.bat.
 * Uses MinHook (TsudaKageyu, BSD) -- sources under minhook/.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "MinHook.h"

static wchar_t g_dataDir[MAX_PATH];
static wchar_t g_exeDir[MAX_PATH];
static size_t g_exeLen = 0;

/* When exeDir is read-only the loader sets ZBOX_SAVEDIR. New files and the
 * mirrored save folders then go there instead of exeDir; reads of those paths
 * are redirected back so the app still finds what it wrote. */
static wchar_t g_saveDir[MAX_PATH];
static size_t g_saveLen = 0;

/* ONRAM: packed files served from memory instead of dataDir. */
#define ONRAM_MAX 4096
typedef struct { wchar_t *name; unsigned char *data; unsigned long long size; } RAMFILE;
static RAMFILE g_ram[ONRAM_MAX];
static int g_ramCount = 0;
static int g_onram = 0;

/* Load the ONRAM payload the loader wrote (ZBOX_ONRAM). Returns 1 if present. */
static int load_onram(void) {
    wchar_t path[MAX_PATH];
    if (!GetEnvironmentVariableW(L"ZBOX_ONRAM", path, MAX_PATH) || !path[0]) return 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD sz = GetFileSize(h, NULL);
    unsigned char *b = (unsigned char *)malloc(sz ? sz : 1);
    DWORD rd = 0;
    if (!b || !ReadFile(h, b, sz, &rd, NULL) || rd != sz) { free(b); CloseHandle(h); return 0; }
    CloseHandle(h);
    if (sz < 8 || memcmp(b, "7ZBR", 4) != 0) { free(b); return 0; }
    unsigned long count = (unsigned long)b[4] | ((unsigned long)b[5] << 8) |
                          ((unsigned long)b[6] << 16) | ((unsigned long)b[7] << 24);
    size_t off = 8;
    for (unsigned long i = 0; i < count && g_ramCount < ONRAM_MAX; i++) {
        if (off + 4 > sz) break;
        unsigned long nl = (unsigned long)b[off] | ((unsigned long)b[off + 1] << 8) |
                           ((unsigned long)b[off + 2] << 16) | ((unsigned long)b[off + 3] << 24);
        off += 4;
        if (off + nl + 8 > sz) break;
        wchar_t wname[MAX_PATH];
        int nc = MultiByteToWideChar(CP_UTF8, 0, (char *)(b + off), (int)nl, wname, MAX_PATH - 1);
        wname[nc > 0 ? nc : 0] = 0;
        for (wchar_t *p = wname; *p; p++) if (*p == L'/') *p = L'\\';
        off += nl;
        unsigned long long fsz = 0;
        for (int k = 0; k < 8; k++) fsz |= ((unsigned long long)b[off + k]) << (8 * k);
        off += 8;
        if (off + fsz > sz) break;
        RAMFILE *rf = &g_ram[g_ramCount];
        rf->name = _wcsdup(wname);
        rf->size = fsz;
        rf->data = (unsigned char *)malloc((size_t)(fsz ? fsz : 1));
        if (rf->name && rf->data) { memcpy(rf->data, b + off, (size_t)fsz); g_ramCount++; }
        off += (size_t)fsz;
    }
    free(b);
    return g_ramCount > 0;
}

/* Match an exeDir-relative path against the ONRAM table. */
static RAMFILE *ram_find(const wchar_t *exePath) {
    if (!g_onram || !exePath || g_exeLen == 0) return NULL;
    size_t n = wcslen(exePath);
    if (n < g_exeLen || _wcsnicmp(exePath, g_exeDir, g_exeLen) != 0) return NULL;
    if (exePath[g_exeLen] != L'\\' && exePath[g_exeLen] != L'/') return NULL;
    const wchar_t *rel = exePath + g_exeLen + 1;
    for (int i = 0; i < g_ramCount; i++)
        if (_wcsicmp(g_ram[i].name, rel) == 0) return &g_ram[i];
    return NULL;
}

static void trim_slash(wchar_t *s) {
    size_t n = wcslen(s);
    while (n > 0 && (s[n - 1] == L'\\' || s[n - 1] == L'/')) { s[--n] = 0; }
}

/* exeDir\<rel>  ->  dataDir\<rel>. Returns 1 if it was an exeDir path. */
static int redir(const wchar_t *in, wchar_t *out, size_t outc) {
    if (!in || g_exeLen == 0) return 0;
    size_t n = wcslen(in);
    if (n < g_exeLen) return 0;
    if (_wcsnicmp(in, g_exeDir, g_exeLen) != 0) return 0;
    if (in[g_exeLen] != L'\\' && in[g_exeLen] != L'/' && in[g_exeLen] != 0) return 0;
    /* dataDir lives inside exeDir, so a path that is already under dataDir
     * would be double-prefixed (dataDir\dataDir\...). Those are left as-is. */
    if (g_dataDir[0]) {
        size_t dl = wcslen(g_dataDir);
        if (n >= dl && _wcsnicmp(in, g_dataDir, dl) == 0 &&
            (in[dl] == 0 || in[dl] == L'\\' || in[dl] == L'/')) return 0;
    }
    wsprintfW(out, L"%s%s", g_dataDir, in + g_exeLen);
    (void)outc;
    return 1;
}

/* Direct-mapped cache of dataDir existence probes. The packed file set is
 * fixed once the loader has extracted it, so repeated probes for the same
 * path -- notably the .arc archives, which are never in dataDir -- can be
 * answered from cache instead of hitting FindFirstFileW every open. Not
 * locked; a benign torn read only costs a wrong hit/miss that self-corrects.
 * Mutating hooks (delete/move/copy/create-write) clear it. */
#define PC_SLOTS 2048
typedef struct { wchar_t path[MAX_PATH * 2]; int result; } PCACHE;
static PCACHE g_pc[PC_SLOTS];
static unsigned pc_hash(const wchar_t *s) {
    unsigned h = 2166136261u;
    for (const wchar_t *p = s; *p; p++) { h ^= (unsigned char)*p; h *= 16777619u; }
    return h & (PC_SLOTS - 1);
}
static int pc_get(const wchar_t *path) {
    PCACHE *e = &g_pc[pc_hash(path)];
    if (e->path[0] && _wcsicmp(e->path, path) == 0) return e->result;
    return -1;
}
static void pc_put(const wchar_t *path, int result) {
    PCACHE *e = &g_pc[pc_hash(path)];
    wcsncpy(e->path, path, MAX_PATH * 2 - 1); e->path[MAX_PATH * 2 - 1] = 0;
    e->result = result;
}
static void pc_clear(void) { memset(g_pc, 0, sizeof g_pc); }

/* exeDir\<rel> -> saveDir\<rel>, but only when that file already exists in the
 * save dir (something the app created earlier). Packed files stay served from
 * dataDir; this only recovers writes that could not land in a read-only exeDir. */
static int redir_save(const wchar_t *in, wchar_t *out, size_t outc) {
    if (!in || g_saveLen == 0 || g_exeLen == 0) return 0;
    size_t n = wcslen(in);
    if (n < g_exeLen || _wcsnicmp(in, g_exeDir, g_exeLen) != 0) return 0;
    if (in[g_exeLen] != L'\\' && in[g_exeLen] != L'/') return 0;
    wsprintfW(out, L"%s%s", g_saveDir, in + g_exeLen);
    (void)outc;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(out, &fd);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    FindClose(hf);
    return 1;
}

/* The app runs from exeDir. A file that exists in dataDir (a packed loose file)
 * is served from dataDir; anything exeDir already has (.arc, saves) or that
 * dataDir lacks is left in exeDir. Real_GetFileAttributesW bypasses the hook. */
typedef DWORD (WINAPI *PFN_GetFileAttributesW)(LPCWSTR);
static PFN_GetFileAttributesW Real_GetFileAttributesW = NULL;
static int should_redirect(const wchar_t *in, wchar_t *out, size_t outc) {
    wchar_t alt[MAX_PATH * 2];
    /* A file the app previously saved into the fallback save dir wins over the
     * packed original, so edits persist across runs. */
    if (redir_save(in, alt, MAX_PATH * 2)) {
        wcsncpy(out, alt, outc); out[outc - 1] = 0;
        return 1;
    }
    if (!redir(in, alt, MAX_PATH * 2)) return 0;
    /* Existence probe via FindFirstFileW, not the hooked GetFileAttributesW,
     * whose trampoline mis-reports inside this process. Cached: the packed
     * set is static, so re-probing the same path (e.g. .arc on every open)
     * is pure overhead. */
    int exists = pc_get(in);
    if (exists < 0) {
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(alt, &fd);
        exists = (hf != INVALID_HANDLE_VALUE &&
                  !(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY));
        if (hf != INVALID_HANDLE_VALUE) FindClose(hf);
        pc_put(in, exists);
    }
    if (!exists) return 0;
    wcsncpy(out, alt, outc);
    out[outc - 1] = 0;
    return 1;
}

/* ---------------- in-memory file handles (ONRAM) ---------------- */
typedef struct { int active; RAMFILE *f; unsigned long long pos; } RAMH;
static RAMH g_ramh[128];

static HANDLE ram_open(RAMFILE *f) {
    for (int i = 0; i < 128; i++) if (!g_ramh[i].active) {
        g_ramh[i].active = 1; g_ramh[i].f = f; g_ramh[i].pos = 0;
        return (HANDLE)(LONG_PTR)(0x7B000000u + (unsigned)i);
    }
    return INVALID_HANDLE_VALUE;
}
static RAMH *ram_h(HANDLE h) {
    unsigned long v = (unsigned long)(LONG_PTR)h;
    if (v < 0x7B000000u || v >= 0x7B000000u + 128) return NULL;
    RAMH *r = &g_ramh[v - 0x7B000000u];
    return r->active ? r : NULL;
}

static void cfm_log(const wchar_t *fmt, ...);
typedef BOOL (WINAPI *PFN_ReadFile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static PFN_ReadFile Real_ReadFile = NULL;
static BOOL WINAPI Hook_ReadFile(HANDLE h, LPVOID buf, DWORD n, LPDWORD read, LPOVERLAPPED ov) {
    RAMH *r = ram_h(h);
    if (!r) return Real_ReadFile(h, buf, n, read, ov);
    cfm_log(L"RAM ReadFile h=%08lx n=%lu pos=%lu ov=%d", (unsigned long)h, (unsigned long)n, (unsigned long)r->pos, ov ? 1 : 0);
    if (ov) { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
    unsigned long long avail = (r->pos < r->f->size) ? r->f->size - r->pos : 0;
    DWORD take = (avail < n) ? (DWORD)avail : n;
    memcpy(buf, r->f->data + r->pos, take);
    r->pos += take;
    if (read) *read = take;
    return TRUE;
}

typedef DWORD (WINAPI *PFN_SetFilePointer)(HANDLE, LONG, PLONG, DWORD);
static PFN_SetFilePointer Real_SetFilePointer = NULL;
static DWORD WINAPI Hook_SetFilePointer(HANDLE h, LONG dist, PLONG distHi, DWORD method) {
    RAMH *r = ram_h(h);
    if (!r) return Real_SetFilePointer(h, dist, distHi, method);
    cfm_log(L"RAM SetFilePointer h=%08lx dist=%ld method=%lu", (unsigned long)h, (long)dist, (unsigned long)method);
    long long d = dist; if (distHi) d |= ((long long)(*distHi)) << 32;
    long long base = (method == FILE_END) ? (long long)r->f->size
                   : (method == FILE_CURRENT) ? (long long)r->pos : 0;
    long long np = base + d;
    if (np < 0) { SetLastError(ERROR_NEGATIVE_SEEK); return INVALID_SET_FILE_POINTER; }
    r->pos = (unsigned long long)np;
    if (distHi) *distHi = (LONG)(r->pos >> 32);
    return (DWORD)r->pos;
}

typedef BOOL (WINAPI *PFN_SetFilePointerEx)(HANDLE, LARGE_INTEGER, PLARGE_INTEGER, DWORD);
static PFN_SetFilePointerEx Real_SetFilePointerEx = NULL;
static BOOL WINAPI Hook_SetFilePointerEx(HANDLE h, LARGE_INTEGER dist, PLARGE_INTEGER neu, DWORD method) {
    RAMH *r = ram_h(h);
    if (!r) return Real_SetFilePointerEx(h, dist, neu, method);
    long long base = (method == FILE_END) ? (long long)r->f->size
                   : (method == FILE_CURRENT) ? (long long)r->pos : 0;
    long long np = base + dist.QuadPart;
    if (np < 0) { SetLastError(ERROR_NEGATIVE_SEEK); return FALSE; }
    r->pos = (unsigned long long)np;
    if (neu) neu->QuadPart = np;
    return TRUE;
}

typedef BOOL (WINAPI *PFN_GetFileSizeEx)(HANDLE, PLARGE_INTEGER);
static PFN_GetFileSizeEx Real_GetFileSizeEx = NULL;
static BOOL WINAPI Hook_GetFileSizeEx(HANDLE h, PLARGE_INTEGER sz) {
    RAMH *r = ram_h(h);
    if (!r) return Real_GetFileSizeEx(h, sz);
    cfm_log(L"RAM GetFileSizeEx h=%08lx size=%lu", (unsigned long)h, (unsigned long)r->f->size);
    if (sz) sz->QuadPart = (long long)r->f->size;
    return TRUE;
}

typedef DWORD (WINAPI *PFN_GetFileSize)(HANDLE, LPDWORD);
static PFN_GetFileSize Real_GetFileSize = NULL;
static DWORD WINAPI Hook_GetFileSize(HANDLE h, LPDWORD hi) {
    RAMH *r = ram_h(h);
    if (!r) return Real_GetFileSize(h, hi);
    cfm_log(L"RAM GetFileSize h=%08lx size=%lu", (unsigned long)h, (unsigned long)r->f->size);
    if (hi) *hi = (DWORD)(r->f->size >> 32);
    return (DWORD)r->f->size;
}

typedef DWORD (WINAPI *PFN_GetFileType)(HANDLE);
static PFN_GetFileType Real_GetFileType = NULL;
static DWORD WINAPI Hook_GetFileType(HANDLE h) {
    RAMH *r = ram_h(h);
    if (r) { cfm_log(L"RAM GetFileType h=%08lx -> FILE_TYPE_DISK", (unsigned long)h); return 0x0001; }
    return Real_GetFileType(h);
}
typedef BOOL (WINAPI *PFN_GetFileInformationByHandle)(HANDLE, LPBY_HANDLE_FILE_INFORMATION);
static PFN_GetFileInformationByHandle Real_GetFileInformationByHandle = NULL;
static BOOL WINAPI Hook_GetFileInformationByHandle(HANDLE h, LPBY_HANDLE_FILE_INFORMATION info) {
    RAMH *r = ram_h(h);
    if (!r) return Real_GetFileInformationByHandle(h, info);
    cfm_log(L"RAM GetFileInformationByHandle h=%08lx size=%lu", (unsigned long)h, (unsigned long)r->f->size);
    if (info) {
        memset(info, 0, sizeof *info);
        info->dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
        info->nFileSizeLow = (DWORD)r->f->size;
        info->nFileSizeHigh = (DWORD)(r->f->size >> 32);
        info->nNumberOfLinks = 1;
    }
    return TRUE;
}
typedef BOOL (WINAPI *PFN_CloseHandle)(HANDLE);
static PFN_CloseHandle Real_CloseHandle = NULL;
static BOOL WINAPI Hook_CloseHandle(HANDLE h) {
    RAMH *r = ram_h(h);
    if (!r) return Real_CloseHandle(h);
    cfm_log(L"RAM CloseHandle h=%08lx", (unsigned long)h);
    r->active = 0;
    return TRUE;
}

/* ---------------- diagnostic: CreateFileMapping trace ----------------
 * Gated behind ZBOX_VFS_DBG (off by default) and capped, because the engine
 * issues CreateFileMapping at a very high rate and an ungated trace filled a
 * 1.7 GB log in minutes. Set ZBOX_VFS_DBG=1 in the launching environment to
 * capture a bounded trace for debugging. */
static int g_cfmlog_busy = 0;
static int g_cfmdbg = 0;
static long g_cfmlog_lines = 0;
#define CFMLOG_MAX_LINES 300000
static void cfm_log(const wchar_t *fmt, ...) {
    if (!g_cfmdbg) return;
    if (g_cfmlog_lines >= CFMLOG_MAX_LINES) return;
    if (g_cfmlog_busy) return;
    g_cfmlog_busy = 1;
    g_cfmlog_lines++;
    wchar_t path[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, path);
    if (tn && tn < MAX_PATH) {
        trim_slash(path);
        wchar_t full[MAX_PATH * 2];
        wsprintfW(full, L"%s\\7zbox_cfm_dbg.txt", path);
        HANDLE h = CreateFileW(full, FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            wchar_t line[1024];
            va_list ap; va_start(ap, fmt); wvsprintfW(line, fmt, ap); va_end(ap);
            DWORD wr = 0;
            WriteFile(h, line, (DWORD)(wcslen(line) * 2), &wr, NULL);
            WriteFile(h, L"\r\n", 4, &wr, NULL);
            CloseHandle(h);
        }
    }
    g_cfmlog_busy = 0;
}

/* ---------------- CreateFileMappingW / A (ONRAM mmap) ----------------
 * The engine reads media (.mpg movies and similar) through
 * CreateFileMapping + MapViewOfFile. In ONRAM the file handle is a fake
 * RAM handle which the real CreateFileMappingW rejects, so the mapping
 * fails and the media never plays. Serve it with a pagefile-backed
 * section pre-filled with the RAM data: zero disk I/O (matches the ONRAM
 * no-residue model), and the returned section is a real handle, so the
 * app's MapViewOfFile / UnmapViewOfFile / CloseHandle work natively --
 * none of them need a hook. Named sections and any failure fall through
 * to the real function. */
typedef HANDLE (WINAPI *PFN_CreateFileMappingW)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCWSTR);
static PFN_CreateFileMappingW Real_CreateFileMappingW = NULL;
typedef HANDLE (WINAPI *PFN_CreateFileMappingA)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR);
static PFN_CreateFileMappingA Real_CreateFileMappingA = NULL;
typedef LPVOID (WINAPI *PFN_MapViewOfFile)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
static PFN_MapViewOfFile Real_MapViewOfFile = NULL;
typedef BOOL (WINAPI *PFN_UnmapViewOfFile)(LPCVOID);
static PFN_UnmapViewOfFile Real_UnmapViewOfFile = NULL;

/* Core: build a pagefile-backed section filled with the RAM file's data.
 * Returns NULL when not applicable or on failure (caller falls through). */
static HANDLE ram_mapping(RAMFILE *rf, LPSECURITY_ATTRIBUTES sa, DWORD maxHi, DWORD maxLo) {
    if (!rf || !Real_CreateFileMappingW || !Real_MapViewOfFile || !Real_UnmapViewOfFile) {
        cfm_log(L"  ram_mapping skip: rf=%08lx RealCFMW=%08lx MvOF=%08lx UnmapVOF=%08lx",
                (unsigned long)rf, (unsigned long)Real_CreateFileMappingW, (unsigned long)Real_MapViewOfFile, (unsigned long)Real_UnmapViewOfFile);
        return NULL;
    }
    unsigned long long sz = rf->size;
    DWORD lo = maxLo ? maxLo : (DWORD)sz;
    DWORD hi = maxHi ? maxHi : (DWORD)(sz >> 32);
    cfm_log(L"  ram_mapping: size=%lu hi=%lu lo=%lu", (unsigned long)sz, hi, lo);
    HANDLE sec = Real_CreateFileMappingW(INVALID_HANDLE_VALUE, sa, PAGE_READWRITE, hi, lo, NULL);
    if (!sec) { cfm_log(L"  ram_mapping: CreateFileMappingW(INVALID) FAILED err=%lu", (unsigned long)GetLastError()); return NULL; }
    LPVOID v = Real_MapViewOfFile(sec, FILE_MAP_WRITE | FILE_MAP_READ, 0, 0, 0);
    if (v) {
        unsigned long long fill = sz < (unsigned long long)lo ? sz : lo;
        if (fill) memcpy(v, rf->data, (size_t)fill);
        Real_UnmapViewOfFile(v);
        cfm_log(L"  ram_mapping: filled %lu bytes -> ok", (unsigned long)fill);
        return sec;
    }
    cfm_log(L"  ram_mapping: MapViewOfFile FAILED err=%lu", (unsigned long)GetLastError());
    Real_CloseHandle(sec);
    return NULL;
}

static HANDLE WINAPI Hook_CreateFileMappingW(HANDLE hFile, LPSECURITY_ATTRIBUTES sa, DWORD prot,
                                             DWORD maxHi, DWORD maxLo, LPCWSTR name) {
    RAMH *r = ram_h(hFile);
    if (!name || r)
        cfm_log(L"CFMW hFile=%08lx ram=%d name=%d maxHi=%08lx maxLo=%08lx caller=%08lx Real=%08lx",
                (unsigned long)hFile, r ? 1 : 0, name ? 1 : 0, maxHi, maxLo,
                (unsigned long)__builtin_return_address(0), (unsigned long)Real_CreateFileMappingW);
    if (r && !name) {
        HANDLE sec = ram_mapping(r->f, sa, maxHi, maxLo);
        if (sec) { cfm_log(L"CFMW -> ram section %08lx", (unsigned long)sec); return sec; }
    }
    if (!Real_CreateFileMappingW) { cfm_log(L"CFMW !! Real_CreateFileMappingW is NULL"); return NULL; }
    {
        HANDLE ret = Real_CreateFileMappingW(hFile, sa, prot, maxHi, maxLo, name);
        if (r) cfm_log(L"CFMW fallthrough -> %08lx err=%lu", (unsigned long)ret, (unsigned long)GetLastError());
        return ret;
    }
}

static HANDLE WINAPI Hook_CreateFileMappingA(HANDLE hFile, LPSECURITY_ATTRIBUTES sa, DWORD prot,
                                             DWORD maxHi, DWORD maxLo, LPCSTR name) {
    RAMH *r = ram_h(hFile);
    if (!name || r)
        cfm_log(L"CFMA hFile=%08lx ram=%d name=%d maxHi=%08lx maxLo=%08lx caller=%08lx Real=%08lx",
                (unsigned long)hFile, r ? 1 : 0, name ? 1 : 0, maxHi, maxLo,
                (unsigned long)__builtin_return_address(0), (unsigned long)Real_CreateFileMappingA);
    if (r && !name) {
        HANDLE sec = ram_mapping(r->f, sa, maxHi, maxLo);
        if (sec) { cfm_log(L"CFMA -> ram section %08lx", (unsigned long)sec); return sec; }
    }
    if (!Real_CreateFileMappingA) { cfm_log(L"CFMA !! Real_CreateFileMappingA is NULL"); return NULL; }
    {
        HANDLE ret = Real_CreateFileMappingA(hFile, sa, prot, maxHi, maxLo, name);
        if (r) cfm_log(L"CFMA fallthrough -> %08lx err=%lu", (unsigned long)ret, (unsigned long)GetLastError());
        return ret;
    }
}

/* ---------------- CreateFileW ---------------- */
/* True if the path ends in a movie/archive extension (debug tracing only). */
static int path_is_media(const wchar_t *p) {
    if (!p) return 0;
    static const wchar_t *exts[] = { L".mpg", L".mpeg", L".mov", L".wmv", L".avi", L".mp4", L".arc", NULL };
    size_t pl = wcslen(p);
    for (int i = 0; exts[i]; i++) {
        size_t el = wcslen(exts[i]);
        if (pl >= el && _wcsicmp(p + pl - el, exts[i]) == 0) return 1;
    }
    return 0;
}
static int path_is_dll(const wchar_t *p) {
    if (!p) return 0;
    size_t pl = wcslen(p);
    return pl >= 4 && _wcsicmp(p + pl - 4, L".dll") == 0;
}
/* Write-only / delete-only opens stay on disk. mfplat movie opens are
 * GENERIC_READ|GENERIC_WRITE and must still be served from RAM. */
static int access_is_write_only(DWORD access) {
    int wr = (access & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) != 0;
    int rd = (access & (GENERIC_READ | FILE_READ_DATA | FILE_READ_ATTRIBUTES)) != 0;
    return wr && !rd;
}
typedef HANDLE (WINAPI *PFN_CreateFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static PFN_CreateFileW Real_CreateFileW = NULL;
static __thread int g_cfwDepth = 0;
static HANDLE WINAPI Hook_CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                                       DWORD disp, DWORD flags, HANDLE templ) {
    /* A hook probe (FindFirstFileW/GetFileAttributesW) can re-enter this
     * function through either the kernel32 or kernelbase detour. Passing that
     * nested open back through the hook makes an exclusive save open collide
     * with itself and return ERROR_ACCESS_DENIED, which the engine reports as
     * a bogus "disk full". Thread-local so the guard survives both detours. */
    if (g_cfwDepth) return Real_CreateFileW(name, access, share, sa, disp, flags, templ);
    g_cfwDepth++;
    if (g_onram && name && !access_is_write_only(access) &&
        (disp == OPEN_EXISTING || disp == OPEN_ALWAYS)) {
        RAMFILE *rf = ram_find(name);
        if (path_is_media(name))
            cfm_log(L"CFW media open path=%ls ram=%d disp=%lu acc=%08lx",
                    name, rf ? 1 : 0, (unsigned long)disp, (unsigned long)access);
        if (rf && !path_is_dll(name)) {
            HANDLE rh = ram_open(rf);
            g_cfwDepth--;
            return rh;
        }
    }
    wchar_t alt[MAX_PATH * 2];
    if (name && should_redirect(name, alt, MAX_PATH * 2)) name = alt;
    HANDLE h = Real_CreateFileW(name, access, share, sa, disp, flags, templ);
    /* exeDir read-only: a create/write that fails is retried under the save dir,
     * so the app's new files still land somewhere writable and are found again
     * on the next run (redir_save). */
    if (h == INVALID_HANDLE_VALUE && g_saveLen && name &&
        (disp == CREATE_ALWAYS || disp == CREATE_NEW || disp == OPEN_ALWAYS) &&
        (access & (GENERIC_WRITE | FILE_APPEND_DATA))) {
        size_t n = wcslen(name);
        if (n > g_exeLen && _wcsnicmp(name, g_exeDir, g_exeLen) == 0 &&
            (name[g_exeLen] == L'\\' || name[g_exeLen] == L'/')) {
            wchar_t sp[MAX_PATH * 2];
            wsprintfW(sp, L"%s%s", g_saveDir, name + g_exeLen);
            wchar_t parent[MAX_PATH * 2];
            wcsncpy(parent, sp, MAX_PATH * 2 - 1); parent[MAX_PATH * 2 - 1] = 0;
            wchar_t *ps = wcsrchr(parent, L'\\');
            if (ps) { *ps = 0; CreateDirectoryW(parent, NULL); }
            h = Real_CreateFileW(sp, access, share, sa, disp, flags, templ);
        }
    }
    g_cfwDepth--;
    return h;
}

/* ---------------- CreateFileA (ANSI) ---------------- */
typedef HANDLE (WINAPI *PFN_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static PFN_CreateFileA Real_CreateFileA = NULL;
static HANDLE WINAPI Hook_CreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                                       DWORD disp, DWORD flags, HANDLE templ) {
    wchar_t w[MAX_PATH * 2]; w[0] = 0;
    if (name) MultiByteToWideChar(CP_ACP, 0, name, -1, w, MAX_PATH * 2);
    if (g_onram && w[0] && !access_is_write_only(access) &&
        (disp == OPEN_EXISTING || disp == OPEN_ALWAYS)) {
        RAMFILE *rf = ram_find(w);
        if (path_is_media(w))
            cfm_log(L"CFA media open path=%ls ram=%d disp=%lu acc=%08lx",
                    w, rf ? 1 : 0, (unsigned long)disp, (unsigned long)access);
        if (rf && !path_is_dll(w)) return ram_open(rf);
    }
    wchar_t alt[MAX_PATH * 2];
    if (w[0] && should_redirect(w, alt, MAX_PATH * 2)) {
        char aalt[MAX_PATH * 2];
        WideCharToMultiByte(CP_ACP, 0, alt, -1, aalt, MAX_PATH * 2, NULL, NULL);
        return Real_CreateFileA(aalt, access, share, sa, disp, flags, templ);
    }
    return Real_CreateFileA(name, access, share, sa, disp, flags, templ);
}

/* ---------------- GetFileAttributesW / ExW ---------------- */
static DWORD WINAPI Hook_GetFileAttributesW(LPCWSTR name) {
    DWORD a = Real_GetFileAttributesW(name);
    if (a != INVALID_FILE_ATTRIBUTES) return a;
    if (g_onram && name && ram_find(name)) return FILE_ATTRIBUTE_NORMAL;
    wchar_t alt[MAX_PATH * 2];
    if (name && redir(name, alt, MAX_PATH * 2)) return Real_GetFileAttributesW(alt);
    return a;
}

typedef BOOL (WINAPI *PFN_GetFileAttributesExW)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
static PFN_GetFileAttributesExW Real_GetFileAttributesExW = NULL;
static BOOL WINAPI Hook_GetFileAttributesExW(LPCWSTR name, GET_FILEEX_INFO_LEVELS lvl, LPVOID info) {
    if (Real_GetFileAttributesExW(name, lvl, info)) return TRUE;
    if (g_onram && name && lvl == GetFileExInfoStandard) {
        RAMFILE *rf = ram_find(name);
        if (rf) {
            WIN32_FILE_ATTRIBUTE_DATA *d = (WIN32_FILE_ATTRIBUTE_DATA *)info;
            memset(d, 0, sizeof *d);
            d->dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
            d->nFileSizeLow = (DWORD)rf->size;
            d->nFileSizeHigh = (DWORD)(rf->size >> 32);
            return TRUE;
        }
    }
    wchar_t alt[MAX_PATH * 2];
    if (name && redir(name, alt, MAX_PATH * 2)) return Real_GetFileAttributesExW(alt, lvl, info);
    return FALSE;
}

/* ---------------- DeleteFileW / MoveFileW / MoveFileExW / CopyFileW ---------------- */
typedef BOOL (WINAPI *PFN_DeleteFileW)(LPCWSTR);
static PFN_DeleteFileW Real_DeleteFileW = NULL;
static BOOL WINAPI Hook_DeleteFileW(LPCWSTR name) {
    wchar_t alt[MAX_PATH * 2];
    if (name && should_redirect(name, alt, MAX_PATH * 2)) name = alt;
    BOOL r = Real_DeleteFileW(name);
    pc_clear(); /* a dataDir file may be gone; drop stale probe results */
    return r;
}

typedef BOOL (WINAPI *PFN_MoveFileW)(LPCWSTR, LPCWSTR);
static PFN_MoveFileW Real_MoveFileW = NULL;
static BOOL WINAPI Hook_MoveFileW(LPCWSTR from, LPCWSTR to) {
    wchar_t a1[MAX_PATH * 2], a2[MAX_PATH * 2];
    if (from && should_redirect(from, a1, MAX_PATH * 2)) from = a1;
    if (to && should_redirect(to, a2, MAX_PATH * 2)) to = a2;
    BOOL r = Real_MoveFileW(from, to);
    pc_clear();
    return r;
}

typedef BOOL (WINAPI *PFN_MoveFileExW)(LPCWSTR, LPCWSTR, DWORD);
static PFN_MoveFileExW Real_MoveFileExW = NULL;
static BOOL WINAPI Hook_MoveFileExW(LPCWSTR from, LPCWSTR to, DWORD fl) {
    wchar_t a1[MAX_PATH * 2], a2[MAX_PATH * 2];
    if (from && should_redirect(from, a1, MAX_PATH * 2)) from = a1;
    if (to && should_redirect(to, a2, MAX_PATH * 2)) to = a2;
    BOOL r = Real_MoveFileExW(from, to, fl);
    pc_clear();
    return r;
}

typedef BOOL (WINAPI *PFN_CopyFileW)(LPCWSTR, LPCWSTR, BOOL);
static PFN_CopyFileW Real_CopyFileW = NULL;
static BOOL WINAPI Hook_CopyFileW(LPCWSTR from, LPCWSTR to, BOOL fail) {
    wchar_t a1[MAX_PATH * 2], a2[MAX_PATH * 2];
    if (from && should_redirect(from, a1, MAX_PATH * 2)) from = a1;
    if (to && should_redirect(to, a2, MAX_PATH * 2)) to = a2;
    BOOL r = Real_CopyFileW(from, to, fail);
    pc_clear();
    return r;
}

/* ---------------- FindFirstFileW / ExW (merge dataDir + exeDir listings) ---------------- */
typedef struct { int active; HANDLE hD, hE; wchar_t patE[MAX_PATH * 2]; wchar_t dir[MAX_PATH * 2]; wchar_t wild[MAX_PATH]; int phase; int ramIdx; } MERGE;
static MERGE g_merges[64];

static MERGE *merge_new(void) {
    for (int i = 0; i < 64; i++) if (!g_merges[i].active) {
        memset(&g_merges[i], 0, sizeof(MERGE));
        g_merges[i].active = 1;
        return &g_merges[i];
    }
    return NULL;
}
/* The caller holds the MERGE* we returned, so match on the pointer itself. */
static MERGE *merge_from(HANDLE h) {
    for (int i = 0; i < 64; i++) if (g_merges[i].active && h == (HANDLE)&g_merges[i]) return &g_merges[i];
    return NULL;
}

typedef HANDLE (WINAPI *PFN_FindFirstFileW)(LPCWSTR, LPWIN32_FIND_DATAW);
static PFN_FindFirstFileW Real_FindFirstFileW = NULL;
typedef BOOL (WINAPI *PFN_FindNextFileW)(HANDLE, LPWIN32_FIND_DATAW);
static PFN_FindNextFileW Real_FindNextFileW = NULL;
typedef BOOL (WINAPI *PFN_FindClose)(HANDLE);
static PFN_FindClose Real_FindClose = NULL;

/* Skip a dataDir entry whose same-named file also exists in exeDir (exeDir wins
 * for the merged view, e.g. a save that shadows a packed file). */
static int dup_in_exe(MERGE *m, const wchar_t *name) {
    wchar_t p[MAX_PATH * 2];
    wsprintfW(p, m->patE, name); /* patE holds the exeDir dir prefix */
    return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES;
}

/* Fill a find entry from an ONRAM file (name is the final path component). */
static void ram_fill(RAMFILE *rf, LPWIN32_FIND_DATAW fd) {
    memset(fd, 0, sizeof *fd);
    fd->dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
    fd->nFileSizeLow = (DWORD)rf->size;
    fd->nFileSizeHigh = (DWORD)(rf->size >> 32);
    const wchar_t *base = wcsrchr(rf->name, L'\\');
    base = base ? base + 1 : rf->name;
    wcsncpy(fd->cFileName, base, MAX_PATH - 1);
}

/* Next ONRAM file whose parent directory is `dir` and that is not already on disk. */
static int ram_next(MERGE *m, LPWIN32_FIND_DATAW fd) {
    while (m->ramIdx < g_ramCount) {
        RAMFILE *rf = &g_ram[m->ramIdx++];
        wchar_t full[MAX_PATH * 2];
        wsprintfW(full, L"%s\\%s", g_exeDir, rf->name);
        wchar_t parent[MAX_PATH * 2];
        wcsncpy(parent, full, MAX_PATH * 2 - 1); parent[MAX_PATH * 2 - 1] = 0;
        wchar_t *ps = wcsrchr(parent, L'\\');
        if (ps) *ps = 0;
        if (_wcsicmp(parent, m->dir) != 0) continue;
        if (GetFileAttributesW(full) != INVALID_FILE_ATTRIBUTES) continue;
        ram_fill(rf, fd);
        return 1;
    }
    return 0;
}

static HANDLE WINAPI Hook_FindFirstFileW(LPCWSTR pat, LPWIN32_FIND_DATAW fd) {
    wchar_t alt[MAX_PATH * 2];
    int isData = pat && redir(pat, alt, MAX_PATH * 2);
    if (!isData) return Real_FindFirstFileW(pat, fd);
    MERGE *m = merge_new();
    if (!m) return Real_FindFirstFileW(pat, fd);
    /* remember the exeDir directory prefix so dup_in_exe can test names */
    const wchar_t *sl = wcsrchr(alt, L'\\');
    if (sl) {
        wchar_t dir[MAX_PATH * 2];
        size_t dl = (size_t)(sl - alt);
        if (dl >= MAX_PATH * 2) dl = MAX_PATH * 2 - 1;
        wcsncpy(dir, alt, dl); dir[dl] = 0;
        wsprintfW(m->patE, L"%s\\%%s", dir);
        wcsncpy(m->dir, dir, MAX_PATH * 2 - 1); m->dir[MAX_PATH * 2 - 1] = 0;
        /* Keep the caller's wildcard. Replacing it with "*" hides archives
         * such as data05???.arc behind the first unrelated dataDir entry. */
        wcsncpy(m->wild, sl + 1, MAX_PATH - 1); m->wild[MAX_PATH - 1] = 0;
    }
    m->ramIdx = 0;
    m->hD = Real_FindFirstFileW(pat, fd);
    m->hE = INVALID_HANDLE_VALUE;
    m->phase = 0;
    if (m->hD == INVALID_HANDLE_VALUE) {
        /* nothing in dataDir: list exeDir, then append ONRAM files */
        m->hE = Real_FindFirstFileW(alt, fd);
        if (m->hE != INVALID_HANDLE_VALUE) { m->phase = 1; return (HANDLE)m; }
        m->phase = 2;
        if (ram_next(m, fd)) return (HANDLE)m;
        m->active = 0;
        return INVALID_HANDLE_VALUE;
    }
    if (dup_in_exe(m, fd->cFileName)) {
        /* advance to a non-duplicate before returning */
        while (Real_FindNextFileW(m->hD, fd)) { if (!dup_in_exe(m, fd->cFileName)) return (HANDLE)m; }
        Real_FindClose(m->hD); m->hD = INVALID_HANDLE_VALUE; m->phase = 1;
        m->hE = Real_FindFirstFileW(alt, fd);
        if (m->hE == INVALID_HANDLE_VALUE) { m->active = 0; return INVALID_HANDLE_VALUE; }
    }
    return (HANDLE)m;
}

static BOOL WINAPI Hook_FindNextFileW(HANDLE h, LPWIN32_FIND_DATAW fd) {
    MERGE *m = merge_from(h);
    if (!m) return Real_FindNextFileW(h, fd);
    if (m->phase == 0) {
        while (Real_FindNextFileW(m->hD, fd)) { if (!dup_in_exe(m, fd->cFileName)) return TRUE; }
        Real_FindClose(m->hD); m->hD = INVALID_HANDLE_VALUE; m->phase = 1;
        /* Continue with the original wildcard, not every file in exeDir. */
        wchar_t pat[MAX_PATH * 2];
        wsprintfW(pat, m->patE, m->wild[0] ? m->wild : L"*");
        m->hE = Real_FindFirstFileW(pat, fd);
        if (m->hE != INVALID_HANDLE_VALUE) return TRUE;
        m->phase = 2;
        return ram_next(m, fd) ? TRUE : FALSE;
    }
    if (m->phase == 1) {
        if (Real_FindNextFileW(m->hE, fd)) return TRUE;
        m->phase = 2;
    }
    return ram_next(m, fd) ? TRUE : FALSE;
}

typedef HANDLE (WINAPI *PFN_FindFirstFileExW)(LPCWSTR, int, LPVOID, int, LPVOID, DWORD);
static PFN_FindFirstFileExW Real_FindFirstFileExW = NULL;
static HANDLE WINAPI Hook_FindFirstFileExW(LPCWSTR pat, int lvl, LPVOID fd, int op, LPVOID filt, DWORD fl) {
    if (!Real_FindFirstFileExW) return INVALID_HANDLE_VALUE;
    return Real_FindFirstFileExW(pat, lvl, fd, op, filt, fl);
}

static BOOL WINAPI Hook_FindClose(HANDLE h) {
    MERGE *m = merge_from(h);
    if (!m) return Real_FindClose(h);
    if (m->hD && m->hD != INVALID_HANDLE_VALUE) Real_FindClose(m->hD);
    if (m->hE && m->hE != INVALID_HANDLE_VALUE) Real_FindClose(m->hE);
    m->active = 0;
    return TRUE;
}

/* ---------------- ntdll native file APIs (ONRAM DLL loading) ----------------
 * The PE loader (ntdll LdrLoadDll) opens DLLs through the native API
 * (NtCreateFile / NtOpenFile / NtQueryAttributesFile), which bypass the
 * kernel32/kernelbase hooks above. In ONRAM a packed DLL exists only in the
 * RAM table, so the loader's open fails and LoadLibrary returns error 126.
 * These hooks serve RAM files to the loader:
 *   - NtQueryAttributesFile: report existence + size for a RAM file.
 *   - NtCreateFile / NtOpenFile: materialise the RAM data into a
 *     delete-on-close temp file and open that, returning a real handle so
 *     the loader can NtCreateSection / NtMapViewOfSection it. The mapped
 *     section keeps the temp file alive; it disappears when the DLL is
 *     unloaded. Non-RAM paths fall through to the real ntdll function. */
typedef LONG NTSTATUS_ZB;
#define STATUS_SUCCESS_ZB ((NTSTATUS_ZB)0)
#define STATUS_OBJECT_NAME_NOT_FOUND_ZB ((NTSTATUS_ZB)0xC0000034L)

/* Optional diagnostic log (set ZBOX_VFS_DBG=1). Appends one line per event.
 * Re-entrancy guard: vfs_log opens the log with CreateFileW, which routes
 * through the hooked NtCreateFile, which calls vfs_log again -> infinite
 * recursion / stack overflow without this guard. */
static int g_vfsdbg = 0;
static int g_vfslog_busy = 0;
static void vfs_log(const wchar_t *fmt, ...)
{
    if (!g_vfsdbg || g_vfslog_busy) return;
    g_vfslog_busy = 1;
    wchar_t path[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, path);
    if (tn == 0 || tn >= MAX_PATH) return;
    trim_slash(path);
    wchar_t full[MAX_PATH * 2];
    wsprintfW(full, L"%s\\7zbox_vfs_dbg.txt", path);
    HANDLE h = CreateFileW(full, FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    wchar_t line[1024];
    va_list ap; va_start(ap, fmt); wvsprintfW(line, fmt, ap); va_end(ap);
    wcscat(line, L"\r\n");
    DWORD wr = 0; WriteFile(h, line, (DWORD)(wcslen(line) * sizeof(wchar_t)), &wr, NULL);
    CloseHandle(h);
    g_vfslog_busy = 0;
}

typedef struct _UNICODE_STRING_ZB {
    USHORT Length; USHORT MaximumLength; PWSTR Buffer;
} UNICODE_STRING_ZB;
typedef struct _OBJECT_ATTRIBUTES_ZB {
    ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ZB *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_ZB;
typedef struct _IO_STATUS_BLOCK_ZB { NTSTATUS_ZB Status; ULONG_PTR Information; } IO_STATUS_BLOCK_ZB;
typedef struct _FILE_BASIC_INFORMATION_ZB {
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    ULONG FileAttributes; ULONG _pad;
} FILE_BASIC_INFORMATION_ZB;

typedef NTSTATUS_ZB (NTAPI *PFN_NtQueryAttributesFile)(
    OBJECT_ATTRIBUTES_ZB *, FILE_BASIC_INFORMATION_ZB *);
typedef NTSTATUS_ZB (NTAPI *PFN_NtCreateFile)(
    PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ZB *, IO_STATUS_BLOCK_ZB *,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS_ZB (NTAPI *PFN_NtOpenFile)(
    PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ZB *, IO_STATUS_BLOCK_ZB *,
    ULONG, ULONG);

static PFN_NtQueryAttributesFile Real_NtQueryAttributesFile = NULL;
static PFN_NtCreateFile Real_NtCreateFile = NULL;
static PFN_NtOpenFile Real_NtOpenFile = NULL;

typedef NTSTATUS_ZB (NTAPI *PFN_NtQueryVolumeInformationFile)(
    HANDLE, IO_STATUS_BLOCK_ZB *, PVOID, ULONG, ULONG);
static PFN_NtQueryVolumeInformationFile Real_NtQueryVolumeInformationFile = NULL;
typedef NTSTATUS_ZB (NTAPI *PFN_NtQueryInformationFile)(
    HANDLE, IO_STATUS_BLOCK_ZB *, PVOID, ULONG, ULONG);
static PFN_NtQueryInformationFile Real_NtQueryInformationFile = NULL;
typedef NTSTATUS_ZB (NTAPI *PFN_NtSetInformationFile)(
    HANDLE, IO_STATUS_BLOCK_ZB *, PVOID, ULONG, ULONG);
static PFN_NtSetInformationFile Real_NtSetInformationFile = NULL;
typedef NTSTATUS_ZB (NTAPI *PFN_NtReadFile)(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ZB *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
static PFN_NtReadFile Real_NtReadFile = NULL;
typedef NTSTATUS_ZB (NTAPI *PFN_NtCreateSection)(
    PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ZB *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
static PFN_NtCreateSection Real_NtCreateSection = NULL;

typedef struct _FILE_FS_DEVICE_INFORMATION_ZB {
    ULONG DeviceType;
    ULONG Characteristics;
} FILE_FS_DEVICE_INFORMATION_ZB;
typedef struct { LARGE_INTEGER AllocationSize, EndOfFile; ULONG NumberOfLinks; UCHAR DeletePending, Directory; USHORT _pad; } FILE_STANDARD_INFORMATION_ZB;
typedef struct { LARGE_INTEGER CurrentByteOffset; } FILE_POSITION_INFORMATION_ZB;
typedef struct { LARGE_INTEGER AllocationSize; } FILE_ALLOCATION_INFORMATION_ZB;
typedef struct { LARGE_INTEGER EndOfFile; } FILE_END_OF_FILE_INFORMATION_ZB;
typedef struct { LARGE_INTEGER IndexNumber; } FILE_INTERNAL_INFORMATION_ZB;
typedef struct { ULONG EaSize; } FILE_EA_INFORMATION_ZB;
typedef struct { ULONG AccessFlags; } FILE_ACCESS_INFORMATION_ZB;
typedef struct { ULONG Mode; } FILE_MODE_INFORMATION_ZB;
typedef struct { ULONG AlignmentRequirement; } FILE_ALIGNMENT_INFORMATION_ZB;
typedef struct {
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    LARGE_INTEGER AllocationSize, EndOfFile; ULONG FileAttributes; ULONG _pad;
} FILE_NETWORK_OPEN_INFORMATION_ZB;
typedef struct {
    FILE_BASIC_INFORMATION_ZB Basic;
    FILE_STANDARD_INFORMATION_ZB Standard;
    LARGE_INTEGER IndexNumber;
    ULONG EaSize;
    ULONG AccessFlags;
    LARGE_INTEGER CurrentByteOffset;
    ULONG Mode;
    ULONG AlignmentRequirement;
    ULONG FileNameLength;
} FILE_ALL_INFORMATION_ZB;
typedef struct {
    LARGE_INTEGER TotalAllocationUnits, AvailableAllocationUnits;
    ULONG SectorsPerAllocationUnit, BytesPerSector;
} FILE_FS_SIZE_INFORMATION_ZB;
#define FileFsDeviceInformation_ZB 4
#define FileFsSizeInformation_ZB 3
#define FILE_DEVICE_DISK_ZB 7
#define STATUS_INFO_LENGTH_MISMATCH_ZB ((NTSTATUS_ZB)0xC0000004L)
#define STATUS_INVALID_INFO_CLASS_ZB ((NTSTATUS_ZB)0xC0000003L)
#define FIC_BASIC_ZB 4
#define FIC_STANDARD_ZB 5
#define FIC_INTERNAL_ZB 6
#define FIC_EA_ZB 7
#define FIC_ACCESS_ZB 8
#define FIC_NAME_ZB 9
#define FIC_POSITION_ZB 14
#define FIC_MODE_ZB 16
#define FIC_ALIGNMENT_ZB 17
#define FIC_ALL_ZB 18
#define FIC_ALLOCATION_ZB 19
#define FIC_EOF_ZB 20
#define FIC_NETWORKOPEN_ZB 34
#define FIC_VALIDLENGTH_ZB 39
#define FIC_DISPOSITION_ZB 13

/* Extract the wide path from an OBJECT_ATTRIBUTES. NT native paths carry a
 * "\??\X:\..." global-DOS-device prefix; strip it to get the Win32 form.
 * Only the "\??\" form is translated; other forms pass through unchanged. */
static int nt_obj_path(const OBJECT_ATTRIBUTES_ZB *oa, wchar_t *out, size_t outc) {
    if (!oa || !oa->ObjectName || !oa->ObjectName->Buffer) return 0;
    USHORT len = oa->ObjectName->Length;              /* bytes */
    size_t wlen = (size_t)len / sizeof(wchar_t);
    if (wlen == 0 || wlen >= outc) return 0;
    memcpy(out, oa->ObjectName->Buffer, len);
    out[wlen] = 0;
    if (wlen >= 4 && out[0] == L'\\' && out[1] == L'?' && out[2] == L'?' && out[3] == L'\\') {
        size_t rem = wlen - 4;
        memmove(out, out + 4, rem * sizeof(wchar_t));
        out[rem] = 0;
    }
    return 1;
}

/* Materialise a RAM file into a delete-on-close temp file and open it with
 * the caller's access/share. Returns a real handle, or NULL on failure.
 * The first handle stays open across the reopen so the file is not deleted
 * between create and open; the loader's handle (plus the mapped section)
 * then keeps it alive until the DLL is unloaded. */
static HANDLE ram_materialize(RAMFILE *rf, ACCESS_MASK access, ACCESS_MASK share) {
    wchar_t tmp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    if (tn == 0 || tn >= MAX_PATH) return NULL;
    trim_slash(tmp);
    wchar_t path[MAX_PATH * 2];
    wsprintfW(path, L"%s\\7zbox_dll_%lu_%u.tmp", tmp,
              (unsigned long)GetCurrentProcessId(), (unsigned)(rf - g_ram));
    HANDLE h1 = CreateFileW(path, GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (h1 == INVALID_HANDLE_VALUE) return NULL;
    DWORD wr = 0;
    BOOL ok = (rf->size == 0) ||
              WriteFile(h1, rf->data, (DWORD)rf->size, &wr, NULL);
    if (ok && rf->size != 0) FlushFileBuffers(h1);
    HANDLE h2 = INVALID_HANDLE_VALUE;
    if (ok)
        /* h1 is still open holding GENERIC_WRITE, so h2's share mode MUST
         * include FILE_SHARE_WRITE or the reopen fails with a sharing
         * violation. The temp file is an implementation detail; give it full
         * sharing so the loader's handle (and its mapped section) can open it. */
        h2 = CreateFileW(path, access ? access : GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING,
                         FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CloseHandle(h1);
    return (h2 == INVALID_HANDLE_VALUE) ? NULL : h2;
}

static NTSTATUS_ZB WINAPI Hook_NtQueryAttributesFile(OBJECT_ATTRIBUTES_ZB *oa,
                                                     FILE_BASIC_INFORMATION_ZB *fbi) {
    NTSTATUS_ZB st = Real_NtQueryAttributesFile(oa, fbi);
    if (st == STATUS_SUCCESS_ZB || !g_onram) return st;
    wchar_t p[MAX_PATH * 2];
    if (!nt_obj_path(oa, p, MAX_PATH * 2)) return st;
    RAMFILE *rf = ram_find(p);
    vfs_log(L"NtQueryAttributesFile path=%ls -> %ls", p, rf ? L"RAM" : L"miss");
    if (!rf || !fbi) return st;
    memset(fbi, 0, sizeof *fbi);
    fbi->FileAttributes = FILE_ATTRIBUTE_NORMAL;
    return STATUS_SUCCESS_ZB;
}

static HANDLE ram_serve_nt(RAMFILE *rf, const wchar_t *p, ACCESS_MASK access) {
    if (!rf || access_is_write_only(access)) return NULL;
    /* PE loader needs a real file for NtCreateSection of DLLs. Media and
     * other packed files stay as fake RAM handles so mfplat sees FILE_DEVICE_DISK. */
    if (path_is_dll(p)) {
        HANDLE h = ram_materialize(rf, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
        vfs_log(L"Nt serve DLL materialize %ls -> %ls", p, h ? L"ok" : L"NULL");
        return h;
    }
    HANDLE h = ram_open(rf);
    vfs_log(L"Nt serve RAM fake %ls -> %ls", p, h != INVALID_HANDLE_VALUE ? L"ok" : L"NULL");
    return (h == INVALID_HANDLE_VALUE) ? NULL : h;
}

static NTSTATUS_ZB WINAPI Hook_NtCreateFile(PHANDLE out, ACCESS_MASK access,
    OBJECT_ATTRIBUTES_ZB *oa, IO_STATUS_BLOCK_ZB *iosb, PLARGE_INTEGER alloc,
    ULONG attrs, ULONG share, ULONG disp, ULONG opts, PVOID ea, ULONG ealen) {
    if (g_onram && oa) {
        wchar_t p[MAX_PATH * 2];
        if (nt_obj_path(oa, p, MAX_PATH * 2)) {
            RAMFILE *rf = ram_find(p);
            vfs_log(L"NtCreateFile path=%ls -> %ls acc=%08lx", p, rf ? L"RAM" : L"miss", (unsigned long)access);
            if (rf) {
                HANDLE h = ram_serve_nt(rf, p, access);
                if (h) {
                    *out = h;
                    if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = 0; }
                    return STATUS_SUCCESS_ZB;
                }
            }
        }
    }
    return Real_NtCreateFile(out, access, oa, iosb, alloc, attrs, share, disp, opts, ea, ealen);
}

static NTSTATUS_ZB WINAPI Hook_NtOpenFile(PHANDLE out, ACCESS_MASK access,
    OBJECT_ATTRIBUTES_ZB *oa, IO_STATUS_BLOCK_ZB *iosb, ULONG share, ULONG opts) {
    if (g_onram && oa) {
        wchar_t p[MAX_PATH * 2];
        if (nt_obj_path(oa, p, MAX_PATH * 2)) {
            RAMFILE *rf = ram_find(p);
            vfs_log(L"NtOpenFile path=%ls -> %ls acc=%08lx", p, rf ? L"RAM" : L"miss", (unsigned long)access);
            if (rf) {
                HANDLE h = ram_serve_nt(rf, p, access);
                if (h) {
                    *out = h;
                    if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = 0; }
                    return STATUS_SUCCESS_ZB;
                }
            }
        }
    }
    return Real_NtOpenFile(out, access, oa, iosb, share, opts);
}

/* GetFileType() is NtQueryVolumeInformationFile(FileFsDeviceInformation).
 * mfplat queries the movie handle this way and rejects a fake RAM handle
 * unless DeviceType is FILE_DEVICE_DISK (same bug as ONRAMADV). */
static NTSTATUS_ZB WINAPI Hook_NtQueryVolumeInformationFile(HANDLE h,
    IO_STATUS_BLOCK_ZB *iosb, PVOID info, ULONG len, ULONG cls) {
    RAMH *r = ram_h(h);
    if (r) {
        vfs_log(L"NtQueryVolumeInformationFile ram h=%08lx cls=%lu len=%lu",
                (unsigned long)h, (unsigned long)cls, (unsigned long)len);
        if (cls == FileFsDeviceInformation_ZB) {
            if (len < sizeof(FILE_FS_DEVICE_INFORMATION_ZB))
                return STATUS_INFO_LENGTH_MISMATCH_ZB;
            FILE_FS_DEVICE_INFORMATION_ZB *d = (FILE_FS_DEVICE_INFORMATION_ZB *)info;
            d->DeviceType = FILE_DEVICE_DISK_ZB;
            d->Characteristics = 0;
            if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(*d); }
            return STATUS_SUCCESS_ZB;
        }
        if (cls == FileFsSizeInformation_ZB) {
            if (len < sizeof(FILE_FS_SIZE_INFORMATION_ZB))
                return STATUS_INFO_LENGTH_MISMATCH_ZB;
            FILE_FS_SIZE_INFORMATION_ZB *d = (FILE_FS_SIZE_INFORMATION_ZB *)info;
            memset(d, 0, sizeof *d);
            d->TotalAllocationUnits.QuadPart = 1;
            d->SectorsPerAllocationUnit = 1;
            d->BytesPerSector = 512;
            if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(*d); }
            return STATUS_SUCCESS_ZB;
        }
        return STATUS_INVALID_INFO_CLASS_ZB;
    }
    return Real_NtQueryVolumeInformationFile(h, iosb, info, len, cls);
}

static NTSTATUS_ZB WINAPI Hook_NtReadFile(HANDLE h, HANDLE ev, PVOID apc, PVOID apcCtx,
    IO_STATUS_BLOCK_ZB *iosb, PVOID buf, ULONG len, PLARGE_INTEGER off, PULONG key) {
    (void)ev; (void)apc; (void)apcCtx; (void)key;
    RAMH *r = ram_h(h);
    if (!r) return Real_NtReadFile(h, ev, apc, apcCtx, iosb, buf, len, off, key);
    unsigned long long pos = off ? (unsigned long long)off->QuadPart : r->pos;
    unsigned long long avail = (pos < r->f->size) ? r->f->size - pos : 0;
    ULONG take = (avail < len) ? (ULONG)avail : len;
    if (take && buf) memcpy(buf, r->f->data + pos, take);
    if (!off) r->pos = pos + take;
    if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = take; }
    return STATUS_SUCCESS_ZB;
}

static NTSTATUS_ZB WINAPI Hook_NtQueryInformationFile(HANDLE h, IO_STATUS_BLOCK_ZB *iosb,
    PVOID info, ULONG len, ULONG cls) {
    RAMH *r = ram_h(h);
    if (!r) return Real_NtQueryInformationFile(h, iosb, info, len, cls);
    unsigned long long sz = r->f->size;
    vfs_log(L"NtQueryInformationFile ram h=%08lx cls=%lu len=%lu", (unsigned long)h, (unsigned long)cls, (unsigned long)len);
    switch (cls) {
    case FIC_STANDARD_ZB: {
        if (len < sizeof(FILE_STANDARD_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        FILE_STANDARD_INFORMATION_ZB *si = (FILE_STANDARD_INFORMATION_ZB *)info;
        memset(si, 0, sizeof *si);
        si->AllocationSize.QuadPart = (LONGLONG)sz;
        si->EndOfFile.QuadPart = (LONGLONG)sz;
        si->NumberOfLinks = 1;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(*si); }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_POSITION_ZB: {
        if (len < sizeof(FILE_POSITION_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        ((FILE_POSITION_INFORMATION_ZB *)info)->CurrentByteOffset.QuadPart = (LONGLONG)r->pos;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(FILE_POSITION_INFORMATION_ZB); }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_ALLOCATION_ZB: {
        if (len < sizeof(FILE_ALLOCATION_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        ((FILE_ALLOCATION_INFORMATION_ZB *)info)->AllocationSize.QuadPart = (LONGLONG)sz;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(FILE_ALLOCATION_INFORMATION_ZB); }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_EOF_ZB:
    case FIC_VALIDLENGTH_ZB: {
        if (len < sizeof(FILE_END_OF_FILE_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        ((FILE_END_OF_FILE_INFORMATION_ZB *)info)->EndOfFile.QuadPart = (LONGLONG)sz;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(FILE_END_OF_FILE_INFORMATION_ZB); }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_NETWORKOPEN_ZB: {
        if (len < sizeof(FILE_NETWORK_OPEN_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        FILE_NETWORK_OPEN_INFORMATION_ZB *ni = (FILE_NETWORK_OPEN_INFORMATION_ZB *)info;
        memset(ni, 0, sizeof *ni);
        ni->AllocationSize.QuadPart = (LONGLONG)sz;
        ni->EndOfFile.QuadPart = (LONGLONG)sz;
        ni->FileAttributes = FILE_ATTRIBUTE_NORMAL;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(*ni); }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_BASIC_ZB: {
        if (len < sizeof(FILE_BASIC_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        FILE_BASIC_INFORMATION_ZB *bi = (FILE_BASIC_INFORMATION_ZB *)info;
        memset(bi, 0, sizeof *bi);
        bi->FileAttributes = FILE_ATTRIBUTE_NORMAL;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(*bi); }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_INTERNAL_ZB: {
        if (len < sizeof(FILE_INTERNAL_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        ((FILE_INTERNAL_INFORMATION_ZB *)info)->IndexNumber.QuadPart = (LONGLONG)(ULONG_PTR)h;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(FILE_INTERNAL_INFORMATION_ZB); }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_EA_ZB: {
        if (len < sizeof(FILE_EA_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        ((FILE_EA_INFORMATION_ZB *)info)->EaSize = 0;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(FILE_EA_INFORMATION_ZB); }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_ACCESS_ZB: {
        if (len < sizeof(FILE_ACCESS_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        ((FILE_ACCESS_INFORMATION_ZB *)info)->AccessFlags = GENERIC_READ | FILE_READ_DATA | FILE_READ_ATTRIBUTES;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(FILE_ACCESS_INFORMATION_ZB); }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_MODE_ZB: {
        if (len < sizeof(FILE_MODE_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        ((FILE_MODE_INFORMATION_ZB *)info)->Mode = 0;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(FILE_MODE_INFORMATION_ZB); }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_ALIGNMENT_ZB: {
        if (len < sizeof(FILE_ALIGNMENT_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        ((FILE_ALIGNMENT_INFORMATION_ZB *)info)->AlignmentRequirement = 0;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(FILE_ALIGNMENT_INFORMATION_ZB); }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_NAME_ZB: {
        if (len < 4) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        size_t nl = wcslen(r->f->name);
        ULONG *nlen = (ULONG *)info;
        *nlen = (ULONG)(nl * 2);
        ULONG copy = (ULONG)nl;
        if (4 + copy * 2 > len) copy = (len - 4) / 2;
        if (copy) memcpy((char *)info + 4, r->f->name, copy * 2);
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = 4 + copy * 2; }
        return STATUS_SUCCESS_ZB;
    }
    case FIC_ALL_ZB: {
        if (len < sizeof(FILE_ALL_INFORMATION_ZB)) return STATUS_INFO_LENGTH_MISMATCH_ZB;
        FILE_ALL_INFORMATION_ZB *ai = (FILE_ALL_INFORMATION_ZB *)info;
        memset(ai, 0, sizeof *ai);
        ai->Basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
        ai->Standard.AllocationSize.QuadPart = (LONGLONG)sz;
        ai->Standard.EndOfFile.QuadPart = (LONGLONG)sz;
        ai->Standard.NumberOfLinks = 1;
        ai->IndexNumber.QuadPart = (LONGLONG)(ULONG_PTR)h;
        ai->AccessFlags = GENERIC_READ | FILE_READ_DATA | FILE_READ_ATTRIBUTES;
        ai->CurrentByteOffset.QuadPart = (LONGLONG)r->pos;
        size_t nl = wcslen(r->f->name);
        ai->FileNameLength = (ULONG)(nl * 2);
        ULONG room = len - (ULONG)sizeof(FILE_ALL_INFORMATION_ZB);
        ULONG copy = (ULONG)(nl * 2);
        if (copy > room) copy = room;
        if (copy) memcpy((char *)ai + sizeof(FILE_ALL_INFORMATION_ZB), r->f->name, copy);
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = sizeof(*ai) + copy; }
        return STATUS_SUCCESS_ZB;
    }
    default:
        return STATUS_INVALID_INFO_CLASS_ZB;
    }
}

static NTSTATUS_ZB WINAPI Hook_NtSetInformationFile(HANDLE h, IO_STATUS_BLOCK_ZB *iosb,
    PVOID info, ULONG len, ULONG cls) {
    RAMH *r = ram_h(h);
    if (!r) return Real_NtSetInformationFile(h, iosb, info, len, cls);
    if (cls == FIC_POSITION_ZB && len >= sizeof(FILE_POSITION_INFORMATION_ZB)) {
        r->pos = (unsigned long long)((FILE_POSITION_INFORMATION_ZB *)info)->CurrentByteOffset.QuadPart;
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = 0; }
        return STATUS_SUCCESS_ZB;
    }
    if (cls == FIC_EOF_ZB || cls == FIC_VALIDLENGTH_ZB || cls == FIC_ALLOCATION_ZB || cls == FIC_DISPOSITION_ZB) {
        if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = 0; }
        return STATUS_SUCCESS_ZB;
    }
    if (iosb) { iosb->Status = STATUS_SUCCESS_ZB; iosb->Information = 0; }
    return STATUS_SUCCESS_ZB;
}

static NTSTATUS_ZB WINAPI Hook_NtCreateSection(PHANDLE out, ACCESS_MASK access,
    OBJECT_ATTRIBUTES_ZB *oa, PLARGE_INTEGER maxSize, ULONG prot, ULONG flags, HANDLE fileHandle) {
    (void)oa; (void)access; (void)prot; (void)flags;
    RAMH *r = ram_h(fileHandle);
    if (r) {
        DWORD hi = 0, lo = 0;
        if (maxSize) {
            unsigned long long sz = (unsigned long long)maxSize->QuadPart;
            lo = (DWORD)sz; hi = (DWORD)(sz >> 32);
        }
        HANDLE sec = ram_mapping(r->f, NULL, hi, lo);
        if (sec) {
            if (out) *out = sec;
            return STATUS_SUCCESS_ZB;
        }
    }
    return Real_NtCreateSection(out, access, oa, maxSize, prot, flags, fileHandle);
}

/* ---------------- install ---------------- */
static void hook_one(const wchar_t *mod, const char *name, LPVOID detour, LPVOID *orig) {
    HMODULE h = GetModuleHandleW(mod);
    if (!h) return;
    FARPROC p = GetProcAddress(h, name);
    if (!p) return;
    if (MH_CreateHook((LPVOID)p, detour, orig) == MH_OK) MH_EnableHook((LPVOID)p);
}

/* Mirror dataDir's directory tree into exeDir as empty folders. The engine
 * writes new files (saves) next to its module dir (exeDir); if a folder only
 * exists in dataDir the write fails with a bogus "disk full". Files are NOT
 * copied, so packed loose files stay virtual. */
static void mirror_dirs(const wchar_t *src, const wchar_t *dst) {
    wchar_t pat[MAX_PATH * 2];
    wsprintfW(pat, L"%s\\*", src);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        wchar_t s2[MAX_PATH * 2], d2[MAX_PATH * 2];
        wsprintfW(s2, L"%s\\%s", src, fd.cFileName);
        wsprintfW(d2, L"%s\\%s", dst, fd.cFileName);
        CreateDirectoryW(d2, NULL);
        mirror_dirs(s2, d2);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void install(void) {
    GetEnvironmentVariableW(L"ZBOX_DATADIR", g_dataDir, MAX_PATH);
    GetEnvironmentVariableW(L"ZBOX_EXEDIR", g_exeDir, MAX_PATH);
    GetEnvironmentVariableW(L"ZBOX_SAVEDIR", g_saveDir, MAX_PATH);
    {
        wchar_t dbg[8];
        if (GetEnvironmentVariableW(L"ZBOX_VFS_DBG", dbg, 8) > 0 && dbg[0] == L'1') g_vfsdbg = 1;
    }
    trim_slash(g_dataDir); trim_slash(g_exeDir); trim_slash(g_saveDir);
    g_exeLen = wcslen(g_exeDir);
    g_saveLen = wcslen(g_saveDir);
    g_onram = load_onram();
    /* Save folders are mirrored into the save dir when exeDir is read-only,
     * otherwise into exeDir as before. */
    if (g_exeLen && g_dataDir[0]) mirror_dirs(g_dataDir, g_saveLen ? g_saveDir : g_exeDir);
    /* ONRAM keeps files in memory, so mirror their parent directories into exeDir
     * as empty folders; otherwise a new file written into one fails ("disk full"). */
    if (g_onram && g_exeLen) {
        for (int i = 0; i < g_ramCount; i++) {
            wchar_t full[MAX_PATH * 2];
            wsprintfW(full, L"%s\\%s", g_exeDir, g_ram[i].name);
            for (wchar_t *p = full + g_exeLen + 1; *p; p++) if (*p == L'\\') {
                *p = 0; CreateDirectoryW(full, NULL); *p = L'\\';
            }
        }
    }
    if (g_exeLen == 0 || (g_dataDir[0] == 0 && !g_onram)) return;
    if (MH_Initialize() != MH_OK) return;
    {
        wchar_t dbg[8] = {0};
        if (GetEnvironmentVariableW(L"ZBOX_VFS_DBG", dbg, 8) > 0) g_cfmdbg = 1;
    }
    cfm_log(L"=== install: onram=%d ramCount=%d exeDir=%s", g_onram ? 1 : 0, g_ramCount, g_exeDir);
    /* kernelbase first, then kernel32. Modern 64-bit apps resolve the file APIs
     * from kernelbase directly, so hooking only kernel32 misses them. The
     * trampoline (Real_*) must come from kernelbase ONLY: kernel32's own
     * CreateFileW forwards into kernelbase, so a trampoline pointing at kernel32
     * would call straight back into the hooked kernelbase and recurse forever.
     * The kernel32 pass therefore adds a detour but must not overwrite Real_*. */
    const wchar_t *mods[2] = { L"kernelbase.dll", L"kernel32.dll" };
    for (int mi = 0; mi < 2; mi++) {
        const wchar_t *m = mods[mi];
        LPVOID *cap = (mi == 0) ? NULL : (LPVOID *)1;
        hook_one(m, "CreateFileW", (LPVOID)Hook_CreateFileW, cap ? NULL : (LPVOID *)&Real_CreateFileW);
        hook_one(m, "ReadFile", (LPVOID)Hook_ReadFile, cap ? NULL : (LPVOID *)&Real_ReadFile);
        hook_one(m, "SetFilePointer", (LPVOID)Hook_SetFilePointer, cap ? NULL : (LPVOID *)&Real_SetFilePointer);
        hook_one(m, "SetFilePointerEx", (LPVOID)Hook_SetFilePointerEx, cap ? NULL : (LPVOID *)&Real_SetFilePointerEx);
        hook_one(m, "GetFileSize", (LPVOID)Hook_GetFileSize, cap ? NULL : (LPVOID *)&Real_GetFileSize);
        hook_one(m, "GetFileSizeEx", (LPVOID)Hook_GetFileSizeEx, cap ? NULL : (LPVOID *)&Real_GetFileSizeEx);
        hook_one(m, "GetFileType", (LPVOID)Hook_GetFileType, cap ? NULL : (LPVOID *)&Real_GetFileType);
        hook_one(m, "GetFileInformationByHandle", (LPVOID)Hook_GetFileInformationByHandle, cap ? NULL : (LPVOID *)&Real_GetFileInformationByHandle);
        hook_one(m, "CloseHandle", (LPVOID)Hook_CloseHandle, cap ? NULL : (LPVOID *)&Real_CloseHandle);
        hook_one(m, "CreateFileA", (LPVOID)Hook_CreateFileA, cap ? NULL : (LPVOID *)&Real_CreateFileA);
        hook_one(m, "GetFileAttributesW", (LPVOID)Hook_GetFileAttributesW, cap ? NULL : (LPVOID *)&Real_GetFileAttributesW);
        hook_one(m, "GetFileAttributesExW", (LPVOID)Hook_GetFileAttributesExW, cap ? NULL : (LPVOID *)&Real_GetFileAttributesExW);
        hook_one(m, "DeleteFileW", (LPVOID)Hook_DeleteFileW, cap ? NULL : (LPVOID *)&Real_DeleteFileW);
        hook_one(m, "MoveFileW", (LPVOID)Hook_MoveFileW, cap ? NULL : (LPVOID *)&Real_MoveFileW);
        hook_one(m, "MoveFileExW", (LPVOID)Hook_MoveFileExW, cap ? NULL : (LPVOID *)&Real_MoveFileExW);
        hook_one(m, "CopyFileW", (LPVOID)Hook_CopyFileW, cap ? NULL : (LPVOID *)&Real_CopyFileW);
        hook_one(m, "FindFirstFileW", (LPVOID)Hook_FindFirstFileW, cap ? NULL : (LPVOID *)&Real_FindFirstFileW);
        if (mi == 0)
            hook_one(m, "FindFirstFileExW", (LPVOID)Hook_FindFirstFileExW, (LPVOID *)&Real_FindFirstFileExW);
        else if (!Real_FindFirstFileExW)
            hook_one(m, "FindFirstFileExW", (LPVOID)Hook_FindFirstFileExW, (LPVOID *)&Real_FindFirstFileExW);
        else
            hook_one(m, "FindFirstFileExW", (LPVOID)Hook_FindFirstFileExW, NULL);
        hook_one(m, "FindNextFileW", (LPVOID)Hook_FindNextFileW, cap ? NULL : (LPVOID *)&Real_FindNextFileW);
        hook_one(m, "FindClose", (LPVOID)Hook_FindClose, cap ? NULL : (LPVOID *)&Real_FindClose);
        /* CreateFileMappingW/A: kernelbase may not export the A entry point
         * (observed on Windows: RealCFMA stayed NULL while kernel32's detour
         * fired, so every CreateFileMappingA call returned NULL and D3D init
         * failed). If the kernelbase pass left Real_* NULL, capture the
         * trampoline from kernel32 instead. Safe: Real_* == NULL means
         * kernelbase's entry is NOT hooked, so kernel32's export cannot
         * forward into a hooked function (no recursion). */
        if (mi == 0) {
            hook_one(m, "CreateFileMappingW", (LPVOID)Hook_CreateFileMappingW, (LPVOID *)&Real_CreateFileMappingW);
            hook_one(m, "CreateFileMappingA", (LPVOID)Hook_CreateFileMappingA, (LPVOID *)&Real_CreateFileMappingA);
        } else {
            if (!Real_CreateFileMappingW)
                hook_one(m, "CreateFileMappingW", (LPVOID)Hook_CreateFileMappingW, (LPVOID *)&Real_CreateFileMappingW);
            else
                hook_one(m, "CreateFileMappingW", (LPVOID)Hook_CreateFileMappingW, NULL);
            if (!Real_CreateFileMappingA)
                hook_one(m, "CreateFileMappingA", (LPVOID)Hook_CreateFileMappingA, (LPVOID *)&Real_CreateFileMappingA);
            else
                hook_one(m, "CreateFileMappingA", (LPVOID)Hook_CreateFileMappingA, NULL);
        }
    }
    cfm_log(L"=== hooks installed: RealCFMW=%08lx RealCFMA=%08lx MvOF=%08lx", (unsigned long)Real_CreateFileMappingW, (unsigned long)Real_CreateFileMappingA, (unsigned long)Real_MapViewOfFile);
    /* MapViewOfFile / UnmapViewOfFile are NOT hooked (the section returned
     * above is real, so the app's mappings work natively); their addresses
     * are only needed to pre-fill the pagefile-backed section. */
    {
        HMODULE hk = GetModuleHandleW(L"kernelbase.dll");
        if (!hk) hk = GetModuleHandleW(L"kernel32.dll");
        if (hk) {
            Real_MapViewOfFile = (PFN_MapViewOfFile)(void *)GetProcAddress(hk, "MapViewOfFile");
            Real_UnmapViewOfFile = (PFN_UnmapViewOfFile)(void *)GetProcAddress(hk, "UnmapViewOfFile");
        }
    }
    /* ntdll native file APIs: the PE loader opens DLLs through these, so a
     * bare-name LoadLibrary of a packed DLL only works when they are hooked
     * too (ONRAM). Trampolines come from ntdll itself. */
    hook_one(L"ntdll.dll", "NtQueryAttributesFile", (LPVOID)Hook_NtQueryAttributesFile, (LPVOID *)&Real_NtQueryAttributesFile);
    hook_one(L"ntdll.dll", "NtCreateFile", (LPVOID)Hook_NtCreateFile, (LPVOID *)&Real_NtCreateFile);
    hook_one(L"ntdll.dll", "NtOpenFile", (LPVOID)Hook_NtOpenFile, (LPVOID *)&Real_NtOpenFile);
    hook_one(L"ntdll.dll", "NtQueryVolumeInformationFile", (LPVOID)Hook_NtQueryVolumeInformationFile, (LPVOID *)&Real_NtQueryVolumeInformationFile);
    hook_one(L"ntdll.dll", "NtQueryInformationFile", (LPVOID)Hook_NtQueryInformationFile, (LPVOID *)&Real_NtQueryInformationFile);
    hook_one(L"ntdll.dll", "NtSetInformationFile", (LPVOID)Hook_NtSetInformationFile, (LPVOID *)&Real_NtSetInformationFile);
    hook_one(L"ntdll.dll", "NtReadFile", (LPVOID)Hook_NtReadFile, (LPVOID *)&Real_NtReadFile);
    hook_one(L"ntdll.dll", "NtCreateSection", (LPVOID)Hook_NtCreateSection, (LPVOID *)&Real_NtCreateSection);
    vfs_log(L"install onram=%d ramCount=%d exeDir=%ls ntdll: qaf=%p cf=%p of=%p vol=%p qif=%p sif=%p rf=%p cs=%p",
            g_onram, g_ramCount, g_exeDir,
            (void *)Real_NtQueryAttributesFile, (void *)Real_NtCreateFile, (void *)Real_NtOpenFile,
            (void *)Real_NtQueryVolumeInformationFile,
            (void *)Real_NtQueryInformationFile, (void *)Real_NtSetInformationFile,
            (void *)Real_NtReadFile, (void *)Real_NtCreateSection);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH) { DisableThreadLibraryCalls(h); install(); }
    return TRUE;
}