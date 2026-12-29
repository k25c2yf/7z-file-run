/* rt2.c - onramadv runtime Phase 2a.
 * TLS callback resolves KERNEL32 from the host IAT, patches
 * CreateFileW / ReadFile / CloseHandle, and serves files from an
 * uncompressed archive embedded by the packer ("7ZBA" format).
 * Freestanding (-nostdlib). Exports zbox_tls_cb for the packer. */
typedef unsigned char  BYTE;
typedef unsigned short WORD;
typedef unsigned int   DWORD;
typedef int            BOOL;
typedef void*          HANDLE;
typedef void*          LPVOID;
typedef const void*    LPCVOID;
typedef unsigned short wchar_t;
typedef const wchar_t *LPCWSTR;
typedef wchar_t *LPWSTR;
#define NTAPI __stdcall
#define EXPORTED __attribute__((dllexport))

typedef struct { WORD e_magic; WORD e_cblp; WORD e_cp; WORD e_crlc; WORD e_cparhdr;
    WORD e_minalloc; WORD e_maxalloc; WORD e_ss; WORD e_sp; WORD e_csum; WORD e_ip;
    WORD e_cs; WORD e_lfarlc; WORD e_ovno; WORD e_res[4]; WORD e_oemid; WORD e_oeminfo;
    WORD e_res2[10]; DWORD e_lfanew; } IMAGE_DOS_HEADER;
typedef struct { WORD machine; WORD nsections; DWORD tds; DWORD pst; DWORD nsym;
    WORD sohdr; WORD chars; } IMAGE_FILE_HEADER;
typedef struct { DWORD va; DWORD sz; } IMAGE_DATA_DIRECTORY;
typedef struct { DWORD origFirstThunk; DWORD tds; DWORD fwd; DWORD name; DWORD firstThunk; } IMAGE_IMPORT_DESCRIPTOR;
typedef struct { WORD hint; BYTE name[1]; } IMAGE_IMPORT_BY_NAME;

typedef HANDLE (NTAPI *PFN_CreateFileW)(LPCWSTR, DWORD, DWORD, LPVOID, DWORD, DWORD, HANDLE);
typedef BOOL   (NTAPI *PFN_ReadFile)(HANDLE, LPVOID, DWORD, DWORD*, LPVOID);
typedef BOOL   (NTAPI *PFN_WriteFile)(HANDLE, LPCVOID, DWORD, DWORD*, LPVOID);
typedef BOOL   (NTAPI *PFN_CloseHandle)(HANDLE);
typedef HANDLE (NTAPI *PFN_CreateFileMappingW)(HANDLE, LPVOID, DWORD, DWORD, DWORD, LPCWSTR);
typedef HANDLE (NTAPI *PFN_CreateFileMappingA)(HANDLE, LPVOID, DWORD, DWORD, DWORD, const char*);
typedef LPVOID (NTAPI *PFN_MapViewOfFile)(HANDLE, DWORD, DWORD, DWORD, unsigned long);
typedef BOOL   (NTAPI *PFN_UnmapViewOfFile)(LPVOID);
typedef BOOL   (NTAPI *PFN_VirtualProtect)(LPVOID, DWORD, DWORD, DWORD*);
typedef LPVOID (NTAPI *PFN_VirtualAlloc)(LPVOID, unsigned long, DWORD, DWORD);
typedef BOOL   (NTAPI *PFN_VirtualFree)(LPVOID, unsigned long, DWORD);
typedef long   (NTAPI *PFN_NtAllocateVirtualMemory)(HANDLE, void**, unsigned long, unsigned long*, DWORD, DWORD);
typedef BOOL   (NTAPI *PFN_SetLastError)(DWORD);
typedef DWORD  (NTAPI *PFN_GetFileSize)(HANDLE, DWORD*);
typedef DWORD  (NTAPI *PFN_SetFilePointer)(HANDLE, long, long*, DWORD);
typedef BOOL   (NTAPI *PFN_SetFilePointerEx)(HANDLE, unsigned long long, unsigned long long*, DWORD);
typedef DWORD  (NTAPI *PFN_GetFileAttributesW)(LPCWSTR);
typedef HANDLE (NTAPI *PFN_FindFirstFileW)(LPCWSTR, void*);
typedef BOOL   (NTAPI *PFN_FindNextFileW)(HANDLE, void*);
typedef BOOL   (NTAPI *PFN_FindClose)(HANDLE);
typedef DWORD  (NTAPI *PFN_GetModuleFileNameW)(HANDLE, LPWSTR, DWORD);
typedef DWORD  (NTAPI *PFN_GetFileType)(HANDLE);

static PFN_CreateFileW   api_CreateFileW = 0;
static PFN_ReadFile      api_ReadFile = 0;
static PFN_WriteFile     api_WriteFile = 0;
static PFN_CloseHandle   api_CloseHandle = 0;
static PFN_CreateFileMappingW api_CreateFileMappingW = 0;
static PFN_CreateFileMappingA api_CreateFileMappingA = 0;
static PFN_MapViewOfFile api_MapViewOfFile = 0;
static PFN_UnmapViewOfFile api_UnmapViewOfFile = 0;
static PFN_VirtualProtect api_VirtualProtect = 0;
static DWORD g_exeBase = 0;   /* host EXE base, set in TLS callback */
static PFN_SetLastError      api_SetLastError = 0;
static PFN_GetFileSize       api_GetFileSize = 0;
static PFN_SetFilePointer    api_SetFilePointer = 0;
static PFN_SetFilePointerEx  api_SetFilePointerEx = 0;
static PFN_GetFileAttributesW api_GetFileAttributesW = 0;
static PFN_FindFirstFileW    api_FindFirstFileW = 0;
static PFN_FindNextFileW     api_FindNextFileW = 0;
static PFN_FindClose         api_FindClose = 0;
static PFN_GetModuleFileNameW api_GetModuleFileNameW = 0;
static PFN_GetFileType       api_GetFileType = 0;

/* ---- LZMA SDK minimal declarations (ABI-compatible with LzmaDec.h, 32-bit) ----
 * LzmaDec.c is compiled separately (host mode) and linked in; it only needs
 * _memcpy from us. One-call LzmaDecode uses the caller's dest buffer as the
 * dictionary and allocates only the probs array via ISzAlloc (~12 KB). */
typedef unsigned char LZByte;
typedef int           LzSRes;
typedef unsigned int  LzSizeT;   /* 32-bit: size_t == unsigned int */
typedef struct LzISzAlloc {
    void* (*Alloc)(void *p, unsigned long size);
    void  (*Free)(void *p, void *addr);
} LzISzAlloc;
#define LZMA_FINISH_END 1
LzSRes LzmaDecode(LZByte *dest, LzSizeT *destLen, const LZByte *src, LzSizeT *srcLen,
                  const LZByte *propData, unsigned propSize, int finishMode,
                  int *status, LzISzAlloc *alloc);

#define GENERIC_WRITE 0x40000000
#define CREATE_ALWAYS 2
#define FILE_ATTRIBUTE_NORMAL 0x80
#define PAGE_READWRITE 0x04
#define INVALID_HANDLE_VALUE ((HANDLE)(long)-1)
#define FAKE_BASE 0x7B000000u
#define SEARCH_BASE 0x7C000000u
#define MAX_FILES 2048
#define MAX_HANDLES 16
#define GENERIC_READ 0x80000000
#define OPEN_EXISTING 3
#define FILE_SHARE_READ 1
#define FILE_BEGIN 0
#define FILE_CURRENT 1
#define FILE_END 2
#define INVALID_SET_FILE_POINTER 0xFFFFFFFF
#define INVALID_FILE_ATTRIBUTES 0xFFFFFFFF
#define ERROR_NO_MORE_FILES 18
#define ERROR_NEGATIVE_SEEK 131
#define FILE_MAP_WRITE 0x0002
#define FILE_MAP_READ  0x0004
#define FILE_TYPE_DISK 0x0001

typedef unsigned long size_t;
void *memcpy(void *d, const void *s, size_t n){
    unsigned char *dd=(unsigned char*)d; const unsigned char *ss=(const unsigned char*)s;
    while(n--) *dd++=*ss++;
    return d;
}
void *memset(void *d, int c, size_t n){
    unsigned char *dd=(unsigned char*)d;
    while(n--) *dd++=(unsigned char)c;
    return d;
}

static int stricmp_a(const char *a, const char *b){
    while(*a && *b){ char ca=*a, cb=*b;
        if(ca>='a'&&ca<='z') ca-=32; if(cb>='a'&&cb<='z') cb-=32;
        if(ca!=cb) return ca-cb; a++; b++; }
    return (signed char)*a - (signed char)*b;
}

/* ---- archive table (filled by load_archive; data points into the image) ---- */
typedef struct { const wchar_t *name; DWORD name_len; const unsigned char *data; DWORD size; } ARCENT;
static ARCENT g_files[MAX_FILES];
static int g_nfiles = 0;

/* Patcher-written config: packer finds g_cfg.magic in the image and writes
 * arch_va / arch_size right after it. */
typedef struct { DWORD magic; DWORD arch_va; DWORD arch_size; } ZBOX_CFG;
EXPORTED ZBOX_CFG g_cfg = { 0x315A4243u, 0, 0 };

static void load_archive(const unsigned char *a, unsigned long arch_size){
    if(g_cfg.magic != 0x315A4243u) return;
    if(!a || arch_size < 12) return;
    if(a[0]!='7'||a[1]!='Z'||a[2]!='B'||a[3]!='A') return;
    DWORD count = *(const DWORD*)(a+4);
    if(count > MAX_FILES) count = MAX_FILES;
    if(arch_size < 8 + 16*count) return;
    const unsigned char *p = a + 8;
    for(DWORD i=0; i<count; i++){
        DWORD name_off = *(const DWORD*)(p+0);
        DWORD name_len = *(const DWORD*)(p+4);   /* bytes */
        DWORD data_off = *(const DWORD*)(p+8);
        DWORD data_size= *(const DWORD*)(p+12);
        p += 16;
        if(arch_size < name_off + name_len) continue;
        if(arch_size < data_off + data_size) continue;
        g_files[i].name     = (const wchar_t*)(a + name_off);
        g_files[i].name_len = name_len / 2;
        g_files[i].data     = a + data_off;
        g_files[i].size     = data_size;
        g_nfiles++;
    }
}

/* Case-insensitive wide compare of n wchar_t; returns 0 if equal. */
static int wicmp_n(const wchar_t *a, const wchar_t *b, DWORD n){
    for(DWORD i=0; i<n; i++){
        wchar_t c1=a[i], c2=b[i];
        if(c1>='A'&&c1<='Z') c1=(wchar_t)(c1+32);
        if(c2>='A'&&c2<='Z') c2=(wchar_t)(c2+32);
        if(c1!=c2) return 1;
    }
    return 0;
}

/* exeDir (directory of the container EXE) = archive root. Filled by
 * compute_exeDir() in the TLS callback; g_exeDirLen==0 means unavailable. */
static wchar_t g_exeDir[520];
static DWORD   g_exeDirLen = 0;

static void compute_exeDir(void){
    if(!api_GetModuleFileNameW) return;
    static wchar_t buf[520];
    DWORD n = api_GetModuleFileNameW((HANDLE)0, buf, 520);
    if(n==0 || n>=520) return;
    DWORD i = n;
    while(i>0 && buf[i-1]!=L'\\' && buf[i-1]!=L'/') i--;
    if(i==0) return;                 /* no directory separator */
    g_exeDirLen = i-1;               /* drop the trailing separator */
    if(g_exeDirLen >= 520) g_exeDirLen = 519;
    memcpy(g_exeDir, buf, (size_t)g_exeDirLen*sizeof(wchar_t));
    g_exeDir[g_exeDirLen] = 0;
}

/* Full-path match: strip the exeDir prefix from `path`, compare the remainder
 * against the archive's relative name (case-insensitive). EVB model. */
static int find_file_fullpath(LPCWSTR path){
    if(!path || !g_nfiles || !g_exeDirLen) return -1;
    DWORD plen = 0; while(path[plen]) plen++;
    if(plen <= g_exeDirLen) return -1;
    if(wicmp_n(path, g_exeDir, g_exeDirLen)) return -1;   /* prefix mismatch */
    wchar_t c = path[g_exeDirLen];
    if(c!=L'\\' && c!=L'/') return -1;                    /* need a separator */
    const wchar_t *rel = path + g_exeDirLen + 1;
    DWORD rlen = plen - g_exeDirLen - 1;
    for(int i=0; i<g_nfiles; i++){
        if(g_files[i].name_len != rlen) continue;
        if(wicmp_n(rel, g_files[i].name, rlen)==0) return i;
    }
    return -1;
}

/* Match a probe path against the archive table:
 * 1) full-path match (strip exeDir, compare relative path);
 * 2) basename fallback (case-insensitive) - keeps flat archives and paths
 *    outside exeDir working. */
static int find_file(LPCWSTR path){
    if(!path || !g_nfiles) return -1;
    int idx = find_file_fullpath(path);
    if(idx >= 0) return idx;
    const wchar_t *base = path;
    for(const wchar_t *p = path; *p; p++) if(*p=='\\' || *p=='/') base = p+1;
    DWORD blen = 0; while(base[blen]) blen++;
    for(int i=0; i<g_nfiles; i++){
        if(g_files[i].name_len != blen) continue;
        if(wicmp_n(base, g_files[i].name, blen)==0) return i;
    }
    return -1;
}

/* ---- fake handles ---- */
typedef struct { int active; int fidx; unsigned long long pos; } VHSLOT;
static VHSLOT g_vh[MAX_HANDLES];

static void set_last_error(DWORD e){ if(api_SetLastError) api_SetLastError(e); }

static VHSLOT *vh_slot(HANDLE h){
    DWORD v = (DWORD)(unsigned long)h;
    if(v >= FAKE_BASE && v < FAKE_BASE + MAX_HANDLES){
        VHSLOT *s = &g_vh[v - FAKE_BASE];
        return s->active ? s : 0;
    }
    return 0;
}

static DWORD *iat_slot(DWORD exeBase, const char *dllName, const char *funcName){
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER*)exeBase;
    if(dos->e_magic != 0x5A4D) return 0;
    BYTE *pe = (BYTE*)exeBase + dos->e_lfanew;
    if(pe[0]!='P'||pe[1]!='E') return 0;
    BYTE *opt = pe + 4 + sizeof(IMAGE_FILE_HEADER);
    WORD magic = *(WORD*)opt;
    DWORD dataDirOff = (magic==0x10B) ? 96 : (magic==0x20B) ? 112 : 0;
    if(!dataDirOff) return 0;
    IMAGE_DATA_DIRECTORY *dd = (IMAGE_DATA_DIRECTORY*)(opt + dataDirOff);
    if(!dd[1].va) return 0;
    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR*)(exeBase + dd[1].va);
    for(; imp->name; imp++){
        if(stricmp_a((const char*)(exeBase + imp->name), dllName) != 0) continue;
        DWORD thunkRva = imp->origFirstThunk ? imp->origFirstThunk : imp->firstThunk;
        DWORD *thunk = (DWORD*)(exeBase + thunkRva);
        DWORD *iat   = (DWORD*)(exeBase + imp->firstThunk);
        for(int i=0; thunk[i]; i++){
            if(thunk[i] & 0x80000000) continue;
            IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME*)(exeBase + thunk[i]);
            if(stricmp_a((const char*)ibn->name, funcName)==0) return &iat[i];
        }
    }
    return 0;
}

static DWORD resolve_from_iat(DWORD exeBase, const char *dll, const char *fn){
    DWORD *s = iat_slot(exeBase, dll, fn);
    return s ? *s : 0;
}

/* ---- host allocation: VirtualAlloc primary, NtAllocateVirtualMemory fallback ----
 * BGI EXEs import VirtualAlloc; zig-built test EXEs import NtAllocateVirtualMemory.
 * Resolving from the host IAT keeps the runtime freestanding (no CRT). */
static void* alloc_buf(unsigned long size){
    if(!size) return (void*)0;
    PFN_VirtualAlloc pVA = (PFN_VirtualAlloc)resolve_from_iat(g_exeBase, "KERNEL32.dll", "VirtualAlloc");
    if(pVA){
        void *p = pVA((LPVOID)0, size, 0x3000 /*MEM_COMMIT|MEM_RESERVE*/, PAGE_READWRITE);
        if(p) return p;
    }
    PFN_NtAllocateVirtualMemory pNt = (PFN_NtAllocateVirtualMemory)resolve_from_iat(g_exeBase, "NTDLL.dll", "NtAllocateVirtualMemory");
    if(pNt){
        void *base = (void*)0;
        unsigned long rsz = size;
        long st = pNt((HANDLE)(long)-1 /*NtCurrentProcess*/, &base, 0, &rsz, 0x3000 /*MEM_COMMIT|MEM_RESERVE*/, PAGE_READWRITE);
        if(st == 0) return base;   /* STATUS_SUCCESS */
    }
    return (void*)0;
}
static void free_buf(void *p){
    if(!p) return;
    PFN_VirtualFree pVF = (PFN_VirtualFree)resolve_from_iat(g_exeBase, "KERNEL32.dll", "VirtualFree");
    if(pVF){ pVF(p, 0, 0x8000 /*MEM_RELEASE*/); }
    /* NtFreeVirtualMemory fallback omitted; probs are small and one-shot. */
}
static void* my_alloc(void *p, unsigned long size){ (void)p; return alloc_buf(size); }
static void  my_free (void *p, void *addr){ (void)p; free_buf(addr); }
static LzISzAlloc g_lzma_alloc = { my_alloc, my_free };


/* Decompress the embedded archive if LZMA-compressed ("7ZCL" wrapper), then parse
 * the 7ZBA table. Uncompressed archives ("7ZBA") are parsed directly.
 * Wrapper: [ "7ZCL" ][ uncomp_size u64 ][ comp_len u32 ][ Python FORMAT_ALONE blob ]
 * Python FORMAT_ALONE blob = [props(1)][dictSize(4)][size(8)=0xFF..][range-coded data],
 * so the range-coded stream starts at blob offset 13. */
/* diagnostics (filled by decompress_and_load, dumped by write_diag) */
static unsigned long g_diag_is7zcl = 99, g_diag_res = 777, g_diag_destLen = 0, g_diag_uncomp = 0, g_diag_complen = 0;
#ifdef ZBOX_DEBUG
static unsigned long g_diag_cfw_readback = 0xDEADBEEF;  /* IAT slot value after hooking */
static unsigned long g_diag_gpa_calls = 0;              /* GetProcAddress call count */
#endif

static void decompress_and_load(void){
    if(g_cfg.magic != 0x315A4243u) return;
    unsigned char *a = (unsigned char*)(unsigned long)g_cfg.arch_va;
    unsigned long arch_size = g_cfg.arch_size;
    if(!a || arch_size < 16) return;
    if(a[0]=='7'&&a[1]=='Z'&&a[2]=='B'&&a[3]=='A'){   /* uncompressed */
        g_diag_is7zcl = 0;
        load_archive(a, arch_size);
        return;
    }
    if(a[0]=='7'&&a[1]=='Z'&&a[2]=='C'&&a[3]=='L'){   /* compressed wrapper */
        g_diag_is7zcl = 1;
        unsigned long uncomp_size = *(const unsigned long*)(a+4);   /* low 32 bits */
        unsigned long comp_len    = *(const unsigned long*)(a+12);
        g_diag_uncomp = uncomp_size; g_diag_complen = comp_len;
        if(!uncomp_size || uncomp_size > 0x20000000u) return;
        if(arch_size < 16 + comp_len) return;
        unsigned char *comp = a + 16;
        if(comp_len < 14) return;   /* need 13-byte header + >=1 data byte */
        unsigned char *dest = (unsigned char*)alloc_buf(uncomp_size);
        if(!dest){ g_diag_res = 555; return; }
        LzSizeT destLen = (LzSizeT)uncomp_size;
        LzSizeT inLen   = (LzSizeT)(comp_len - 13);
        int status = 0;
        LzSRes res = LzmaDecode(dest, &destLen, comp + 13, &inLen, comp, 5,
                                LZMA_FINISH_END, &status, &g_lzma_alloc);
        g_diag_res = (unsigned long)res; g_diag_destLen = (unsigned long)destLen;
        if(res == 0 && (unsigned long)destLen == uncomp_size){
            load_archive(dest, uncomp_size);
        }
        /* On failure the buffer is left allocated (one-shot, process-lifetime). */
        return;
    }
    /* Unknown format: nothing to do. */
}

#ifdef ZBOX_DEBUG
/* ---- diag: GetProcAddress hook (log requested names, passthrough) ---- */
typedef void* (NTAPI *PFN_GetProcAddress)(void*, const char*);
static PFN_GetProcAddress api_GetProcAddress = 0;
static HANDLE g_gpa_log = 0;
static void* NTAPI hook_GetProcAddress(void *hModule, const char *name){
    g_diag_gpa_calls++;
    if(name && api_CreateFileW){
        if(!g_gpa_log){
            wchar_t lp[] = { 'z','b','o','x','_','g','p','a','.','l','o','g',0 };
            HANDLE h = api_CreateFileW(lp, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
            if(h != INVALID_HANDLE_VALUE && h != 0) g_gpa_log = h;
        }
        if(g_gpa_log){
            char tag[80]; int n=0;
            tag[n++]='G'; tag[n++]='P'; tag[n++]='A'; tag[n++]=':'; tag[n++]=' ';
            for(int i=0;i<40 && name[i];i++) tag[n++]=(char)name[i];
            tag[n++]='\n';
            DWORD wr; api_WriteFile(g_gpa_log, tag, (DWORD)n, &wr, 0);
        }
    }
    return api_GetProcAddress(hModule, name);
}
#endif

#ifdef ZBOX_DEBUG
/* Dump runtime diagnostics as raw u32 array to zbox_diag.bin (debug only). */
static void write_diag(void){
    if(!(api_CreateFileW && api_WriteFile && api_CloseHandle)) return;
    wchar_t path[] = { 'z','b','o','x','_','d','i','a','g','.','b','i','n',0 };
    HANDLE h = api_CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if(h == INVALID_HANDLE_VALUE || h == 0) return;
    unsigned long vals[11];
    vals[0] = g_exeBase;
    vals[1] = g_cfg.magic;
    vals[2] = g_cfg.arch_va;
    vals[3] = g_cfg.arch_size;
    vals[4] = g_diag_is7zcl;
    vals[5] = g_diag_res;
    vals[6] = g_diag_destLen;
    vals[7] = (unsigned long)g_nfiles;
    vals[8] = g_diag_uncomp;
    vals[9] = g_diag_cfw_readback;
    vals[10] = g_diag_gpa_calls;
    DWORD written = 0;
    api_WriteFile(h, vals, sizeof(vals), &written, 0);
    api_CloseHandle(h);
}
#endif

static void hook_slot(DWORD *slot, DWORD newFn, DWORD *saved){
    if(!slot) return;
    if(saved) *saved = *slot;
    if(api_VirtualProtect){
        DWORD oldp = 0;
        api_VirtualProtect(slot, 4, PAGE_READWRITE, &oldp);
        *slot = newFn;
        api_VirtualProtect(slot, 4, oldp, &oldp);
    }else{
        *slot = newFn;
    }
}

#ifdef ZBOX_DEBUG
/* ---- debug: log first N CreateFileW calls to zbox_cfw.log ----
 * record layout: [u32 result][u32 path_bytes][path utf-16le] */
static HANDLE g_cfw_log = 0;
static int    g_cfw_n   = 0;
static unsigned long g_cfw_hits = 0;   /* count of find_file >= 0 */
static void log_cfw(int result, LPCWSTR path){
    if(g_cfw_n >= 400) return;
    g_cfw_n++;
    if(result >= 0) g_cfw_hits++;
    if(!g_cfw_log){
        wchar_t p[] = { 'z','b','o','x','_','c','f','w','.','l','o','g',0 };
        HANDLE h = api_CreateFileW(p, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
        if(h != INVALID_HANDLE_VALUE && h != 0) g_cfw_log = h; else return;
    }
    int plen = 0; while(path && path[plen]) plen++;
    unsigned long rec[2];
    rec[0] = (unsigned long)result;
    rec[1] = (unsigned long)(plen * 2);
    DWORD wr = 0;
    api_WriteFile(g_cfw_log, rec, 8, &wr, 0);
    if(plen) api_WriteFile(g_cfw_log, (void*)path, plen*2, &wr, 0);
}
#endif

/* True when the path ends in ".mpg" (case-insensitive). Media Foundation
 * opens movies by their real path, so these are materialised to disk. */
static int path_is_mpg(LPCWSTR name){
    if(!name) return 0;
    DWORD n = 0; while(name[n]) n++;
    if(n < 4 || name[n-4] != L'.') return 0;
    wchar_t a=name[n-3], b=name[n-2], c=name[n-1];
    if(a>='A'&&a<='Z') a=(wchar_t)(a+32);
    if(b>='A'&&b<='Z') b=(wchar_t)(b+32);
    if(c>='A'&&c<='Z') c=(wchar_t)(c+32);
    return a=='m' && b=='p' && c=='g';
}

static HANDLE NTAPI hook_CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPVOID sa,
                                     DWORD disp, DWORD flags, HANDLE tmpl){
    /* Only redirect read-only opens to the archive; write opens go to disk
     * (matches the EVB read-only virtual-FS model; avoids WriteFile on a fake handle). */
    int idx = -1;
    if((access & (GENERIC_WRITE | 0x400 /*APPEND_DATA*/)) == 0) idx = find_file(name);
#ifdef ZBOX_DEBUG
    log_cfw(idx, name);
#endif
    if(idx >= 0){
        for(int i=0; i<MAX_HANDLES; i++) if(!g_vh[i].active){
            g_vh[i].active = 1; g_vh[i].fidx = idx; g_vh[i].pos = 0;
            return (HANDLE)(DWORD)(FAKE_BASE + (unsigned)i);
        }
    }
    return api_CreateFileW(name, access, share, sa, disp, flags, tmpl);
}

static BOOL NTAPI hook_ReadFile(HANDLE h, LPVOID buf, DWORD n, DWORD *rd, LPVOID ov){
    DWORD v = (DWORD)(unsigned long)h;
    if(v >= FAKE_BASE && v < FAKE_BASE + MAX_HANDLES){
        VHSLOT *s = &g_vh[v - FAKE_BASE];
        if(s->active){
            (void)ov;
            ARCENT *f = &g_files[s->fidx];
            DWORD left = (s->pos < f->size) ? (f->size - s->pos) : 0;
            DWORD take = (left < n) ? left : n;
            if(take && buf) memcpy(buf, f->data + s->pos, take);
            s->pos += take;
            if(rd) *rd = take;
            return 1;
        }
    }
    return api_ReadFile(h, buf, n, rd, ov);
}

static BOOL NTAPI hook_CloseHandle(HANDLE h){
    DWORD v = (DWORD)(unsigned long)h;
    if(v >= FAKE_BASE && v < FAKE_BASE + MAX_HANDLES){
        g_vh[v - FAKE_BASE].active = 0;
        return 1;
    }
    return api_CloseHandle(h);
}

/* The movie player rejects a handle unless GetFileType says FILE_TYPE_DISK.
 * A fake archive handle is not a kernel object, so answer it ourselves. */
static DWORD NTAPI hook_GetFileType(HANDLE h){
    DWORD v = (DWORD)(unsigned long)h;
    if(v >= FAKE_BASE && v < FAKE_BASE + MAX_HANDLES){
        VHSLOT *s = &g_vh[v - FAKE_BASE];
        if(s->active) return FILE_TYPE_DISK;
    }
    if(api_GetFileType) return api_GetFileType(h);
    return 0;
}

/* ---- CreateFileMapping (mmap route: .mpg movies etc.) ----
 * The engine maps media files via CreateFileMapping + MapViewOfFile. A fake
 * archive handle is rejected by the real CreateFileMappingW, so serve it with
 * a pagefile-backed section pre-filled from the archive data (zero disk I/O).
 * The returned section is real, so MapViewOfFile needs no hook. Named
 * sections and failures fall through to the real function. */
static HANDLE NTAPI cfm_ram(HANDLE hFile, LPVOID sa, DWORD maxHi, DWORD maxLo, const void *name){
    DWORD v = (DWORD)(unsigned long)hFile;
    if(v < FAKE_BASE || v >= FAKE_BASE + MAX_HANDLES || name) return 0;
    if(!api_CreateFileMappingW || !api_MapViewOfFile || !api_UnmapViewOfFile || !api_CloseHandle) return 0;
    VHSLOT *s = &g_vh[v - FAKE_BASE];
    if(!s || !s->active) return 0;
    ARCENT *f = &g_files[s->fidx];
    DWORD lo = maxLo ? maxLo : (DWORD)f->size;
    DWORD hi = maxHi ? maxHi : (DWORD)(((unsigned long long)f->size) >> 32);
    HANDLE sec = api_CreateFileMappingW(INVALID_HANDLE_VALUE, sa, PAGE_READWRITE, hi, lo, 0);
    if(!sec) return 0;
    LPVOID p = api_MapViewOfFile(sec, FILE_MAP_WRITE | FILE_MAP_READ, 0, 0, 0);
    if(p){
        unsigned long long sz = (unsigned long long)f->size;
        unsigned long long fill = sz < (unsigned long long)lo ? sz : lo;
        if(fill) memcpy(p, f->data, (size_t)fill);
        api_UnmapViewOfFile(p);
        return sec;
    }
    api_CloseHandle(sec);
    return 0;
}

static HANDLE NTAPI hook_CreateFileMappingW(HANDLE hFile, LPVOID sa, DWORD prot, DWORD maxHi, DWORD maxLo, LPCWSTR name){
    HANDLE sec = cfm_ram(hFile, sa, maxHi, maxLo, name);
    if(sec) return sec;
    if(api_CreateFileMappingW) return api_CreateFileMappingW(hFile, sa, prot, maxHi, maxLo, name);
    set_last_error(1); return 0;
}

static HANDLE NTAPI hook_CreateFileMappingA(HANDLE hFile, LPVOID sa, DWORD prot, DWORD maxHi, DWORD maxLo, const char *name){
    HANDLE sec = cfm_ram(hFile, sa, maxHi, maxLo, name);
    if(sec) return sec;
    if(api_CreateFileMappingA) return api_CreateFileMappingA(hFile, sa, prot, maxHi, maxLo, name);
    set_last_error(1); return 0;
}


/* ---- WIN32_FIND_DATAW (freestanding layout, 592 bytes) ---- */
typedef struct {
    DWORD dwFileAttributes;
    DWORD ftCreationTime_lo, ftCreationTime_hi;
    DWORD ftLastAccessTime_lo, ftLastAccessTime_hi;
    DWORD ftLastWriteTime_lo, ftLastWriteTime_hi;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD dwReserved0;
    DWORD dwReserved1;
    wchar_t cFileName[260];
    wchar_t cAlternateFileName[14];
} FIND_DATA;

static DWORD NTAPI hook_GetFileSize(HANDLE h, DWORD *hi){
    VHSLOT *s = vh_slot(h);
    if(s){
        ARCENT *f = &g_files[s->fidx];
        if(hi) *hi = (DWORD)(((unsigned long long)f->size) >> 32);
        return (DWORD)f->size;
    }
    if(api_GetFileSize) return api_GetFileSize(h, hi);
    set_last_error(6 /*ERROR_INVALID_HANDLE*/);
    return 0xFFFFFFFF;
}

static DWORD NTAPI hook_SetFilePointer(HANDLE h, long dist, long *distHi, DWORD method){
    VHSLOT *s = vh_slot(h);
    if(s){
        ARCENT *f = &g_files[s->fidx];
        long long base = (method==FILE_END) ? (long long)f->size
                       : (method==FILE_CURRENT) ? (long long)s->pos : 0;
        long long d = dist;
        if(distHi) d |= ((long long)(*distHi)) << 32;
        long long np = base + d;
        if(np < 0){ set_last_error(ERROR_NEGATIVE_SEEK); return INVALID_SET_FILE_POINTER; }
        s->pos = (unsigned long long)np;
        if(distHi) *distHi = (long)((unsigned long long)np >> 32);
        return (DWORD)(unsigned long long)np;
    }
    if(api_SetFilePointer) return api_SetFilePointer(h, dist, distHi, method);
    set_last_error(6);
    return INVALID_SET_FILE_POINTER;
}

static BOOL NTAPI hook_SetFilePointerEx(HANDLE h, unsigned long long dist, unsigned long long *neu, DWORD method){
    VHSLOT *s = vh_slot(h);
    if(s){
        ARCENT *f = &g_files[s->fidx];
        long long base = (method==FILE_END) ? (long long)f->size
                       : (method==FILE_CURRENT) ? (long long)s->pos : 0;
        long long np = base + (long long)dist;
        if(np < 0){ set_last_error(ERROR_NEGATIVE_SEEK); return 0; }
        s->pos = (unsigned long long)np;
        if(neu) *neu = (unsigned long long)np;
        return 1;
    }
    if(api_SetFilePointerEx) return api_SetFilePointerEx(h, dist, neu, method);
    set_last_error(6);
    return 0;
}

/* Media Foundation opens the movie by its real path, bypassing the EXE's
 * CreateFileW hook. Materialise the archived .mpg at the probed path so the
 * player reads the Chinese copy instead of the Japanese one inside the .arc.
 * One-shot: a file already on disk is left alone. */
static void materialize_mpg(LPCWSTR name){
    if(!path_is_mpg(name) || !api_CreateFileW || !api_WriteFile || !api_CloseHandle) return;
    int idx = find_file(name);
    if(idx < 0) return;
    HANDLE h = api_CreateFileW(name, GENERIC_WRITE, 0, 0, 1 /*CREATE_NEW*/, FILE_ATTRIBUTE_NORMAL, 0);
    if(h == INVALID_HANDLE_VALUE || h == 0) return;   /* already on disk, or not writable */
    ARCENT *f = &g_files[idx];
    const unsigned char *p = f->data;
    DWORD left = f->size;
    int ok = 1;
    while(left){
        DWORD chunk = left > (1u<<20) ? (1u<<20) : left;
        DWORD wr = 0;
        if(!api_WriteFile(h, p, chunk, &wr, 0) || wr != chunk){ ok = 0; break; }
        p += chunk; left -= chunk;
    }
    api_CloseHandle(h);
    if(!ok && api_CloseHandle){
        HANDLE d = api_CreateFileW(name, 0x10000 /*DELETE*/, 0, 0, 3 /*OPEN_EXISTING*/,
                                   0x04000080 /*DELETE_ON_CLOSE|NORMAL*/, 0);
        if(d != INVALID_HANDLE_VALUE && d != 0) api_CloseHandle(d);
    }
}

static DWORD NTAPI hook_GetFileAttributesW(LPCWSTR name){
    materialize_mpg(name);
    DWORD a = api_GetFileAttributesW ? api_GetFileAttributesW(name) : INVALID_FILE_ATTRIBUTES;
    /* A loose file on disk wins. Otherwise an archived file must look present,
     * or the engine skips it and reads the Japanese copy inside the .arc. */
    if(a == INVALID_FILE_ATTRIBUTES && find_file(name) >= 0) a = FILE_ATTRIBUTE_NORMAL;
    return a;
}

static int has_wildcard(const wchar_t *s){
    for(; *s; s++) if(*s==L'*' || *s==L'?') return 1;
    return 0;
}

typedef HANDLE (NTAPI *PFN_FindFirstFileExW)(LPCWSTR, int, void*, int, void*, DWORD);
static PFN_FindFirstFileExW api_FindFirstFileExW = 0;
static HANDLE NTAPI hook_FindFirstFileExW(LPCWSTR pat, int lvl, void *fd, int op, void *filt, DWORD fl){
    if(api_FindFirstFileExW) return api_FindFirstFileExW(pat, lvl, fd, op, filt, fl);
    set_last_error(2); return INVALID_HANDLE_VALUE;
}

static HANDLE NTAPI hook_FindFirstFileW(LPCWSTR pat, FIND_DATA *fd){
    if(pat && fd && !has_wildcard(pat)){
        int idx = find_file(pat);
        if(idx >= 0){
            ARCENT *f = &g_files[idx];
            DWORD *p = (DWORD*)fd;
            for(unsigned i=0; i<sizeof(FIND_DATA)/4; i++) p[i]=0;
            fd->dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
            fd->nFileSizeHigh = (DWORD)(((unsigned long long)f->size) >> 32);
            fd->nFileSizeLow  = (DWORD)f->size;
            /* basename of the archive name into cFileName */
            const wchar_t *an = f->name; DWORD alen = f->name_len, start = 0;
            for(DWORD i=0; i<alen; i++) if(an[i]==L'\\' || an[i]==L'/') start = i+1;
            DWORD blen = alen - start; if(blen > 259) blen = 259;
            for(DWORD i=0; i<blen; i++) fd->cFileName[i] = an[start+i];
            fd->cFileName[blen] = 0;
            return (HANDLE)(DWORD)(SEARCH_BASE + (unsigned)idx);
        }
    }
    if(api_FindFirstFileW) return api_FindFirstFileW(pat, fd);
    set_last_error(2 /*ERROR_FILE_NOT_FOUND*/);
    return INVALID_HANDLE_VALUE;
}

static BOOL NTAPI hook_FindNextFileW(HANDLE h, FIND_DATA *fd){
    DWORD v = (DWORD)(unsigned long)h;
    if(v >= SEARCH_BASE && v < SEARCH_BASE + MAX_FILES){
        set_last_error(ERROR_NO_MORE_FILES);
        return 0;
    }
    if(api_FindNextFileW) return api_FindNextFileW(h, fd);
    set_last_error(ERROR_NO_MORE_FILES);
    return 0;
}

static BOOL NTAPI hook_FindClose(HANDLE h){
    DWORD v = (DWORD)(unsigned long)h;
    if(v >= SEARCH_BASE && v < SEARCH_BASE + MAX_FILES) return 1;
    if(api_FindClose) return api_FindClose(h);
    return 0;
}

#ifdef ZBOX_DEBUG
/* diag: write step number to zbox_prog.txt (overwritten each step) */
static void write_prog(int step){
    if(!(api_CreateFileW && api_WriteFile && api_CloseHandle)) return;
    wchar_t path[] = { 'z','b','o','x','_','p','r','o','g','.','t','x','t',0 };
    HANDLE h = api_CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if(h == INVALID_HANDLE_VALUE || h == 0) return;
    char b[8]; int n=0; b[n++]='0'+(step/10); b[n++]='0'+(step%10); b[n++]='\n';
    DWORD wr; api_WriteFile(h, b, (DWORD)n, &wr, 0);
    api_CloseHandle(h);
}

static void write_marker(void){
    if(!(api_CreateFileW && api_WriteFile && api_CloseHandle)) return;
    wchar_t path[] = { 'z','b','o','x','_','t','l','s','_','m','a','r','k','e','r','.','t','x','t',0 };
    wchar_t msg[]  = { 'O','N','R','A','M','A','D','V',' ','T','L','S',' ','O','K', 0x0d, 0x0a, 0 };
    HANDLE h = api_CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if(h != INVALID_HANDLE_VALUE && h != 0){
        DWORD written = 0;
        api_WriteFile(h, msg, 18*sizeof(wchar_t), &written, 0);
        api_CloseHandle(h);
    }
}
#endif

EXPORTED DWORD NTAPI zbox_tls_cb(void *hDllHandle, DWORD reason, void *reserved){
    (void)reserved;
    if(reason != 1) return 0;
    DWORD exeBase = (DWORD)hDllHandle;
    g_exeBase = exeBase;
    api_CreateFileW = (PFN_CreateFileW)resolve_from_iat(exeBase, "KERNEL32.dll", "CreateFileW");
    api_ReadFile    = (PFN_ReadFile)   resolve_from_iat(exeBase, "KERNEL32.dll", "ReadFile");
    api_WriteFile   = (PFN_WriteFile)  resolve_from_iat(exeBase, "KERNEL32.dll", "WriteFile");
    api_CloseHandle = (PFN_CloseHandle)resolve_from_iat(exeBase, "KERNEL32.dll", "CloseHandle");
    api_VirtualProtect = (PFN_VirtualProtect)resolve_from_iat(exeBase, "KERNEL32.dll", "VirtualProtect");
    api_SetLastError      = (PFN_SetLastError)     resolve_from_iat(exeBase, "KERNEL32.dll", "SetLastError");
    api_GetFileSize       = (PFN_GetFileSize)      resolve_from_iat(exeBase, "KERNEL32.dll", "GetFileSize");
    api_SetFilePointer    = (PFN_SetFilePointer)   resolve_from_iat(exeBase, "KERNEL32.dll", "SetFilePointer");
    api_SetFilePointerEx  = (PFN_SetFilePointerEx) resolve_from_iat(exeBase, "KERNEL32.dll", "SetFilePointerEx");
    api_GetFileAttributesW= (PFN_GetFileAttributesW)resolve_from_iat(exeBase, "KERNEL32.dll", "GetFileAttributesW");
    api_FindFirstFileW    = (PFN_FindFirstFileW)   resolve_from_iat(exeBase, "KERNEL32.dll", "FindFirstFileW");
    api_FindNextFileW     = (PFN_FindNextFileW)    resolve_from_iat(exeBase, "KERNEL32.dll", "FindNextFileW");
    api_FindClose         = (PFN_FindClose)        resolve_from_iat(exeBase, "KERNEL32.dll", "FindClose");
    api_GetModuleFileNameW= (PFN_GetModuleFileNameW)resolve_from_iat(exeBase, "KERNEL32.dll", "GetModuleFileNameW");
    api_CreateFileMappingW= (PFN_CreateFileMappingW)resolve_from_iat(exeBase, "KERNEL32.dll", "CreateFileMappingW");
    api_CreateFileMappingA= (PFN_CreateFileMappingA)resolve_from_iat(exeBase, "KERNEL32.dll", "CreateFileMappingA");
    api_GetFileType      = (PFN_GetFileType)      resolve_from_iat(exeBase, "KERNEL32.dll", "GetFileType");
    api_MapViewOfFile    = (PFN_MapViewOfFile)   resolve_from_iat(exeBase, "KERNEL32.dll", "MapViewOfFile");
    api_UnmapViewOfFile  = (PFN_UnmapViewOfFile) resolve_from_iat(exeBase, "KERNEL32.dll", "UnmapViewOfFile");
    compute_exeDir();   /* archive root = container EXE's directory */
#ifdef ZBOX_DEBUG
    write_prog(1);   /* entry */
#endif
    decompress_and_load();
#ifdef ZBOX_DEBUG
    write_prog(2);   /* decompressed */
    write_marker();
    write_prog(3);   /* marker done */
#endif
    DWORD *cfw_slot = iat_slot(exeBase, "KERNEL32.dll", "CreateFileW");
    hook_slot(cfw_slot, (DWORD)hook_CreateFileW, (DWORD*)&api_CreateFileW);
#ifdef ZBOX_DEBUG
    g_diag_cfw_readback = cfw_slot ? *cfw_slot : 0;   /* confirm hook landed */
    write_prog(4);   /* CreateFileW hooked */
#endif
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "ReadFile"),    (DWORD)hook_ReadFile,    (DWORD*)&api_ReadFile);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "CloseHandle"), (DWORD)hook_CloseHandle, (DWORD*)&api_CloseHandle);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "GetFileSize"),        (DWORD)hook_GetFileSize,        (DWORD*)&api_GetFileSize);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "SetFilePointer"),     (DWORD)hook_SetFilePointer,     (DWORD*)&api_SetFilePointer);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "SetFilePointerEx"),   (DWORD)hook_SetFilePointerEx,   (DWORD*)&api_SetFilePointerEx);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "GetFileAttributesW"), (DWORD)hook_GetFileAttributesW, (DWORD*)&api_GetFileAttributesW);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "FindFirstFileW"),     (DWORD)hook_FindFirstFileW,     (DWORD*)&api_FindFirstFileW);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "FindFirstFileExW"),   (DWORD)hook_FindFirstFileExW,   (DWORD*)&api_FindFirstFileExW);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "FindNextFileW"),      (DWORD)hook_FindNextFileW,      (DWORD*)&api_FindNextFileW);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "FindClose"),          (DWORD)hook_FindClose,          (DWORD*)&api_FindClose);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "CreateFileMappingW"), (DWORD)hook_CreateFileMappingW, (DWORD*)&api_CreateFileMappingW);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "CreateFileMappingA"), (DWORD)hook_CreateFileMappingA, (DWORD*)&api_CreateFileMappingA);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "GetFileType"),         (DWORD)hook_GetFileType,         (DWORD*)&api_GetFileType);
#ifdef ZBOX_DEBUG
    write_prog(5);   /* all hooks installed */
    write_diag();
    write_prog(6);   /* diag written */
#endif
    return 0;
}

BOOL NTAPI DllMain(void *h, DWORD r, void *res){ (void)h;(void)r;(void)res; return 1; }
