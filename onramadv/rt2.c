/* rt2.c - onramadv runtime Phase 2a (x86 + x64).
 * TLS callback resolves KERNEL32 from the host IAT, patches
 * CreateFileW / ReadFile / CloseHandle, and serves files from an
 * uncompressed archive embedded by the packer ("7ZBA" format).
 * Freestanding (-nostdlib). Exports zbox_tls_cb for the packer.
 * Build twice: i686 and x86_64. */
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
#ifdef _WIN64
typedef unsigned long long UPTR;
typedef unsigned long long SIZE_T_NT;
#else
typedef unsigned long UPTR;
typedef unsigned long SIZE_T_NT;
#endif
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
typedef LPVOID (NTAPI *PFN_MapViewOfFile)(HANDLE, DWORD, DWORD, DWORD, SIZE_T_NT);
typedef BOOL   (NTAPI *PFN_UnmapViewOfFile)(LPVOID);
typedef BOOL   (NTAPI *PFN_VirtualProtect)(LPVOID, SIZE_T_NT, DWORD, DWORD*);
typedef LPVOID (NTAPI *PFN_VirtualAlloc)(LPVOID, SIZE_T_NT, DWORD, DWORD);
typedef BOOL   (NTAPI *PFN_VirtualFree)(LPVOID, SIZE_T_NT, DWORD);
typedef long   (NTAPI *PFN_NtAllocateVirtualMemory)(HANDLE, void**, UPTR, SIZE_T_NT*, DWORD, DWORD);
typedef BOOL   (NTAPI *PFN_SetLastError)(DWORD);
typedef DWORD  (NTAPI *PFN_GetFileSize)(HANDLE, DWORD*);
typedef DWORD  (NTAPI *PFN_SetFilePointer)(HANDLE, long, long*, DWORD);
typedef BOOL   (NTAPI *PFN_SetFilePointerEx)(HANDLE, unsigned long long, unsigned long long*, DWORD);
typedef DWORD  (NTAPI *PFN_GetFileAttributesW)(LPCWSTR);
typedef HANDLE (NTAPI *PFN_FindFirstFileW)(LPCWSTR, void*);
typedef BOOL   (NTAPI *PFN_FindNextFileW)(HANDLE, void*);
typedef BOOL   (NTAPI *PFN_FindClose)(HANDLE);
typedef DWORD  (NTAPI *PFN_GetModuleFileNameW)(HANDLE, LPWSTR, DWORD);
typedef DWORD  (NTAPI *PFN_GetTempPathW)(DWORD, LPWSTR);
typedef HANDLE (NTAPI *PFN_LoadLibraryW)(LPCWSTR);
typedef BOOL   (NTAPI *PFN_CreateDirectoryW)(LPCWSTR, LPVOID);
typedef DWORD  (NTAPI *PFN_GetCurrentProcessId)(void);
typedef void*  (NTAPI *PFN_GetProcAddress)(void*, const char*);
typedef HANDLE (NTAPI *PFN_CreateThread)(LPVOID, SIZE_T_NT, DWORD (NTAPI *)(LPVOID), LPVOID, DWORD, DWORD*);
typedef DWORD  (NTAPI *PFN_WaitForSingleObject)(HANDLE, DWORD);
typedef DWORD  (NTAPI *PFN_GetFileType)(HANDLE);
typedef void   (NTAPI *PFN_FlushInstructionCache)(HANDLE, LPCVOID, SIZE_T_NT);

/* ---- NT native types (freestanding; pointer-sized fields track _WIN64) ---- */
typedef long           NTSTATUS;
typedef unsigned long  ULONG_NT;
typedef unsigned short USHORT_NT;
typedef unsigned char  UCHAR_NT;
typedef UPTR           ULONG_PTR_NT;
typedef void*          PVOID_NT;
typedef HANDLE*        PHANDLE_NT;

typedef struct { USHORT_NT Length; USHORT_NT MaximumLength; wchar_t *Buffer; } UNISTR_NT;
typedef struct {
    ULONG_NT Length; HANDLE RootDirectory; UNISTR_NT *ObjectName;
    ULONG_NT Attributes; PVOID_NT SecurityDescriptor; PVOID_NT SecurityQualityOfService;
} OBJATTR_NT;
#ifdef _WIN64
typedef struct { union { NTSTATUS Status; PVOID_NT Pointer; }; ULONG_PTR_NT Information; } IOSTAT_NT;
#else
typedef struct { NTSTATUS Status; ULONG_PTR_NT Information; } IOSTAT_NT;  /* x86: 8 bytes */
#endif
typedef struct { long long CreationTime, LastAccessTime, LastWriteTime, ChangeTime; ULONG_NT FileAttributes; ULONG_NT _pad; } FILEBASIC_NT;
typedef struct { long long CreationTime, LastAccessTime, LastWriteTime, ChangeTime; long long AllocationSize, EndOfFile; ULONG_NT FileAttributes; ULONG_NT _pad; } FILENETOPEN_NT;
typedef struct { long long AllocationSize; long long EndOfFile; ULONG_NT NumberOfLinks; UCHAR_NT DeletePending; UCHAR_NT Directory; USHORT_NT _pad; } FILESTDINFO_NT;
typedef struct { long long CurrentByteOffset; } FILEPOSINFO_NT;
typedef struct { long long AllocationSize; } FILEALLOCINFO_NT;
typedef struct { long long EndOfFile; } FILEEOFINFO_NT;
typedef struct { long long IndexNumber; } FILEINTERNAL_NT;
typedef struct { ULONG_NT EaSize; } FILEEAINFO_NT;
typedef struct { ULONG_NT AccessFlags; } FILEACCESS_NT;
typedef struct { ULONG_NT Mode; } FILEMODE_NT;
typedef struct { ULONG_NT AlignmentRequirement; } FILEALIGN_NT;
typedef struct { ULONG_NT FileNameLength; wchar_t FileName[1]; } FILENAMEINFO_NT;
/* FILE_ALL_INFORMATION prefix (x86) without the variable name tail. */
typedef struct {
    FILEBASIC_NT Basic;                 /* 40 */
    FILESTDINFO_NT Standard;            /* 24 */
    long long IndexNumber;              /* 8  FileInternal */
    ULONG_NT EaSize;                    /* 4 */
    ULONG_NT AccessFlags;               /* 4 */
    long long CurrentByteOffset;        /* 8  FilePosition */
    ULONG_NT Mode;                      /* 4 */
    ULONG_NT AlignmentRequirement;      /* 4 */
    ULONG_NT FileNameLength;            /* 4  start of FileNameInformation */
} FILEALLINFO_NT;
typedef struct { ULONG_NT DeviceType; ULONG_NT Characteristics; } FILEFSDEVICE_NT;
typedef struct {
    long long TotalAllocationUnits;
    long long AvailableAllocationUnits;
    ULONG_NT SectorsPerAllocationUnit;
    ULONG_NT BytesPerSector;
} FILEFSSIZE_NT;
typedef struct {
    long long TotalAllocationUnits;
    long long CallerAvailableAllocationUnits;
    long long ActualAvailableAllocationUnits;
    ULONG_NT SectorsPerAllocationUnit;
    ULONG_NT BytesPerSector;
} FILEFSFULLSIZE_NT;
typedef struct {
    long long VolumeCreationTime;
    ULONG_NT VolumeSerialNumber;
    ULONG_NT VolumeLabelLength;
    UCHAR_NT SupportsObjects;
    UCHAR_NT _pad[3];
} FILEFSVOL_NT;
typedef struct {
    ULONG_NT FileSystemAttributes;
    ULONG_NT MaximumComponentNameLength;
    ULONG_NT FileSystemNameLength;
    wchar_t FileSystemName[6]; /* "NTFS" */
} FILEFSATTR_NT;

typedef struct { DWORD Characteristics; DWORD TimeDateStamp; WORD MajorVersion; WORD MinorVersion;
    DWORD Name; DWORD Base; DWORD NumberOfFunctions; DWORD NumberOfNames;
    DWORD AddressOfFunctions; DWORD AddressOfNames; DWORD AddressOfNameOrdinals; } IMAGE_EXPORT_DIRECTORY;

#define STATUS_SUCCESS               ((NTSTATUS)0)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)
#define STATUS_INVALID_INFO_CLASS    ((NTSTATUS)0xC0000003)
#define STATUS_ACCESS_DENIED         ((NTSTATUS)0xC0000022)
#define STATUS_INFO_LENGTH_MISMATCH  ((NTSTATUS)0xC0000004)

#define FIC_BASIC        4
#define FIC_STANDARD     5
#define FIC_INTERNAL     6
#define FIC_EA           7
#define FIC_ACCESS       8
#define FIC_NAME         9
#define FIC_POSITION     14
#define FIC_MODE         16
#define FIC_ALIGNMENT    17
#define FIC_ALL          18
#define FIC_ALLOCATION   19
#define FIC_EOF          20
#define FIC_NETWORKOPEN  34
#define FIC_VALIDLENGTH  39

#define FILE_READ_DATA    0x00000001
#define FILE_WRITE_DATA   0x00000002
#define FILE_APPEND_DATA  0x00000004
#define FILE_READ_ATTRIBUTES 0x00000080
#define DELETE_ACCESS     0x00010000
#define GENERIC_READ      0x80000000
#define SEC_COMMIT        0x08000000

typedef NTSTATUS (NTAPI *PFN_NtCreateFile)(PHANDLE_NT, ULONG_NT, OBJATTR_NT*, IOSTAT_NT*, long long*, ULONG_NT, ULONG_NT, ULONG_NT, ULONG_NT, PVOID_NT, ULONG_NT);
typedef NTSTATUS (NTAPI *PFN_NtOpenFile)(PHANDLE_NT, ULONG_NT, OBJATTR_NT*, IOSTAT_NT*, ULONG_NT, ULONG_NT);
typedef NTSTATUS (NTAPI *PFN_NtClose)(HANDLE);
typedef NTSTATUS (NTAPI *PFN_NtReadFile)(HANDLE, HANDLE, PVOID_NT, PVOID_NT, IOSTAT_NT*, PVOID_NT, ULONG_NT, long long*, ULONG_NT*);
typedef NTSTATUS (NTAPI *PFN_NtQueryInformationFile)(HANDLE, IOSTAT_NT*, PVOID_NT, ULONG_NT, ULONG_NT);
typedef NTSTATUS (NTAPI *PFN_NtSetInformationFile)(HANDLE, IOSTAT_NT*, PVOID_NT, ULONG_NT, ULONG_NT);
typedef NTSTATUS (NTAPI *PFN_NtQueryAttributesFile)(OBJATTR_NT*, FILEBASIC_NT*);
typedef NTSTATUS (NTAPI *PFN_NtQueryFullAttributesFile)(OBJATTR_NT*, FILENETOPEN_NT*);
typedef NTSTATUS (NTAPI *PFN_NtCreateSection)(PHANDLE_NT, ULONG_NT, OBJATTR_NT*, long long*, ULONG_NT, ULONG_NT, HANDLE);
typedef NTSTATUS (NTAPI *PFN_NtFlushBuffersFile)(HANDLE, IOSTAT_NT*);
typedef NTSTATUS (NTAPI *PFN_NtQueryVolumeInformationFile)(HANDLE, IOSTAT_NT*, PVOID_NT, ULONG_NT, ULONG_NT);
typedef NTSTATUS (NTAPI *PFN_NtQueryDirectoryFile)(HANDLE, HANDLE, PVOID_NT, PVOID_NT, IOSTAT_NT*, PVOID_NT, ULONG_NT, ULONG_NT, UCHAR_NT, UNISTR_NT*, UCHAR_NT);
typedef NTSTATUS (NTAPI *PFN_NtWriteFile)(HANDLE, HANDLE, PVOID_NT, PVOID_NT, IOSTAT_NT*, PVOID_NT, ULONG_NT, long long*, ULONG_NT*);
typedef NTSTATUS (NTAPI *PFN_NtDeviceIoControlFile)(HANDLE, HANDLE, PVOID_NT, PVOID_NT, IOSTAT_NT*, ULONG_NT, PVOID_NT, ULONG_NT, PVOID_NT, ULONG_NT);
typedef NTSTATUS (NTAPI *PFN_NtMapViewOfSection)(HANDLE, HANDLE, void**, ULONG_NT, ULONG_NT, long long*, ULONG_NT*, ULONG_NT, ULONG_NT, ULONG_NT);
typedef NTSTATUS (NTAPI *PFN_NtUnmapViewOfSection)(HANDLE, void*);

static UPTR real_NtCreateFile = 0;
static UPTR real_NtOpenFile = 0;
static UPTR real_NtClose = 0;
static UPTR real_NtReadFile = 0;
static UPTR real_NtQueryInformationFile = 0;
static UPTR real_NtSetInformationFile = 0;
static UPTR real_NtQueryAttributesFile = 0;
static UPTR real_NtQueryFullAttributesFile = 0;
static UPTR real_NtCreateSection = 0;
static UPTR real_NtFlushBuffersFile = 0;
static UPTR real_NtQueryVolumeInformationFile = 0;
static UPTR real_NtQueryDirectoryFile = 0;
static UPTR real_NtWriteFile = 0;
static UPTR real_NtDeviceIoControlFile = 0;
static PFN_NtMapViewOfSection   pfn_NtMapViewOfSection = 0;
static PFN_NtUnmapViewOfSection pfn_NtUnmapViewOfSection = 0;

static PFN_CreateFileW   api_CreateFileW = 0;
static PFN_ReadFile      api_ReadFile = 0;
static PFN_WriteFile     api_WriteFile = 0;
static PFN_CloseHandle   api_CloseHandle = 0;
static PFN_CreateFileMappingW api_CreateFileMappingW = 0;
static PFN_CreateFileMappingA api_CreateFileMappingA = 0;
static PFN_MapViewOfFile api_MapViewOfFile = 0;
static PFN_UnmapViewOfFile api_UnmapViewOfFile = 0;
static PFN_VirtualProtect api_VirtualProtect = 0;
static UPTR g_exeBase = 0;   /* host EXE base, set in TLS callback */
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

/* Full-path diagnostic logging (defined near diag_str; runtime-gated by g_diagH,
 * which stays 0 in release builds). */
static void diag_path(const char *api, const wchar_t *path, DWORD plen, long idx);

/* ---- LZMA SDK minimal declarations (ABI-compatible with LzmaDec.h) ----
 * LzmaDec.c is compiled separately (host mode) and linked in; it only needs
 * _memcpy from us. */
typedef unsigned char LZByte;
typedef int           LzSRes;
#ifdef _WIN64
typedef unsigned long long LzSizeT;
#else
typedef unsigned int  LzSizeT;
#endif
typedef struct LzISzAlloc {
    void* (*Alloc)(void *p, SIZE_T_NT size);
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
#define PAGE_EXECUTE_READWRITE 0x40
#define INVALID_HANDLE_VALUE ((HANDLE)(UPTR)-1)
#define FAKE_BASE 0x7B000000u
#define SEARCH_BASE 0x7C000000u
#define MAX_FILES 2048
#define MAX_HANDLES 64
#define GENERIC_READ 0x80000000
#define GENERIC_EXECUTE 0x20000000
#define OPEN_EXISTING 3
#define OPEN_ALWAYS 4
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
#define FILE_DEVICE_DISK 7
#define FS_DEVICE_INFO 4
#define FS_SIZE_INFO 3
#define FS_FULLSIZE_INFO 7
#define FS_VOLUME_INFO 1
#define FS_ATTRIBUTE_INFO 5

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

void *memmove(void *d, const void *s, size_t n){
    BYTE *dd=(BYTE*)d; const BYTE *ss=(const BYTE*)s;
    if(dd<ss){ for(size_t i=0;i<n;i++) dd[i]=ss[i]; }
    else { for(size_t i=n;i>0;i--) dd[i-1]=ss[i-1]; }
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

/* Patcher-written config.
 * x86 CZB1: arch_va32, arch_size32, def_va32, def_size32
 * x64 CZB2: arch_size32, arch_va64, def_va64, def_size32 (+pad)
 * def_* points at an optional '7ZDI' deferred-import blob in .7zrt. */
#ifdef _WIN64
typedef struct {
    DWORD magic;
    DWORD arch_size;
    unsigned long long arch_va;
    unsigned long long def_va;
    DWORD def_size;
    DWORD _pad;
} ZBOX_CFG;
EXPORTED ZBOX_CFG g_cfg = { 0x325A4243u, 0, 0, 0, 0, 0 };
#else
typedef struct {
    DWORD magic;
    DWORD arch_va;
    DWORD arch_size;
    DWORD def_va;
    DWORD def_size;
} ZBOX_CFG;
EXPORTED ZBOX_CFG g_cfg = { 0x315A4243u, 0, 0, 0, 0 };
#endif

static void load_archive(const unsigned char *a, unsigned long arch_size){
    if(g_cfg.magic != 0x315A4243u && g_cfg.magic != 0x325A4243u) return;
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

/* Build an absolute exeDir\fn path into `out` (capacity `outcap` wchars).
 * Returns `out` on success, 0 if exeDir is unavailable or it would overflow.
 * Used so diag/prog logs land next to the container EXE regardless of CWD. */
static wchar_t *exedir_path(wchar_t *out, DWORD outcap, const wchar_t *fn){
    DWORD fl = 0; while(fn[fl]) fl++;
    if(!g_exeDirLen || g_exeDirLen + 1 + fl + 1 > outcap) return 0;
    DWORD i = 0;
    for(; i < g_exeDirLen; i++) out[i] = g_exeDir[i];
    out[i++] = '\\';
    for(DWORD j = 0; j < fl; j++) out[i++] = fn[j];
    out[i] = 0;
    return out;
}

/* Full-path match: strip the exeDir prefix from `path`, compare the remainder
 * against the archive's relative name (case-insensitive). EVB model.
 * Length-based: `path` need not be null-terminated (Nt detours pass the raw
 * OBJECT_ATTRIBUTES buffer to stay off the tiny wine init stack). */
static int find_file_fullpath_n(LPCWSTR path, DWORD plen){
    if(!path || !g_nfiles || !g_exeDirLen) return -1;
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

/* Match a probe path (length-based) against the archive table:
 * 1) full-path match (strip exeDir, compare relative path);
 * 2) basename fallback (case-insensitive) - keeps flat archives and paths
 *    outside exeDir working. */
static int find_file_n(LPCWSTR path, DWORD plen){
    if(!path || !g_nfiles) return -1;
    int idx = find_file_fullpath_n(path, plen);
    if(idx >= 0) return idx;
    const wchar_t *base = path;
    DWORD blen = plen;   /* no separator => whole path is the basename */
    for(DWORD i=0; i<plen; i++){
        if(path[i]=='\\' || path[i]=='/'){ base = path+i+1; blen = plen-i-1; }
    }
    for(int i=0; i<g_nfiles; i++){
        if(g_files[i].name_len != blen) continue;
        if(wicmp_n(base, g_files[i].name, blen)==0) return i;
    }
    return -1;
}

/* Null-terminated wrapper for IAT-hook callers. */
static int find_file(LPCWSTR path){
    if(!path) return -1;
    DWORD plen = 0; while(path[plen]) plen++;
    return find_file_n(path, plen);
}
static void nt_log_mpg(char api, const wchar_t *path, DWORD plen, ULONG_NT access, int idx);

/* ---- fake handles ---- */
typedef struct { int active; int fidx; unsigned long long pos; } VHSLOT;
static VHSLOT g_vh[MAX_HANDLES];

static void set_last_error(DWORD e){ if(api_SetLastError) api_SetLastError(e); }

static VHSLOT *vh_slot(HANDLE h){
    UPTR v = (UPTR)h;
    if(v >= FAKE_BASE && v < FAKE_BASE + MAX_HANDLES){
        VHSLOT *s = &g_vh[v - FAKE_BASE];
        return s->active ? s : 0;
    }
    return 0;
}

/* Fwd decls: export-table fallback for protected EXEs (defined below). */
static UPTR export_addr(UPTR base, const char *fn);
static UPTR ntdll_base(void);
static UPTR kernel32_base(void);

static UPTR *iat_slot(UPTR exeBase, const char *dllName, const char *funcName){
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
        if(!thunkRva) continue;
        /* If a protector stripped the ILT (origFirstThunk==0) we end up walking the
         * IAT, whose entries hold RESOLVED function addresses (high on x64, >=
         * SizeOfImage on x86), not IMAGE_IMPORT_BY_NAME RVAs. Dereferencing those as
         * name pointers faults. Skip non-RVA entries; resolve_from_iat falls back to
         * export-table resolution. */
        int fromIat = (imp->origFirstThunk == 0);
        DWORD imgSize = *(DWORD*)(opt + 56);   /* SizeOfImage: same offset in PE32/PE32+ */
#ifdef _WIN64
        unsigned long long *thunk = (unsigned long long*)(exeBase + thunkRva);
        UPTR *iat = (UPTR*)(exeBase + imp->firstThunk);
        for(int i=0; thunk[i]; i++){
            if(thunk[i] & 0x8000000000000000ULL) continue;
            if(fromIat && (thunk[i] >= 0x100000000ULL || thunk[i] >= imgSize)) continue;
            IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME*)(exeBase + (DWORD)thunk[i]);
            if(stricmp_a((const char*)ibn->name, funcName)==0) return &iat[i];
        }
#else
        DWORD *thunk = (DWORD*)(exeBase + thunkRva);
        UPTR *iat = (UPTR*)(exeBase + imp->firstThunk);
        for(int i=0; thunk[i]; i++){
            if(thunk[i] & 0x80000000) continue;
            if(fromIat && thunk[i] >= imgSize) continue;
            IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME*)(exeBase + thunk[i]);
            if(stricmp_a((const char*)ibn->name, funcName)==0) return &iat[i];
        }
#endif
    }
    return 0;
}

/* A protector (e.g. VMProtect) strips the import table's ILT
 * (OriginalFirstThunk==0) while keeping the IAT; a normal EXE always has a
 * valid ILT. Detect this once so resolve_from_iat only uses the export-table
 * fallback for protected EXEs. For a normal EXE a NULL result is a meaningful
 * signal ("host does not import this function, use the Nt fallback path" --
 * e.g. cfm_ram picks the NtCreateSection path when api_CreateFileMappingW is
 * NULL), so we must NOT resolve such functions from the export table. */
static int g_protChecked = 0;
static int g_protFlag = 0;
static int exe_is_protected(UPTR exeBase){
    if(g_protChecked) return g_protFlag;
    g_protChecked = 1;
    g_protFlag = 0;
    if(!exeBase) return 0;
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
        if(imp->origFirstThunk == 0){ g_protFlag = 1; break; }
    }
    return g_protFlag;
}

static UPTR resolve_from_iat(UPTR exeBase, const char *dll, const char *fn){
    UPTR *s = iat_slot(exeBase, dll, fn);
    if(s && *s) return *s;
    /* Export-table fallback ONLY for protected EXEs (import table stripped).
     * For normal EXEs keep the NULL signal so callers can detect "host does
     * not import this" and pick their Nt fallback path. */
    if(!exe_is_protected(exeBase)) return 0;
    static UPTR k32 = 0, ntd = 0;
    UPTR mod = 0;
    if(stricmp_a(dll, "KERNEL32.dll") == 0){ if(!k32) k32 = kernel32_base(); mod = k32; }
    else if(stricmp_a(dll, "NTDLL.dll") == 0){ if(!ntd) ntd = ntdll_base(); mod = ntd; }
    return mod ? export_addr(mod, fn) : 0;
}

/* ---- host allocation: VirtualAlloc primary, NtAllocateVirtualMemory fallback ----
 * BGI EXEs import VirtualAlloc; zig-built test EXEs import NtAllocateVirtualMemory.
 * Resolving from the host IAT keeps the runtime freestanding (no CRT). */
static void* alloc_buf(SIZE_T_NT size){
    if(!size) return (void*)0;
    PFN_VirtualAlloc pVA = (PFN_VirtualAlloc)resolve_from_iat(g_exeBase, "KERNEL32.dll", "VirtualAlloc");
    if(pVA){
        void *p = pVA((LPVOID)0, size, 0x3000 /*MEM_COMMIT|MEM_RESERVE*/, PAGE_READWRITE);
        if(p) return p;
    }
    PFN_NtAllocateVirtualMemory pNt = (PFN_NtAllocateVirtualMemory)resolve_from_iat(g_exeBase, "NTDLL.dll", "NtAllocateVirtualMemory");
    if(pNt){
        void *base = (void*)0;
        SIZE_T_NT rsz = size;
        long st = pNt((HANDLE)(UPTR)-1 /*NtCurrentProcess*/, &base, 0, &rsz, 0x3000 /*MEM_COMMIT|MEM_RESERVE*/, PAGE_READWRITE);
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
static void* my_alloc(void *p, SIZE_T_NT size){ (void)p; return alloc_buf(size); }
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
    if(g_cfg.magic != 0x315A4243u && g_cfg.magic != 0x325A4243u) return;
    unsigned char *a = (unsigned char*)(UPTR)g_cfg.arch_va;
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

static void hook_slot(UPTR *slot, UPTR newFn, UPTR *saved){
    if(!slot) return;
    if(saved) *saved = *slot;
    if(api_VirtualProtect){
        DWORD oldp = 0;
        api_VirtualProtect(slot, sizeof(UPTR), PAGE_READWRITE, &oldp);
        *slot = newFn;
        api_VirtualProtect(slot, sizeof(UPTR), oldp, &oldp);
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
            return (HANDLE)(UPTR)(FAKE_BASE + (unsigned)i);
        }
    }
    return api_CreateFileW(name, access, share, sa, disp, flags, tmpl);
}

static BOOL NTAPI hook_ReadFile(HANDLE h, LPVOID buf, DWORD n, DWORD *rd, LPVOID ov){
    UPTR v = (UPTR)h;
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
    UPTR v = (UPTR)h;
    if(v >= FAKE_BASE && v < FAKE_BASE + MAX_HANDLES){
        g_vh[v - FAKE_BASE].active = 0;
        return 1;
    }
    return api_CloseHandle(h);
}

/* The movie player rejects a handle unless GetFileType says FILE_TYPE_DISK.
 * A fake archive handle is not a kernel object, so answer it ourselves. */
static DWORD NTAPI hook_GetFileType(HANDLE h){
    UPTR v = (UPTR)h;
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
    UPTR v = (UPTR)hFile;
    if(v < FAKE_BASE || v >= FAKE_BASE + MAX_HANDLES || name) return 0;
    VHSLOT *s = &g_vh[v - FAKE_BASE];
    if(!s || !s->active) return 0;
    ARCENT *f = &g_files[s->fidx];
    DWORD lo = maxLo ? maxLo : (DWORD)f->size;
    DWORD hi = maxHi ? maxHi : (DWORD)(((unsigned long long)f->size) >> 32);
    unsigned long long map_sz = ((unsigned long long)hi << 32) | lo;
    if(!map_sz) map_sz = f->size ? f->size : 1;
    /* Prefer kernel32 CreateFileMapping when the host imported it (BGI path).
     * t5.exe does not import it, so fall back to ntdll NtCreateSection
     * (pagefile-backed, fileHandle=NULL) + map/fill/unmap. */
    if(api_CreateFileMappingW && api_MapViewOfFile && api_UnmapViewOfFile){
        HANDLE sec = api_CreateFileMappingW(INVALID_HANDLE_VALUE, sa, PAGE_READWRITE, hi, lo, 0);
        if(sec){
            LPVOID p = api_MapViewOfFile(sec, FILE_MAP_WRITE | FILE_MAP_READ, 0, 0, 0);
            if(p){
                unsigned long long fill = f->size < map_sz ? f->size : map_sz;
                if(fill) memcpy(p, f->data, (size_t)fill);
                api_UnmapViewOfFile(p);
                return sec;
            }
            if(api_CloseHandle) api_CloseHandle(sec);
        }
    }
    if(real_NtCreateSection && pfn_NtMapViewOfSection && pfn_NtUnmapViewOfSection){
        HANDLE sec = 0;
        long long maxsz __attribute__((aligned(8)));
        maxsz = (long long)((map_sz + 0xFFF) & ~0xFFFull);
        if(maxsz < 0x1000) maxsz = 0x1000;
        NTSTATUS st = ((PFN_NtCreateSection)real_NtCreateSection)(
            (PHANDLE_NT)&sec, 0x000F001F /*SECTION_ALL_ACCESS*/, 0, &maxsz,
            PAGE_EXECUTE_READWRITE, SEC_COMMIT, 0);
        if(st==0 && sec){
            void *base = 0;
            ULONG_NT viewsz = 0;
            st = pfn_NtMapViewOfSection(sec, (HANDLE)(long)-1, &base, 0, 0, 0,
                                        &viewsz, 2 /*ViewUnmap*/, 0, PAGE_READWRITE);
            if(st==0 && base){
                unsigned long long fill = f->size < map_sz ? f->size : map_sz;
                if(fill) memcpy(base, f->data, (size_t)fill);
                pfn_NtUnmapViewOfSection((HANDLE)(long)-1, base);
                return sec;
            }
            if(real_NtClose) ((PFN_NtClose)real_NtClose)(sec);
        }
    }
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

/* Disk file wins. Archived file (including .mpg served by Nt hooks) must
 * still look present, or the engine skips it and reads the Japanese copy
 * inside the .arc. */
static DWORD NTAPI hook_GetFileAttributesW(LPCWSTR name){
    DWORD a = api_GetFileAttributesW ? api_GetFileAttributesW(name) : INVALID_FILE_ATTRIBUTES;
    /* A loose file on disk wins. Otherwise an archived file must look present,
     * or the engine skips it and reads the Japanese copy inside the .arc. */
    if(name){
        DWORD n=0; while(name[n]) n++;
        int idx = find_file_n(name, n);
        nt_log_mpg('A', name, n, 0, idx);
        if(a == INVALID_FILE_ATTRIBUTES && idx >= 0) a = FILE_ATTRIBUTE_NORMAL;
    }
    return a;
}

static int has_wildcard(const wchar_t *s){
    for(; *s; s++) if(*s==L'*' || *s==L'?') return 1;
    return 0;
}

typedef HANDLE (NTAPI *PFN_FindFirstFileExW)(LPCWSTR, int, void*, int, void*, DWORD);
static PFN_FindFirstFileExW api_FindFirstFileExW = 0;
static HANDLE NTAPI hook_FindFirstFileExW(LPCWSTR pat, int lvl, void *fd, int op, void *filt, DWORD fl){
#ifdef ZBOX_DEBUG
    if(pat){ DWORD pl=0; while(pat[pl]) pl++; diag_path(has_wildcard(pat)?"FX*":"FX", pat, pl, 0); }
#endif
    if(api_FindFirstFileExW) return api_FindFirstFileExW(pat, lvl, fd, op, filt, fl);
    set_last_error(2); return INVALID_HANDLE_VALUE;
}

static HANDLE NTAPI hook_FindFirstFileW(LPCWSTR pat, FIND_DATA *fd){
#ifdef ZBOX_DEBUG
    if(pat){
        DWORD pl=0; while(pat[pl]) pl++;
        int hw = has_wildcard(pat);
        int fidx = hw ? -1 : find_file(pat);
        diag_path(hw ? "FW" : (fidx>=0 ? "FH" : "FM"), pat, pl, fidx);
    }
#endif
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
            return (HANDLE)(UPTR)(SEARCH_BASE + (unsigned)idx);
        }
    }
    if(api_FindFirstFileW) return api_FindFirstFileW(pat, fd);
    set_last_error(2 /*ERROR_FILE_NOT_FOUND*/);
    return INVALID_HANDLE_VALUE;
}

static BOOL NTAPI hook_FindNextFileW(HANDLE h, FIND_DATA *fd){
    UPTR v = (UPTR)h;
    if(v >= SEARCH_BASE && v < SEARCH_BASE + MAX_FILES){
        set_last_error(ERROR_NO_MORE_FILES);
        return 0;
    }
    if(api_FindNextFileW) return api_FindNextFileW(h, fd);
    set_last_error(ERROR_NO_MORE_FILES);
    return 0;
}

static BOOL NTAPI hook_FindClose(HANDLE h){
    UPTR v = (UPTR)h;
    if(v >= SEARCH_BASE && v < SEARCH_BASE + MAX_FILES) return 1;
    if(api_FindClose) return api_FindClose(h);
    return 0;
}

/* diag: write step number to zbox_prog.txt (overwritten each step). Always-on for stack-overflow diagnosis. */
static void write_prog(int step){
#ifdef ZBOX_DEBUG
    if(!(api_CreateFileW && api_WriteFile && api_CloseHandle)) return;
    wchar_t path[560];
    wchar_t fn[] = { 'z','b','o','x','_','p','r','o','g','.','t','x','t',0 };
    if(!exedir_path(path, 560, fn)) return;
    HANDLE h = api_CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if(h == INVALID_HANDLE_VALUE || h == 0) return;
    char b[8]; int n=0; b[n++]='0'+(step/10); b[n++]='0'+(step%10); b[n++]='\n';
    DWORD wr; api_WriteFile(h, b, (DWORD)n, &wr, 0);
    api_CloseHandle(h);
#else
    (void)step;
#endif
}

#ifdef ZBOX_DEBUG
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

/* ======================================================================
 * Nt-layer inline hooks (EVB parity: full memory serving).
 *
 * The EXE's kernel32 IAT hooks above only cover the EXE's own calls.
 * Media Foundation (mfplat) and other modules open movie files through
 * the native API (ntdll NtCreateFile / NtReadFile / ...), bypassing the
 * IAT. These inline hooks on ntdll catch every module process-wide and
 * serve archived files straight from memory (zero disk residue), the
 * same way EVB's virtual FS does.
 *
 * Hook engine: minimal 5-byte inline hook. ntdll syscall stubs begin
 * with "mov eax, <ssn>" (B8 imm32, exactly 5 bytes), so a 5-byte E9 jmp
 * overwrite is always instruction-aligned. We verify target[0]==0xB8 at
 * runtime and skip the hook if the prologue is unexpected. The trampoline
 * holds the copied first instruction plus a jmp back to target+5.
 * ====================================================================== */


#ifdef ZBOX_DEBUG
static char g_ntlog[3000]; static int g_ntloglen = 0;
static void ntlog(const char *s){
    int n=0; while(s[n]) n++;
    if(g_ntloglen + n < (int)sizeof(g_ntlog)-1){
        for(int i=0;i<n;i++) g_ntlog[g_ntloglen+i]=s[i];
        g_ntloglen += n;
    }
}
static void ntlog_hex(const char *label, unsigned long v){
    char b[80]; int i=0;
    const char *t=label; while(*t && i<60) b[i++]=*t++;
    b[i++]='='; b[i++]='0'; b[i++]='x';
    char tmp[16]; int tn=0;
    if(v==0) tmp[tn++]='0';
    while(v){ int d=(int)(v&15); tmp[tn++]= d<10?('0'+d):('A'+d-10); v>>=4; }
    while(tn && i<76) b[i++]=tmp[--tn];
    b[i++]='\n'; b[i]=0;
    ntlog(b);
}
static void ntlog_flush(void){
    if(!(api_CreateFileW && api_WriteFile && api_CloseHandle)) return;
    wchar_t path[] = { 'z','b','o','x','_','n','t','.','l','o','g',0 };
    HANDLE h = api_CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if(h != INVALID_HANDLE_VALUE && h != 0){
        DWORD wr; api_WriteFile(h, g_ntlog, (DWORD)g_ntloglen, &wr, 0);
        api_CloseHandle(h);
    }
}
#endif

/* Locate ntdll.dll's base by walking the PEB loader data and testing each
 * module's export table for NtCreateFile. Parsing LDR_DATA_TABLE_ENTRY names
 * is fragile across Wine/Windows builds; the export scan is robust. */
static UPTR export_addr(UPTR base, const char *fn);   /* fwd decl (defined below) */
static UPTR ntdll_base(void){
    UPTR peb;
#ifdef _WIN64
    __asm__ __volatile__("mov %%gs:0x60, %0" : "=r"(peb));
#else
    __asm__ __volatile__("mov %%fs:0x30, %0" : "=r"(peb));
#endif
#ifdef ZBOX_DEBUG
    ntlog_hex("peb", (unsigned long)peb);
#endif
    if(!peb) return 0;
#ifdef _WIN64
    UPTR ldr = *(UPTR*)(peb + 0x18);              /* PEB.Ldr */
    if(!ldr) return 0;
    UPTR head = ldr + 0x10;                       /* InLoadOrderModuleList */
    UPTR entry = *(UPTR*)head;
    int guard = 0;
    while(entry && entry != head && guard < 64){
        UPTR base = *(UPTR*)(entry + 0x30);       /* DllBase */
        if(base && export_addr(base, "NtCreateFile")) return base;
        entry = *(UPTR*)entry;
        guard++;
    }
#else
    UPTR ldr = *(UPTR*)(peb + 0x0C);              /* PEB.Ldr */
#ifdef ZBOX_DEBUG
    ntlog_hex("ldr", (unsigned long)ldr);
#endif
    if(!ldr) return 0;
    UPTR head = ldr + 0x0C;                       /* InLoadOrderModuleList */
    UPTR entry = *(UPTR*)head;
#ifdef ZBOX_DEBUG
    ntlog_hex("head", (unsigned long)head); ntlog_hex("entry0", (unsigned long)entry);
#endif
    int guard = 0;
    while(entry && entry != head && guard < 64){
        UPTR base = *(UPTR*)(entry + 0x18);       /* DllBase */
#ifdef ZBOX_DEBUG
        { char b[40]; int k=0; const char *t="entry base"; while(*t){b[k++]=*t++;} b[k]=0; ntlog(b); ntlog_hex("  ", 0); ntlog_hex("base", (unsigned long)base); }
        UPTR ea = base ? export_addr(base, "NtCreateFile") : 0;
        ntlog_hex("  NtCreateFile@", (unsigned long)ea);
        if(ea) return base;
#else
        if(base && export_addr(base, "NtCreateFile")) return base;
#endif
        entry = *(UPTR*)entry;
        guard++;
    }
#endif
#ifdef ZBOX_DEBUG
    ntlog("WALK_DONE_NOT_FOUND\n");
#endif
    return 0;
}

/* Resolve an exported function's address in a loaded PE module. */
static UPTR export_addr(UPTR base, const char *fn){
    if(!base) return 0;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER*)base;
    if(dos->e_magic != 0x5A4D) return 0;
    BYTE *pe = (BYTE*)base + dos->e_lfanew;
    if(pe[0]!='P'||pe[1]!='E') return 0;
    BYTE *opt = pe + 4 + sizeof(IMAGE_FILE_HEADER);
    WORD magic = *(WORD*)opt;
    DWORD ddOff = (magic==0x10B) ? 96 : (magic==0x20B) ? 112 : 0;
    if(!ddOff) return 0;
    IMAGE_DATA_DIRECTORY *dd = (IMAGE_DATA_DIRECTORY*)(opt + ddOff);
    if(!dd[0].va) return 0;
    IMAGE_EXPORT_DIRECTORY *exp = (IMAGE_EXPORT_DIRECTORY*)(base + dd[0].va);
    DWORD *funcs = (DWORD*)(base + exp->AddressOfFunctions);
    DWORD *names = (DWORD*)(base + exp->AddressOfNames);
    WORD  *ords  = (WORD*)(base + exp->AddressOfNameOrdinals);
    for(DWORD i=0; i<exp->NumberOfNames; i++){
        if(stricmp_a((const char*)(base + names[i]), fn)==0)
            return base + funcs[ords[i]];
    }
    return 0;
}

/* Forward decls: diag helpers are defined after the Nt detours, but install_hook
 * (defined earlier) also logs through them. */
static void diag_str(const char *s, int n);
static void diag_hex(const char *tag, unsigned long v);
static void diag_hex64(const char *tag, unsigned long long v);
static void diag_sp(const char *tag);
static void diag_esp(const char *tag);
static void nt_log_mpg(char api, const wchar_t *path, DWORD plen, ULONG_NT access, int idx);

/* Install a 5-byte inline hook: target -> detour. *orig gets the trampoline.
 * Returns 1 on success, 0 if skipped (unexpected prologue / no alloc). */
static BYTE *alloc_near(UPTR target, unsigned size){
    PFN_VirtualAlloc pVA = (PFN_VirtualAlloc)resolve_from_iat(g_exeBase, "KERNEL32.dll", "VirtualAlloc");
    PFN_VirtualFree pVF = (PFN_VirtualFree)resolve_from_iat(g_exeBase, "KERNEL32.dll", "VirtualFree");
#ifdef ZBOX_DEBUG
    diag_hex("VA", (unsigned long)pVA);
    diag_hex("VF", (unsigned long)pVF);
    diag_hex("PB", (unsigned long)exe_is_protected(g_exeBase));
    diag_hex("K3", (unsigned long)kernel32_base());
#endif
    if(!pVA){
        /* Fallback: resolve VirtualAlloc straight from kernel32's export table.
         * resolve_from_iat's export fallback is gated on exe_is_protected(); a
         * protected EXE whose import dir was fully stripped can slip past that
         * gate, so try the direct path here too (mirrors the TLS-callback
         * fallback). */
        UPTR k32 = kernel32_base();
        if(k32) pVA = (PFN_VirtualAlloc)export_addr(k32, "VirtualAlloc");
#ifdef ZBOX_DEBUG
        diag_hex("VA2", (unsigned long)pVA);
#endif
    }
    if(!pVA) return 0;
    UPTR page = target & ~(UPTR)0xFFFF;
    for(int step = 0; step < 0x2000; step++){
        UPTR cand0 = page + ((UPTR)step << 16);
        UPTR cand1 = (page > ((UPTR)step << 16)) ? page - ((UPTR)step << 16) : 0;
        UPTR cands[2]; cands[0]=cand0; cands[1]=cand1;
        for(int k=0; k<2; k++){
            if(!cands[k] || cands[k] < 0x10000) continue;
            BYTE *p = (BYTE*)pVA((LPVOID)cands[k], size, 0x3000, 0x40);
            if(!p) continue;
            long long rel = (long long)(UPTR)p - (long long)target;
            if(rel >= -0x70000000LL && rel <= 0x70000000LL) return p;
            if(pVF) pVF(p, 0, 0x8000);
        }
    }
    return (BYTE*)pVA((LPVOID)0, size, 0x3000, 0x40);
}

/* Install an inline hook: target -> detour. *orig gets the trampoline.
 * x86: 5-byte E9 over "mov eax,imm32" ntdll stubs.
 * x64: 5-byte E9 over "mov r10,rcx; mov eax,imm32" (8 stolen) when near. */
static int install_hook(UPTR target, UPTR detour, UPTR *orig){
    diag_str("a", 1);
    if(!target || !detour || !orig) return 0;
    BYTE *t = (BYTE*)target;
    int stolen = 0;
#ifdef _WIN64
    if(t[0]==0x4C && t[1]==0x8B && t[2]==0xD1 && t[3]==0xB8) stolen = 8;
    else if(t[0]==0xB8) stolen = 5;
    else return 0;
#else
    if(t[0] != 0xB8) return 0;
    stolen = 5;
#endif
    diag_str("b", 1);
    BYTE *tramp = alloc_near(target, 64);
    if(!tramp) return 0;
    diag_str("d", 1);
    memcpy(tramp, (void*)target, (unsigned)stolen);
#ifdef _WIN64
    {
        long long back_rel = (long long)(target + (UPTR)stolen) - (long long)(UPTR)(tramp + stolen + 5);
        if(back_rel < -0x80000000LL || back_rel > 0x7FFFFFFFLL){
            tramp[stolen]=0xFF; tramp[stolen+1]=0x25;
            tramp[stolen+2]=tramp[stolen+3]=tramp[stolen+4]=tramp[stolen+5]=0;
            *(unsigned long long*)(tramp+stolen+6) = target + (UPTR)stolen;
        } else {
            tramp[stolen]=0xE9;
            *(DWORD*)(tramp+stolen+1)=(DWORD)back_rel;
        }
    }
    int patch_len = stolen > 5 ? stolen : 5;
#else
    tramp[5]=0xE9;
    *(DWORD*)(tramp+6)=(DWORD)((target + 5) - ((UPTR)tramp + 10));
    int patch_len = 5;
#endif
    /* Decide where the target's 5-byte E9 jmp points. If the detour is within
     * +/-2GB, jump straight to it. Otherwise - the manually-mapped runtime can
     * land far from ntdll - place a 10-byte gate (FF 25 00000000 + detour, an
     * indirect jmp with no range limit) inside the trampoline that alloc_near
     * put near the target, and jump target->gate instead. */
    long long fwd_rel = (long long)detour - (long long)(target + 5);
#ifdef ZBOX_DEBUG
    diag_hex64("DET", (unsigned long long)detour);
    diag_hex64("TGT", (unsigned long long)target);
    diag_hex64("FWD", (unsigned long long)fwd_rel);
    diag_hex64("TR",  (unsigned long long)(UPTR)tramp);
#endif
    UPTR jmp_dest = detour;
    if(fwd_rel < -0x80000000LL || fwd_rel > 0x7FFFFFFFLL){
        long long tramp_rel = (long long)(UPTR)tramp - (long long)target;
        if(tramp_rel < -0x70000000LL || tramp_rel > 0x70000000LL) return 0; /* random fallback: no near gate possible */
        BYTE *gate = tramp + 32;
        gate[0]=0xFF; gate[1]=0x25; gate[2]=0; gate[3]=0; gate[4]=0; gate[5]=0;
        *(unsigned long long*)(gate+6) = detour;
        jmp_dest = (UPTR)gate;
#ifdef ZBOX_DEBUG
        diag_hex64("GATE", (unsigned long long)(UPTR)gate);
#endif
    }
    long long fwd2 = (long long)jmp_dest - (long long)(target + 5);
    if(fwd2 < -0x80000000LL || fwd2 > 0x7FFFFFFFLL) return 0;
    diag_str("e", 1);
    {
        DWORD oldp=0;
        if(api_VirtualProtect)
            api_VirtualProtect((LPVOID)target, (SIZE_T_NT)patch_len, PAGE_EXECUTE_READWRITE, &oldp);
        diag_str("f", 1);
        t[0]=0xE9;
        *(DWORD*)(t+1)=(DWORD)fwd2;
        for(int i=5; i<stolen; i++) t[i]=0x90;
        if(api_VirtualProtect)
            api_VirtualProtect((LPVOID)target, (SIZE_T_NT)patch_len, oldp ? oldp : PAGE_EXECUTE_READWRITE, &oldp);
    }
    diag_str("g", 1);
    PFN_FlushInstructionCache pFIC = (PFN_FlushInstructionCache)resolve_from_iat(g_exeBase, "KERNEL32.dll", "FlushInstructionCache");
    if(pFIC) pFIC((HANDLE)0, (LPCVOID)target, (SIZE_T_NT)patch_len);
    diag_str("h", 1);
    *orig = (UPTR)tramp;
    diag_str("i", 1);
    return 1;
}

#ifdef ZBOX_DEBUG
/* ================= dialog-creation hooks (diagnostic) =================
 * DiskGenius container shows a "Prompt" dialog that the bare EXE never
 * shows. VFS serving ruled out. Leading hypothesis: VMProtect anti-tamper.
 * DiskGenius imports only kernel32!GetModuleHandleA and its ILT is
 * stripped, so IAT hooking is impossible. Instead we place a generic
 * inline hook directly on user32's dialog APIs (process-wide) and dump
 * the call stack when one fires. user32 is not loaded at TLS time, so
 * installation is lazy: triggered from hot Nt detours once user32 appears
 * in the PEB loader list.
 * ==================================================================== */
static int g_dlgHookState = 0;   /* 0=not yet, 1=installed, 2=gave up */
static int g_dlgCallCount = 0;
static int g_dlgHookBusy = 0;
static int g_dlgHookTries = 0;
static HANDLE g_dlgH = 0;
static UPTR g_exeSize = 0;
static UPTR g_orig_MessageBoxW = 0;
static UPTR g_orig_MessageBoxA = 0;
static UPTR g_orig_DialogBoxParamW = 0;
static UPTR g_orig_DialogBoxParamA = 0;
static UPTR g_orig_DialogBoxIndirectParamW = 0;
static UPTR g_orig_DialogBoxIndirectParamA = 0;
static UPTR g_orig_MessageBoxTimeoutW = 0;
static UPTR g_orig_CreateDialogParamW = 0;
static UPTR g_orig_CreateDialogParamA = 0;
static UPTR g_orig_CreateWindowExW = 0;
static UPTR g_orig_CreateWindowExA = 0;

static int sl(const char *s){ int n = 0; while(s[n]) n++; return n; }

static void dlg_log_open(void){
    if(g_dlgH) return;
    wchar_t p[300];
    wchar_t fn[] = { 'z','b','o','x','_','d','l','g','.','t','x','t',0 };
    if(!exedir_path(p, 300, fn)) return;
    g_dlgH = api_CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ, 0,
                             CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
}
static void dlg_log_bytes(const char *s, int n){
    if(g_dlgH && n > 0) api_WriteFile(g_dlgH, s, (DWORD)n, 0, 0);
}
static void dlg_log(const char *s){ dlg_log_bytes(s, sl(s)); }
static void dlg_log_hex(const char *label, UPTR v){
    char buf[80]; int i, o = 0;
    dlg_log(label);
    buf[o++] = '=';
    for(i = 7; i >= 0; i--){ int d = (int)((v >> (i*4)) & 15); buf[o++] = d < 10 ? ('0'+d) : ('A'+d-10); }
    buf[o++] = '\n';
    dlg_log_bytes(buf, o);
}

/* Log a wide (UTF-16) string as ASCII: printable kept, others as '.'. */
static void dlg_log_wstr(const char *label, const wchar_t *s, int maxn){
    dlg_log(label);
    if(!s){ dlg_log("(null)\n"); return; }
    char buf[160]; int o = 0, n = 0;
    while(s[n] && n < maxn && o < 140){
        unsigned int c = (unsigned int)s[n];
        buf[o++] = (c >= 32 && c < 127) ? (char)c : '.';
        n++;
    }
    buf[o++] = '\n';
    dlg_log_bytes(buf, o);
}
/* Log a narrow string as ASCII: printable kept, others as '.'. */
static void dlg_log_nstr(const char *label, const char *s, int maxn){
    dlg_log(label);
    if(!s){ dlg_log("(null)\n"); return; }
    char buf[160]; int o = 0, n = 0;
    while(s[n] && n < maxn && o < 140){
        unsigned char c = (unsigned char)s[n];
        buf[o++] = (c >= 32 && c < 127) ? (char)c : '.';
        n++;
    }
    buf[o++] = '\n';
    dlg_log_bytes(buf, o);
}

/* Decode one instruction at p (max bytes available). Returns its length,
 * or 0 if unsafe/unknown. Conservative whitelist: only instructions that
 * appear in typical function prologues. Anything else (branches,
 * RIP-relative, unknown opcodes) returns 0 so the caller refuses to hook. */
static int decode_one(const unsigned char *p, int max){
    int i = 0;
    /* endbr64 (must check before prefixes) */
    if(max >= 4 && p[0]==0xF3 && p[1]==0x0F && p[2]==0x1E && p[3]==0xFA) return 4;
    int rex = 0;
    for(;;){
        if(i >= max) return 0;
        unsigned char c = p[i];
        if(c==0x66||c==0x67||c==0xF0||c==0xF2||c==0xF3){ i++; continue; }
        if(c>=0x40&&c<=0x4F){ rex=c; i++; continue; }
        if(c==0x26||c==0x2E||c==0x36||c==0x3E||c==0x64||c==0x65){ i++; continue; }
        break;
    }
    if(i >= max) return 0;
    unsigned char op = p[i++];
    switch(op){
        case 0x90: return i;
        case 0x50: case 0x51: case 0x52: case 0x53:
        case 0x54: case 0x55: case 0x56: case 0x57:
        case 0x58: case 0x59: case 0x5A: case 0x5B:
        case 0x5C: case 0x5D: case 0x5E: case 0x5F:
            return i;
        case 0x6A: return i+1;
        case 0x68: return i+4;
        case 0xB8: case 0xB9: case 0xBA: case 0xBB:
        case 0xBC: case 0xBD: case 0xBE: case 0xBF:
            return i + ((rex & 0x08) ? 8 : 4);
        case 0x00: case 0x01: case 0x08: case 0x09:
        case 0x20: case 0x21: case 0x28: case 0x29:
        case 0x30: case 0x31: case 0x38: case 0x39:
        case 0x84: case 0x85: case 0x88: case 0x89:
        case 0x8A: case 0x8B: case 0x8D:
        {   /* ModRM/RM instruction */
            if(i >= max) return 0;
            unsigned char modrm = p[i++];
            int mod = (modrm >> 6) & 3;
            int rm = modrm & 7;
            if(mod == 0 && rm == 5) return 0;   /* RIP-relative: unsafe */
            if(mod != 3 && rm == 4) i += 1;                  /* SIB */
            if(mod == 1) i += 1;                 /* disp8 */
            else if(mod == 2) i += 4;            /* disp32 */
            return i;
        }
        case 0x80: case 0x83:
        {   /* group1 imm8 */
            if(i >= max) return 0;
            unsigned char modrm = p[i++];
            int mod = (modrm >> 6) & 3;
            int rm = modrm & 7;
            if(mod == 0 && rm == 5) return 0;
            if(mod != 3 && rm == 4) i += 1;
            if(mod == 1) i += 1;
            else if(mod == 2) i += 4;
            i += 1;
            return i;
        }
        case 0x81:
        {   /* group1 imm32 */
            if(i >= max) return 0;
            unsigned char modrm = p[i++];
            int mod = (modrm >> 6) & 3;
            int rm = modrm & 7;
            if(mod == 0 && rm == 5) return 0;
            if(mod != 3 && rm == 4) i += 1;
            if(mod == 1) i += 1;
            else if(mod == 2) i += 4;
            i += 4;
            return i;
        }
        default:
            return 0;
    }
}

/* Decode whole instructions until >= 5 bytes. *out_len = stolen size.
 * Returns 1 on success, 0 if an unsafe/unknown instruction is hit. */
static int decode_prologue(const unsigned char *p, int max, int *out_len){
    int stolen = 0;
    while(stolen < 5){
        int n = decode_one(p + stolen, max - stolen);
        if(n <= 0) return 0;
        stolen += n;
    }
    *out_len = stolen;
    return 1;
}


/* Generic inline hook for a normal (non-syscall-stub) function.
 * Uses the conservative decoder to find a safe instruction boundary >= 5
 * bytes. On success *orig = trampoline (stolen bytes + jmp back). Returns
 * 1 on success, 0 on any failure (refuses to patch). */
/* Follow E9 / FF25 thunks so we hook the real body, not a jmp stub.
 * MessageBoxW on modern Windows is often `FF 25 [rip+rel]` into
 * MessageBoxTimeoutW; decode_prologue refuses FF so the hook would fail. */
static UPTR follow_thunks(UPTR t){
    int hops;
    for(hops = 0; hops < 6 && t; hops++){
        const unsigned char *p = (const unsigned char*)t;
        /* E9 rel32 */
        if(p[0] == 0xE9){
            t = t + 5 + (UPTR)(long long)(*(int*)(p+1));
            continue;
        }
        /* FF 25 rel32  (jmp [rip+rel]) */
        if(p[0] == 0xFF && p[1] == 0x25){
            UPTR slot = t + 6 + (UPTR)(long long)(*(int*)(p+2));
            t = *(UPTR*)slot;
            continue;
        }
        /* EB rel8 */
        if(p[0] == 0xEB){
            t = t + 2 + (UPTR)(signed char)p[1];
            continue;
        }
        break;
    }
    return t;
}

static void dlg_log_bytes16(const char *label, UPTR t){
    dlg_log(label);
    if(!t){ dlg_log("(null)\n"); return; }
    char buf[80]; int o = 0, i;
    buf[o++] = '=';
    const unsigned char *p = (const unsigned char*)t;
    for(i = 0; i < 16; i++){
        int hi = (p[i] >> 4) & 15, lo = p[i] & 15;
        buf[o++] = hi < 10 ? ('0'+hi) : ('A'+hi-10);
        buf[o++] = lo < 10 ? ('0'+lo) : ('A'+lo-10);
        if(i != 15) buf[o++] = ' ';
    }
    buf[o++] = '\n';
    dlg_log_bytes(buf, o);
}

static int install_hook_generic(UPTR target, UPTR detour, UPTR *orig){
    if(!target || !detour || !orig || !api_VirtualProtect) return 0;
    target = follow_thunks(target);
    if(!target) return 0;
    int stolen = 0;
    if(!decode_prologue((const unsigned char*)target, 64, &stolen)) return 0;
    int patch_len = stolen < 5 ? 5 : stolen;   /* E9 is 5 bytes */
    /* trampoline: stolen bytes + jmp back; gate slot at +128 */
    UPTR tramp = (UPTR)alloc_near(target, 256);
    if(!tramp) return 0;
    memcpy((void*)tramp, (void*)target, (unsigned)stolen);
    /* jmp back to target+stolen (E9 rel32; trampoline is near target) */
    {
        UPTR from = tramp + stolen;
        UPTR to = target + stolen;
        UPTR rel = to - (from + 5);
        if(rel >= -0x7FFFFFFF && rel <= 0x7FFFFFFF){
            unsigned char *t = (unsigned char*)from;
            t[0] = 0xE9;
            *(int*)(t+1) = (int)rel;
        } else {
            /* far: FF 25 [gate] */
            unsigned char *t = (unsigned char*)from;
            UPTR gate = tramp + 128;
            t[0] = 0xFF; t[1] = 0x25;
            *(int*)(t+2) = (int)(gate - from - 6);
            *(UPTR*)gate = to;
        }
    }
    /* patch target: E9 rel32 to detour (+ gate if out of range) */
    DWORD oldp = 0;
    api_VirtualProtect((LPVOID)target, (SIZE_T_NT)patch_len, PAGE_EXECUTE_READWRITE, &oldp);
    {
        UPTR rel = detour - (target + 5);
        unsigned char *t = (unsigned char*)target;
        if(rel >= -0x7FFFFFFF && rel <= 0x7FFFFFFF){
            t[0] = 0xE9;
            *(int*)(t+1) = (int)rel;
        } else {
            UPTR gate = tramp + 128;
            t[0] = 0xFF; t[1] = 0x25;
            *(int*)(t+2) = (int)(gate - target - 6);
            *(UPTR*)gate = detour;
        }
        /* NOP the remaining stolen bytes (patch_len - 5) */
        for(int k = 5; k < patch_len; k++) t[k] = 0x90;
    }
    api_VirtualProtect((LPVOID)target, (SIZE_T_NT)patch_len, oldp ? oldp : PAGE_EXECUTE_READWRITE, &oldp);
    PFN_FlushInstructionCache pFIC = (PFN_FlushInstructionCache)resolve_from_iat(g_exeBase, "KERNEL32.dll", "FlushInstructionCache");
    if(pFIC) pFIC((HANDLE)0, (LPCVOID)target, (SIZE_T_NT)patch_len);
    *orig = tramp;
    return 1;
}

/* Dump return addresses that point into the host EXE image (the caller
 * chain). Our runtime is a separate module, so its addresses are excluded. */
static int g_inDlgDet = 0;

/* Packed SizeOfImage includes .7zrt (runtime+archive). Skip those. */
static int dlg_in_host_exe(UPTR v){
    if(!g_exeBase || !g_exeSize) return 0;
    if(v < g_exeBase || v >= g_exeBase + g_exeSize) return 0;
    /* original DiskGenius SizeOfImage is 0x2F02000; .7zrt starts there. */
    if(v >= g_exeBase + 0x2F02000) return 0;
    return 1;
}

static void dump_callstack(const char *api){
    if(g_dlgCallCount >= 5000) return;   /* cap: prevent log flood / runaway recursion */
    g_dlgCallCount++;
    dlg_log_open();
    if(!g_dlgH) return;
    dlg_log(api);
    dlg_log_hex("exe", g_exeBase);
    dlg_log_hex("size", g_exeSize);
    UPTR sp;
#if defined(_WIN64)
    __asm__ __volatile__("mov %%rsp, %0" : "=r"(sp));
#else
    __asm__ __volatile__("mov %%esp, %0" : "=r"(sp));
#endif
    int count = 0;
    for(unsigned off = 0; off < 512 && count < 24; off += (unsigned)sizeof(UPTR)){
        UPTR v;
        memcpy(&v, (void*)(sp + off), sizeof(UPTR));
        if(dlg_in_host_exe(v)){
            dlg_log_hex("  ret", v);
            count++;
        }
    }
    dlg_log("----\n");
}

/* ---- detours ---- */
static int NTAPI det_MessageBoxW(void *hWnd, const wchar_t *lpText, const wchar_t *lpCaption, unsigned int uType){
    if(g_inDlgDet)
        return ((int (NTAPI *)(void*, const wchar_t*, const wchar_t*, unsigned int))g_orig_MessageBoxW)(hWnd, lpText, lpCaption, uType);
    g_inDlgDet = 1;
    dump_callstack("MessageBoxW");
    if(g_dlgCallCount < 5000){
        dlg_log_wstr("  caption=", lpCaption, 200);
        dlg_log_wstr("  text=", lpText, 400);
    }
    int r = ((int (NTAPI *)(void*, const wchar_t*, const wchar_t*, unsigned int))g_orig_MessageBoxW)(hWnd, lpText, lpCaption, uType);
    g_inDlgDet = 0;
    return r;
}
static int NTAPI det_MessageBoxA(void *hWnd, const char *lpText, const char *lpCaption, unsigned int uType){
    if(g_inDlgDet)
        return ((int (NTAPI *)(void*, const char*, const char*, unsigned int))g_orig_MessageBoxA)(hWnd, lpText, lpCaption, uType);
    g_inDlgDet = 1;
    dump_callstack("MessageBoxA");
    if(g_dlgCallCount < 5000){
        dlg_log_nstr("  caption=", lpCaption, 200);
        dlg_log_nstr("  text=", lpText, 400);
    }
    int r = ((int (NTAPI *)(void*, const char*, const char*, unsigned int))g_orig_MessageBoxA)(hWnd, lpText, lpCaption, uType);
    g_inDlgDet = 0;
    return r;
}
static int NTAPI det_DialogBoxParamW(void *hInstance, const wchar_t *lpName, void *hWndParent, void *lpDialogFunc, long dwInitParam){
    dump_callstack("DialogBoxParamW");
    return ((int (NTAPI *)(void*, const wchar_t*, void*, void*, long))g_orig_DialogBoxParamW)(hInstance, lpName, hWndParent, lpDialogFunc, dwInitParam);
}
static int NTAPI det_DialogBoxParamA(void *hInstance, const char *lpName, void *hWndParent, void *lpDialogFunc, long dwInitParam){
    dump_callstack("DialogBoxParamA");
    return ((int (NTAPI *)(void*, const char*, void*, void*, long))g_orig_DialogBoxParamA)(hInstance, lpName, hWndParent, lpDialogFunc, dwInitParam);
}
static int NTAPI det_DialogBoxIndirectParamW(void *hInstance, const void *lpTemplate, void *hWndParent, void *lpDialogFunc, long dwInitParam){
    dump_callstack("DialogBoxIndirectParamW");
    return ((int (NTAPI *)(void*, const void*, void*, void*, long))g_orig_DialogBoxIndirectParamW)(hInstance, lpTemplate, hWndParent, lpDialogFunc, dwInitParam);
}
static int NTAPI det_DialogBoxIndirectParamA(void *hInstance, const void *lpTemplate, void *hWndParent, void *lpDialogFunc, long dwInitParam){
    dump_callstack("DialogBoxIndirectParamA");
    return ((int (NTAPI *)(void*, const void*, void*, void*, long))g_orig_DialogBoxIndirectParamA)(hInstance, lpTemplate, hWndParent, lpDialogFunc, dwInitParam);
}

static int dlg_is_dialog_class_w(const wchar_t *cls, const wchar_t *title){
    if(cls){
        UPTR atom = (UPTR)cls;
        if(atom < 0x10000){
            if(atom == 32770) return 1;          /* #32770 */
        } else {
            /* compare ASCII of class */
            int i; for(i=0; cls[i] && i<32; i++){
                unsigned c = (unsigned)cls[i];
                if(c=='#' || (c>='0'&&c<='9')) return 1;
            }
        }
    }
    if(title){
        /* "Prompt" */
        const wchar_t *t = title;
        if(t[0]=='P' && t[1]=='r' && t[2]=='o' && t[3]=='m' && t[4]=='p' && t[5]=='t') return 1;
    }
    return 0;
}

static int dlg_caption_is_prompt(const wchar_t *cap){
    if(!cap) return 0;
    return cap[0]=='P' && cap[1]=='r' && cap[2]=='o' && cap[3]=='m' && cap[4]=='p' && cap[5]=='t' && cap[6]==0;
}

static int NTAPI det_MessageBoxTimeoutW(void *hWnd, const wchar_t *lpText, const wchar_t *lpCaption, unsigned int uType, unsigned int wLang, unsigned int dwTimeout){
    (void)hWnd; (void)uType; (void)wLang; (void)dwTimeout;
    if(g_inDlgDet){
        /* already inside our detour: never re-enter orig trampoline */
        return 1; /* IDOK */
    }
    g_inDlgDet = 1;
    dump_callstack("MessageBoxTimeoutW");
    if(g_dlgCallCount < 5000){
        dlg_log_wstr("  caption=", lpCaption, 200);
        dlg_log_wstr("  text=", lpText, 400);
    }
    if(dlg_caption_is_prompt(lpCaption)){
        dlg_log("  SWALLOW Prompt (IDOK)\n");
        g_inDlgDet = 0;
        return 1; /* IDOK — do not call orig (trampoline AV) */
    }
    /* other boxes: still skip orig while trampoline is unsafe */
    dlg_log("  SWALLOW other (IDOK, orig trampoline unsafe)\n");
    g_inDlgDet = 0;
    return 1;
}
static void * NTAPI det_CreateDialogParamW(void *hInstance, const wchar_t *lpName, void *hWndParent, void *lpDialogFunc, long dwInitParam){
    dump_callstack("CreateDialogParamW");
    return ((void * (NTAPI *)(void*, const wchar_t*, void*, void*, long))g_orig_CreateDialogParamW)(hInstance, lpName, hWndParent, lpDialogFunc, dwInitParam);
}
static void * NTAPI det_CreateDialogParamA(void *hInstance, const char *lpName, void *hWndParent, void *lpDialogFunc, long dwInitParam){
    dump_callstack("CreateDialogParamA");
    return ((void * (NTAPI *)(void*, const char*, void*, void*, long))g_orig_CreateDialogParamA)(hInstance, lpName, hWndParent, lpDialogFunc, dwInitParam);
}
static void * NTAPI det_CreateWindowExW(unsigned int dwExStyle, const wchar_t *lpClassName, const wchar_t *lpWindowName, unsigned int dwStyle,
        int X, int Y, int nWidth, int nHeight, void *hWndParent, void *hMenu, void *hInstance, void *lpParam){
    if(dlg_is_dialog_class_w(lpClassName, lpWindowName) && g_dlgCallCount < 5000){
        dump_callstack("CreateWindowExW");
        dlg_log_hex("  classAtomOrPtr", (UPTR)lpClassName);
        dlg_log_wstr("  class=", (UPTR)lpClassName < 0x10000 ? 0 : lpClassName, 64);
        dlg_log_wstr("  title=", lpWindowName, 200);
    }
    return ((void * (NTAPI *)(unsigned int, const wchar_t*, const wchar_t*, unsigned int, int, int, int, int, void*, void*, void*, void*))g_orig_CreateWindowExW)(
        dwExStyle, lpClassName, lpWindowName, dwStyle, X, Y, nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam);
}
static void * NTAPI det_CreateWindowExA(unsigned int dwExStyle, const char *lpClassName, const char *lpWindowName, unsigned int dwStyle,
        int X, int Y, int nWidth, int nHeight, void *hWndParent, void *hMenu, void *hInstance, void *lpParam){
    int hit = 0;
    if(lpClassName){
        UPTR atom = (UPTR)lpClassName;
        if(atom == 32770) hit = 1;
        else if(atom >= 0x10000 && lpClassName[0]=='#') hit = 1;
    }
    if(lpWindowName && lpWindowName[0]=='P' && lpWindowName[1]=='r') hit = 1;
    if(hit && g_dlgCallCount < 5000){
        dump_callstack("CreateWindowExA");
        dlg_log_nstr("  class=", (UPTR)lpClassName < 0x10000 ? 0 : lpClassName, 64);
        dlg_log_nstr("  title=", lpWindowName, 200);
    }
    return ((void * (NTAPI *)(unsigned int, const char*, const char*, unsigned int, int, int, int, int, void*, void*, void*, void*))g_orig_CreateWindowExA)(
        dwExStyle, lpClassName, lpWindowName, dwStyle, X, Y, nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam);
}

/* Find the module that exports MessageBoxW (= user32) by walking the PEB
 * loader list. Mirrors ntdll_base() but matches on export instead of name. */
static UPTR user32_base(void){
    UPTR peb;
#if defined(_WIN64)
    __asm__ __volatile__("mov %%gs:0x60, %0" : "=r"(peb));
#else
    __asm__ __volatile__("mov %%fs:0x30, %0" : "=r"(peb));
#endif
    if(!peb) return 0;
#if defined(_WIN64)
    UPTR ldr = *(UPTR*)(peb + 0x18);
    if(!ldr) return 0;
    UPTR head = ldr + 0x10;
    UPTR entry = *(UPTR*)head;
    int guard = 0;
    while(entry && entry != head && guard < 64){
        UPTR b = *(UPTR*)(entry + 0x30);
        if(b && export_addr(b, "MessageBoxW")) return b;
        entry = *(UPTR*)entry;
        guard++;
    }
#else
    UPTR ldr = *(UPTR*)(peb + 0x0C);
    if(!ldr) return 0;
    UPTR head = ldr + 0x0C;
    UPTR entry = *(UPTR*)head;
    int guard = 0;
    while(entry && entry != head && guard < 64){
        UPTR b = *(UPTR*)(entry + 0x18);
        if(b && export_addr(b, "MessageBoxW")) return b;
        entry = *(UPTR*)entry;
        guard++;
    }
#endif
    return 0;
}

/* Compute the host EXE image size (SizeOfImage) once. */
static void compute_exe_size(void){
    if(g_exeSize || !g_exeBase) return;
    unsigned char *dos = (unsigned char*)g_exeBase;
    if(dos[0] != 'M' || dos[1] != 'Z') return;
    UPTR peOff = g_exeBase + *(unsigned int*)(dos + 0x3C);
    if(peOff + 56 > g_exeBase + 0x1000) return;
    /* optional header: SizeOfImage at opt+56 (both PE32 and PE32+).
     * SizeOfImage is a 4-byte field; read it as u32 (not UPTR) so the
     * adjacent SizeOfHeaders does not leak into the high dword. */
    g_exeSize = *(unsigned int*)(peOff + 4 + 20 + 56);
}

/* Try to install the dialog hooks. Called lazily from hot Nt detours.
 * Returns 1 if installed (or already), 0 to retry later. */
static int try_install_dialog_hooks(void){
    if(g_dlgHookState == 1) return 1;
    if(g_dlgHookState == 2) return 0;
    if(g_dlgHookBusy) return 0;
    g_dlgHookBusy = 1;
    int result = 0;
    UPTR u32 = user32_base();
    if(u32){
        compute_exe_size();
        dlg_log_open();
        dlg_log("=== dialog hook install ===\n");
        dlg_log_hex("user32", u32);
        dlg_log_hex("exeBase", g_exeBase);
        dlg_log_hex("exeSize", g_exeSize);
        UPTR t, t0;
        int n = 0;
#define TRYHOOK(name, det, orig) do { \
            t0 = export_addr(u32, name); \
            dlg_log(name); dlg_log("\n"); \
            dlg_log_hex("  export", t0); \
            if(!t0){ dlg_log("  FAIL export\n"); break; } \
            dlg_log_bytes16("  bytes", t0); \
            t = follow_thunks(t0); \
            if(t != t0){ dlg_log_hex("  followed", t); dlg_log_bytes16("  fbytes", t); } \
            if(install_hook_generic(t0, (UPTR)(det), (orig))){ dlg_log("  hooked\n"); n++; } \
            else dlg_log("  FAIL install\n"); \
        } while(0)
        TRYHOOK("MessageBoxTimeoutW", det_MessageBoxTimeoutW, &g_orig_MessageBoxTimeoutW);
#undef TRYHOOK
        dlg_log_hex("hooked_count", (UPTR)n);
        if(n > 0){ g_dlgHookState = 1; result = 1; }
        else { g_dlgHookState = 2; }   /* user32 found but all hooks failed: give up */
    } else {
        g_dlgHookTries++;
        if(g_dlgHookTries > 100000) g_dlgHookState = 2;
    }
    g_dlgHookBusy = 0;
    return result;
}

#endif /* ZBOX_DEBUG */

/* Reference the wide path inside OBJECT_ATTRIBUTES (no copy), stripping the
 * "\??\" prefix. Returns pointer+length into the caller's buffer. Stack-free:
 * the Nt detours run on wine's tiny process-init stack, so they must not copy
 * the path into a local buffer. */
static int nt_path_ref(OBJATTR_NT *oa, const wchar_t **out, DWORD *outlen){
    if(!oa || !oa->ObjectName || !oa->ObjectName->Buffer) return 0;
    DWORD len = oa->ObjectName->Length;           /* bytes */
    DWORD wlen = len / 2;
    if(wlen == 0) return 0;
    const wchar_t *p = oa->ObjectName->Buffer;
    DWORD n = wlen;
    if(wlen >= 4 && p[0]==L'\\' && p[1]==L'?' && p[2]==L'?' && p[3]==L'\\'){
        p += 4; n = wlen - 4;
    }
    while(n > 0 && p[n-1] == 0) n--;              /* Length sometimes includes NUL */
    if(n == 0) return 0;
    *out = p; *outlen = n;
    return 1;
}

/* Write-only / delete-only opens stay on disk. Any access that can also
 * read (typical mfplat movie open is GENERIC_READ|GENERIC_WRITE) is faked. */
static int nt_is_write(ULONG_NT access){
    int wr = (access & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE_ACCESS)) != 0;
    int rd = (access & (GENERIC_READ | FILE_READ_DATA | FILE_READ_ATTRIBUTES)) != 0;
    return wr && !rd;
}

/* Allocate a fake-handle slot for archive file idx. Returns the handle or 0. */
static HANDLE nt_fake_open(int idx){
    for(int i=0; i<MAX_HANDLES; i++) if(!g_vh[i].active){
        g_vh[i].active = 1; g_vh[i].fidx = idx; g_vh[i].pos = 0;
        return (HANDLE)(UPTR)(FAKE_BASE + (unsigned)i);
    }
    return 0;
}
/* ---- Nt detours: fake handles served from the in-memory archive ---- */

/* Recursion-depth guard (diagnostic). If a detour re-enters itself past the
 * limit, it returns an error instead of calling the real function, and records
 * which function blew up. This distinguishes a recursion loop from plain stack
 * erosion. */
#define NT_DEPTH_LIMIT 8
static int g_ntDepth = 0;
static int g_ntOverflow = 0;   /* bit i set => hook i hit the depth limit */
static int nt_enter(int id){
    if(g_ntDepth >= NT_DEPTH_LIMIT){ g_ntOverflow |= (1 << id); return 0; }
    g_ntDepth++;
    return 1;
}
static void nt_leave(void){ if(g_ntDepth > 0) g_ntDepth--; }

/* Diagnostic channel that does NOT go through CreateFileW (NtWriteFile is not
 * hooked). The handle is opened in the TLS callback BEFORE install_nt_hooks(),
 * so it is safe to use from inside the Nt detours. Used to tell whether a detour
 * is actually entered and to trace recursion depth. */
static HANDLE g_diagH = 0;
static void diag_str(const char *s, int n){
    if(g_diagH && g_diagH != INVALID_HANDLE_VALUE && api_WriteFile){
        DWORD wr; api_WriteFile(g_diagH, s, (DWORD)n, &wr, 0);
    }
}
static void diag_hex(const char *tag, unsigned long v){
    char b[24]; int n=0; const char *hex="0123456789ABCDEF";
    while(tag[n]) { b[n]=tag[n]; n++; }
    b[n++]='=';
    for(int i=7;i>=0;i--){ b[n++]=hex[(v>>(i*4))&0xF]; }
    b[n++]='\n';
    diag_str(b, n);
}
static void diag_hex64(const char *tag, unsigned long long v){
    char b[32]; int n=0; const char *hex="0123456789ABCDEF";
    while(tag[n]) { b[n]=tag[n]; n++; }
    b[n++]='=';
    for(int i=15;i>=0;i--){ b[n++]=hex[(v>>(i*4))&0xF]; }
    b[n++]='\n';
    diag_str(b, n);
}

/* Log an API tag + ASCII-converted path + VFS index (idx<0 = miss/passthrough).
 * Runtime-gated by g_diagH (0 in release builds). */
static void diag_path(const char *api, const wchar_t *path, DWORD plen, long idx){
    if(!g_diagH || g_diagH == INVALID_HANDLE_VALUE || !api_WriteFile) return;
    char b[320]; int n=0;
    const char *a=api; while(*a && n<20) b[n++]=*a++;
    b[n++]=' ';
    if(path){
        DWORD lim = plen < 250 ? plen : 250;
        for(DWORD i=0;i<lim && n<295;i++){
            unsigned int c=(unsigned int)path[i];
            b[n++] = (c<128) ? (char)c : '?';
        }
    }
    b[n++]=' '; b[n++]='#';
    unsigned long v=(unsigned long)idx;
    b[n++]='0'; b[n++]='x';
    char tmp[16]; int tn=0;
    if(v==0) tmp[tn++]='0';
    while(v){ int d=(int)(v&15); tmp[tn++]= d<10?('0'+d):('A'+d-10); v>>=4; }
    while(tn && n<315) b[n++]=tmp[--tn];
    b[n++]='\n';
    diag_str(b, n);
}

/* Stack-pointer probe: address of a local == current approximate stack top. */
static void diag_sp(const char *tag){
    volatile char sp_probe;
    diag_hex64(tag, (unsigned long long)&sp_probe);
}

/* Report the current stack pointer (approximate stack top) to help resolve
 * which stack the TLS callback actually runs on.
 * NOTE: we deliberately do NOT read the TEB StackBase/StackLimit via raw
 * fs:[4]/fs:[8] loads. On real Windows the TLS callback can run in a context
 * where those raw TEB reads fault (AV 0xC0000005 at the fs:[4] load) -- wine
 * tolerates them, real Windows does not. Reading ESP (a register, not memory)
 * is always safe. The TEB probe was only needed for the (now-resolved) stack
 * overflow investigation, so it has been removed. */
static void diag_esp(const char *tag){
#ifdef ZBOX_DEBUG
    unsigned long esp=0;
    __asm__ volatile ("mov %%esp, %0" : "=r"(esp));
    diag_hex(tag, esp);
#else
    (void)tag;
#endif
}

/* 1=.mpg  2=.mpeg  3=basename contains mvop. Log even on write-only opens. */
static int path_looks_mpg(const wchar_t *p, DWORD n){
    if(!p || n==0) return 0;
    if(n>=4){
        wchar_t a=p[n-4], b=p[n-3], c=p[n-2], d=p[n-1];
        if(a==L'.' && ((b|32)==L'm') && ((c|32)==L'p') && ((d|32)==L'g')) return 1;
    }
    if(n>=5){
        wchar_t a=p[n-5], b=p[n-4], c=p[n-3], d=p[n-2], e=p[n-1];
        if(a==L'.' && ((b|32)==L'm') && ((c|32)==L'p') && ((d|32)==L'e') && ((e|32)==L'g')) return 2;
    }
    for(DWORD i=0; i+3<n; i++){
        wchar_t a=p[i]|32, b=p[i+1]|32, c=p[i+2]|32, d=p[i+3]|32;
        if(a==L'm' && b==L'v' && c==L'o' && d==L'p') return 3;
    }
    return 0;
}
static void nt_log_mpg(char api, const wchar_t *path, DWORD plen, ULONG_NT access, int idx){
    int k = path_looks_mpg(path, plen);
    if(!k) return;
    char t[2]; t[0]=api; t[1]='M';
    diag_str(t, 2);
    diag_hex("mpgA", (unsigned long)access);
    diag_hex("mpgI", (unsigned long)(unsigned int)idx);
    diag_hex("mpgL", (unsigned long)plen);
    diag_hex("mpgK", (unsigned long)(unsigned int)k);
}

static int g_sfxN = 0;   /* sample first few CreateFile path suffixes */
static NTSTATUS NTAPI hook_NtCreateFile(PHANDLE_NT out, ULONG_NT access, OBJATTR_NT *oa,
        IOSTAT_NT *iosb, long long *allocSize, ULONG_NT attrs, ULONG_NT share,
        ULONG_NT disp, ULONG_NT opts, PVOID_NT ea, ULONG_NT eaLen){
    diag_str("C", 1);   /* DIAG: hook_NtCreateFile entered */
#ifdef ZBOX_DEBUG
    try_install_dialog_hooks();   /* lazy: install user32 dialog hooks once user32 loads */
#endif
    if(!nt_enter(0)) return STATUS_ACCESS_DENIED;
    const wchar_t *path; DWORD plen;
    NTSTATUS rc;
    if(nt_path_ref(oa, &path, &plen)){
        int idx = find_file_n(path, plen);
        nt_log_mpg('C', path, plen, access, idx);
#ifdef ZBOX_DEBUG
        diag_path("CF", path, plen, idx);
#endif
        if(g_sfxN < 12){
            unsigned long sfx = 0;
            DWORD k = plen > 4 ? 4 : plen;
            for(DWORD i=0;i<k;i++) sfx = (sfx<<8) | (unsigned char)(path[plen-k+i] & 0xFF);
            diag_hex("sfx", sfx);
            diag_hex("sL", (unsigned long)plen);
            g_sfxN++;
        }
        if(!nt_is_write(access) && idx >= 0){
            HANDLE h = nt_fake_open(idx);
            if(h){
                if(out) *out = h;
                if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = 0; }
                nt_leave(); return STATUS_SUCCESS;
            }
        }
    }
    rc = ((PFN_NtCreateFile)real_NtCreateFile)(out, access, oa, iosb, allocSize,
                                               attrs, share, disp, opts, ea, eaLen);
    nt_leave(); return rc;
}

static NTSTATUS NTAPI hook_NtOpenFile(PHANDLE_NT out, ULONG_NT access, OBJATTR_NT *oa,
        IOSTAT_NT *iosb, ULONG_NT share, ULONG_NT opts){
    diag_str("O", 1);   /* DIAG: hook_NtOpenFile entered */
    if(!nt_enter(1)) return STATUS_ACCESS_DENIED;
    const wchar_t *path; DWORD plen;
    NTSTATUS rc;
    if(nt_path_ref(oa, &path, &plen)){
        int idx = find_file_n(path, plen);
        nt_log_mpg('O', path, plen, access, idx);
#ifdef ZBOX_DEBUG
        diag_path("OF", path, plen, idx);
#endif
        if(!nt_is_write(access) && idx >= 0){
            HANDLE h = nt_fake_open(idx);
            if(h){
                if(out) *out = h;
                if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = 0; }
                nt_leave(); return STATUS_SUCCESS;
            }
        }
    }
    rc = ((PFN_NtOpenFile)real_NtOpenFile)(out, access, oa, iosb, share, opts);
    nt_leave(); return rc;
}

static NTSTATUS NTAPI hook_NtClose(HANDLE h){
    if(!nt_enter(2)) return STATUS_ACCESS_DENIED;
    VHSLOT *s = vh_slot(h);
    NTSTATUS rc;
    if(s){ s->active = 0; nt_leave(); return STATUS_SUCCESS; }
    rc = ((PFN_NtClose)real_NtClose)(h);
    nt_leave(); return rc;
}

static NTSTATUS NTAPI hook_NtReadFile(HANDLE h, HANDLE ev, PVOID_NT apc, PVOID_NT apcCtx,
        IOSTAT_NT *iosb, PVOID_NT buf, ULONG_NT len, long long *byteOffset, ULONG_NT *key){
    (void)ev;(void)apc;(void)apcCtx;(void)key;
    if(!nt_enter(3)) return STATUS_ACCESS_DENIED;
    VHSLOT *s = vh_slot(h);
    if(s){
        ARCENT *f = &g_files[s->fidx];
        unsigned long long pos = s->pos;
        if(byteOffset) pos = (unsigned long long)(*byteOffset);   /* positional read */
        unsigned long long left = (pos < f->size) ? (f->size - pos) : 0;
        unsigned long long take = (left < len) ? left : len;
        if(take && buf) memcpy(buf, f->data + pos, (size_t)take);
        if(!byteOffset) s->pos = pos + take;                      /* sequential read advances */
        if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = (ULONG_PTR_NT)take; }
        nt_leave(); return STATUS_SUCCESS;
    }
    { NTSTATUS rc = ((PFN_NtReadFile)real_NtReadFile)(h, ev, apc, apcCtx, iosb, buf, len, byteOffset, key);
      nt_leave(); return rc; }
}

static NTSTATUS NTAPI hook_NtQueryInformationFile(HANDLE h, IOSTAT_NT *iosb, PVOID_NT info,
        ULONG_NT len, ULONG_NT cls){
    if(!nt_enter(4)) return STATUS_ACCESS_DENIED;
    VHSLOT *s = vh_slot(h);
    if(s){
        ARCENT *f = &g_files[s->fidx];
        unsigned long long sz = f->size;
        diag_hex("qic", (unsigned long)cls);
        diag_hex("qil", (unsigned long)len);
        switch(cls){
        case FIC_STANDARD: {
            if(len < sizeof(FILESTDINFO_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILESTDINFO_NT *si = (FILESTDINFO_NT*)info;
            memset(si, 0, sizeof(*si));
            si->AllocationSize = sz; si->EndOfFile = sz;
            si->NumberOfLinks = 1; si->DeletePending = 0; si->Directory = 0;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILESTDINFO_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_POSITION: {
            if(len < sizeof(FILEPOSINFO_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILEPOSINFO_NT *pi = (FILEPOSINFO_NT*)info;
            pi->CurrentByteOffset = (long long)s->pos;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEPOSINFO_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_ALLOCATION: {
            if(len < sizeof(FILEALLOCINFO_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILEALLOCINFO_NT *ai = (FILEALLOCINFO_NT*)info;
            ai->AllocationSize = sz;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEALLOCINFO_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_EOF:
        case FIC_VALIDLENGTH: {
            if(len < sizeof(FILEEOFINFO_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILEEOFINFO_NT *ei = (FILEEOFINFO_NT*)info;
            ei->EndOfFile = sz;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEEOFINFO_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_NETWORKOPEN: {
            if(len < sizeof(FILENETOPEN_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILENETOPEN_NT *ni = (FILENETOPEN_NT*)info;
            memset(ni, 0, sizeof(*ni));
            ni->AllocationSize = sz; ni->EndOfFile = sz;
            ni->FileAttributes = FILE_ATTRIBUTE_NORMAL;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILENETOPEN_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_BASIC: {
            if(len < sizeof(FILEBASIC_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILEBASIC_NT *bi = (FILEBASIC_NT*)info;
            memset(bi, 0, sizeof(*bi));
            bi->FileAttributes = FILE_ATTRIBUTE_NORMAL;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEBASIC_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_INTERNAL: {
            if(len < sizeof(FILEINTERNAL_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILEINTERNAL_NT *ii = (FILEINTERNAL_NT*)info;
            ii->IndexNumber = (long long)(0x7B000000ull + (unsigned)s->fidx);
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEINTERNAL_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_EA: {
            if(len < sizeof(FILEEAINFO_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            ((FILEEAINFO_NT*)info)->EaSize = 0;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEEAINFO_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_ACCESS: {
            if(len < sizeof(FILEACCESS_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            ((FILEACCESS_NT*)info)->AccessFlags = GENERIC_READ | FILE_READ_DATA | FILE_READ_ATTRIBUTES;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEACCESS_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_MODE: {
            if(len < sizeof(FILEMODE_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            ((FILEMODE_NT*)info)->Mode = 0;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEMODE_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_ALIGNMENT: {
            if(len < sizeof(FILEALIGN_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            ((FILEALIGN_NT*)info)->AlignmentRequirement = 0; /* byte aligned */
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEALIGN_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_NAME: {
            ARCENT *fn = f;
            DWORD need = 4 + fn->name_len * 2;
            if(len < 4){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILENAMEINFO_NT *ni = (FILENAMEINFO_NT*)info;
            ni->FileNameLength = fn->name_len * 2;
            DWORD copy = fn->name_len;
            if(4 + copy*2 > len) copy = (len - 4) / 2;
            if(copy) memcpy(ni->FileName, fn->name, copy * 2);
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = 4 + copy*2; }
            nt_leave(); return STATUS_SUCCESS;
        }
        case FIC_ALL: {
            /* FILE_ALL_INFORMATION: Basic+Standard+Internal+Ea+Access+Position+Mode+Alignment+Name */
            DWORD name_bytes = f->name_len * 2;
            DWORD need = (DWORD)sizeof(FILEALLINFO_NT) + name_bytes;
            if(len < sizeof(FILEALLINFO_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILEALLINFO_NT *ai = (FILEALLINFO_NT*)info;
            memset(ai, 0, sizeof(*ai));
            ai->Basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
            ai->Standard.AllocationSize = sz;
            ai->Standard.EndOfFile = sz;
            ai->Standard.NumberOfLinks = 1;
            ai->IndexNumber = (long long)(0x7B000000ull + (unsigned)s->fidx);
            ai->EaSize = 0;
            ai->AccessFlags = GENERIC_READ | FILE_READ_DATA | FILE_READ_ATTRIBUTES;
            ai->CurrentByteOffset = (long long)s->pos;
            ai->Mode = 0;
            ai->AlignmentRequirement = 0;
            ai->FileNameLength = name_bytes;
            DWORD room = len - (DWORD)sizeof(FILEALLINFO_NT);
            DWORD copy = name_bytes < room ? name_bytes : room;
            if(copy) memcpy((BYTE*)ai + sizeof(FILEALLINFO_NT), f->name, copy);
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = (ULONG_PTR_NT)(sizeof(FILEALLINFO_NT) + copy); }
            nt_leave(); return STATUS_SUCCESS;
        }
        default:
            diag_hex("qix", (unsigned long)cls);
            nt_leave(); return STATUS_INVALID_INFO_CLASS;
        }
    }
    { NTSTATUS rc = ((PFN_NtQueryInformationFile)real_NtQueryInformationFile)(h, iosb, info, len, cls);
      nt_leave(); return rc; }
}

static NTSTATUS NTAPI hook_NtSetInformationFile(HANDLE h, IOSTAT_NT *iosb, PVOID_NT info,
        ULONG_NT len, ULONG_NT cls){
    if(!nt_enter(5)) return STATUS_ACCESS_DENIED;
    VHSLOT *s = vh_slot(h);
    if(s){
        if(cls == FIC_POSITION && len >= sizeof(FILEPOSINFO_NT)){
            FILEPOSINFO_NT *pi = (FILEPOSINFO_NT*)info;
            s->pos = (unsigned long long)pi->CurrentByteOffset;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = 0; }
            nt_leave(); return STATUS_SUCCESS;
        }
        /* mfplat also sets EOF / valid-data-length / disposition on the movie
         * handle. Read-only VFS: accept as no-op so the player does not abort. */
        if(cls == FIC_EOF || cls == FIC_VALIDLENGTH || cls == FIC_ALLOCATION || cls == 13 /*Disposition*/){
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = 0; }
            nt_leave(); return STATUS_SUCCESS;
        }
        diag_hex("sic", (unsigned long)cls);
        nt_leave(); return STATUS_SUCCESS;
    }
    { NTSTATUS rc = ((PFN_NtSetInformationFile)real_NtSetInformationFile)(h, iosb, info, len, cls);
      nt_leave(); return rc; }
}

static NTSTATUS NTAPI hook_NtQueryAttributesFile(OBJATTR_NT *oa, FILEBASIC_NT *info){
    diag_str("Q", 1);   /* DIAG: hook_NtQueryAttributesFile entered */
#ifdef ZBOX_DEBUG
    try_install_dialog_hooks();   /* lazy: install user32 dialog hooks once user32 loads */
#endif
    if(!nt_enter(6)) return STATUS_ACCESS_DENIED;
    const wchar_t *path; DWORD plen;
    if(nt_path_ref(oa, &path, &plen)){
        int idx = find_file_n(path, plen);
        nt_log_mpg('Q', path, plen, 0, idx);
#ifdef ZBOX_DEBUG
        diag_path("QA", path, plen, idx);
#endif
        if(idx >= 0){
            if(info){
                info->CreationTime=info->LastAccessTime=info->LastWriteTime=info->ChangeTime=0;
                info->FileAttributes = FILE_ATTRIBUTE_NORMAL;
            }
            nt_leave(); return STATUS_SUCCESS;
        }
    }
    { NTSTATUS rc = ((PFN_NtQueryAttributesFile)real_NtQueryAttributesFile)(oa, info);
      nt_leave(); return rc; }
}

static NTSTATUS NTAPI hook_NtQueryFullAttributesFile(OBJATTR_NT *oa, FILENETOPEN_NT *info){
    diag_str("F", 1);   /* DIAG: hook_NtQueryFullAttributesFile entered */
    if(!nt_enter(7)) return STATUS_ACCESS_DENIED;
    const wchar_t *path; DWORD plen;
    if(nt_path_ref(oa, &path, &plen)){
        int idx = find_file_n(path, plen);
        nt_log_mpg('F', path, plen, 0, idx);
#ifdef ZBOX_DEBUG
        diag_path("QF", path, plen, idx);
#endif
        if(idx >= 0){
            ARCENT *f = &g_files[idx];
            if(info){
                info->CreationTime=info->LastAccessTime=info->LastWriteTime=info->ChangeTime=0;
                info->AllocationSize = f->size; info->EndOfFile = f->size;
                info->FileAttributes = FILE_ATTRIBUTE_NORMAL;
            }
            nt_leave(); return STATUS_SUCCESS;
        }
    }
    { NTSTATUS rc = ((PFN_NtQueryFullAttributesFile)real_NtQueryFullAttributesFile)(oa, info);
      nt_leave(); return rc; }
}

/* DIAG-ONLY: log directory-enumeration patterns (wildcard FindFirstFile/ExW and
 * handle-based enumeration all end up here). Pure pass-through: no VFS serving.
 * Installed only in ZBOX_DEBUG builds (see hooks[] table). */
static NTSTATUS NTAPI hook_NtQueryDirectoryFile(HANDLE h, HANDLE ev, PVOID_NT apc, PVOID_NT apcCtx,
        IOSTAT_NT *iosb, PVOID_NT info, ULONG_NT len, ULONG_NT fclass, UCHAR_NT single, UNISTR_NT *fname, UCHAR_NT restart){
    if(!nt_enter(11)) return STATUS_ACCESS_DENIED;
#ifdef ZBOX_DEBUG
    diag_hex("NQh", (unsigned long)(unsigned int)(UPTR)h);
    if(fname && fname->Buffer){
        DWORD n = (DWORD)(fname->Length / 2);
        diag_path(single ? "NQ1" : "NQ0", (const wchar_t*)fname->Buffer, n, (long)restart);
    } else {
        diag_str("NQn\n", 4);
    }
#endif
    NTSTATUS rc = ((PFN_NtQueryDirectoryFile)real_NtQueryDirectoryFile)(h, ev, apc, apcCtx, iosb, info, len, fclass, single, fname, restart);
    nt_leave(); return rc;
}

/* Spill an archive entry to a real temp file so the PE loader can SEC_IMAGE
 * map it (pagefile-backed sections are not valid image sections). */
static int g_spill_ready = 0;
static wchar_t g_spillDir[520];
static DWORD g_spillDirLen = 0;
static PFN_GetTempPathW api_GetTempPathW = 0;
static PFN_CreateDirectoryW api_CreateDirectoryW = 0;
static PFN_LoadLibraryW api_LoadLibraryW = 0;
static PFN_GetProcAddress api_GetProcAddress_k32 = 0;
static PFN_GetCurrentProcessId api_GetCurrentProcessId = 0;

static UPTR kernel32_base(void){
    UPTR peb;
#ifdef _WIN64
    __asm__ __volatile__("mov %%gs:0x60, %0" : "=r"(peb));
#else
    __asm__ __volatile__("mov %%fs:0x30, %0" : "=r"(peb));
#endif
    if(!peb) return 0;
#ifdef _WIN64
    UPTR ldr = *(UPTR*)(peb + 0x18);
    if(!ldr) return 0;
    UPTR head = ldr + 0x10;
    UPTR entry = *(UPTR*)head;
    int guard = 0;
    while(entry && entry != head && guard < 64){
        UPTR base = *(UPTR*)(entry + 0x30);
        if(base && export_addr(base, "CreateFileW")) return base;
        entry = *(UPTR*)entry;
        guard++;
    }
#else
    UPTR ldr = *(UPTR*)(peb + 0x0C);
    if(!ldr) return 0;
    UPTR head = ldr + 0x0C;
    UPTR entry = *(UPTR*)head;
    int guard = 0;
    while(entry && entry != head && guard < 64){
        UPTR base = *(UPTR*)(entry + 0x18);
        if(base && export_addr(base, "CreateFileW")) return base;
        entry = *(UPTR*)entry;
        guard++;
    }
#endif
    return 0;
}

static void resolve_spill_apis(void){
    if(g_spill_ready) return;
    UPTR k32 = kernel32_base();
    if(!k32) return;
    api_GetTempPathW = (PFN_GetTempPathW)export_addr(k32, "GetTempPathW");
    api_CreateDirectoryW = (PFN_CreateDirectoryW)export_addr(k32, "CreateDirectoryW");
    api_LoadLibraryW = (PFN_LoadLibraryW)export_addr(k32, "LoadLibraryW");
    api_GetProcAddress_k32 = (PFN_GetProcAddress)export_addr(k32, "GetProcAddress");
    api_GetCurrentProcessId = (PFN_GetCurrentProcessId)export_addr(k32, "GetCurrentProcessId");
    if(!(api_GetTempPathW && api_CreateDirectoryW && api_CreateFileW && api_WriteFile && api_CloseHandle))
        return;
    wchar_t tmp[260];
    DWORD n = api_GetTempPathW(260, tmp);
    if(!n || n >= 260) return;
    /* %TEMP%\zbox_<pid>\ */
    DWORD pos = 0;
    while(pos < n && pos < 400){ g_spillDir[pos] = tmp[pos]; pos++; }
    if(pos && g_spillDir[pos-1] != L'\\' && g_spillDir[pos-1] != L'/') g_spillDir[pos++] = L'\\';
    const wchar_t pre[] = { 'z','b','o','x','_',0 };
    for(int i=0; pre[i] && pos < 500; i++) g_spillDir[pos++] = pre[i];
    DWORD pid = api_GetCurrentProcessId ? api_GetCurrentProcessId() : 0;
    /* write pid as decimal */
    wchar_t digs[16]; int nd = 0;
    if(pid == 0) digs[nd++] = '0';
    else {
        DWORD v = pid;
        while(v && nd < 16){ digs[nd++] = (wchar_t)('0' + (v % 10)); v /= 10; }
        /* reverse */
        for(int i=0; i<nd/2; i++){ wchar_t t=digs[i]; digs[i]=digs[nd-1-i]; digs[nd-1-i]=t; }
    }
    for(int i=0; i<nd && pos < 500; i++) g_spillDir[pos++] = digs[i];
    g_spillDir[pos++] = L'\\';
    g_spillDir[pos] = 0;
    g_spillDirLen = pos;
    api_CreateDirectoryW(g_spillDir, 0);
    g_spill_ready = 1;
}

/* Build %TEMP%\zbox_<pid>\\<basename> for archive entry fidx. */
static int spill_path_for(int fidx, wchar_t *out, DWORD out_cap){
    if(fidx < 0 || fidx >= g_nfiles || !out || out_cap < 8) return 0;
    resolve_spill_apis();
    if(!g_spill_ready) return 0;
    ARCENT *f = &g_files[fidx];
    /* basename of archive name */
    DWORD boff = 0;
    for(DWORD i=0; i<f->name_len; i++){
        if(f->name[i]==L'\\' || f->name[i]==L'/') boff = i + 1;
    }
    DWORD blen = f->name_len - boff;
    if(g_spillDirLen + blen + 1 > out_cap) return 0;
    memcpy(out, g_spillDir, g_spillDirLen * sizeof(wchar_t));
    memcpy(out + g_spillDirLen, f->name + boff, blen * sizeof(wchar_t));
    out[g_spillDirLen + blen] = 0;
    return 1;
}

/* Write archive bytes to spill path if missing; return a real CreateFile handle. */
static HANDLE spill_open_real(int fidx, DWORD access, DWORD share, DWORD disp, DWORD flags){
    wchar_t path[520];
    if(!spill_path_for(fidx, path, 520)) return 0;
    if(!api_CreateFileW || !api_WriteFile || !api_CloseHandle) return 0;
    /* If file already spilled, just open it. */
    HANDLE exist = api_CreateFileW(path, access ? access : GENERIC_READ,
                                   share ? share : FILE_SHARE_READ, 0, OPEN_EXISTING,
                                   FILE_ATTRIBUTE_NORMAL, 0);
    if(exist && exist != INVALID_HANDLE_VALUE) return exist;
    /* Create/overwrite and write. */
    HANDLE h = api_CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if(!h || h == INVALID_HANDLE_VALUE) return 0;
    ARCENT *f = &g_files[fidx];
    DWORD left = f->size, off = 0;
    while(left){
        DWORD chunk = left > (1u << 20) ? (1u << 20) : left;
        DWORD wr = 0;
        if(!api_WriteFile(h, f->data + off, chunk, &wr, 0) || wr == 0){
            api_CloseHandle(h);
            return 0;
        }
        off += wr; left -= wr;
    }
    api_CloseHandle(h);
    return api_CreateFileW(path, access ? access : GENERIC_READ,
                           share ? share : FILE_SHARE_READ, 0, OPEN_EXISTING,
                           flags ? flags : FILE_ATTRIBUTE_NORMAL, 0);
}

#define SEC_IMAGE 0x1000000u

/* mmap route: a fake file handle passed to NtCreateSection is served with a
 * pagefile-backed section pre-filled from the archive (zero disk I/O), the
 * same as the CreateFileMappingW hook. SEC_IMAGE (DLL/EXE mapping) cannot use
 * a pagefile section — spill the archive bytes to a temp file and let the
 * real loader map that instead (EVB "MAP executable using temporary files"). */
static NTSTATUS NTAPI hook_NtCreateSection(PHANDLE_NT out, ULONG_NT access, OBJATTR_NT *oa,
        long long *maxSize, ULONG_NT prot, ULONG_NT flags, HANDLE fileHandle){
    (void)oa;
    if(!nt_enter(8)) return STATUS_ACCESS_DENIED;
    VHSLOT *s = vh_slot(fileHandle);
    if(s){
        if(flags & SEC_IMAGE){
            HANDLE real = spill_open_real(s->fidx, GENERIC_READ|GENERIC_EXECUTE, FILE_SHARE_READ, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL);
            if(real && real != INVALID_HANDLE_VALUE){
                NTSTATUS rc = ((PFN_NtCreateSection)real_NtCreateSection)(out, access, oa, maxSize, prot, flags, real);
                if(api_CloseHandle) api_CloseHandle(real);
                nt_leave(); return rc;
            }
            nt_leave(); return STATUS_ACCESS_DENIED;
        }
        DWORD hi = 0, lo = 0;
        if(maxSize){
            unsigned long long sz = (unsigned long long)(*maxSize);
            lo = (DWORD)sz; hi = (DWORD)(sz >> 32);
        }
        HANDLE sec = cfm_ram(fileHandle, 0, hi, lo, 0);
        if(sec){
            if(out) *out = sec;
            nt_leave(); return STATUS_SUCCESS;
        }
    }
    { NTSTATUS rc = ((PFN_NtCreateSection)real_NtCreateSection)(out, access, oa, maxSize, prot, flags, fileHandle);
      nt_leave(); return rc; }
}

static NTSTATUS NTAPI hook_NtFlushBuffersFile(HANDLE h, IOSTAT_NT *iosb){
    if(!nt_enter(9)) return STATUS_ACCESS_DENIED;
    VHSLOT *s = vh_slot(h);
    if(s){
        if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = 0; }
        nt_leave(); return STATUS_SUCCESS;
    }
    { NTSTATUS rc = ((PFN_NtFlushBuffersFile)real_NtFlushBuffersFile)(h, iosb);
      nt_leave(); return rc; }
}

/* GetFileType() is NtQueryVolumeInformationFile(FileFsDeviceInformation).
 * mfplat does this on the movie handle; without FILE_DEVICE_DISK it rejects
 * the stream and the engine falls back to the Japanese .arc copy. */
static NTSTATUS NTAPI hook_NtQueryVolumeInformationFile(HANDLE h, IOSTAT_NT *iosb,
        PVOID_NT info, ULONG_NT len, ULONG_NT cls){
    if(!nt_enter(10)) return STATUS_ACCESS_DENIED;
    VHSLOT *s = vh_slot(h);
    if(s){
        diag_hex("vol", (unsigned long)cls);
        diag_hex("volL", (unsigned long)len);
        if(cls == FS_DEVICE_INFO){
            if(len < sizeof(FILEFSDEVICE_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILEFSDEVICE_NT *d = (FILEFSDEVICE_NT*)info;
            d->DeviceType = FILE_DEVICE_DISK;
            d->Characteristics = 0;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEFSDEVICE_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        if(cls == FS_SIZE_INFO){
            if(len < sizeof(FILEFSSIZE_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILEFSSIZE_NT *d = (FILEFSSIZE_NT*)info;
            memset(d, 0, sizeof(*d));
            d->TotalAllocationUnits = 1;
            d->AvailableAllocationUnits = 0;
            d->SectorsPerAllocationUnit = 1;
            d->BytesPerSector = 512;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEFSSIZE_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        if(cls == FS_FULLSIZE_INFO){
            if(len < sizeof(FILEFSFULLSIZE_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILEFSFULLSIZE_NT *d = (FILEFSFULLSIZE_NT*)info;
            memset(d, 0, sizeof(*d));
            d->TotalAllocationUnits = 1;
            d->SectorsPerAllocationUnit = 1;
            d->BytesPerSector = 512;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEFSFULLSIZE_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        if(cls == FS_VOLUME_INFO){
            if(len < sizeof(FILEFSVOL_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILEFSVOL_NT *d = (FILEFSVOL_NT*)info;
            memset(d, 0, sizeof(*d));
            d->VolumeSerialNumber = 0x7B000001;
            d->VolumeLabelLength = 0;
            d->SupportsObjects = 0;
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEFSVOL_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        if(cls == FS_ATTRIBUTE_INFO){
            if(len < sizeof(FILEFSATTR_NT)){ nt_leave(); return STATUS_INFO_LENGTH_MISMATCH; }
            FILEFSATTR_NT *d = (FILEFSATTR_NT*)info;
            memset(d, 0, sizeof(*d));
            d->FileSystemAttributes = 0;
            d->MaximumComponentNameLength = 255;
            d->FileSystemNameLength = 8;
            d->FileSystemName[0]=L'N'; d->FileSystemName[1]=L'T';
            d->FileSystemName[2]=L'F'; d->FileSystemName[3]=L'S';
            if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(FILEFSATTR_NT); }
            nt_leave(); return STATUS_SUCCESS;
        }
        diag_hex("volX", (unsigned long)cls);
        nt_leave(); return STATUS_INVALID_INFO_CLASS;
    }
    { NTSTATUS rc = ((PFN_NtQueryVolumeInformationFile)real_NtQueryVolumeInformationFile)(h, iosb, info, len, cls);
      nt_leave(); return rc; }
}

static NTSTATUS NTAPI hook_NtWriteFile(HANDLE h, HANDLE ev, PVOID_NT apc, PVOID_NT apcCtx,
        IOSTAT_NT *iosb, PVOID_NT buf, ULONG_NT len, long long *byteOffset, ULONG_NT *key){
    (void)ev;(void)apc;(void)apcCtx;(void)buf;(void)byteOffset;(void)key;
    if(!nt_enter(11)) return STATUS_ACCESS_DENIED;
    VHSLOT *s = vh_slot(h);
    if(s){
        /* read-only virtual FS: pretends the write landed so mfplat does not abort */
        if(iosb){ iosb->Status = STATUS_SUCCESS; iosb->Information = len; }
        nt_leave(); return STATUS_SUCCESS;
    }
    { NTSTATUS rc = ((PFN_NtWriteFile)real_NtWriteFile)(h, ev, apc, apcCtx, iosb, buf, len, byteOffset, key);
      nt_leave(); return rc; }
}

static NTSTATUS NTAPI hook_NtDeviceIoControlFile(HANDLE h, HANDLE ev, PVOID_NT apc, PVOID_NT apcCtx,
        IOSTAT_NT *iosb, ULONG_NT code, PVOID_NT inBuf, ULONG_NT inLen, PVOID_NT outBuf, ULONG_NT outLen){
    (void)ev;(void)apc;(void)apcCtx;(void)inBuf;(void)inLen;(void)outBuf;(void)outLen;
    if(!nt_enter(12)) return STATUS_ACCESS_DENIED;
    VHSLOT *s = vh_slot(h);
    if(s){
        diag_hex("ioc", (unsigned long)code);
        nt_leave(); return (NTSTATUS)0xC0000010; /* STATUS_INVALID_DEVICE_REQUEST */
    }
    { NTSTATUS rc = ((PFN_NtDeviceIoControlFile)real_NtDeviceIoControlFile)(h, ev, apc, apcCtx, iosb, code, inBuf, inLen, outBuf, outLen);
      nt_leave(); return rc; }
}
/* Install all Nt hooks. Each is skipped independently if its prologue is
 * unexpected or resolution fails (safe fallback = current behaviour). */
static void install_nt_hooks(void){
    UPTR nt = ntdll_base();
#ifdef ZBOX_DEBUG
    ntlog_hex("ntdll_base", (unsigned long)nt);
    if(!nt){ ntlog("NTDLL_BASE_FAILED\n"); ntlog_flush(); return; }
#endif
    if(!nt) return;
    pfn_NtMapViewOfSection   = (PFN_NtMapViewOfSection)export_addr(nt, "NtMapViewOfSection");
    pfn_NtUnmapViewOfSection = (PFN_NtUnmapViewOfSection)export_addr(nt, "NtUnmapViewOfSection");
    diag_sp("spNt");
    diag_esp("Nt");
    write_prog(46);  /* ntdll found, entering hook loop */
    struct { const char *name; UPTR *real; UPTR detour; } hooks[] = {
        { "NtCreateFile",              &real_NtCreateFile,              (UPTR)hook_NtCreateFile },
        { "NtOpenFile",                &real_NtOpenFile,                (UPTR)hook_NtOpenFile },
        { "NtClose",                   &real_NtClose,                   (UPTR)hook_NtClose },
        { "NtReadFile",                &real_NtReadFile,                (UPTR)hook_NtReadFile },
        { "NtQueryInformationFile",    &real_NtQueryInformationFile,    (UPTR)hook_NtQueryInformationFile },
        { "NtSetInformationFile",      &real_NtSetInformationFile,      (UPTR)hook_NtSetInformationFile },
        { "NtQueryAttributesFile",     &real_NtQueryAttributesFile,     (UPTR)hook_NtQueryAttributesFile },
        { "NtQueryFullAttributesFile", &real_NtQueryFullAttributesFile, (UPTR)hook_NtQueryFullAttributesFile },
        { "NtCreateSection",           &real_NtCreateSection,           (UPTR)hook_NtCreateSection },
        { "NtFlushBuffersFile",        &real_NtFlushBuffersFile,        (UPTR)hook_NtFlushBuffersFile },
        { "NtQueryVolumeInformationFile", &real_NtQueryVolumeInformationFile, (UPTR)hook_NtQueryVolumeInformationFile },
#ifdef ZBOX_DEBUG
        { "NtQueryDirectoryFile", &real_NtQueryDirectoryFile, (UPTR)hook_NtQueryDirectoryFile },
#endif
    };
    int n = (int)(sizeof(hooks)/sizeof(hooks[0]));
    for(int i=0; i<n; i++){
        write_prog(46+i);   /* always-on: start of hook i */
        UPTR addr = export_addr(nt, hooks[i].name);
        write_prog(66+i);   /* after export_addr of hook i */
#ifdef ZBOX_DEBUG
        {
            char nm[40]; int k=0; const char *h2=hooks[i].name;
            while(h2[k] && k<30){ nm[k]=h2[k]; k++; } nm[k]=0;
            ntlog(nm);
            ntlog_hex("  addr", (unsigned long)addr);
            if(addr){
                unsigned char fb = ((unsigned char*)addr)[0];
                ntlog_hex("  firstbyte", fb);
                int okr = install_hook(addr, hooks[i].detour, hooks[i].real);
                ntlog_hex("  installed", (unsigned long)okr);
            } else { ntlog("  EXPORT_NOT_FOUND\n"); }
        }
#else
        if(!addr) continue;
        diag_sp("spL");
        diag_hex("HI", (unsigned long)i);
        install_hook(addr, hooks[i].detour, hooks[i].real);
        diag_hex("INST", (unsigned long)i);   /* DIAG: install_hook returned for hook i */
#endif
    }
    write_prog(56);   /* all Nt hooks installed */
#ifdef ZBOX_DEBUG
    ntlog_flush();
#endif
}

/* Always-on (release too): write g_ntOverflow bitmask + final depth to zbox_ovf.txt.
 * Non-zero bitmask => recursion confirmed (bit i = hook i hit NT_DEPTH_LIMIT). */
static void write_ovf(void){
#ifdef ZBOX_DEBUG
    if(!(api_CreateFileW && api_WriteFile && api_CloseHandle)) return;
    wchar_t path[] = { 'z','b','o','x','_','o','v','f','.','t','x','t',0 };
    HANDLE h = api_CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if(h == INVALID_HANDLE_VALUE || h == 0) return;
    char b[32]; int n=0;
    const char *hex = "0123456789ABCDEF";
    b[n++]='o'; b[n++]='v'; b[n++]='f'; b[n++]='=';
    for(int i=7;i>=0;i--){ b[n++]=hex[(g_ntOverflow>>i)&0xF]; }
    b[n++]=' '; b[n++]='d'; b[n++]='=';
    int d = g_ntDepth; if(d<0) d=0;
    b[n++]='0'+(d/10); b[n++]='0'+(d%10);
    b[n++]='\n';
    DWORD wr; api_WriteFile(h, b, (DWORD)n, &wr, 0);
    api_CloseHandle(h);
#endif
}

/* ---- Deferred static imports ('7ZDI') ----
 * The packer strips import descriptors for DLLs that live in the archive, so
 * the Windows loader does not try to resolve them before our TLS callback.
 * After hooks are installed we spill those DLLs to a temp directory, LoadLibrary
 * them, and write the IAT slots ourselves. Layout of the blob:
 *   '7ZDI' + count(u32)
 *   then count records:
 *     dll_name_off(u32)  ASCII NUL-terminated, blob-relative
 *     iat_rva(u32)       FirstThunk RVA in the host EXE
 *     nimports(u32)
 *     nimports x { kind(u32): 0=name,1=ordinal; value(u32): name_off or ordinal }
 */
static int find_file_basename_a(const char *dll){
    if(!dll || !g_nfiles) return -1;
    /* measure dll length and find its basename */
    DWORD dlen = 0; while(dll[dlen]) dlen++;
    DWORD boff = 0;
    for(DWORD i=0; i<dlen; i++){
        if(dll[i]=='\\' || dll[i]=='/' || dll[i]==':') boff = i + 1;
    }
    const char *base = dll + boff;
    DWORD blen = dlen - boff;
    for(int i=0; i<g_nfiles; i++){
        DWORD fboff = 0;
        for(DWORD k=0; k<g_files[i].name_len; k++){
            if(g_files[i].name[k]==L'\\' || g_files[i].name[k]==L'/') fboff = k + 1;
        }
        DWORD flen = g_files[i].name_len - fboff;
        if(flen != blen) continue;
        int ok = 1;
        for(DWORD k=0; k<blen; k++){
            wchar_t a = g_files[i].name[fboff+k];
            char b = base[k];
            if(a>='A'&&a<='Z') a += 32;
            if(b>='A'&&b<='Z') b += 32;
            if(a != (wchar_t)(unsigned char)b){ ok = 0; break; }
        }
        if(ok) return i;
    }
    return -1;
}

typedef struct { UPTR exeBase; DWORD result; } DEFJOB;

static DWORD deferred_worker_body(UPTR exeBase){
    DWORD def_size = g_cfg.def_size;
    if(!def_size || def_size < 8) return 0;
    const unsigned char *blob = (const unsigned char*)(UPTR)g_cfg.def_va;
    if(!blob) return 0;
    if(blob[0]!='7'||blob[1]!='Z'||blob[2]!='D'||blob[3]!='I') return 1;
    DWORD count = *(const DWORD*)(blob + 4);
    if(count == 0 || count > 256) return 1;
    resolve_spill_apis();
    if(!g_spill_ready || !api_LoadLibraryW || !api_GetProcAddress_k32) return 2;

    DWORD off = 8;
    for(DWORD di=0; di<count; di++){
        if(off + 12 > def_size) return 3;
        DWORD name_off = *(const DWORD*)(blob + off + 0);
        DWORD nimp     = *(const DWORD*)(blob + off + 8);
        off += 12 + nimp * 8;
        if(name_off >= def_size) continue;
        const char *dll = (const char*)(blob + name_off);
        int fidx = find_file_basename_a(dll);
        if(fidx >= 0){
            HANDLE h = spill_open_real(fidx, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL);
            if(h && h != INVALID_HANDLE_VALUE) api_CloseHandle(h);
        }
    }

    off = 8;
    for(DWORD di=0; di<count; di++){
        if(off + 12 > def_size) return 3;
        DWORD name_off = *(const DWORD*)(blob + off + 0);
        DWORD iat_rva  = *(const DWORD*)(blob + off + 4);
        DWORD nimp     = *(const DWORD*)(blob + off + 8);
        const unsigned char *imps = blob + off + 12;
        off += 12 + nimp * 8;
        if(name_off >= def_size) continue;
        const char *dll = (const char*)(blob + name_off);
        int fidx = find_file_basename_a(dll);
        if(fidx < 0) continue;
        wchar_t path[520];
        if(!spill_path_for(fidx, path, 520)) continue;
        HANDLE mod = api_LoadLibraryW(path);
        if(!mod) continue;
        UPTR *iat = (UPTR*)(exeBase + iat_rva);
        for(DWORD j=0; j<nimp; j++){
            DWORD kind = *(const DWORD*)(imps + j*8 + 0);
            DWORD val  = *(const DWORD*)(imps + j*8 + 4);
            UPTR fn = 0;
            if(kind == 1){
                fn = (UPTR)api_GetProcAddress_k32(mod, (const char*)(UPTR)(val & 0xFFFF));
            } else if(val < def_size){
                fn = (UPTR)api_GetProcAddress_k32(mod, (const char*)(blob + val));
            }
            if(fn){
                DWORD oldp = 0;
                if(api_VirtualProtect)
                    api_VirtualProtect(&iat[j], sizeof(UPTR), PAGE_READWRITE, &oldp);
                iat[j] = fn;
                if(api_VirtualProtect && oldp)
                    api_VirtualProtect(&iat[j], sizeof(UPTR), oldp, &oldp);
            }
        }
    }
    /* Evidence: list deferred DLLs that were LoadLibrary'd from the archive. */
    if(api_CreateFileW && api_WriteFile && api_CloseHandle){
        wchar_t lp[] = { 'z','b','o','x','_','d','e','f','.','l','o','g',0 };
        HANDLE lh = api_CreateFileW(lp, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
        if(lh && lh != INVALID_HANDLE_VALUE){
            DWORD off2 = 8;
            for(DWORD di=0; di<count; di++){
                if(off2 + 12 > def_size) break;
                DWORD name_off = *(const DWORD*)(blob + off2 + 0);
                DWORD nimp = *(const DWORD*)(blob + off2 + 8);
                off2 += 12 + nimp * 8;
                if(name_off >= def_size) continue;
                const char *dll = (const char*)(blob + name_off);
                int fidx = find_file_basename_a(dll);
                if(fidx < 0) continue;
                DWORD wr=0, n=0; while(dll[n]) n++;
                api_WriteFile(lh, dll, n, &wr, 0);
                api_WriteFile(lh, "\n", 1, &wr, 0);
            }
            api_CloseHandle(lh);
        }
    }
    return 0;
}

typedef void* (NTAPI *PFN_ConvertThreadToFiber)(LPVOID);
typedef void* (NTAPI *PFN_CreateFiber)(SIZE_T_NT, void (NTAPI *)(LPVOID), LPVOID);
typedef void  (NTAPI *PFN_SwitchToFiber)(LPVOID);
typedef void  (NTAPI *PFN_DeleteFiber)(LPVOID);

static void* g_main_fiber = 0;

static void NTAPI deferred_fiber_entry(LPVOID param){
    DEFJOB *job = (DEFJOB*)param;
    job->result = deferred_worker_body(job->exeBase);
    if(g_main_fiber){
        UPTR k32 = kernel32_base();
        PFN_SwitchToFiber pSw = (PFN_SwitchToFiber)export_addr(k32, "SwitchToFiber");
        if(pSw) pSw(g_main_fiber);
    }
}

static void load_deferred_imports(UPTR exeBase){
    if(!g_cfg.def_size || !g_cfg.def_va) return;
    UPTR k32 = kernel32_base();
    if(!k32) { deferred_worker_body(exeBase); return; }
    PFN_ConvertThreadToFiber pConv = (PFN_ConvertThreadToFiber)export_addr(k32, "ConvertThreadToFiber");
    PFN_CreateFiber pCreate = (PFN_CreateFiber)export_addr(k32, "CreateFiber");
    PFN_SwitchToFiber pSwitch = (PFN_SwitchToFiber)export_addr(k32, "SwitchToFiber");
    PFN_DeleteFiber pDel = (PFN_DeleteFiber)export_addr(k32, "DeleteFiber");
    DEFJOB job; job.exeBase = exeBase; job.result = 0;
    if(pConv && pCreate && pSwitch && pDel){
        g_main_fiber = pConv(0);
        if(g_main_fiber){
            /* 2 MiB fiber stack — TLS callback stack is tiny under Wine. */
            void *fib = pCreate((SIZE_T_NT)(2u * 1024u * 1024u), deferred_fiber_entry, &job);
            if(fib){
                pSwitch(fib);
                pDel(fib);
                return;
            }
        }
    }
    deferred_worker_body(exeBase);
}

EXPORTED DWORD NTAPI zbox_tls_cb(void *hDllHandle, DWORD reason, void *reserved){
    (void)reserved;
    if(reason != 1) return 0;
    UPTR exeBase = (UPTR)hDllHandle;
    g_exeBase = exeBase;
    api_CreateFileW = (PFN_CreateFileW)resolve_from_iat(exeBase, "KERNEL32.dll", "CreateFileW");
    api_ReadFile    = (PFN_ReadFile)   resolve_from_iat(exeBase, "KERNEL32.dll", "ReadFile");
    api_WriteFile   = (PFN_WriteFile)  resolve_from_iat(exeBase, "KERNEL32.dll", "WriteFile");
    api_CloseHandle = (PFN_CloseHandle)resolve_from_iat(exeBase, "KERNEL32.dll", "CloseHandle");
    api_VirtualProtect = (PFN_VirtualProtect)resolve_from_iat(exeBase, "KERNEL32.dll", "VirtualProtect");
    /* Hosts like Firefox omit WriteFile from the IAT; pull missing APIs from
     * kernel32's export table so spill/deferred-load and diagnostics work. */
    {
        UPTR k32 = kernel32_base();
        if(k32){
            if(!api_CreateFileW) api_CreateFileW = (PFN_CreateFileW)export_addr(k32, "CreateFileW");
            if(!api_ReadFile)    api_ReadFile    = (PFN_ReadFile)export_addr(k32, "ReadFile");
            if(!api_WriteFile)   api_WriteFile   = (PFN_WriteFile)export_addr(k32, "WriteFile");
            if(!api_CloseHandle) api_CloseHandle = (PFN_CloseHandle)export_addr(k32, "CloseHandle");
            if(!api_VirtualProtect) api_VirtualProtect = (PFN_VirtualProtect)export_addr(k32, "VirtualProtect");
            if(!api_SetFilePointer) api_SetFilePointer = (PFN_SetFilePointer)export_addr(k32, "SetFilePointer");
            if(!api_GetModuleFileNameW) api_GetModuleFileNameW = (PFN_GetModuleFileNameW)export_addr(k32, "GetModuleFileNameW");
            if(!api_GetFileSize) api_GetFileSize = (PFN_GetFileSize)export_addr(k32, "GetFileSize");
            if(!api_SetLastError) api_SetLastError = (PFN_SetLastError)export_addr(k32, "SetLastError");
        }
    }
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
    write_prog(1);   /* entry */
    decompress_and_load();
    #ifdef ZBOX_DEBUG
    write_prog(2);   /* decompressed */
    write_marker();
    write_prog(3);   /* marker done */
#endif
    UPTR *cfw_slot = iat_slot(exeBase, "KERNEL32.dll", "CreateFileW");
    hook_slot(cfw_slot, (UPTR)hook_CreateFileW, (UPTR*)&api_CreateFileW);
#ifdef ZBOX_DEBUG
    g_diag_cfw_readback = cfw_slot ? (unsigned long)*cfw_slot : 0;   /* confirm hook landed */
    write_prog(4);   /* CreateFileW hooked */
#endif
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "ReadFile"),    (UPTR)hook_ReadFile,    (UPTR*)&api_ReadFile);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "CloseHandle"), (UPTR)hook_CloseHandle, (UPTR*)&api_CloseHandle);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "GetFileSize"),        (UPTR)hook_GetFileSize,        (UPTR*)&api_GetFileSize);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "SetFilePointer"),     (UPTR)hook_SetFilePointer,     (UPTR*)&api_SetFilePointer);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "SetFilePointerEx"),   (UPTR)hook_SetFilePointerEx,   (UPTR*)&api_SetFilePointerEx);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "GetFileAttributesW"), (UPTR)hook_GetFileAttributesW, (UPTR*)&api_GetFileAttributesW);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "FindFirstFileW"),     (UPTR)hook_FindFirstFileW,     (UPTR*)&api_FindFirstFileW);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "FindFirstFileExW"),   (UPTR)hook_FindFirstFileExW,   (UPTR*)&api_FindFirstFileExW);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "FindNextFileW"),      (UPTR)hook_FindNextFileW,      (UPTR*)&api_FindNextFileW);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "FindClose"),          (UPTR)hook_FindClose,          (UPTR*)&api_FindClose);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "CreateFileMappingW"), (UPTR)hook_CreateFileMappingW, (UPTR*)&api_CreateFileMappingW);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "CreateFileMappingA"), (UPTR)hook_CreateFileMappingA, (UPTR*)&api_CreateFileMappingA);
    hook_slot(iat_slot(exeBase, "KERNEL32.dll", "GetFileType"),         (UPTR)hook_GetFileType,         (UPTR*)&api_GetFileType);
    write_prog(45);  /* about to install Nt hooks */
#ifdef ZBOX_DEBUG
    /* Open the diag handle BEFORE the Nt hooks go in (CreateFileW is safe now).
     * Absolute path (exeDir\zbox_nten.txt) so it lands next to the container
     * EXE regardless of the process CWD (scheduled tasks may start in System32). */
    {
        wchar_t fn[] = { 'z','b','o','x','_','n','t','e','n','.','t','x','t',0 };
        wchar_t dpath[560];
        if(exedir_path(dpath, 560, fn))
            g_diagH = api_CreateFileW(dpath, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
        if(!g_diagH || g_diagH == INVALID_HANDLE_VALUE){
            /* fallback: relative path (process CWD) */
            g_diagH = api_CreateFileW(fn, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
        }
    }
#endif
    install_nt_hooks();   /* Nt-layer inline hooks: full memory serving (EVB parity) */
    write_prog(57);  /* install_nt_hooks returned */
    load_deferred_imports(exeBase);  /* static imports of archived DLLs */
    write_ovf();     /* always-on: dump recursion-overflow bitmask for stack-overflow diagnosis */
    write_prog(58);  /* write_ovf done */
#ifdef ZBOX_DEBUG
    write_prog(5);   /* all hooks installed */
    write_diag();
    write_prog(6);   /* diag written */
#endif
    return 0;
}

BOOL NTAPI DllMain(void *h, DWORD r, void *res){ (void)h;(void)r;(void)res; return 1; }
