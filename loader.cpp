/*
 * 7zBox loader stub — M2
 *
 * Runs as the outer PE of a packed EXE. At startup:
 *   1. Locate metadata block at PE image end (deterministic from PE headers).
 *   2. Extract the embedded 7z archive to <EXE_stem>_data\ next to the EXE.
 *   3. Launch the original main program from the data directory.
 *   4. Wait for it to exit, propagate exit code.
 *   5. If delete-on-exit flag set, remove the data directory.
 *
 * The original main program is stored in the 7z archive under the reserved
 * name __7zbox_main.exe (the packer ensures this).
 *
 * Build: see build_loader.sh (dev box) or build_loader.bat (host).
 * Requires: LZMA SDK 26.06 (public domain).
 */

#include "StdAfx.h"

#include "../../../Common/MyString.h"
#include "../../../Common/MyVector.h"
#include "../../Common/StreamUtils.h"
#include "7zIn.h"
#include "7zDecode.h"
#include "7zCrc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#include <shlobj.h>
#define mkdir(a,b) _mkdir(a)

// IID_IUnknown: referenced by the SDK's 7zDecode.cpp (QueryInterface IID
// comparisons). MinGW-w64's ole32/oleaut32 import libraries do NOT provide it
// as a linkable data symbol, and the SDK's guids.cpp (compiled with INITGUID)
// relies on MinGW guiddef.h DEFINE_GUID which emits no local definition.
// Define it here so the linker resolves it.
// (Standard IUnknown IID: 00000000-0000-0000-C000-000000000046)
extern "C" const GUID IID_IUnknown =
  { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#define META_MAGIC   "7ZBX"
#define META_SIZE    512
#define META_VERSION 1
#define MAPPING_DEFAULT_FOLDER 1
#define FLAG_DELETE_ON_EXIT    0x01u
#define FLAG_ONRAM             0x02u
#define FLAG_EXTRACT_ALWAYS    0x04u
#define FLAG_EXTRACT_HASH      0x08u

// ONRAM payload written next to the container EXE and read by the injected hook
// DLL. Layout: "7ZBR" | uint32 count | repeated { uint32 nameLen, name bytes
// (UTF-8, '/' separators), uint64 size, size bytes of data }.
#define ONRAM_MAGIC "7ZBR"

#define MAIN_EXE_NAME L"__7zbox_main.exe"
#define MAIN_EXE_NAME_A "__7zbox_main.exe"

// ---- IInStream over FILE* with base offset + size limit ----
class CFileInStream : public IInStream, public CMyUnknownImp
{
  FILE *m_f;
  UInt64 m_base;
  UInt64 m_pos;
  UInt64 m_size;
public:
  Z7_COM_UNKNOWN_IMP_2(ISequentialInStream, IInStream)
  Z7_IFACE_COM7_IMP(ISequentialInStream)
  Z7_IFACE_COM7_IMP(IInStream)
public:
  CFileInStream(FILE *f, UInt64 base = 0, UInt64 size = 0): m_f(f), m_base(base), m_pos(0), m_size(size) {}
};

Z7_COM7F_IMF(CFileInStream::Read(void *data, UInt32 size, UInt32 *processedSize))
{
  UInt64 avail = m_size ? (m_size - m_pos) : (UInt64)-1;
  UInt32 n = (size < avail) ? size : (UInt32)avail;
  if (n == 0) { if (processedSize) *processedSize = 0; return S_FALSE; }
#ifdef _WIN32
  _fseeki64(m_f, (Int64)(m_base + m_pos), SEEK_SET);
#else
  fseeko(m_f, (off_t)(m_base + m_pos), SEEK_SET);
#endif
  size_t r = fread(data, 1, n, m_f);
  m_pos += r;
  if (processedSize) *processedSize = (UInt32)r;
  return (r > 0) ? S_OK : S_FALSE;
}

Z7_COM7F_IMF(CFileInStream::Seek(Int64 offset, UInt32 seekOrigin, UInt64 *newPosition))
{
  Int64 target;
  if (seekOrigin == STREAM_SEEK_SET) target = offset;
  else if (seekOrigin == STREAM_SEEK_CUR) target = (Int64)m_pos + offset;
  else target = (Int64)(m_size ? m_size : 0) + offset;
  if (target < 0) target = 0;
  if (m_size && (UInt64)target > m_size) target = (Int64)m_size;
  m_pos = (UInt64)target;
  if (newPosition) *newPosition = m_pos;
  return S_OK;
}

// ---- ISequentialOutStream over FILE* ----
class CFileOutStream : public ISequentialOutStream, public CMyUnknownImp
{
  FILE *m_f;
public:
  Z7_COM_UNKNOWN_IMP_1(ISequentialOutStream)
  Z7_IFACE_COM7_IMP(ISequentialOutStream)
public:
  CFileOutStream(FILE *f): m_f(f) {}
};

Z7_COM7F_IMF(CFileOutStream::Write(const void *data, UInt32 size, UInt32 *processedSize))
{
  size_t w = fwrite(data, 1, size, m_f);
  if (processedSize) *processedSize = (UInt32)w;
  return (w == size) ? S_OK : E_FAIL;
}

// ---- skip-then-write stream (for substream slicing) ----
class CSkipWriteStream : public ISequentialOutStream, public CMyUnknownImp
{
  FILE *m_f;
  UInt64 m_skip;
  UInt64 m_limit;
public:
  Z7_COM_UNKNOWN_IMP_1(ISequentialOutStream)
  Z7_IFACE_COM7_IMP(ISequentialOutStream)
public:
  CSkipWriteStream(FILE *f, UInt64 skip, UInt64 limit = 0): m_f(f), m_skip(skip), m_limit(limit) {}
};

Z7_COM7F_IMF(CSkipWriteStream::Write(const void *data, UInt32 size, UInt32 *processedSize))
{
  const Byte *p = (const Byte *)data;
  UInt64 rem = size;
  if (m_skip > 0)
  {
    UInt64 take = rem < m_skip ? rem : m_skip;
    p += take; rem -= take; m_skip -= take;
  }
  if (m_limit > 0 && rem > m_limit)
    rem = m_limit;
  if (rem == 0) { if (processedSize) *processedSize = size; return S_OK; }
  size_t w = fwrite(p, 1, (size_t)rem, m_f);
  if (processedSize) *processedSize = (UInt32)w;
  return (w == rem) ? S_OK : E_FAIL;
}

// ---- skip-then-capture stream (ONRAM: keep the file in memory, not on disk) ----
class CMemOutStream : public ISequentialOutStream, public CMyUnknownImp
{
  FILE *m_f;
  UInt64 m_skip;
  UInt64 m_limit;
  unsigned char *m_buf;
  UInt64 m_cap;
  UInt64 m_len;
public:
  Z7_COM_UNKNOWN_IMP_1(ISequentialOutStream)
  Z7_IFACE_COM7_IMP(ISequentialOutStream)
public:
  CMemOutStream(UInt64 skip): m_skip(skip), m_buf(NULL), m_cap(0), m_len(0) {}
  ~CMemOutStream() { if (m_buf) free(m_buf); }
  unsigned char *data() const { return m_buf; }
  UInt64 size() const { return m_len; }
  // Hand the buffer to the caller; the stream no longer owns it.
  unsigned char *detach() { unsigned char *p = m_buf; m_buf = NULL; m_len = 0; m_cap = 0; return p; }
};

Z7_COM7F_IMF(CMemOutStream::Write(const void *data, UInt32 size, UInt32 *processedSize))
{
  const Byte *p = (const Byte *)data;
  UInt64 rem = size;
  if (m_skip > 0)
  {
    UInt64 take = rem < m_skip ? rem : m_skip;
    p += take; rem -= take; m_skip -= take;
  }
  if (rem > 0)
  {
    if (m_len + rem > m_cap)
    {
      UInt64 nc = m_cap ? m_cap : 65536;
      while (nc < m_len + rem) nc *= 2;
      unsigned char *nb = (unsigned char *)realloc(m_buf, (size_t)nc);
      if (!nb) return E_OUTOFMEMORY;
      m_buf = nb; m_cap = nc;
    }
    if (rem > 0 && p && m_buf) memcpy(m_buf + m_len, p, (size_t)rem);
    m_len += rem;
  }
  if (processedSize) *processedSize = size;
  return S_OK;
}

// ---- PE parsing (same logic as 7zbox.c) ----
static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd16(const unsigned char *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static uint64_t rd64(const unsigned char *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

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

// ---- UString to wide char (for Win32 APIs) ----
static void UStringToWide(const UString &s, wchar_t *buf, size_t bufSize) {
  size_t o = 0;
  unsigned n = s.Len();
  const wchar_t *p = s.Ptr();
  for (unsigned i = 0; i < n && o + 1 < bufSize; i++)
    buf[o++] = p[i];
  buf[o] = 0;
}

#ifdef _WIN32
// ---- recursive delete ----
static bool RemoveDirectoryRecursive(const wchar_t *path) {
  WIN32_FIND_DATAW fd;
  wchar_t pattern[MAX_PATH * 2];
  swprintf(pattern, MAX_PATH * 2, L"%ls\\*", path);
  HANDLE hFind = FindFirstFileW(pattern, &fd);
  if (hFind == INVALID_HANDLE_VALUE) {
    // empty or doesn't exist
    RemoveDirectoryW(path);
    return true;
  }
  do {
    if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
      continue;
    wchar_t fullPath[MAX_PATH * 2];
    swprintf(fullPath, MAX_PATH * 2, L"%ls\\%ls", path, fd.cFileName);
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
      RemoveDirectoryRecursive(fullPath);
    } else {
      SetFileAttributesW(fullPath, FILE_ATTRIBUTE_NORMAL);
      DeleteFileW(fullPath);
    }
  } while (FindNextFileW(hFind, &fd));
  FindClose(hFind);
  RemoveDirectoryW(path);
  return true;
}

// ---- create directory recursively ----
// Returns false when the final directory does not exist afterwards, so the
// caller can fall back to a writable location when exeDir is read-only.
static bool CreateDirectoryRecursive(const wchar_t *path) {
  wchar_t buf[MAX_PATH * 2];
  wcsncpy(buf, path, MAX_PATH * 2);
  for (wchar_t *p = buf + 1; *p; p++) {
    if (*p == L'\\') {
      *p = 0;
      CreateDirectoryW(buf, NULL);
      *p = L'\\';
    }
  }
  CreateDirectoryW(buf, NULL);
  DWORD a = GetFileAttributesW(buf);
  return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

// ---- writable fallback root when exeDir is read-only (e.g. Program Files) ----
// %LOCALAPPDATA%\7zBox\<stem>  (falls back to %TEMP%\7zBox\<stem>).
static void FallbackRoot(const wchar_t *stem, wchar_t *out, size_t outc) {
  wchar_t base[MAX_PATH];
  DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", base, MAX_PATH);
  if (n == 0 || n >= MAX_PATH) GetTempPathW(MAX_PATH, base);
  size_t bl = wcslen(base);
  while (bl > 0 && (base[bl - 1] == L'\\' || base[bl - 1] == L'/')) base[--bl] = 0;
  swprintf(out, outc, L"%ls\\7zBox\\%ls", base, stem);
}

// ---- Mirror extracted loose files from dataDir into exeDir ----
// The main program is launched from exeDir, so its module directory (where the
// BGI/Ethornell engine looks for loose files and writes saves) is exeDir. The
// packed loose files (._bp etc.) are extracted into dataDir and must be mirrored
// into exeDir for the engine to find them. Hardlink when possible (same volume,
// no extra disk); fall back to copy. Files already present in exeDir are left
// untouched, so external files (the .arc kept next to the container EXE) and the
// user's saves are never overwritten.
static void MirrorLooseFiles(const wchar_t *dataDir, const wchar_t *exeDir) {
  wchar_t pattern[MAX_PATH * 2];
  swprintf(pattern, MAX_PATH * 2, L"%ls\\*", dataDir);
  WIN32_FIND_DATAW fd;
  HANDLE hFind = FindFirstFileW(pattern, &fd);
  if (hFind == INVALID_HANDLE_VALUE) return;
  do {
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
    if (wcscmp(fd.cFileName, MAIN_EXE_NAME) == 0) continue;  // launched separately
    // Disk mode launches the main program as <stem>_main.exe; never mirror that
    // launch copy back into exeDir either.
    if (wcslen(fd.cFileName) > 9 &&
        wcscmp(fd.cFileName + wcslen(fd.cFileName) - 9, L"_main.exe") == 0) continue;
    if (wcscmp(fd.cFileName, L".7zbox_ok") == 0) continue;    // internal marker
    wchar_t src[MAX_PATH * 2], dst[MAX_PATH * 2];
    swprintf(src, MAX_PATH * 2, L"%ls\\%ls", dataDir, fd.cFileName);
    swprintf(dst, MAX_PATH * 2, L"%ls\\%ls", exeDir, fd.cFileName);
    if (GetFileAttributesW(dst) != INVALID_FILE_ATTRIBUTES) continue;  // keep existing
    if (!CreateHardLinkW(dst, src, NULL))
      CopyFileW(src, dst, TRUE);
  } while (FindNextFileW(hFind, &fd));
  FindClose(hFind);
}

// Compute CRC32 of an existing file (for hash-check extraction mode).
static bool ComputeFileCrc(const wchar_t *path, uint32_t *outCrc) {
  FILE *f = _wfopen(path, L"rb");
  if (!f) return false;
  UInt32 crc = CRC_INIT_VAL;
  unsigned char buf[1 << 16];
  size_t n;
  while ((n = fread(buf, 1, sizeof buf, f)) > 0)
    crc = CrcUpdate(crc, buf, n);
  fclose(f);
  *outCrc = CRC_GET_DIGEST(crc);
  return true;
}
#endif

using namespace NArchive::N7z;

int main(int argc, char *argv[])
{
#ifdef _WIN32
  CoInitialize(NULL);
  // Get own path
  wchar_t exePath[MAX_PATH * 2];
  GetModuleFileNameW(NULL, exePath, MAX_PATH * 2);

  // Extract directory and stem
  wchar_t exeDir[MAX_PATH * 2];
  wcsncpy(exeDir, exePath, MAX_PATH * 2);
  wchar_t *lastSlash = wcsrchr(exeDir, L'\\');
  wchar_t exeStem[MAX_PATH];
  if (lastSlash) {
    *lastSlash = 0;
    wcsncpy(exeStem, lastSlash + 1, MAX_PATH);
    wchar_t *lastDot = wcsrchr(exeStem, L'.');
    if (lastDot) *lastDot = 0;
  } else {
    wcsncpy(exeStem, exePath, MAX_PATH);
  }

  // Data directory: <exeDir>\<exeStem>_data. When exeDir is read-only (e.g. the
  // container sits in Program Files) the directory cannot be created there, so
  // fall back to %LOCALAPPDATA%\7zBox\<stem>\data. The fallback is decided once
  // and reused on later runs, so the extract-once marker stays valid.
  wchar_t dataDir[MAX_PATH * 2];
  swprintf(dataDir, MAX_PATH * 2, L"%ls\\%ls_data", exeDir, exeStem);
  wchar_t fbRoot[MAX_PATH * 2];
  FallbackRoot(exeStem, fbRoot, MAX_PATH * 2);
  bool dataDirFallback = false;
  if (GetFileAttributesW(dataDir) == INVALID_FILE_ATTRIBUTES) {
    wchar_t probe[MAX_PATH * 2];
    swprintf(probe, MAX_PATH * 2, L"%ls\\.7zbox_probe", exeDir);
    HANDLE hp = CreateFileW(probe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (hp == INVALID_HANDLE_VALUE) {
      dataDirFallback = true;
      swprintf(dataDir, MAX_PATH * 2, L"%ls\\data", fbRoot);
    } else {
      CloseHandle(hp);
    }
  }

  // Open own file for reading
  FILE *f = _wfopen(exePath, L"rb");
  if (!f) {
    fwprintf(stderr, L"7zBox loader: cannot open %s\n", exePath);
    return 1;
  }

  // Read entire file into memory for PE parsing
  fseek(f, 0, SEEK_END);
  long fsize = ftell(f);
  fseek(f, 0, SEEK_SET);
  unsigned char *buf = (unsigned char *)malloc(fsize);
  if (!buf) { fclose(f); return 1; }
  fread(buf, 1, fsize, f);

  // Compute PE image end
  uint64_t pe_end = pe_image_end(buf, fsize);
  if (pe_end == 0) {
    fwprintf(stderr, L"7zBox loader: not a PE file\n");
    free(buf); fclose(f);
    return 1;
  }

  // Read metadata at PE end
  if (pe_end + META_SIZE > (uint64_t)fsize) {
    fwprintf(stderr, L"7zBox loader: file too small for metadata\n");
    free(buf); fclose(f);
    return 1;
  }
  const unsigned char *meta = buf + pe_end;
  if (memcmp(meta, META_MAGIC, 4) != 0) {
    fwprintf(stderr, L"7zBox loader: no 7zBox metadata at PE end (not packed?)\n");
    free(buf); fclose(f);
    return 1;
  }

  uint32_t ver = rd32(meta + 4);
  uint32_t flags = rd32(meta + 8);
  uint32_t rule = rd32(meta + 12);
  uint64_t mpe = rd64(meta + 16);
  uint64_t aoff = rd64(meta + 24);
  uint64_t asz = rd64(meta + 32);

  if (ver != META_VERSION) {
    fwprintf(stderr, L"7zBox loader: unsupported metadata version %u\n", ver);
    free(buf); fclose(f);
    return 1;
  }
  if (rule != MAPPING_DEFAULT_FOLDER) {
    fwprintf(stderr, L"7zBox loader: unsupported mapping rule %u\n", rule);
    free(buf); fclose(f);
    return 1;
  }
  if (mpe != pe_end) {
    fwprintf(stderr, L"7zBox loader: metadata PE end mismatch\n");
    free(buf); fclose(f);
    return 1;
  }

  bool deleteOnExit = (flags & FLAG_DELETE_ON_EXIT) != 0;
  bool onram = (flags & FLAG_ONRAM) != 0;
  bool extractAlways = (flags & FLAG_EXTRACT_ALWAYS) != 0;
  bool extractHash = (flags & FLAG_EXTRACT_HASH) != 0;

  // ONRAM payload (built in memory, written to disk after extraction).
  unsigned char *ramBlob = NULL;
  size_t ramLen = 0, ramCap = 0;
  uint32_t ramCount = 0;

  // Check if data directory already exists (skip extraction if so).
  // ONRAM never leaves the payload on disk, so it always extracts, and it never
  // creates the data directory at all: the main program is written straight into
  // exeDir and every other file is served from memory by the hook DLL.
  DWORD attr = GetFileAttributesW(dataDir);
  bool needExtract = onram || extractAlways || extractHash || (attr == INVALID_FILE_ATTRIBUTES);

  if (needExtract) {
    // Create data directory (disk mode only; ONRAM keeps nothing on disk).
    // If the chosen location is not writable, fall back to the per-user dir.
    if (!onram && !CreateDirectoryRecursive(dataDir)) {
      dataDirFallback = true;
      swprintf(dataDir, MAX_PATH * 2, L"%ls\\data", fbRoot);
      if (!CreateDirectoryRecursive(dataDir)) {
        fwprintf(stderr, L"7zBox loader: cannot create data directory %s\n", dataDir);
        free(buf); fclose(f);
        return 1;
      }
    }

    // Seek to archive offset
    _fseeki64(f, (Int64)aoff, SEEK_SET);

    // Create input stream with base offset and size limit
    CFileInStream *in = new CFileInStream(f, aoff, asz);

    // Open 7z archive
    CInArchive arc(false);
    HRESULT hr = arc.Open(in, NULL);
    if (FAILED(hr)) {
      fwprintf(stderr, L"7zBox loader: failed to open 7z archive (hr=%08X)\n", (unsigned)hr);
      free(buf); fclose(f);
      return 1;
    }

    // Read database
    CDbEx db;
    ICryptoGetTextPassword *getTextPassword = NULL;
    bool isEncrypted = false, passwordIsDefined = false;
    UString password;
    hr = arc.ReadDatabase(db, getTextPassword, isEncrypted, passwordIsDefined, password);
    if (FAILED(hr)) {
      fwprintf(stderr, L"7zBox loader: failed to read 7z database (hr=%08X)\n", (unsigned)hr);
      free(buf); fclose(f);
      return 1;
    }

    // Extract all files
    for (unsigned i = 0; i < db.Files.Size(); i++) {
      UString name;
      db.GetPath(i, name);

      CNum folderIndex = db.FileIndexToFolderIndexMap[i];
      if (folderIndex == kNumNoIndex || db.Files[i].IsDir) {
        // Directory entry: create it
        wchar_t dirPath[MAX_PATH * 2];
        swprintf(dirPath, MAX_PATH * 2, L"%ls\\", dataDir);
        // Convert name to wide and append
        wchar_t nameWide[MAX_PATH];
        UStringToWide(name, nameWide, MAX_PATH);
        // Replace / with backslash
        for (wchar_t *p = nameWide; *p; p++)
          if (*p == L'/') *p = L'\\';
        wcsncat(dirPath, nameWide, MAX_PATH);
        CreateDirectoryRecursive(dirPath);
        continue;
      }

      // File entry: extract
      UInt64 offsetInFolder = 0;
      CNum firstFile = db.FolderStartFileIndex[folderIndex];
      for (CNum j = firstFile; j < (CNum)i; j++)
        offsetInFolder += db.Files[j].Size;

      UInt64 startPos = db.ArcInfo.DataStartPosition;

      wchar_t nameWide[MAX_PATH];
      UStringToWide(name, nameWide, MAX_PATH);
      for (wchar_t *p = nameWide; *p; p++)
        if (*p == L'/') *p = L'\\';

      if (onram) {
        // Keep the file in memory; it is served by the hook DLL, never written.
        // refcount starts at 0; the decoder's CMyComPtr AddRef/Release would
        // otherwise delete the object. Hold our own ref through the interface
        // pointer (AddRef/Release are private on the concrete class).
        CMemOutStream *out = new CMemOutStream(offsetInFolder);
        CMyComPtr<ISequentialOutStream> outRef = out;
        CDecoder *decoder = new CDecoder(false);
        bool dataAfterEnd = false;
        hr = decoder->Decode(
            in, startPos, db, (unsigned)folderIndex,
            NULL, out, NULL,
            NULL, dataAfterEnd,
            getTextPassword, isEncrypted, passwordIsDefined, password,
            false, 0, 0);
        delete decoder;

        if (FAILED(hr)) {
          fwprintf(stderr, L"7zBox loader: failed to extract %s (hr=%08X)\n", nameWide, (unsigned)hr);
          outRef.Release(); VirtualFree(ramBlob, 0, MEM_RELEASE); free(buf); fclose(f);
          return 1;
        }
        // Append to the ONRAM payload: name (UTF-8) + size + bytes.
        char nameUtf8[MAX_PATH * 3];
        int nb = WideCharToMultiByte(CP_UTF8, 0, nameWide, -1, nameUtf8, sizeof nameUtf8, NULL, NULL);
        uint32_t nameLen = (nb > 0) ? (uint32_t)(nb - 1) : 0;
        UInt64 fsz = out->size();
        // The main program must be a real file to launch; write it out and keep
        // it out of the in-memory table (it is not a virtual data file).
        if (wcscmp(nameWide, MAIN_EXE_NAME) == 0) {
          // ONRAM writes the main program straight into exeDir (it must be a real
          // file to launch, and its module dir has to be exeDir so the engine
          // resolves .arc and saves there). No data directory is created. When
          // exeDir is read-only it is moved to the fallback dir before launch.
          // Read-only exeDir: write the main program straight into the fallback
          // dir; there is no later move because ONRAM never creates dataDir.
          wchar_t mp[MAX_PATH * 2];
          if (dataDirFallback) {
            wchar_t ad[MAX_PATH * 2];
            swprintf(ad, MAX_PATH * 2, L"%ls\\app", fbRoot);
            if (!CreateDirectoryRecursive(ad)) {
              outRef.Release(); free(ramBlob); free(buf); fclose(f); return 1;
            }
            swprintf(mp, MAX_PATH * 2, L"%ls\\app\\%ls", fbRoot, MAIN_EXE_NAME);
          } else {
            swprintf(mp, MAX_PATH * 2, L"%ls\\%ls", exeDir, MAIN_EXE_NAME);
          }
          FILE *mf = _wfopen(mp, L"wb");
          if (!mf) { outRef.Release(); free(ramBlob); free(buf); fclose(f); return 1; }
          fwrite(out->data(), 1, (size_t)fsz, mf);
          fclose(mf);
          outRef.Release();
          continue;
        }
        size_t need = 4 + nameLen + 8 + (size_t)fsz;
        if (ramLen + need > ramCap) {
          size_t nc = ramCap ? ramCap : (1 << 20);
          while (nc < ramLen + need) nc *= 2;
          unsigned char *np = (unsigned char *)VirtualAlloc(NULL, nc, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
          if (!np) { outRef.Release(); VirtualFree(ramBlob, 0, MEM_RELEASE); free(buf); fclose(f); return 1; }
          if (ramBlob) { memcpy(np, ramBlob, ramLen); VirtualFree(ramBlob, 0, MEM_RELEASE); }
          ramBlob = np; ramCap = nc;
        }
        unsigned char *q = ramBlob + ramLen;
        q[0] = (unsigned char)nameLen; q[1] = (unsigned char)(nameLen >> 8);
        q[2] = (unsigned char)(nameLen >> 16); q[3] = (unsigned char)(nameLen >> 24);
        memcpy(q + 4, nameUtf8, nameLen);
        for (int k = 0; k < 8; k++) q[4 + nameLen + k] = (unsigned char)(fsz >> (8 * k));
        memcpy(q + 4 + nameLen + 8, out->data(), (size_t)fsz);
        ramLen += need;
        ramCount++;
        outRef.Release();
        continue;
      }

      // Build output path
      wchar_t filePath[MAX_PATH * 2];
      swprintf(filePath, MAX_PATH * 2, L"%ls\\", dataDir);
      wcsncat(filePath, nameWide, MAX_PATH);

      // Hash-check mode: skip extraction if the existing file already matches
      // (size + CRC32). Only when the archive entry has a defined CRC.
      if (extractHash && db.Files[i].CrcDefined) {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (GetFileAttributesExW(filePath, GetFileExInfoStandard, &fad)) {
          UInt64 esz = ((UInt64)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
          if (esz == db.Files[i].Size) {
            uint32_t ecrc = 0;
            if (ComputeFileCrc(filePath, &ecrc) && ecrc == db.Files[i].Crc)
              continue;  // already up to date
          }
        }
      }

      // Create parent directories
      wchar_t dirPart[MAX_PATH * 2];
      wcsncpy(dirPart, filePath, MAX_PATH * 2);
      wchar_t *lastSep = wcsrchr(dirPart, L'\\');
      if (lastSep) {
        *lastSep = 0;
        CreateDirectoryRecursive(dirPart);
      }

      FILE *of = _wfopen(filePath, L"wb");
      if (!of) {
        fwprintf(stderr, L"7zBox loader: cannot create %s\n", filePath);
        free(buf); fclose(f);
        return 1;
      }

      CSkipWriteStream *out = new CSkipWriteStream(of, offsetInFolder, db.Files[i].Size);

      CDecoder decoder(false);
      bool dataAfterEnd = false;
      hr = decoder.Decode(
          in, startPos, db, (unsigned)folderIndex,
          NULL, out, NULL,
          NULL, dataAfterEnd,
          getTextPassword, isEncrypted, passwordIsDefined, password,
          false, 1, 0);
      fclose(of);

      if (FAILED(hr)) {
        fwprintf(stderr, L"7zBox loader: failed to extract %s (hr=%08X)\n", filePath, (unsigned)hr);
        free(buf); fclose(f);
        return 1;
      }
    }

    // Write marker file to indicate extraction complete (disk mode only;
    // ONRAM has no data directory to mark).
    if (!onram) {
      wchar_t markerPath[MAX_PATH * 2];
      swprintf(markerPath, MAX_PATH * 2, L"%ls\\.7zbox_ok", dataDir);
      FILE *marker = _wfopen(markerPath, L"wb");
      if (marker) {
        fprintf(marker, "7zBox v%u\n", ver);
        fclose(marker);
      }
    }
  }

  free(buf);
  fclose(f);

  // ONRAM: write the in-memory payload to a temp file the hook DLL reads, and
  // tell the child where it is. Nothing is extracted into the data directory.
  wchar_t ramPath[MAX_PATH * 2];
  ramPath[0] = 0;
  if (onram) {
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(ramPath, MAX_PATH * 2, L"%ls7zbox_ram_%lu.bin", tmp, GetCurrentProcessId());
    HANDLE hf = CreateFileW(ramPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
      fwprintf(stderr, L"7zBox loader: cannot write ONRAM payload (error=%lu)\n", GetLastError());
      VirtualFree(ramBlob, 0, MEM_RELEASE);
      return 1;
    }
    unsigned char hdr[8];
    memcpy(hdr, ONRAM_MAGIC, 4);
    hdr[4] = (unsigned char)ramCount; hdr[5] = (unsigned char)(ramCount >> 8);
    hdr[6] = (unsigned char)(ramCount >> 16); hdr[7] = (unsigned char)(ramCount >> 24);
    DWORD wr = 0;
    WriteFile(hf, hdr, 8, &wr, NULL);
    if (ramLen) WriteFile(hf, ramBlob, (DWORD)ramLen, &wr, NULL);
    CloseHandle(hf);
    VirtualFree(ramBlob, 0, MEM_RELEASE);
    SetEnvironmentVariableW(L"ZBOX_ONRAM", ramPath);
  }

  // Virtual file system. The app is launched from exeDir so its module
  // directory is exeDir (the BGI/Ethornell engine resolves .arc archives and
  // saves relative to the module dir). The injected hook DLL (vfs_hook.dll)
  // redirects reads of the packed loose files -- present in dataDir but not
  // exeDir -- back to dataDir, so nothing is copied out and exeDir stays clean,
  // while the external .arc and the saves live in exeDir. This reproduces the
  // Enigma Virtual Box layout (e.g. unmei_UTF8_CHS_TEST.exe).
  // ONRAM serves everything from memory, so it publishes no data directory;
  // the hook then mirrors save directories from the in-memory file table.
  // Where the main program is launched from. Normally exeDir, so the app's
  // module directory is the container's directory (the BGI/Ethornell engine
  // resolves .arc archives and saves relative to the module dir). When exeDir is
  // read-only the main program cannot be written there, so it is launched from
  // the per-user fallback dir instead; ZBOX_EXEDIR follows that choice so the
  // hook redirects packed files and mirrors save folders there too.
  wchar_t runDir[MAX_PATH * 2];
  wcsncpy(runDir, exeDir, MAX_PATH * 2);
  if (dataDirFallback) {
    swprintf(runDir, MAX_PATH * 2, L"%ls\\app", fbRoot);
    if (!CreateDirectoryRecursive(runDir)) {
      fwprintf(stderr, L"7zBox loader: cannot create fallback dir %s\n", runDir);
      return 1;
    }
  }

  if (!onram) SetEnvironmentVariableW(L"ZBOX_DATADIR", dataDir);
  SetEnvironmentVariableW(L"ZBOX_EXEDIR", runDir);
  // Read-only exeDir: new files cannot land next to the container, so point the
  // hook at a writable save dir. It mirrors save folders there and redirects
  // writes (and later reads of those files) to it.
  wchar_t saveDir[MAX_PATH * 2];
  saveDir[0] = 0;
  if (dataDirFallback) {
    swprintf(saveDir, MAX_PATH * 2, L"%ls\\saves", fbRoot);
    if (CreateDirectoryRecursive(saveDir))
      SetEnvironmentVariableW(L"ZBOX_SAVEDIR", saveDir);
  }
  wchar_t mainExePath[MAX_PATH * 2];
  // Disk mode launches the main program under a per-container name
  // (<stem>_main.exe) so two containers sharing a directory do not lock the same
  // file. ONRAM keeps the reserved name (it is removed on exit either way).
  if (onram)
    swprintf(mainExePath, MAX_PATH * 2, L"%ls\\%ls", runDir, MAIN_EXE_NAME);
  else
    swprintf(mainExePath, MAX_PATH * 2, L"%ls\\%ls_main.exe", runDir, exeStem);
  if (!onram) {
    // Disk mode extracts the main program into dataDir; copy it to runDir so its
    // module directory is runDir.
    wchar_t srcMain[MAX_PATH * 2];
    swprintf(srcMain, MAX_PATH * 2, L"%ls\\%ls", dataDir, MAIN_EXE_NAME);
    if (!CopyFileW(srcMain, mainExePath, FALSE)) {
      fwprintf(stderr, L"7zBox loader: copy main exe failed (error=%lu)\n", GetLastError());
      if (deleteOnExit) RemoveDirectoryRecursive(dataDir);
      return 1;
    }
  }

  // Build command line: quoted mainExePath + original args verbatim.
  // Using GetCommandLineW() preserves the original quoting (args with spaces)
  // and CJK characters, which a narrow argv + mbstowcs round-trip would lose.
  wchar_t cmdLine[32768];
  swprintf(cmdLine, 32768, L"\"%ls\"", mainExePath);
  {
    const wchar_t *origCmd = GetCommandLineW();
    const wchar_t *p = origCmd;
    while (*p == L' ' || *p == L'\t') p++;
    // Skip the first token (the original program path), quoted or not.
    if (*p == L'"') {
      p++;
      while (*p && *p != L'"') p++;
      if (*p == L'"') p++;
    } else {
      while (*p && *p != L' ' && *p != L'\t') p++;
    }
    while (*p == L' ' || *p == L'\t') p++;
    if (*p) {
      wcsncat(cmdLine, L" ", 1);
      wcsncat(cmdLine, p, 32768 - wcslen(cmdLine) - 2);
    }
  }

  STARTUPINFOW si = { sizeof(si) };
  PROCESS_INFORMATION pi = { 0 };

  // Working directory = runDir (exeDir, or the per-user fallback when exeDir is
  // read-only), so anything the app creates with a relative path lands next to
  // the launched program. The app's own module dir is runDir too.
  si.lpDesktop = NULL;

  // The VFS hook DLL is embedded in this loader as RT_RCDATA (id 1), so no DLL
  // has to sit next to the container EXE. Extract it to a temp file to inject.
  // MinGW's shared libgcc/libwinpthread (ids 2 and 3, optional) are extracted
  // beside it: the hook imports them, and the game directory must stay clean.
  wchar_t hookDll[MAX_PATH * 2];
  wchar_t gccDll[MAX_PATH * 2];
  wchar_t pthreadDll[MAX_PATH * 2];
  hookDll[0] = gccDll[0] = pthreadDll[0] = 0;
  bool haveHook = false;
  bool haveGcc = false, havePthread = false;
  {
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    struct { int id; wchar_t *path; bool *ok; const wchar_t *name; } rts[3] = {
      { 1, hookDll, &haveHook, L"7zbox_vfs_%lu.dll" },
      { 2, gccDll, &haveGcc, L"libgcc_s_dw2-1.dll" },
      { 3, pthreadDll, &havePthread, L"libwinpthread-1.dll" },
    };
    for (int i = 0; i < 3; i++) {
      HRSRC hr = FindResourceW(NULL, MAKEINTRESOURCEW(rts[i].id), MAKEINTRESOURCEW(10));
      if (!hr) continue;
      HGLOBAL hg = LoadResource(NULL, hr);
      DWORD sz = SizeofResource(NULL, hr);
      void *p = hg ? LockResource(hg) : NULL;
      if (!p || !sz) continue;
      if (rts[i].id == 1)
        swprintf(rts[i].path, MAX_PATH * 2, L"%ls7zbox_vfs_%lu.dll", tmp, GetCurrentProcessId());
      else
        swprintf(rts[i].path, MAX_PATH * 2, L"%ls%ls", tmp, rts[i].name);
      HANDLE hf = CreateFileW(rts[i].path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, NULL);
      if (hf == INVALID_HANDLE_VALUE) { rts[i].path[0] = 0; continue; }
      DWORD wr = 0;
      WriteFile(hf, p, sz, &wr, NULL);
      CloseHandle(hf);
      *rts[i].ok = (wr == sz);
      if (!*rts[i].ok) { DeleteFileW(rts[i].path); rts[i].path[0] = 0; }
    }
    {
      wchar_t lg[MAX_PATH * 2];
      GetTempPathW(MAX_PATH, lg);
      wcscat(lg, L"7zbox_rt_dbg.txt");
      HANDLE lf = CreateFileW(lg, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
      if (lf != INVALID_HANDLE_VALUE) {
        char buf[512];
        int n = sprintf(buf, "hook=%d gcc=%d pthread=%d\r\nhook=%ls\r\ngcc=%ls\r\npt=%ls\r\n",
                        haveHook ? 1 : 0, haveGcc ? 1 : 0, havePthread ? 1 : 0,
                        hookDll, gccDll, pthreadDll);
        DWORD w = 0; WriteFile(lf, buf, n, &w, NULL); CloseHandle(lf);
      }
    }
  }

  bool ok = CreateProcessW(
      mainExePath,       // application name
      cmdLine,           // command line
      NULL,              // process security
      NULL,              // thread security
      FALSE,             // inherit handles
      haveHook ? CREATE_SUSPENDED : 0,  // suspend so we can inject before it runs
      NULL,              // environment
      runDir,            // working directory (exeDir, or fallback when read-only)
      &si,               // startup info
      &pi);              // process information

  if (!ok) {
    fwprintf(stderr, L"7zBox loader: CreateProcess failed (error=%lu)\n", GetLastError());
    if (deleteOnExit) RemoveDirectoryRecursive(dataDir);
    return 1;
  }

  // Inject the VFS hook DLL before the app runs, then resume it.
  // Point the loader at %TEMP% first so the hook's MinGW runtime DLLs (extracted
  // beside it) resolve without anything being dropped into the game directory.
  if (haveHook) {
    if (haveGcc || havePthread) {
      wchar_t tmpDir[MAX_PATH];
      GetTempPathW(MAX_PATH, tmpDir);
      size_t n = wcslen(tmpDir);
      if (n && (tmpDir[n - 1] == L'\\' || tmpDir[n - 1] == L'/')) tmpDir[n - 1] = 0;
      SIZE_T db = (wcslen(tmpDir) + 1) * sizeof(wchar_t);
      LPVOID rd = VirtualAllocEx(pi.hProcess, NULL, db, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
      if (rd) {
        WriteProcessMemory(pi.hProcess, rd, tmpDir, db, NULL);
        HANDLE th = CreateRemoteThread(pi.hProcess, NULL, 0,
            (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetDllDirectoryW"),
            rd, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualFreeEx(pi.hProcess, rd, 0, MEM_RELEASE);
      }
    }
    SIZE_T bytes = (wcslen(hookDll) + 1) * sizeof(wchar_t);
    LPVOID remote = VirtualAllocEx(pi.hProcess, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote) {
      WriteProcessMemory(pi.hProcess, remote, hookDll, bytes, NULL);
      HANDLE th = CreateRemoteThread(pi.hProcess, NULL, 0,
          (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"),
          remote, 0, NULL);
      if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
      VirtualFreeEx(pi.hProcess, remote, 0, MEM_RELEASE);
    }
    ResumeThread(pi.hThread);
  }

  // Wait for process to exit
  WaitForSingleObject(pi.hProcess, INFINITE);

  // Get exit code
  DWORD exitCode = 0;
  GetExitCodeProcess(pi.hProcess, &exitCode);

  CloseHandle(pi.hProcess);
  CloseHandle(pi.hThread);

  // Delete data directory if flag set
  if (deleteOnExit) {
    RemoveDirectoryRecursive(dataDir);
  }

  // Remove the extracted hook DLL and its runtime (the app has exited).
  if (haveHook) DeleteFileW(hookDll);
  if (haveGcc) DeleteFileW(gccDll);
  if (havePthread) DeleteFileW(pthreadDll);

  // Remove the ONRAM payload (the app has exited, so it is no longer mapped).
  if (onram && ramPath[0]) DeleteFileW(ramPath);

  // The main program in runDir is only a launch file: ONRAM writes it there
  // directly, disk mode copies it there so the engine's module-dir lookups
  // (.arc files, saves) resolve against runDir. The app has exited, so remove
  // it whenever it is temporary: ONRAM always, disk mode with delete-on-exit,
  // and always when it lives in the per-user fallback dir (otherwise a stale
  // __7zbox_main.exe is left behind in exeDir or %LOCALAPPDATA%).
  if (onram || deleteOnExit || dataDirFallback) DeleteFileW(mainExePath);

  return (int)exitCode;

#else
  // Non-Windows: just print info and exit (for dev-box testing)
  printf("7zBox loader stub (non-Windows build)\n");
  printf("argc=%d\n", argc);
  for (int i = 0; i < argc; i++)
    printf("  argv[%d] = %s\n", i, argv[i]);
  return 0;
#endif
}

#ifdef _WIN32
// SUBSYSTEM:WINDOWS entry point (link with -mwindows): Windows does not
// allocate a console window for the loader, so packed GUI apps run without
// a stray black console window behind them. A packed console app will still
// get its own console (created by the child process itself).
int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance,
                   LPSTR lpCmdLine, int nCmdShow)
{
  (void)hInstance; (void)hPrevInstance; (void)lpCmdLine; (void)nCmdShow;
  return main(0, NULL);
}
#endif
