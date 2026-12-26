/*
 * 7zBox GUI — Win32 front-end for the 7zBox packer (M5).
 *
 * Single-EXE design: this file #includes 7zbox.c so the GUI binary contains
 * the packer (cmd_pack / cmd_info) directly. Launched with CLI arguments it
 * behaves exactly like the 7zbox CLI (pass-through to packer_main), which
 * also makes headless testing easy.
 *
 * Build (host):  build_gui.bat [x64|x86]
 * Requires:      MinGW-w64; 7z.exe on PATH at pack time.
 *
 * Both loader stubs are embedded in this EXE as RCDATA (id 32 = 32-bit,
 * id 64 = 64-bit; see build_gui.bat), so the GUI is a single portable EXE:
 * the matching loader is extracted to a temp file at pack time and no
 * loader32/64.exe has to sit next to it.
 */
#ifdef _WIN32
#define UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <commdlg.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <io.h>
#include <fcntl.h>

/* Pull in the packer. Rename its main() so we keep our own WinMain. */
#define main packer_main
#include "7zbox.c"
#undef main

/* ---- control IDs ---- */
#define IDC_MAIN_EDIT   1001
#define IDC_MAIN_BROWSE 1002
#define IDC_FOLDER_EDIT 1003
#define IDC_FOLDER_BRW  1004
#define IDC_OUT_EDIT    1005
#define IDC_OUT_BROWSE  1006
#define IDC_LOADER_EDIT 1007
#define IDC_LOADER_BRW  1008
#define IDC_ONRAM       1009
#define IDC_DELETE      1010
#define IDC_LEVEL       1011
#define IDC_PACK        1012
#define IDC_INFO        1013
#define IDC_LOG         1014
#define IDC_STATUS      1015
#define IDC_ABOUT       1016
#define IDC_NOASLR      1017

#define WM_RUN_DONE (WM_APP + 1)

static HFONT g_font = NULL;
static HINSTANCE g_hinst = NULL;
static HWND g_hMain = NULL;
static int g_busy = 0;
static char g_logpath[512];   /* set by run_async, read by WM_RUN_DONE */

/* ---- small helpers ---- */

/* Convert a wide string to the ANSI code page (what cmd.exe / 7z CLI expect). */
static void w2a(char *dst, size_t n, const wchar_t *src) {
    WideCharToMultiByte(CP_ACP, 0, src, -1, dst, (int)n, NULL, NULL);
}

static void a2w(wchar_t *dst, size_t n, const char *src) {
    MultiByteToWideChar(CP_ACP, 0, src, -1, dst, (int)n);
}

/* Read the PE machine type of an EXE: 0x014c (x86), 0x8664 (x64), or 0. */
static int pe_machine(const char *path) {
    uint64_t len;
    unsigned char *buf = slurp(path, &len);
    if (!buf) return 0;
    int m = 0;
    if (len >= 0x40 && buf[0] == 'M' && buf[1] == 'Z') {
        uint32_t lfanew = rd32(buf + 0x3C);
        if ((size_t)lfanew + 6 <= len && buf[lfanew] == 'P' && buf[lfanew + 1] == 'E')
            m = rd16(buf + lfanew + 4);
    }
    free(buf);
    return m;
}

/* Directory part of a path (in place, keeps trailing backslash). */
static void dir_of(char *p) {
    char *s = strrchr(p, '\\');
    if (!s) s = strrchr(p, '/');
    if (s) { s[1] = 0; return; }
    p[0] = 0;
}

/* File stem of a path (basename without extension). */
static void stem_of(char *out, size_t n, const char *p) {
    const char *base = strrchr(p, '\\');
    base = base ? base + 1 : p;
    base = strrchr(p, '/') && (strrchr(p, '/') > base) ? strrchr(p, '/') + 1 : base;
    snprintf(out, n, "%s", base);
    char *dot = strrchr(out, '.');
    if (dot && dot != out) *dot = 0;
}

static void set_text(HWND h, const wchar_t *s) { SetWindowTextW(h, s); }

static void get_text(HWND h, wchar_t *buf, size_t n) { GetWindowTextW(h, buf, (int)n); }

static void log_append(const wchar_t *s) {
    HWND h = GetDlgItem(g_hMain, IDC_LOG);
    if (!h) return;
    int len = GetWindowTextLengthW(h);
    SendMessageW(h, EM_SETSEL, len, len);
    SendMessageW(h, EM_REPLACESEL, 0, (LPARAM)s);
    SendMessageW(h, EM_SCROLLCARET, 0, 0);
}

static void set_status(const wchar_t *s) {
    set_text(GetDlgItem(g_hMain, IDC_STATUS), s);
}

/* ---- worker thread: run cmd_pack / cmd_info with output captured ---- */

typedef struct {
    int kind;          /* 0 = pack, 1 = info */
    int argc;
    char **argv;       /* ACP strings, owned by the thread */
    char logpath[512];
} RunJob;

static DWORD WINAPI run_thread(LPVOID pv) {
    RunJob *job = (RunJob *)pv;
    DWORD rc = 1;

    /* Run the packer as a CHILD process (this same EXE in CLI mode) with
     * stdout/stderr redirected into the log file. In-process stdio capture
     * does not work when the GUI is launched without a console (Task
     * Scheduler / Explorer): the CRT std fds are invalid at startup and
     * _dup2 into them silently loses all output. A child process instead
     * gets valid std handles from STARTUPINFO, so its printf/fprintf work. */
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);

    wchar_t logp[MAX_PATH];
    a2w(logp, MAX_PATH, job->logpath);
    HANDLE hLog = CreateFileW(logp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);

    /* Command line: "self" argv[0] argv[1] ... (quote args containing spaces) */
    size_t cap = 16384;
    wchar_t *cl = (wchar_t *)malloc(cap * sizeof(wchar_t));
    if (cl && hLog != INVALID_HANDLE_VALUE) {
        int n = swprintf(cl, cap, L"\"%s\"", self);
        for (int i = 0; i < job->argc && n < (int)cap - 2 * MAX_PATH; i++) {
            wchar_t wbuf[MAX_PATH * 2];
            a2w(wbuf, MAX_PATH * 2, job->argv[i]);
            if (wcschr(wbuf, L' '))
                n += swprintf(cl + n, cap - (size_t)n, L" \"%s\"", wbuf);
            else
                n += swprintf(cl + n, cap - (size_t)n, L" %s", wbuf);
        }
        STARTUPINFOW si;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = hLog;
        si.hStdError = hLog;
        PROCESS_INFORMATION pi;
        if (CreateProcessW(self, cl, NULL, NULL, TRUE, CREATE_NO_WINDOW,
                           NULL, NULL, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, INFINITE);
            GetExitCodeProcess(pi.hProcess, &rc);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            const char *emsg = "CreateProcess failed (cannot start packer child)\r\n";
            DWORD w = 0;
            WriteFile(hLog, emsg, (DWORD)strlen(emsg), &w, NULL);
            rc = 1;
        }
    }
    if (cl) free(cl);
    if (hLog != INVALID_HANDLE_VALUE) CloseHandle(hLog);

    PostMessageW(g_hMain, WM_RUN_DONE, (WPARAM)(intptr_t)rc, 0);
    return rc;
}

static void run_async(int kind, int argc, char **argv) {
    RunJob *job = (RunJob *)malloc(sizeof(RunJob));
    if (!job) return;
    job->kind = kind;
    job->argc = argc;
    job->argv = argv;
    get_temp_dir(job->logpath, sizeof job->logpath);
    snprintf(job->logpath + strlen(job->logpath),
             sizeof job->logpath - strlen(job->logpath),
             "7zbox_gui_log_%lu.txt", (unsigned long)GetCurrentProcessId());
    snprintf(g_logpath, sizeof g_logpath, "%s", job->logpath);
    g_busy = 1;
    EnableWindow(GetDlgItem(g_hMain, IDC_PACK), FALSE);
    EnableWindow(GetDlgItem(g_hMain, IDC_INFO), FALSE);
    set_status(kind == 0 ? L"Packing..." : L"Reading info...");
    CreateThread(NULL, 0, run_thread, job, 0, NULL);
}

static void free_job_argv(int argc, char **argv) {
    for (int i = 0; i < argc; i++) free(argv[i]);
    free(argv);
}

/* ---- embedded loaders ---- */

/* Extract the embedded loader for the given PE machine (0x014c / 0x8664) to a
 * temp file and return its path. The loaders are compiled into this EXE, so
 * nothing external is needed. Returns 1 on success. */
static int extract_embedded_loader(int machine, wchar_t *out, size_t outc) {
    int id = (machine == 0x014c) ? 32 : (machine == 0x8664) ? 64 : 0;
    if (!id) return 0;
    HRSRC hr = FindResourceW(NULL, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!hr) return 0;
    HGLOBAL hg = LoadResource(NULL, hr);
    DWORD sz = SizeofResource(NULL, hr);
    void *p = hg ? LockResource(hg) : NULL;
    if (!p || !sz) return 0;
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(out, outc, L"%ls7zbox_loader_%d.exe", tmp, id);
    HANDLE hf = CreateFileW(out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    WriteFile(hf, p, sz, &wr, NULL);
    CloseHandle(hf);
    if (wr != sz) { DeleteFileW(out); return 0; }
    return 1;
}

/* Extract an embedded RCDATA resource to an exact path. Returns 1 on success. */
static int extract_rcdata_to(int id, const wchar_t *path) {
    HRSRC hr = FindResourceW(NULL, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!hr) return 0;
    HGLOBAL hg = LoadResource(NULL, hr);
    DWORD sz = SizeofResource(NULL, hr);
    void *p = hg ? LockResource(hg) : NULL;
    if (!p || !sz) return 0;
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    WriteFile(hf, p, sz, &wr, NULL);
    CloseHandle(hf);
    if (wr != sz) { DeleteFileW(path); return 0; }
    return 1;
}

/* Unpack the embedded 7-Zip (7z.exe + 7z.dll) into a temp dir and point the
 * packer at it, so packing works with no 7-Zip installation. 7z.exe loads
 * 7z.dll from its own directory, so the two must stay together. */
static void setup_embedded_7z(void) {
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wchar_t dir[MAX_PATH];
    swprintf(dir, MAX_PATH, L"%ls7zbox_7z", tmp);
    CreateDirectoryW(dir, NULL);
    wchar_t exe[MAX_PATH], dll[MAX_PATH];
    swprintf(exe, MAX_PATH, L"%ls\\7z.exe", dir);
    swprintf(dll, MAX_PATH, L"%ls\\7z.dll", dir);
    if (extract_rcdata_to(71, exe) && extract_rcdata_to(72, dll))
        w2a(g_7z_dir, sizeof g_7z_dir, dir);
}

/* ---- browse handlers ---- */

static void auto_output_for(const wchar_t *main_exe_w) {
    wchar_t out[MAX_PATH];
    wcscpy(out, main_exe_w);
    wchar_t *dot = wcsrchr(out, L'.');
    if (dot) *dot = 0;
    wcscat(out, L"_boxed.exe");
    set_text(GetDlgItem(g_hMain, IDC_OUT_EDIT), out);
}

static void browse_main_exe(void) {
    wchar_t file[MAX_PATH] = L"";
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g_hMain;
    ofn.lpstrFilter = L"Executable (*.exe)\0*.exe\0All files (*.*)\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameW(&ofn)) {
        set_text(GetDlgItem(g_hMain, IDC_MAIN_EDIT), file);
        auto_output_for(file);
    }
}

static void browse_folder(void) {
    BROWSEINFOW bi;
    memset(&bi, 0, sizeof bi);
    bi.hwndOwner = g_hMain;
    bi.lpszTitle = L"Select the program folder";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
    if (pidl) {
        wchar_t path[MAX_PATH];
        if (SHGetPathFromIDListW(pidl, path))
            set_text(GetDlgItem(g_hMain, IDC_FOLDER_EDIT), path);
        CoTaskMemFree(pidl);
    }
}

static void browse_output(void) {
    wchar_t file[MAX_PATH] = L"";
    /* Pre-fill from the main exe name if present. */
    wchar_t mainw[MAX_PATH];
    get_text(GetDlgItem(g_hMain, IDC_MAIN_EDIT), mainw, MAX_PATH);
    if (mainw[0]) {
        wcscpy(file, mainw);
        wchar_t *dot = wcsrchr(file, L'.');
        if (dot) *dot = 0;
        wcscat(file, L"_boxed.exe");
    }
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g_hMain;
    ofn.lpstrFilter = L"Executable (*.exe)\0*.exe\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"exe";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (GetSaveFileNameW(&ofn))
        set_text(GetDlgItem(g_hMain, IDC_OUT_EDIT), file);
}

/* ---- pack / info handlers ---- */

static char *dup_a(const wchar_t *w) {
    char *s = (char *)malloc(MAX_PATH * 2 + 2);
    w2a(s, MAX_PATH * 2 + 2, w);
    return s;
}

static void do_pack(void) {
    wchar_t mainw[MAX_PATH], folderw[MAX_PATH], outw[MAX_PATH];
    get_text(GetDlgItem(g_hMain, IDC_MAIN_EDIT), mainw, MAX_PATH);
    get_text(GetDlgItem(g_hMain, IDC_FOLDER_EDIT), folderw, MAX_PATH);
    get_text(GetDlgItem(g_hMain, IDC_OUT_EDIT), outw, MAX_PATH);

    if (!mainw[0] || !folderw[0] || !outw[0]) {
        MessageBoxW(g_hMain, L"Please fill in: main EXE, folder, and output EXE.",
                    L"7zBox", MB_ICONWARNING);
        return;
    }
    /* Pick the embedded loader that matches the main EXE's bitness and write
     * it to a temp file; the packer embeds that loader as the container's
     * outer PE. No external loader32/64.exe is needed. */
    char maina[1024];
    w2a(maina, sizeof maina, mainw);
    int machine = pe_machine(maina);
    wchar_t loaderw[MAX_PATH];
    if ((machine != 0x014c && machine != 0x8664) ||
        !extract_embedded_loader(machine, loaderw, MAX_PATH)) {
        MessageBoxW(g_hMain, L"Cannot read the main EXE, or this build has no\n"
                             L"embedded loader for its bitness.",
                    L"7zBox", MB_ICONWARNING);
        return;
    }

    int level = (int)SendMessageW(GetDlgItem(g_hMain, IDC_LEVEL), CB_GETCURSEL, 0, 0);
    if (level < 0) level = 7;

    int onram = IsDlgButtonChecked(g_hMain, IDC_ONRAM) == BST_CHECKED;
    int del = IsDlgButtonChecked(g_hMain, IDC_DELETE) == BST_CHECKED;
    int noaslr = IsDlgButtonChecked(g_hMain, IDC_NOASLR) == BST_CHECKED;

    /* argv: pack <main> <folder> -o <out> --loader <loader> [--level N] [--onram] [--delete-on-exit] [--no-aslr] */
    int n = 13;
    char **argv = (char **)malloc(sizeof(char *) * (size_t)n);
    int k = 0;
    argv[k++] = dup_a(L"pack");
    argv[k++] = dup_a(mainw);
    argv[k++] = dup_a(folderw);
    argv[k++] = dup_a(L"-o");
    argv[k++] = dup_a(outw);
    argv[k++] = dup_a(L"--loader");
    argv[k++] = dup_a(loaderw);
    {
        wchar_t lv[8];
        swprintf(lv, 8, L"%d", level);
        argv[k++] = dup_a(L"--level");
        argv[k++] = dup_a(lv);
    }
    if (onram) argv[k++] = dup_a(L"--onram");
    if (del) argv[k++] = dup_a(L"--delete-on-exit");
    if (noaslr) argv[k++] = dup_a(L"--no-aslr");

    run_async(0, k, argv);
}

/* Show the bundled 7-Zip license (RCDATA id 73). Binary redistribution of
 * 7-Zip must reproduce this text; embedding it keeps the single EXE compliant
 * on its own. */
static void show_about(void) {
    HRSRC hr = FindResourceW(NULL, MAKEINTRESOURCEW(73), RT_RCDATA);
    HGLOBAL hg = hr ? LoadResource(NULL, hr) : NULL;
    DWORD sz = hr ? SizeofResource(NULL, hr) : 0;
    const char *p = (hg && sz) ? (const char *)LockResource(hg) : NULL;
    if (!p) {
        MessageBoxW(g_hMain, L"7-Zip license text is not embedded in this build.",
                    L"7zBox", MB_ICONWARNING);
        return;
    }
    int n = MultiByteToWideChar(CP_UTF8, 0, p, (int)sz, NULL, 0);
    wchar_t *w = (wchar_t *)malloc(((size_t)n + 1) * sizeof(wchar_t));
    if (!w) return;
    MultiByteToWideChar(CP_UTF8, 0, p, (int)sz, w, n);
    w[n] = 0;
    MessageBoxW(g_hMain, w, L"7zBox - bundled 7-Zip license", MB_OK);
    free(w);
}

static void do_info(void) {
    wchar_t outw[MAX_PATH];
    get_text(GetDlgItem(g_hMain, IDC_OUT_EDIT), outw, MAX_PATH);
    if (!outw[0]) {
        MessageBoxW(g_hMain, L"Pick the container EXE to inspect (output field).",
                    L"7zBox", MB_ICONWARNING);
        return;
    }
    char **argv = (char **)malloc(sizeof(char *) * 2);
    argv[0] = dup_a(L"info");
    argv[1] = dup_a(outw);
    run_async(1, 2, argv);
}

/* ---- window procedure ---- */

static LRESULT CALLBACK WndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        HFONT f = g_font;
        /* Row 1: main exe */
        CreateWindowW(L"STATIC", L"Main EXE:", WS_CHILD | WS_VISIBLE,
                      12, 16, 80, 20, h, NULL, g_hinst, NULL);
        CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                      96, 12, 440, 24, h, (HMENU)IDC_MAIN_EDIT, g_hinst, NULL);
        CreateWindowW(L"BUTTON", L"Browse...", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      544, 12, 92, 24, h, (HMENU)IDC_MAIN_BROWSE, g_hinst, NULL);
        /* Row 2: folder */
        CreateWindowW(L"STATIC", L"Folder:", WS_CHILD | WS_VISIBLE,
                      12, 48, 80, 20, h, NULL, g_hinst, NULL);
        CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                      96, 44, 440, 24, h, (HMENU)IDC_FOLDER_EDIT, g_hinst, NULL);
        CreateWindowW(L"BUTTON", L"Browse...", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      544, 44, 92, 24, h, (HMENU)IDC_FOLDER_BRW, g_hinst, NULL);
        /* Row 3: output */
        CreateWindowW(L"STATIC", L"Output EXE:", WS_CHILD | WS_VISIBLE,
                      12, 80, 80, 20, h, NULL, g_hinst, NULL);
        CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                      96, 76, 440, 24, h, (HMENU)IDC_OUT_EDIT, g_hinst, NULL);
        CreateWindowW(L"BUTTON", L"Save as...", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      544, 76, 92, 24, h, (HMENU)IDC_OUT_BROWSE, g_hinst, NULL);
        /* Row 4: options (the loader is embedded, so there is no loader row) */
        CreateWindowW(L"BUTTON", L"ONRAM (zero disk footprint)",
                      WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                      96, 110, 220, 22, h, (HMENU)IDC_ONRAM, g_hinst, NULL);
        CreateWindowW(L"BUTTON", L"Delete on exit",
                      WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                      324, 110, 140, 22, h, (HMENU)IDC_DELETE, g_hinst, NULL);
        CreateWindowW(L"STATIC", L"Level:", WS_CHILD | WS_VISIBLE,
                      472, 112, 40, 20, h, NULL, g_hinst, NULL);
        HWND lvl = CreateWindowW(L"COMBOBOX", L"",
                      WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
                      512, 108, 64, 200, h, (HMENU)IDC_LEVEL, g_hinst, NULL);
        for (int i = 0; i <= 9; i++) {
            char s[4];
            snprintf(s, sizeof s, "%d", i);
            SendMessageW(lvl, CB_ADDSTRING, 0, (LPARAM)s);
        }
        SendMessageW(lvl, CB_SETCURSEL, 7, 0);
        /* Row 5: No-ASLR option */
        CreateWindowW(L"BUTTON", L"No ASLR (clear DYNAMIC_BASE)",
                      WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                      96, 140, 250, 22, h, (HMENU)IDC_NOASLR, g_hinst, NULL);
        /* Row 6: actions */
        CreateWindowW(L"BUTTON", L"Pack", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                      96, 170, 120, 28, h, (HMENU)IDC_PACK, g_hinst, NULL);
        CreateWindowW(L"BUTTON", L"Info", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      228, 170, 90, 28, h, (HMENU)IDC_INFO, g_hinst, NULL);
        CreateWindowW(L"BUTTON", L"About / 7-Zip license", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      328, 170, 170, 28, h, (HMENU)IDC_ABOUT, g_hinst, NULL);
        CreateWindowW(L"STATIC", L"Ready.", WS_CHILD | WS_VISIBLE | SS_LEFT,
                      12, 204, 624, 18, h, (HMENU)IDC_STATUS, g_hinst, NULL);
        /* Log */
        CreateWindowW(L"EDIT", L"",
                      WS_CHILD | WS_VISIBLE | WS_BORDER | ES_MULTILINE |
                      ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                      12, 226, 624, 300, h, (HMENU)IDC_LOG, g_hinst, NULL);
        /* Apply font */
        {
            HWND c = GetWindow(h, GW_CHILD);
            while (c) {
                SendMessageW(c, WM_SETFONT, (WPARAM)f, TRUE);
                c = GetWindow(c, GW_HWNDNEXT);
            }
        }
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        switch (id) {
        case IDC_MAIN_BROWSE: browse_main_exe(); return 0;
        case IDC_FOLDER_BRW:  browse_folder();   return 0;
        case IDC_OUT_BROWSE:  browse_output();   return 0;
        case IDC_PACK:        do_pack();         return 0;
        case IDC_INFO:        do_info();         return 0;
        case IDC_ABOUT:       show_about();      return 0;
        }
        return 0;
    }
    case WM_RUN_DONE: {
        int rc = (int)(intptr_t)wp;
        g_busy = 0;
        EnableWindow(GetDlgItem(h, IDC_PACK), TRUE);
        EnableWindow(GetDlgItem(h, IDC_INFO), TRUE);
        /* Read the captured output file and append it to the log. */
        wchar_t logp[MAX_PATH];
        a2w(logp, MAX_PATH, g_logpath);
        FILE *fp = _wfopen(logp, L"rb");
        if (fp) {
            char abuf[1024 * 16];
            wchar_t buf[1024 * 16];
            size_t got = fread(abuf, 1, sizeof abuf - 1, fp);
            abuf[got] = 0;
            fclose(fp);
            if (got) {
                /* The packer writes ANSI (ACP) bytes; convert for display. */
                MultiByteToWideChar(CP_ACP, 0, abuf, (int)got, buf, (int)(sizeof buf / sizeof buf[0]) - 1);
                wchar_t hdr[128];
                swprintf(hdr, 128, L"\r\n--- %s (exit %d) ---\r\n",
                         rc == 0 ? L"OK" : L"FAILED", rc);
                log_append(hdr);
                log_append(buf);
            }
        }
        /* Keep the log file for debugging (named ..._keep.txt). */
        {
            wchar_t keep[MAX_PATH];
            swprintf(keep, MAX_PATH, L"%s_keep", logp);
            MoveFileW(logp, keep);
        }
        set_status(rc == 0 ? L"Done." : L"Finished with errors - see log.");
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

/* Locate 7z.exe and make sure it is on PATH (the GUI may be launched from
 * schtasks / Explorer with a PATH that lacks 7-Zip). */
static void ensure_7z_on_path(void) {
    wchar_t probe[MAX_PATH];
    if (SearchPathW(NULL, L"7z.exe", NULL, MAX_PATH, probe, NULL))
        return; /* already resolvable */

    const wchar_t *cands[] = {
        L"C:\\Program Files\\7-Zip\\7z.exe",
        L"C:\\Program Files (x86)\\7-Zip\\7z.exe",
    };
    for (int i = 0; i < 2; i++) {
        DWORD fa = GetFileAttributesW(cands[i]);
        if (fa == INVALID_FILE_ATTRIBUTES || (fa & FILE_ATTRIBUTE_DIRECTORY))
            continue;
        wchar_t dir[MAX_PATH];
        wcscpy(dir, cands[i]);
        wchar_t *bs = wcsrchr(dir, L'\\');
        if (bs) bs[1] = 0;
        wchar_t cur[4096];
        DWORD n = GetEnvironmentVariableW(L"PATH", cur, (DWORD)(sizeof cur / sizeof cur[0]));
        wchar_t newpath[4096 + MAX_PATH];
        size_t cap = sizeof newpath / sizeof newpath[0];
        if (n > 0 && n < (DWORD)cap - MAX_PATH - 2)
            swprintf(newpath, cap, L"%s;%s", dir, cur);
        else
            swprintf(newpath, cap, L"%s", dir);
        SetEnvironmentVariableW(L"PATH", newpath);
        return;
    }
}

/* ---- entry point ---- */

int WINAPI WinMain(HINSTANCE hinst, HINSTANCE prev, LPSTR cmd, int show) {
    (void)prev;
    g_hinst = hinst;

    /* CLI pass-through: if arguments were given, behave like the 7zbox CLI
     * (7zboxgui64.exe pack ... / info ...). For "pack" with no --loader, the
     * embedded loader matching the main EXE's bitness is used, so the single
     * EXE is fully self-contained from the command line too. */
    {
        int wargc = 0;
        LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
        if (wargv && wargc > 1) {
            setup_embedded_7z();
            int is_pack = (wargc > 1 && _wcsicmp(wargv[1], L"pack") == 0);
            int has_loader = 0;
            for (int i = 2; i < wargc; i++)
                if (_wcsicmp(wargv[i], L"--loader") == 0) has_loader = 1;
            wchar_t eldr[MAX_PATH];
            eldr[0] = 0;
            int extra = 0;
            if (is_pack && !has_loader && wargc > 2) {
                char ma[1024];
                w2a(ma, sizeof ma, wargv[2]);
                int mc = pe_machine(ma);
                if (extract_embedded_loader(mc, eldr, MAX_PATH)) extra = 2;
            }
            char **argv = (char **)malloc(sizeof(char *) * (size_t)(wargc + extra));
            for (int i = 0; i < wargc; i++) argv[i] = dup_a(wargv[i]);
            if (extra) {
                argv[wargc] = dup_a(L"--loader");
                argv[wargc + 1] = dup_a(eldr);
            }
            int rc = packer_main(wargc + extra, argv);
            for (int i = 0; i < wargc + extra; i++) free(argv[i]);
            free(argv);
            LocalFree(wargv);
            return rc;
        }
        if (wargv) LocalFree(wargv);
    }

    /* Give the process a (hidden) console so system() children such as the
     * 7z CLI do not flash their own console windows. */
    if (AllocConsole()) {
        ShowWindow(GetConsoleWindow(), SW_HIDE);
    }
    /* Prefer the embedded 7-Zip; fall back to a system install if this build
     * was made without one bundled. */
    setup_embedded_7z();
    if (!g_7z_dir[0]) ensure_7z_on_path();

    /* Font: Segoe UI 9pt, fallback to DEFAULT_GUI_FONT. */
    {
        HDC dc = GetDC(NULL);
        int hgt = -MulDiv(9, GetDeviceCaps(dc, LOGPIXELSY), 72);
        ReleaseDC(NULL, dc);
        g_font = CreateFontW(hgt, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                             CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                             DEFAULT_PITCH, L"Segoe UI");
    }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"7zBoxGuiWindow";
    if (!RegisterClassW(&wc)) return 1;

    g_hMain = CreateWindowExW(0, wc.lpszClassName, L"7zBox - pack a folder into one EXE",
                              WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                              CW_USEDEFAULT, CW_USEDEFAULT, 660, 570,
                              NULL, NULL, hinst, NULL);
    if (!g_hMain) return 1;
    ShowWindow(g_hMain, show);
    UpdateWindow(g_hMain);

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        if (!IsDialogMessageW(g_hMain, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    return (int)m.wParam;
}
