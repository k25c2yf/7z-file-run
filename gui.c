/*
 * 7zBox GUI — Win32 front-end for the 7zBox packer (M5, EVB-style layout).
 *
 * Single-EXE design: this file #includes 7zbox.c so the GUI binary contains
 * the packer (cmd_pack / cmd_info) directly. Launched with CLI arguments it
 * behaves exactly like the 7zbox CLI (pass-through to packer_main), which
 * also makes headless testing easy.
 *
 * Build (host):  build_gui.bat [x64|x86]
 * Requires:      MinGW-w64; 7z.exe on PATH at pack time (or embedded copy).
 *
 * Embedded resources (see build_gui.bat):
 *   RCDATA 32/64 = loader32/64.exe, 71/72 = 7z.exe/7z.dll, 73 = 7-Zip license
 *   ICON 100     = application icon (gui_icon.ico)
 *
 * Layout follows Enigma Virtual Box: menu bar (File / Language / Help /
 * About), main-EXE + output rows, a tabbed pane (file list tree / log),
 * and a Pack button at the bottom right. The file list is packed via the
 * packer's --manifest mode (virtual path -> source path pairs).
 */
#ifdef _WIN32
#define UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shlobj.h>
#include <uxtheme.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <io.h>
#include <fcntl.h>
#include <direct.h>
#include "onramadv/lzma/LzmaDec.h"

/* Pull in the packer. Rename its main() so we keep our own WinMain. */
#define main packer_main
#include "7zbox.c"
#undef main

/* ---- control IDs ---- */
#define IDC_MAIN_EDIT   1001
#define IDC_MAIN_BROWSE 1002
#define IDC_OUT_EDIT    1003
#define IDC_OUT_BROWSE  1004
#define IDC_TAB         1005
#define IDC_TREE        1006
#define IDC_HINT        1007
#define IDC_ADD         1008
#define IDC_EDIT        1009
#define IDC_REMOVE      1010
#define IDC_OPTS        1011
#define IDC_LOG         1012
#define IDC_STATUS      1013
#define IDC_PACK        1014
#define IDC_CLEARALL    1015

/* ---- menu command IDs ---- */
#define IDM_SELMAIN   300
#define IDM_SAVEAS    301
#define IDM_EXIT      302
#define IDM_LANG_EN   310
#define IDM_LANG_TW   311
#define IDM_LANG_CN   312
#define IDM_ADDFILE   320
#define IDM_ADDFOLDER 321
#define IDM_HELPUSE   330
#define IDM_ABOUTBOX  340
#define IDM_LICENSE   341
#define IDM_UNPACKADV 342

#define WM_RUN_DONE (WM_APP + 1)

/* ---- language ---- */
enum {
    S_TITLE, S_MAIN, S_OUT, S_BROWSE, S_TAB_FILES, S_TAB_LOG, S_ROOT, S_HINT,
    S_ADD, S_EDIT, S_REMOVE, S_OPTS, S_PACK, S_READY, S_PACKING, S_UNPACKING, S_DONE, S_FAILED,
    S_M_FILE, S_M_LANG, S_M_HELP, S_M_ABOUT,
    S_MI_SELMAIN, S_MI_SAVEAS, S_MI_EXIT,
    S_MI_ADDFILE, S_MI_ADDFOLDER, S_MI_HELPUSE, S_MI_ABOUTBOX, S_MI_LICENSE,
    S_MI_UNPACKADV,
    S_WARN_FILL, S_WARN_NOFILES, S_WARN_LOADER,
    S_OPTS_TITLE, S_OPT_LEVEL, S_OPT_EXTRACT, S_OPT_ONCE, S_OPT_ALWAYS, S_OPT_HASH,
    S_OPT_ONRAM, S_OPT_DEL, S_OPT_NOASLR, S_BTN_OK, S_CANCEL, S_RENAME,
    S_HELP_TEXT, S_ABOUT_TEXT,
    S_CLEARALL, S_CONFIRM_CLEAR,
    S_OPT_ONRAMADV, S_WARN_ONRAMADV64,
    S_COUNT
};

static int g_lang = 1; /* 0 = English, 1 = Traditional Chinese, 2 = Simplified */

static const wchar_t *g_str[3][S_COUNT] = {
    { /* English */
        L"7zBox - pack files into one EXE",
        L"Main EXE:", L"Output:", L"Browse...",
        L"Files", L"Log", L"7zBox Files",
        L"Drag files and folders into the list above.",
        L"Add...", L"Edit", L"Remove", L"File Options", L"Pack",
        L"Ready.", L"Packing...", L"Unpacking...", L"Done.", L"Finished with errors - see log.",
        L"File(F)", L"Language(L)", L"Help(H)", L"About(A)",
        L"Select main EXE...", L"Save as...", L"Exit",
        L"Add file(s)...", L"Add folder...", L"Usage...", L"About 7zBox...",
        L"Bundled 7-Zip license...",
        L"Unpack ONRAMADV...",
        L"Please fill in: main EXE and output EXE.",
        L"The file list is empty.\nUse \"Add...\" or drag files into the list.",
        L"Cannot read the main EXE, or this build has no\nembedded loader for its bitness.",
        L"File Options",
        L"Compression level:", L"Extract mode:",
        L"once (extract only if missing)", L"always (re-extract every run)",
        L"hash (re-extract on change)",
        L"ONRAM (zero disk footprint)", L"Delete on exit",
        L"No ASLR (clear DYNAMIC_BASE)", L"OK", L"Cancel",
        L"Rename virtual path",
        L"1. Select the main EXE.\n"
        L"2. Add files/folders with \"Add...\" or drag & drop.\n"
        L"3. Tune options via \"File Options\".\n"
        L"4. Click \"Pack\".\n\n"
        L"The container keeps the listed files next to the main EXE.",
        L"7zBox v1.0\nEnigma Virtual Box style EXE packer.\n\n"
        L"Bundles 7-Zip (LGPL) - see \"Bundled 7-Zip license\".\n"
        L"(c) k25c2yf - MITNC-1.0",
        L"Clear all",
        L"Remove all %d file(s) from the list?",
        L"ONRAMADV (in-process, no loader)",
        L"ONRAMADV runtime is missing from this build\n(cannot extract embedded rt2).\nRebuild the GUI with rt2_release.dll / rt2_release64.dll.",
    },
    { /* Traditional Chinese */
        L"7zBox - 將檔案封包成單一 EXE",
        L"主程序:", L"輸出:", L"瀏覽...",
        L"文件", L"記錄", L"7zBox 檔案",
        L"請拖放文件和文件夾到上方的清單。",
        L"增加...", L"編輯", L"移除", L"文件選項", L"執行封包",
        L"就緒。", L"封包中...", L"解包中...", L"完成。", L"完成但有錯誤 - 請看記錄。",
        L"文件(F)", L"語言(L)", L"說明(H)", L"關於(A)",
        L"選擇主程序...", L"另存為...", L"退出",
        L"增加文件...", L"增加文件夾...", L"使用說明...", L"關於 7zBox...",
        L"捆綁的 7-Zip 授權...",
        L"手動解包 ONRAMADV…",
        L"請填寫：主程序與輸出 EXE。",
        L"檔案清單是空的。\n請用「增加...」或拖放文件加入。",
        L"無法讀取主程序，或此版本沒有\n對應位數的內嵌 loader。",
        L"文件選項",
        L"壓縮等級:", L"抽檔行為:",
        L"once（僅首次抽檔）", L"always（每次抽檔）", L"hash（按校驗抽檔）",
        L"ONRAM（零磁碟落地）", L"退出時刪除",
        L"No ASLR（清除 DYNAMIC_BASE）", L"確定", L"取消",
        L"重新命名虛擬路徑",
        L"1. 選擇主程序。\n"
        L"2. 用「增加...」或拖放加入文件／文件夾。\n"
        L"3. 用「文件選項」調整選項。\n"
        L"4. 撳「執行封包」。\n\n"
        L"封包會將清單入面的檔案相對於主程序存放。",
        L"7zBox v1.0\nEnigma Virtual Box 型 EXE 打包器。\n\n"
        L"捆綁 7-Zip（LGPL）- 見「捆綁的 7-Zip 授權」。\n"
        L"(c) k25c2yf - MITNC-1.0",
        L"全部清除",
        L"確定要清除全部 %d 個檔案？",
        L"ONRAMADV（進程內、不用 loader）",
        L"此建置缺少 ONRAMADV runtime\n（無法抽出內嵌 rt2）。\n請用含 rt2_release.dll / rt2_release64.dll 的方式重新編譯 GUI。",
    },
    { /* Simplified Chinese */
        L"7zBox - 将文件封包成单一 EXE",
        L"主程序:", L"输出:", L"浏览...",
        L"文件", L"记录", L"7zBox 文件",
        L"请拖放文件和文件夹到上方的列表。",
        L"增加...", L"编辑", L"移除", L"文件选项", L"执行封包",
        L"就绪。", L"封包中...", L"解包中...", L"完成。", L"完成但有错误 - 请看记录。",
        L"文件(F)", L"语言(L)", L"帮助(H)", L"关于(A)",
        L"选择主程序...", L"另存为...", L"退出",
        L"增加文件...", L"增加文件夹...", L"使用说明...", L"关于 7zBox...",
        L"捆绑的 7-Zip 授权...",
        L"手动解包 ONRAMADV…",
        L"请填写：主程序与输出 EXE。",
        L"文件列表是空的。\n请用「增加...」或拖放文件加入。",
        L"无法读取主程序，或此版本没有\n对应位数的内嵌 loader。",
        L"文件选项",
        L"压缩等级:", L"抽档行为:",
        L"once（仅首次抽档）", L"always（每次抽档）", L"hash（按校验抽档）",
        L"ONRAM（零磁盘落地）", L"退出时删除",
        L"No ASLR（清除 DYNAMIC_BASE）", L"确定", L"取消",
        L"重新命名虚拟路径",
        L"1. 选择主程序。\n"
        L"2. 用「增加...」或拖放加入文件／文件夹。\n"
        L"3. 用「文件选项」调整选项。\n"
        L"4. 点「执行封包」。\n\n"
        L"封包会将列表中的文件相对于主程序存放。",
        L"7zBox v1.0\nEnigma Virtual Box 型 EXE 打包器。\n\n"
        L"捆绑 7-Zip（LGPL）- 见「捆绑的 7-Zip 授权」。\n"
        L"(c) k25c2yf - MITNC-1.0",
        L"全部清除",
        L"确定要清除全部 %d 个文件？",
        L"ONRAMADV（进程内、不用 loader）",
        L"此构建缺少 ONRAMADV runtime\n（无法抽出内嵌 rt2）。\n请用含 rt2_release.dll / rt2_release64.dll 的方式重新编译 GUI。",
    },
};

#define S(id) (g_str[g_lang][id])

/* ---- globals ---- */
static HFONT g_font = NULL;
static HINSTANCE g_hinst = NULL;
static HWND g_hMain = NULL;
static void restore_main_window(void);
static int g_busy = 0;
static char g_logpath[512];   /* set by run_async, read by WM_RUN_DONE */

static HWND g_hTree = NULL, g_hTab = NULL;
static HTREEITEM g_hRoot = NULL;
static HWND g_hLblMain = NULL, g_hLblOut = NULL;
static HWND g_hBrowseMain = NULL, g_hBrowseOut = NULL;
static HWND g_hMainEdit = NULL, g_hOutEdit = NULL;
static HWND g_hHint = NULL, g_hAdd = NULL, g_hEdit = NULL, g_hRem = NULL, g_hOpts = NULL;
static HWND g_hLog = NULL, g_hStatus = NULL, g_hPack = NULL;
static HWND g_hClearAll = NULL;

/* file-options dialog state */
static int g_opt_level = 9;    /* 0..9 */
static int g_opt_extract = 0;  /* 0=once 1=always 2=hash */
static int g_opt_onram = 0, g_opt_del = 0, g_opt_noaslr = 0, g_opt_onramadv = 0;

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

static void set_text(HWND h, const wchar_t *s) { SetWindowTextW(h, s); }
static void get_text(HWND h, wchar_t *buf, size_t n) { GetWindowTextW(h, buf, (int)n); }

static void log_append(const wchar_t *s) {
    if (!g_hLog) return;
    int len = GetWindowTextLengthW(g_hLog);
    SendMessageW(g_hLog, EM_SETSEL, len, len);
    SendMessageW(g_hLog, EM_REPLACESEL, 0, (LPARAM)s);
    SendMessageW(g_hLog, EM_SCROLLCARET, 0, 0);
}

static void set_status(const wchar_t *s) {
    if (g_hStatus) set_text(g_hStatus, s);
}

static char *dup_a(const wchar_t *w) {
    char *s = (char *)malloc(MAX_PATH * 2 + 2);
    w2a(s, MAX_PATH * 2 + 2, w);
    return s;
}

/* ---- worker thread: run the packer as a child process with output captured ---- */

typedef struct {
    int kind;          /* 0 = pack, 1 = unpack */
    int argc;
    char **argv;       /* ACP strings, owned by the thread */
    char logpath[512];
} RunJob;

static void log_write_a(HANDLE h, const char *s) {
    if (h == INVALID_HANDLE_VALUE || !s) return;
    DWORD w = 0;
    WriteFile(h, s, (DWORD)strlen(s), &w, NULL);
}

static DWORD WINAPI run_thread(LPVOID pv) {
    RunJob *job = (RunJob *)pv;
    DWORD rc = 1;

    /* Run the packer as a CHILD process (this same EXE in CLI mode) with
     * stdout/stderr redirected into the log file. In-process stdio capture
     * does not work when the GUI is launched without a console (Task
     * Scheduler / Explorer): the CRT std fds are invalid at startup and
     * _dup2 into them silently loses all output. A child process instead
     * gets valid std handles from STARTUPINFO, so its printf/fprintf work.
     *
     * The GUI itself is linked with -mwindows, so the CHILD must re-bind
     * CRT stdout/stderr to those handles (see gui_cli_bind_stdio). The log
     * handle must also be inheritable or CreateProcess rejects it. */
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);

    wchar_t logp[MAX_PATH];
    a2w(logp, MAX_PATH, job->logpath);
    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    HANDLE hLog = CreateFileW(logp, GENERIC_WRITE, FILE_SHARE_READ, &sa,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hLog != INVALID_HANDLE_VALUE)
        SetHandleInformation(hLog, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);

    /* Command line: "self" argv[0] argv[1] ... (quote args containing spaces) */
    size_t cap = 16384;
    wchar_t *cl = (wchar_t *)malloc(cap * sizeof(wchar_t));
    if (!cl) {
        log_write_a(hLog, "7zBox GUI: out of memory building packer command line\r\n");
    } else if (hLog == INVALID_HANDLE_VALUE) {
        rc = 1;
    } else {
        int n = swprintf(cl, cap, L"\"%s\"", self);
        for (int i = 0; i < job->argc && n < (int)cap - 2 * MAX_PATH; i++) {
            wchar_t wbuf[MAX_PATH * 2];
            a2w(wbuf, MAX_PATH * 2, job->argv[i]);
            if (wcschr(wbuf, L' '))
                n += swprintf(cl + n, cap - (size_t)n, L" \"%s\"", wbuf);
            else
                n += swprintf(cl + n, cap - (size_t)n, L" %s", wbuf);
        }
        /* Parent breadcrumb so the log is never empty even if the child
         * (-mwindows) fails to bind CRT stdio and writes nothing. */
        log_write_a(hLog, "=== 7zBox GUI packer child ===\r\n");
        {
            char cmd_a[8192];
            int na = WideCharToMultiByte(CP_UTF8, 0, cl, -1, cmd_a,
                                         (int)sizeof cmd_a - 3, NULL, NULL);
            if (na > 1) {
                if (na >= (int)sizeof cmd_a - 2) na = (int)sizeof cmd_a - 2;
                cmd_a[na - 1] = '\r'; cmd_a[na] = '\n'; cmd_a[na + 1] = 0;
                log_write_a(hLog, "cmdline: ");
                log_write_a(hLog, cmd_a);
            } else {
                log_write_a(hLog, "cmdline: (failed to convert)\r\n");
            }
        }
        STARTUPINFOW si;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        si.dwFlags = STARTF_USESTDHANDLES;
        /* Don't pass a non-inheritable console stdin into the child. */
        si.hStdInput = INVALID_HANDLE_VALUE;
        si.hStdOutput = hLog;
        si.hStdError = hLog;
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof pi);
        if (CreateProcessW(self, cl, NULL, NULL, TRUE, CREATE_NO_WINDOW,
                           NULL, NULL, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, INFINITE);
            GetExitCodeProcess(pi.hProcess, &rc);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            char emsg[128];
            snprintf(emsg, sizeof emsg,
                     "CreateProcess failed (GetLastError=%lu)\r\n",
                     (unsigned long)GetLastError());
            log_write_a(hLog, emsg);
            rc = 1;
        }
        {
            char emsg[64];
            snprintf(emsg, sizeof emsg, "child exit code: %lu\r\n",
                     (unsigned long)rc);
            log_write_a(hLog, emsg);
        }
    }
    if (cl) free(cl);
    if (hLog != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(hLog);
        CloseHandle(hLog);
    } else {
        FILE *fp = fopen(job->logpath, "wb");
        if (fp) {
            fputs("7zBox GUI: cannot create log file for packer output\r\n", fp);
            fclose(fp);
        }
    }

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
    EnableWindow(g_hPack, FALSE);
    set_status(kind == 1 ? S(S_UNPACKING) : S(S_PACKING));
    CreateThread(NULL, 0, run_thread, job, 0, NULL);
}

static void free_job_argv(int argc, char **argv) {
    for (int i = 0; i < argc; i++) free(argv[i]);
    free(argv);
}

/* ---- embedded resources ---- */

/* Extract the embedded loader for the given PE machine (0x014c / 0x8664) to a
 * temp file and return its path. Returns 1 on success. */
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
 * packer at it, so packing works with no 7-Zip installation. */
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

/* ---- file list tree ---- */

static HTREEITEM tree_add_entry(const wchar_t *vpath, const wchar_t *src) {
    TVINSERTSTRUCT ti;
    memset(&ti, 0, sizeof ti);
    ti.hParent = g_hRoot;
    ti.hInsertAfter = TVI_LAST;
    ti.item.mask = TVIF_TEXT | TVIF_PARAM;
    ti.item.pszText = (wchar_t *)vpath;
    ti.item.lParam = (LPARAM)_wcsdup(src);
    HTREEITEM it = TreeView_InsertItem(g_hTree, &ti);
    /* Root starts collapsed (TVS_HASBUTTONS); expand so new entries are visible. */
    if (it) TreeView_Expand(g_hTree, g_hRoot, TVE_EXPAND);
    return it;
}

static void tree_free_item_lparam(HTREEITEM it) {
    TVITEMW t;
    memset(&t, 0, sizeof t);
    t.mask = TVIF_PARAM;
    t.hItem = it;
    if (TreeView_GetItem(g_hTree, &t) && t.lParam) free((void *)t.lParam);
}

/* Collect child entries into vp[]/src[] arrays. Returns count. */
static int tree_collect(wchar_t (*vp)[260], wchar_t (*src)[MAX_PATH * 2], int max) {
    int n = 0;
    for (HTREEITEM c = TreeView_GetChild(g_hTree, g_hRoot); c && n < max;
         c = TreeView_GetNextSibling(g_hTree, c)) {
        TVITEMW t;
        memset(&t, 0, sizeof t);
        t.mask = TVIF_TEXT | TVIF_PARAM;
        t.hItem = c;
        t.pszText = vp[n];
        t.cchTextMax = 260;
        TreeView_GetItem(g_hTree, &t);
        if (t.lParam) wcscpy(src[n], (wchar_t *)t.lParam);
        else src[n][0] = 0;
        n++;
    }
    return n;
}

static void tree_clear_all(void) {
    for (HTREEITEM c = TreeView_GetChild(g_hTree, g_hRoot); c; ) {
        HTREEITEM nx = TreeView_GetNextSibling(g_hTree, c);
        tree_free_item_lparam(c);
        TreeView_DeleteItem(g_hTree, c);
        c = nx;
    }
}

/* ---- add files / folder ---- */

static void add_files_dialog(void) {
    static wchar_t buf[65536];
    memset(buf, 0, sizeof buf);
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g_hMain;
    ofn.lpstrFilter = L"All files (*.*)\0*.*\0";
    ofn.lpstrFile = buf;
    ofn.nMaxFile = (DWORD)(sizeof buf / sizeof buf[0]);
    ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&ofn)) {
        restore_main_window();
        return;
    }
    restore_main_window();
    wchar_t *p = buf;
    DWORD fa = GetFileAttributesW(p);
    if (fa != INVALID_FILE_ATTRIBUTES && (fa & FILE_ATTRIBUTE_DIRECTORY)) {
        p += wcslen(p) + 1;
        while (*p) {
            wchar_t full[MAX_PATH * 2];
            swprintf(full, MAX_PATH * 2, L"%s\\%s", buf, p);
            const wchar_t *b = wcsrchr(full, L'\\');
            b = b ? b + 1 : full;
            tree_add_entry(b, full);
            p += wcslen(p) + 1;
        }
    } else if (*p) {
        const wchar_t *b = wcsrchr(p, L'\\');
        b = b ? b + 1 : p;
        tree_add_entry(b, p);
    }
}

static void add_folder_dialog(void) {
    BROWSEINFOW bi;
    memset(&bi, 0, sizeof bi);
    bi.hwndOwner = g_hMain;
    bi.lpszTitle = S(S_MI_ADDFOLDER);
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
    if (!pidl) {
        restore_main_window();
        return;
    }
    wchar_t path[MAX_PATH * 2];
    if (SHGetPathFromIDListW(pidl, path)) {
        const wchar_t *b = wcsrchr(path, L'\\');
        b = b ? b + 1 : path;
        tree_add_entry(b, path);
    }
    CoTaskMemFree(pidl);
    restore_main_window();
}

static int prompt_run(const wchar_t *title, const wchar_t *label,
                      wchar_t *init, int initcap);

static void btn_add(void) {
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, IDM_ADDFILE, S(S_MI_ADDFILE));
    AppendMenuW(m, MF_STRING, IDM_ADDFOLDER, S(S_MI_ADDFOLDER));
    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(g_hMain);
    int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_hMain, NULL);
    DestroyMenu(m);
    if (cmd != IDM_ADDFILE && cmd != IDM_ADDFOLDER)
        restore_main_window();
    if (cmd == IDM_ADDFILE) add_files_dialog();
    else if (cmd == IDM_ADDFOLDER) add_folder_dialog();
}

static void btn_edit(void) {
    HTREEITEM sel = TreeView_GetSelection(g_hTree);
    if (!sel || sel == g_hRoot) return;
    wchar_t cur[260] = L"";
    TVITEMW t;
    memset(&t, 0, sizeof t);
    t.mask = TVIF_TEXT;
    t.hItem = sel;
    t.pszText = cur;
    t.cchTextMax = 260;
    TreeView_GetItem(g_hTree, &t);
    wchar_t out[260];
    wcscpy(out, cur);
    if (prompt_run(S(S_RENAME), cur, out, 260)) {
        TVITEMW s;
        memset(&s, 0, sizeof s);
        s.mask = TVIF_TEXT;
        s.hItem = sel;
        s.pszText = out;
        TreeView_SetItem(g_hTree, &s);
    }
}

static void btn_remove(void) {
    HTREEITEM sel = TreeView_GetSelection(g_hTree);
    if (!sel || sel == g_hRoot) return;
    tree_free_item_lparam(sel);
    TreeView_DeleteItem(g_hTree, sel);
}

/* Remove every entry from the file list (asks for confirmation first). */
static void btn_clear_all(void) {
    int count = 0;
    for (HTREEITEM c = TreeView_GetChild(g_hTree, g_hRoot); c;
         c = TreeView_GetNextSibling(g_hTree, c))
        count++;
    if (count == 0) return;
    wchar_t msg[192];
    swprintf(msg, 192, S(S_CONFIRM_CLEAR), count);
    if (MessageBoxW(g_hMain, msg, L"7zBox", MB_YESNO | MB_ICONQUESTION) != IDYES)
        return;
    tree_clear_all();
    set_status(S(S_READY));
}

/* ---- generic modal runner + prompt dialog ---- */


/* Re-enable the main window and bring it back to the foreground.
 * Custom modal dialogs disable the owner, then destroy themselves while the
 * owner is still disabled. Windows then activates whatever is behind, so the
 * main window drops to the background. Re-enable the owner before the dialog
 * is destroyed, and activate it again after the modal loop. */
static void restore_main_window(void) {
    if (!g_hMain) return;
    EnableWindow(g_hMain, TRUE);
    if (IsIconic(g_hMain)) ShowWindow(g_hMain, SW_RESTORE);
    SetWindowPos(g_hMain, HWND_TOP, 0, 0, 0, 0,
                 SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    SetForegroundWindow(g_hMain);
    SetActiveWindow(g_hMain);
}

static int g_modal_done = 0;
static int g_prompt_ok = 0;
static wchar_t g_prompt_init[260];
static HWND g_prompt_edit = NULL;
static wchar_t *init_buf = NULL;

static LRESULT CALLBACK PromptProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) {
            GetWindowTextW(g_prompt_edit, g_prompt_init, 260);
            wcscpy(init_buf, g_prompt_init);
            g_prompt_ok = 1;
            g_modal_done = 1;
            restore_main_window();
            DestroyWindow(h);
            return 0;
        }
        if (LOWORD(wp) == IDCANCEL) {
            g_prompt_ok = 0;
            g_modal_done = 1;
            restore_main_window();
            DestroyWindow(h);
            return 0;
        }
        break;
    case WM_CLOSE:
        g_prompt_ok = 0;
        g_modal_done = 1;
        restore_main_window();
        DestroyWindow(h);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

/* Show a small modal prompt. Returns 1 if OK. `init` is the initial text
 * (in/out buffer). */
static int prompt_run(const wchar_t *title, const wchar_t *label,
                      wchar_t *init, int initcap) {
    (void)label;
    static int registered = 0;
    if (!registered) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = PromptProc;
        wc.hInstance = g_hinst;
        wc.hCursor = LoadCursor(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = L"7zBoxPrompt";
        if (RegisterClassW(&wc)) registered = 1;
    }
    wcscpy(g_prompt_init, init);
    init_buf = init;
    g_modal_done = 0;
    g_prompt_ok = 0;
    HWND h = CreateWindowExW(0, L"7zBoxPrompt", title,
                             WS_POPUP | WS_CAPTION | WS_SYSMENU,
                             0, 0, 340, 120, g_hMain, NULL, g_hinst, NULL);
    if (!h) return 0;
    CreateWindowW(L"STATIC", label, WS_CHILD | WS_VISIBLE,
                  12, 10, 310, 18, h, NULL, g_hinst, NULL);
    g_prompt_edit = CreateWindowW(L"EDIT", g_prompt_init,
                  WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                  12, 32, 310, 24, h, NULL, g_hinst, NULL);
    CreateWindowW(L"BUTTON", S(S_BTN_OK), WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                  80, 68, 80, 26, h, (HMENU)IDOK, g_hinst, NULL);
    CreateWindowW(L"BUTTON", S(S_CANCEL), WS_CHILD | WS_VISIBLE,
                  176, 68, 80, 26, h, (HMENU)IDCANCEL, g_hinst, NULL);
    {
        HWND c = GetWindow(h, GW_CHILD);
        while (c) { SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE); c = GetWindow(c, GW_HWNDNEXT); }
    }
    RECT rc;
    GetWindowRect(g_hMain, &rc);
    SetWindowPos(h, NULL, rc.left + (rc.right - rc.left - 340) / 2,
                 rc.top + (rc.bottom - rc.top - 120) / 2, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
    EnableWindow(g_hMain, FALSE);
    ShowWindow(h, SW_SHOW);
    SetForegroundWindow(h);
    SetFocus(g_prompt_edit);
    MSG m;
    while (!g_modal_done && GetMessageW(&m, NULL, 0, 0) > 0) {
        if (m.hwnd == h || IsChild(h, m.hwnd)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    restore_main_window();
    return g_prompt_ok && g_prompt_init[0] != 0;
}

/* ---- file options dialog ---- */

#define IDC_O_LEVEL   1101
#define IDC_O_EXTRACT 1102
#define IDC_O_ONRAM   1103
#define IDC_O_DEL     1104
#define IDC_O_NOASLR  1105
#define IDC_O_ONRAMADV 1106

static HWND g_opt_hLevel = NULL, g_opt_hExtract = NULL;
static HWND g_opt_hOnram = NULL, g_opt_hDel = NULL, g_opt_hNoaslr = NULL, g_opt_hOnramadv = NULL;

static LRESULT CALLBACK OptProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) {
            g_opt_level = (int)SendMessageW(g_opt_hLevel, CB_GETCURSEL, 0, 0);
            if (g_opt_level < 0) g_opt_level = 9;
            g_opt_extract = (int)SendMessageW(g_opt_hExtract, CB_GETCURSEL, 0, 0);
            if (g_opt_extract < 0) g_opt_extract = 0;
            g_opt_onram = IsDlgButtonChecked(h, IDC_O_ONRAM) == BST_CHECKED;
            g_opt_del   = IsDlgButtonChecked(h, IDC_O_DEL) == BST_CHECKED;
            g_opt_noaslr = IsDlgButtonChecked(h, IDC_O_NOASLR) == BST_CHECKED;
            g_opt_onramadv = IsDlgButtonChecked(h, IDC_O_ONRAMADV) == BST_CHECKED;
            g_modal_done = 1;
            restore_main_window();
            DestroyWindow(h);
            return 0;
        }
        if (LOWORD(wp) == IDCANCEL) {
            g_modal_done = 1;
            restore_main_window();
            DestroyWindow(h);
            return 0;
        }
        /* ONRAM and ONRAMADV are two different zero-extraction technologies
         * and are mutually exclusive: uncheck the other when one is checked. */
        if (LOWORD(wp) == IDC_O_ONRAMADV &&
            IsDlgButtonChecked(h, IDC_O_ONRAMADV) == BST_CHECKED)
            SendMessageW(GetDlgItem(h, IDC_O_ONRAM), BM_SETCHECK, BST_UNCHECKED, 0);
        if (LOWORD(wp) == IDC_O_ONRAM &&
            IsDlgButtonChecked(h, IDC_O_ONRAM) == BST_CHECKED)
            SendMessageW(GetDlgItem(h, IDC_O_ONRAMADV), BM_SETCHECK, BST_UNCHECKED, 0);
        break;
    case WM_CLOSE:
        g_modal_done = 1;
        restore_main_window();
        DestroyWindow(h);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void open_options(void) {
    static int registered = 0;
    if (!registered) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = OptProc;
        wc.hInstance = g_hinst;
        wc.hCursor = LoadCursor(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = L"7zBoxOpt";
        if (RegisterClassW(&wc)) registered = 1;
    }
    g_modal_done = 0;
    HWND h = CreateWindowExW(0, L"7zBoxOpt", S(S_OPTS_TITLE),
                             WS_POPUP | WS_CAPTION | WS_SYSMENU,
                             0, 0, 340, 266, g_hMain, NULL, g_hinst, NULL);
    if (!h) return;
    CreateWindowW(L"STATIC", S(S_OPT_LEVEL), WS_CHILD | WS_VISIBLE,
                  12, 16, 110, 20, h, NULL, g_hinst, NULL);
    g_opt_hLevel = CreateWindowW(L"COMBOBOX", L"",
                  WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
                  130, 12, 70, 200, h, (HMENU)IDC_O_LEVEL, g_hinst, NULL);
    {
        static const wchar_t *lv[10] = { L"0",L"1",L"2",L"3",L"4",L"5",L"6",L"7",L"8",L"9" };
        for (int i = 0; i <= 9; i++)
            SendMessageW(g_opt_hLevel, CB_ADDSTRING, 0, (LPARAM)lv[i]);
    }
    SendMessageW(g_opt_hLevel, CB_SETCURSEL, g_opt_level, 0);
    CreateWindowW(L"STATIC", S(S_OPT_EXTRACT), WS_CHILD | WS_VISIBLE,
                  12, 48, 110, 20, h, NULL, g_hinst, NULL);
    g_opt_hExtract = CreateWindowW(L"COMBOBOX", L"",
                  WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
                  130, 44, 200, 200, h, (HMENU)IDC_O_EXTRACT, g_hinst, NULL);
    SendMessageW(g_opt_hExtract, CB_ADDSTRING, 0, (LPARAM)S(S_OPT_ONCE));
    SendMessageW(g_opt_hExtract, CB_ADDSTRING, 0, (LPARAM)S(S_OPT_ALWAYS));
    SendMessageW(g_opt_hExtract, CB_ADDSTRING, 0, (LPARAM)S(S_OPT_HASH));
    SendMessageW(g_opt_hExtract, CB_SETCURSEL, g_opt_extract, 0);
    g_opt_hOnram = CreateWindowW(L"BUTTON", S(S_OPT_ONRAM),
                  WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                  12, 84, 300, 22, h, (HMENU)IDC_O_ONRAM, g_hinst, NULL);
    g_opt_hDel = CreateWindowW(L"BUTTON", S(S_OPT_DEL),
                  WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                  12, 110, 300, 22, h, (HMENU)IDC_O_DEL, g_hinst, NULL);
    g_opt_hNoaslr = CreateWindowW(L"BUTTON", S(S_OPT_NOASLR),
                  WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                  12, 136, 300, 22, h, (HMENU)IDC_O_NOASLR, g_hinst, NULL);
    g_opt_hOnramadv = CreateWindowW(L"BUTTON", S(S_OPT_ONRAMADV),
                  WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                  12, 162, 300, 22, h, (HMENU)IDC_O_ONRAMADV, g_hinst, NULL);
    SendMessageW(g_opt_hOnram, BM_SETCHECK, g_opt_onram ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(g_opt_hDel, BM_SETCHECK, g_opt_del ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(g_opt_hNoaslr, BM_SETCHECK, g_opt_noaslr ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(g_opt_hOnramadv, BM_SETCHECK, g_opt_onramadv ? BST_CHECKED : BST_UNCHECKED, 0);
    CreateWindowW(L"BUTTON", S(S_BTN_OK), WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                  80, 206, 80, 26, h, (HMENU)IDOK, g_hinst, NULL);
    CreateWindowW(L"BUTTON", S(S_CANCEL), WS_CHILD | WS_VISIBLE,
                  176, 206, 80, 26, h, (HMENU)IDCANCEL, g_hinst, NULL);
    {
        HWND c = GetWindow(h, GW_CHILD);
        while (c) {
            /* Leave the combos on the default GUI font: applying the custom
             * font makes the dropdown paint its text invisibly. */
            if (c != g_opt_hLevel && c != g_opt_hExtract)
                SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
            c = GetWindow(c, GW_HWNDNEXT);
        }
    }
    RECT rc;
    GetWindowRect(g_hMain, &rc);
    SetWindowPos(h, NULL, rc.left + (rc.right - rc.left - 340) / 2,
                 rc.top + (rc.bottom - rc.top - 266) / 2, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
    EnableWindow(g_hMain, FALSE);
    ShowWindow(h, SW_SHOW);
    SetForegroundWindow(h);
    MSG m;
    while (!g_modal_done && GetMessageW(&m, NULL, 0, 0) > 0) {
        /* Dispatch everything, including messages for windows owned by other
         * processes. The themed combo dropdown is rendered with help from
         * UxTheme/DWM windows outside this process; dropping those messages
         * leaves the popup blank. */
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    restore_main_window();
}

/* ---- pack ---- */

static void do_pack(void) {
    wchar_t mainw[MAX_PATH], outw[MAX_PATH];
    get_text(g_hMainEdit, mainw, MAX_PATH);
    get_text(g_hOutEdit, outw, MAX_PATH);
    if (!mainw[0] || !outw[0]) {
        MessageBoxW(g_hMain, S(S_WARN_FILL), L"7zBox", MB_ICONWARNING);
        return;
    }
    /* Count tree entries first, then allocate exactly that many slots.
     * The old fixed 512-entry static arrays silently dropped every file
     * beyond the cap (e.g. a 640-file folder lost 128 files with no warning).
     * There is deliberately no hard limit now. */
    int count = 0;
    for (HTREEITEM c = TreeView_GetChild(g_hTree, g_hRoot); c;
         c = TreeView_GetNextSibling(g_hTree, c))
        count++;
    if (count == 0) {
        MessageBoxW(g_hMain, S(S_WARN_NOFILES), L"7zBox", MB_ICONWARNING);
        return;
    }
    wchar_t (*vp)[260] = (wchar_t (*)[260])malloc((size_t)count * sizeof *vp);
    wchar_t (*src)[MAX_PATH * 2] =
        (wchar_t (*)[MAX_PATH * 2])malloc((size_t)count * sizeof *src);
    if (!vp || !src) {
        free(vp); free(src);
        MessageBoxW(g_hMain, S(S_WARN_FILL), L"7zBox", MB_ICONWARNING);
        return;
    }
    int n = tree_collect(vp, src, count);
    /* Write the manifest (UTF-8, no BOM): one "virtual path \t source" per line.
     * The packer stages these into a temp dir and packs that. */
    wchar_t mfp[MAX_PATH];
    GetTempPathW(MAX_PATH, mfp);
    wchar_t mfn[MAX_PATH];
    swprintf(mfn, MAX_PATH, L"%ls7zbox_manifest_%lu.txt", mfp,
             (unsigned long)GetCurrentProcessId());
    FILE *f = _wfopen(mfn, L"wb");
    if (!f) {
        free(vp);
        free(src);
        MessageBoxW(g_hMain, S(S_WARN_FILL), L"7zBox", MB_ICONWARNING);
        return;
    }
    for (int i = 0; i < n; i++) {
        int l1 = WideCharToMultiByte(CP_UTF8, 0, vp[i], -1, NULL, 0, NULL, NULL);
        int l2 = WideCharToMultiByte(CP_UTF8, 0, src[i], -1, NULL, 0, NULL, NULL);
        char *u1 = (char *)malloc((size_t)l1);
        char *u2 = (char *)malloc((size_t)l2);
        WideCharToMultiByte(CP_UTF8, 0, vp[i], -1, u1, l1, NULL, NULL);
        WideCharToMultiByte(CP_UTF8, 0, src[i], -1, u2, l2, NULL, NULL);
        fprintf(f, "%s\t%s\n", u1, u2);
        free(u1);
        free(u2);
    }
    fclose(f);
    free(vp);
    free(src);

    /* Pick the embedded loader matching the main EXE's bitness. */
    char maina[1024];
    w2a(maina, sizeof maina, mainw);
    int machine = pe_machine(maina);

    char **argv = (char **)malloc(sizeof(char *) * 20);
    int k = 0;
    argv[k++] = dup_a(L"pack");
    argv[k++] = dup_a(mainw);
    argv[k++] = dup_a(L"--manifest");
    argv[k++] = dup_a(mfn);
    argv[k++] = dup_a(L"-o");
    argv[k++] = dup_a(outw);

    if (g_opt_onramadv) {
        /* ONRAMADV: the main EXE becomes the outer PE with the runtime
         * injected (TLS callback -> in-memory VFS -> original EP in-process).
         * No loader, no 7z archive. PE32 and PE32+ both supported. */
        if (machine != 0x014c && machine != 0x8664) {
            DeleteFileW(mfn);
            MessageBoxW(g_hMain, S(S_WARN_LOADER), L"7zBox", MB_ICONWARNING);
            return;
        }
        int rtid = (machine == 0x014c) ? 80 : 81; /* rt2 x86 / x64 */
        wchar_t rtp[MAX_PATH], rtf[MAX_PATH];
        GetTempPathW(MAX_PATH, rtp);
        swprintf(rtf, MAX_PATH, L"%ls7zbox_rt2_%d.dll", rtp, rtid);
        if (!extract_rcdata_to(rtid, rtf)) {
            DeleteFileW(mfn);
            MessageBoxW(g_hMain, S(S_WARN_ONRAMADV64), L"7zBox", MB_ICONWARNING);
            return;
        }
        argv[k++] = dup_a(L"--onramadv");
        argv[k++] = dup_a(L"--onramadv-runtime");
        argv[k++] = dup_a(rtf);
        run_async(0, k, argv);
        return;
    }

    wchar_t loaderw[MAX_PATH];
    if ((machine != 0x014c && machine != 0x8664) ||
        !extract_embedded_loader(machine, loaderw, MAX_PATH)) {
        DeleteFileW(mfn);
        MessageBoxW(g_hMain, S(S_WARN_LOADER), L"7zBox", MB_ICONWARNING);
        return;
    }
    argv[k++] = dup_a(L"--loader");
    argv[k++] = dup_a(loaderw);
    argv[k++] = dup_a(L"--level");
    {
        char lv[8];
        snprintf(lv, sizeof lv, "%d", g_opt_level);
        argv[k++] = _strdup(lv);
    }
    argv[k++] = dup_a(L"--extract");
    argv[k++] = dup_a(g_opt_extract == 1 ? L"always" : g_opt_extract == 2 ? L"hash" : L"once");
    if (g_opt_onram) argv[k++] = dup_a(L"--onram");
    if (g_opt_del)   argv[k++] = dup_a(L"--delete-on-exit");
    if (g_opt_noaslr) argv[k++] = dup_a(L"--no-aslr");

    run_async(0, k, argv);
}

/* ---- about / license / help ---- */

/* Show the bundled 7-Zip license (RCDATA id 73). */
static void show_license(void) {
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
    MessageBoxW(g_hMain, w, S(S_MI_LICENSE), MB_OK);
    free(w);
}

static void show_aboutbox(void) {
    MessageBoxW(g_hMain, S(S_ABOUT_TEXT), S(S_MI_ABOUTBOX), MB_OK | MB_ICONINFORMATION);
}

static void show_help(void) {
    MessageBoxW(g_hMain, S(S_HELP_TEXT), S(S_MI_HELPUSE), MB_OK | MB_ICONINFORMATION);
}

/* ---- menu / language ---- */

static void build_menu(void) {
    HMENU m = CreateMenu();
    HMENU f = CreatePopupMenu();
    AppendMenuW(f, MF_STRING, IDM_SELMAIN, S(S_MI_SELMAIN));
    AppendMenuW(f, MF_STRING, IDM_SAVEAS, S(S_MI_SAVEAS));
    AppendMenuW(f, MF_STRING, IDM_UNPACKADV, S(S_MI_UNPACKADV));
    AppendMenuW(f, MF_SEPARATOR, 0, NULL);
    AppendMenuW(f, MF_STRING, IDM_EXIT, S(S_MI_EXIT));
    AppendMenuW(m, MF_POPUP, (UINT_PTR)f, S(S_M_FILE));
    HMENU l = CreatePopupMenu();
    AppendMenuW(l, MF_STRING, IDM_LANG_EN, L"English");
    AppendMenuW(l, MF_STRING, IDM_LANG_TW, L"繁體中文");
    AppendMenuW(l, MF_STRING, IDM_LANG_CN, L"简体中文");
    AppendMenuW(m, MF_POPUP, (UINT_PTR)l, S(S_M_LANG));
    HMENU hp = CreatePopupMenu();
    AppendMenuW(hp, MF_STRING, IDM_HELPUSE, S(S_MI_HELPUSE));
    AppendMenuW(m, MF_POPUP, (UINT_PTR)hp, S(S_M_HELP));
    HMENU ab = CreatePopupMenu();
    AppendMenuW(ab, MF_STRING, IDM_ABOUTBOX, S(S_MI_ABOUTBOX));
    AppendMenuW(ab, MF_STRING, IDM_LICENSE, S(S_MI_LICENSE));
    AppendMenuW(m, MF_POPUP, (UINT_PTR)ab, S(S_M_ABOUT));
    SetMenu(g_hMain, m);
    CheckMenuItem(GetSubMenu(m, 1), IDM_LANG_EN + g_lang, MF_BYCOMMAND | MF_CHECKED);
}

static void apply_lang(void) {
    build_menu();
    SetWindowTextW(g_hMain, S(S_TITLE));
    set_text(g_hLblMain, S(S_MAIN));
    set_text(g_hLblOut, S(S_OUT));
    set_text(g_hBrowseMain, S(S_BROWSE));
    set_text(g_hBrowseOut, S(S_BROWSE));
    set_text(g_hHint, S(S_HINT));
    set_text(g_hAdd, S(S_ADD));
    set_text(g_hEdit, S(S_EDIT));
    set_text(g_hRem, S(S_REMOVE));
    set_text(g_hOpts, S(S_OPTS));
    set_text(g_hClearAll, S(S_CLEARALL));
    set_text(g_hPack, S(S_PACK));
    set_text(g_hStatus, S(S_READY));
    TCITEMW ti;
    memset(&ti, 0, sizeof ti);
    ti.mask = TCIF_TEXT;
    ti.pszText = (wchar_t *)S(S_TAB_FILES);
    TabCtrl_SetItem(g_hTab, 0, &ti);
    ti.pszText = (wchar_t *)S(S_TAB_LOG);
    TabCtrl_SetItem(g_hTab, 1, &ti);
    if (g_hRoot) {
        TVITEMW t;
        memset(&t, 0, sizeof t);
        t.mask = TVIF_TEXT;
        t.hItem = g_hRoot;
        wchar_t buf[64];
        wcscpy(buf, S(S_ROOT));
        t.pszText = buf;
        TreeView_SetItem(g_hTree, &t);
    }
}

static void show_page(int files) {
    HWND p1[] = { g_hTree, g_hHint, g_hAdd, g_hEdit, g_hRem, g_hOpts, g_hClearAll };
    for (int i = 0; i < 7; i++)
        ShowWindow(p1[i], files ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hLog, files ? SW_HIDE : SW_SHOW);
}

static void auto_output_for(const wchar_t *main_exe_w) {
    wchar_t out[MAX_PATH];
    wcscpy(out, main_exe_w);
    wchar_t *dot = wcsrchr(out, L'.');
    if (dot) *dot = 0;
    wcscat(out, L"_boxed.exe");
    set_text(g_hOutEdit, out);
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
        set_text(g_hMainEdit, file);
        auto_output_for(file);
    }
    restore_main_window();
}

static void browse_output(void) {
    wchar_t file[MAX_PATH] = L"";
    wchar_t mainw[MAX_PATH];
    get_text(g_hMainEdit, mainw, MAX_PATH);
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
        set_text(g_hOutEdit, file);
    restore_main_window();
}

/* ---- ONRAMADV manual unpack ----
 *
 * An ONRAMADV container hides its archive in a PE section named ".7zrt".
 * The section holds the injected runtime image first, then the merged TLS
 * callback array, then (optionally) the archive blob. The archive is NOT at
 * the section start: the runtime locates it through a config struct "g_cfg"
 * that the packer patches in:
 *
 *   g_cfg = { magic u32 = 0x315A4243, arch_va u32, arch_size u32 }
 *
 * arch_va is a full virtual address; arch_size is the blob length. The blob
 * itself is one of:
 *   "7ZBA" = uncompressed archive: magic + count u32 + table[count*16]
 *            + UTF-16LE names + file data (all offsets archive-relative)
 *   "7ZCL" = LZMA wrapper: magic + uncomp_size u64 + comp_len u32
 *            + Python FORMAT_ALONE blob (13-byte header + range-coded data)
 *            which decompresses to a 7ZBA archive.
 * Table entries are 16 bytes: name_off u32, name_len u32, data_off u32,
 * data_size u32 (name_len in bytes).
 *
 * Since container format v1 the packer also appends, after the archive:
 *   - a NUL-terminated ASCII marker (OAP_MARKER_TEXT) naming the upstream
 *     repository, and
 *   - a '7ZPY' blob: magic + len(u32) + UTF-8 bytes of unpack_onramadv.py,
 *     the Python unpacker itself. Extraction writes it to
 *     <outdir>\unpack_onramadv.py so a recipient can recover the tool from
 *     the container alone.
 *
 * The magic 0x315A4243 also occurs as a code immediate in the runtime, so a
 * raw scan gives false hits; we validate each candidate by checking that
 * arch_va lands inside .7zrt and the bytes there carry a known archive magic.
 *
 * Reachable two ways:
 *   - CLI:  7zboxgui[64].exe unpack <container.exe> <outdir>
 *   - GUI:  File menu -> "Unpack ONRAMADV..." (runs the CLI mode as a child
 *           process so progress lands in the Log tab).
 */

static void *u_alloc(ISzAllocPtr p, size_t size) { (void)p; return malloc(size); }
static void u_free(ISzAllocPtr p, void *addr) { (void)p; free(addr); }

/* Print a wide path to stdout in the console code page (the Log tab reads
 * the captured output as CP_ACP). */
static void print_w(const wchar_t *w) {
    char buf[MAX_PATH * 2];
    WideCharToMultiByte(CP_ACP, 0, w, -1, buf, (int)sizeof buf, NULL, NULL);
    printf("%s", buf);
}

#define ZBOX_CFG_MAGIC 0x315A4243u

/* ImageBase from the optional header (PE32 and PE32+). */
static uint64_t pe_imagebase(const unsigned char *img, uint64_t size) {
    uint32_t lfanew = rd32(img + 0x3C);
    if ((size_t)lfanew + 24 > size) return 0;
    uint16_t magic = rd16(img + lfanew + 24);
    if (magic == 0x20B) { /* PE32+: ImageBase is 8 bytes at opt+24 */
        uint64_t ib = 0;
        memcpy(&ib, img + lfanew + 24 + 24, 8);
        return ib;
    }
    return rd32(img + lfanew + 24 + 28); /* PE32: ImageBase at opt+28 */
}

/* Locate the ".7zrt" section. Returns 1 and fills raw offset/size/vaddr. */
static int pe_find_7zrt(const unsigned char *img, uint64_t size,
                        uint64_t *pRawOff, uint64_t *pRawSize, uint32_t *pVaddr) {
    if (size < 0x40) return 0;
    uint32_t lfanew = rd32(img + 0x3C);
    if ((size_t)lfanew + 24 > size) return 0;
    if (memcmp(img + lfanew, "PE\0\0", 4) != 0) return 0;
    uint16_t nsec = rd16(img + lfanew + 6);
    uint16_t szopt = rd16(img + lfanew + 20);
    uint64_t sec = (uint64_t)lfanew + 24 + szopt;
    for (uint16_t i = 0; i < nsec; i++) {
        const unsigned char *s = img + sec + (uint64_t)i * 40;
        if (s + 40 > img + size) break;
        if (memcmp(s, ".7zrt", 5) == 0) {
            uint64_t rawSize = rd32(s + 16);
            uint64_t rawOff = rd32(s + 20);
            if (rawOff + rawSize > size) return 0;
            *pRawOff = rawOff;
            *pRawSize = rawSize;
            *pVaddr = rd32(s + 12);
            return 1;
        }
    }
    return 0;
}

/* Does the blob at sect[off] carry a structurally valid archive magic? */
static int archive_magic_ok(const unsigned char *sect, uint64_t ssize, uint64_t off) {
    if (off + 16 > ssize) return 0;
    if (memcmp(sect + off, "7ZBA", 4) == 0) {
        uint32_t count = rd32(sect + off + 4);
        return count > 0 && count <= 0x100000u &&
               off + 8 + (uint64_t)16 * count <= ssize;
    }
    if (memcmp(sect + off, "7ZCL", 4) == 0) {
        uint64_t uncomp = (uint64_t)rd32(sect + off + 4) | ((uint64_t)rd32(sect + off + 8) << 32);
        uint32_t comp_len = rd32(sect + off + 12);
        return uncomp > 0 && uncomp <= 0x20000000u && comp_len >= 14 &&
               off + 16 + (uint64_t)comp_len <= ssize;
    }
    return 0;
}

/* Find the embedded archive inside .7zrt.
 * Primary: scan for the g_cfg magic and validate arch_va/arch_size.
 * Fallback: scan for a structurally valid archive magic directly.
 * Returns 1 and fills the archive's offset (within the section) and size. */
static int find_archive(const unsigned char *sect, uint64_t ssize,
                        uint64_t imagebase, uint32_t vaddr,
                        uint64_t *pOff, uint64_t *pSize) {
    uint64_t sect_va = imagebase + vaddr; /* VA where .7zrt starts */
    /* Pass 1: g_cfg (CZB1 = PE32 layout, CZB2 = PE32+ layout). */
#define ZBOX_CFG_MAGIC64 0x325A4243u
    for (uint64_t p = 0; p + 12 <= ssize; p++) {
        uint32_t magic = rd32(sect + p);
        uint64_t arch_va = 0;
        uint32_t arch_size = 0;
        if (magic == ZBOX_CFG_MAGIC) {
            arch_va = rd32(sect + p + 4);
            arch_size = rd32(sect + p + 8);
        } else if (magic == ZBOX_CFG_MAGIC64 && p + 16 <= ssize) {
            arch_size = rd32(sect + p + 4);
            arch_va = rd64(sect + p + 8);
        } else continue;
        if (arch_size == 0 || arch_va < sect_va) continue;
        uint64_t off = arch_va - sect_va;
        if (off + arch_size > ssize) continue;
        if (!archive_magic_ok(sect, ssize, off)) continue;
        *pOff = off;
        *pSize = arch_size;
        return 1;
    }
    /* Pass 2: direct magic scan (forgiving fallback). */
    for (uint64_t p = 0; p + 16 <= ssize; p++) {
        if (memcmp(sect + p, "7ZBA", 4) == 0) {
            if (archive_magic_ok(sect, ssize, p)) {
                *pOff = p;
                *pSize = ssize - p; /* 7ZBA: archive runs to end of section */
                return 1;
            }
        } else if (memcmp(sect + p, "7ZCL", 4) == 0) {
            if (archive_magic_ok(sect, ssize, p)) {
                uint32_t comp_len = rd32(sect + p + 12);
                *pOff = p;
                *pSize = 16 + (uint64_t)comp_len;
                return 1;
            }
        }
    }
    return 0;
}

/* Create all directories in a wide path (ignores "already exists"). */
static void wmkdirs(const wchar_t *path) {
    wchar_t buf[MAX_PATH * 4];
    if (!GetFullPathNameW(path, MAX_PATH * 4, buf, NULL)) return;
    wchar_t *p = buf;
    if (buf[1] == L':') p += 2; /* skip "C:" */
    for (; *p; p++) {
        if (*p == L'\\' || *p == L'/') {
            *p = 0;
            _wmkdir(buf);
            *p = L'\\';
        }
    }
    _wmkdir(buf); /* the final component (no trailing backslash) */
}

/* Write one archive entry. Returns 1 on success, 0 on skip/failure. */
static int unpack_write_entry(const unsigned char *a, uint64_t asize,
                              uint32_t name_off, uint32_t name_len,
                              uint32_t data_off, uint32_t data_size,
                              const wchar_t *outdir) {
    if (name_len == 0 || (name_len & 1) ||
        (uint64_t)name_off + name_len > asize ||
        (uint64_t)data_off + data_size > asize)
        return 0;
    size_t nch = name_len / 2;
    wchar_t name[MAX_PATH * 2];
    if (nch >= sizeof name / sizeof name[0]) return 0;
    for (size_t i = 0; i < nch; i++)
        name[i] = (wchar_t)(a[name_off + 2 * i] | ((uint32_t)a[name_off + 2 * i + 1] << 8));
    name[nch] = 0;
    for (wchar_t *q = name; *q; q++) if (*q == L'/') *q = L'\\';
    /* Reject unsafe names (mirror unpack_onramadv.py). */
    if (name[0] == 0 || wcschr(name, L':') || wcsstr(name, L"..") ||
        name[0] == L'\\') {
        printf("  skip unsafe entry: ");
        print_w(name);
        printf("\n");
        return 0;
    }
    wchar_t full[MAX_PATH * 4];
    _snwprintf(full, MAX_PATH * 4, L"%s\\%s", outdir, name);
    full[MAX_PATH * 4 - 1] = 0;
    wchar_t dirbuf[MAX_PATH * 4];
    wcscpy(dirbuf, full);
    wchar_t *slash = wcsrchr(dirbuf, L'\\');
    if (slash) { *slash = 0; wmkdirs(dirbuf); }
    FILE *fp = _wfopen(full, L"wb");
    if (!fp) {
        printf("  FAILED to write (err=%lu): ", GetLastError());
        print_w(full);
        printf("\n");
        return 0;
    }
    if (data_size && fwrite(a + data_off, 1, data_size, fp) != data_size) {
        printf("  FAILED (short write): ");
        print_w(full);
        printf("\n");
        fclose(fp);
        return 0;
    }
    fclose(fp);
    printf("  ");
    print_w(full);
    printf(" (%lu bytes)\n", (unsigned long)data_size);
    return 1;
}

/* Parse a 7ZBA archive and write every entry under outdir.
 * Returns the number of files written, or -1 on a malformed archive. */
static long unpack_7zba(const unsigned char *a, uint64_t asize, const wchar_t *outdir) {
    if (asize < 12) return -1;
    uint32_t count = rd32(a + 4);
    if (count == 0 || count > 0x100000u) return -1;
    if (asize < 8 + (uint64_t)16 * count) return -1;
    long written = 0;
    for (uint32_t i = 0; i < count; i++) {
        const unsigned char *e = a + 8 + (uint64_t)16 * i;
        if (unpack_write_entry(a, asize, rd32(e), rd32(e + 4), rd32(e + 8), rd32(e + 12), outdir))
            written++;
    }
    return written;
}

/* Unpack an ONRAMADV container into outdir. Returns 0 on success. */
static int unpack_container_w(const wchar_t *container, const wchar_t *outdir) {
    char can[MAX_PATH * 2];
    w2a(can, sizeof can, container);
    uint64_t fsize = 0;
    unsigned char *img = slurp(can, &fsize);
    if (!img) {
        printf("ERROR: cannot read file: ");
        print_w(container);
        printf("\n");
        return 1;
    }
    uint64_t rawOff = 0, rawSize = 0;
    uint32_t vaddr = 0;
    if (!pe_find_7zrt(img, fsize, &rawOff, &rawSize, &vaddr)) {
        printf("ERROR: no .7zrt section - not an ONRAMADV container\n");
        free(img);
        return 1;
    }
    const unsigned char *sect = img + rawOff;
    uint64_t imagebase = pe_imagebase(img, fsize);

    uint64_t aOff = 0, aSize = 0;
    if (!find_archive(sect, rawSize, imagebase, vaddr, &aOff, &aSize)) {
        printf("ERROR: no embedded archive found in .7zrt section\n");
        free(img);
        return 1;
    }
    /* Self-description marker (NUL-terminated ASCII, added by the packer). */
    {
        const char *mk = OAP_MARKER_TEXT;
        size_t mkl = strlen(mk);
        for (uint64_t p = 0; p + mkl <= rawSize; p++) {
            if (memcmp(sect + p, mk, mkl) == 0) {
                printf("Marker  : %s\n", sect + p);
                break;
            }
        }
    }

    const unsigned char *a = sect + aOff;
    uint64_t asize = aSize;
    unsigned char *decomp = NULL;

    if (asize >= 4 && memcmp(a, "7ZBA", 4) == 0) {
        printf("Format: 7ZBA (uncompressed archive, %llu bytes)\n",
               (unsigned long long)asize);
    } else if (asize >= 16 && memcmp(a, "7ZCL", 4) == 0) {
        uint64_t uncomp = (uint64_t)rd32(a + 4) | ((uint64_t)rd32(a + 8) << 32);
        uint32_t comp_len = rd32(a + 12);
        if (uncomp == 0 || uncomp > 0x20000000u || comp_len < 14 ||
            asize < 16 + (uint64_t)comp_len) {
            printf("ERROR: bad 7ZCL header (uncomp=%llu comp_len=%lu)\n",
                   (unsigned long long)uncomp, (unsigned long)comp_len);
            free(img);
            return 1;
        }
        printf("Format: 7ZCL (LZMA, %llu bytes uncompressed)\n",
               (unsigned long long)uncomp);
        decomp = (unsigned char *)malloc((size_t)uncomp);
        if (!decomp) {
            printf("ERROR: out of memory\n");
            free(img);
            return 1;
        }
        const unsigned char *blob = a + 16;
        SizeT destLen = (SizeT)uncomp;
        SizeT srcLen = (SizeT)(comp_len - 13);
        ELzmaStatus status = LZMA_STATUS_NOT_FINISHED;
        ISzAlloc alloc;
        alloc.Alloc = u_alloc;
        alloc.Free = u_free;
        SRes res = LzmaDecode(decomp, &destLen, blob + 13, &srcLen, blob, 5,
                              LZMA_FINISH_END, &status, &alloc);
        if (res != SZ_OK || (size_t)destLen != (size_t)uncomp) {
            printf("ERROR: LZMA decode failed (res=%d status=%d destLen=%lu)\n",
                   (int)res, (int)status, (unsigned long)destLen);
            free(decomp);
            free(img);
            return 1;
        }
        a = decomp;
        asize = (size_t)uncomp;
    } else {
        printf("ERROR: unknown archive magic in .7zrt section\n");
        free(img);
        return 1;
    }

    wmkdirs(outdir);
    long n = unpack_7zba(a, asize, outdir);
    if (n < 0) {
        printf("ERROR: malformed 7ZBA archive\n");
    } else {
        printf("Done: %ld file(s) written to ", n);
        print_w(outdir);
        printf("\n");
    }

    /* Embedded unpacker: '7ZPY' + len(u32) + UTF-8 bytes of
     * unpack_onramadv.py. First structurally valid hit wins (the blob's own
     * payload contains the literal '7ZPY' too, but it sits after the real
     * magic). */
    for (uint64_t p = 0; p + 8 <= rawSize; p++) {
        if (memcmp(sect + p, "7ZPY", 4) != 0) continue;
        uint32_t pyLen = rd32(sect + p + 4);
        if (pyLen == 0 || pyLen > 4u * 1024u * 1024u || p + 8 + pyLen > rawSize) continue;
        wchar_t upath[MAX_PATH * 4];
        _snwprintf(upath, MAX_PATH * 4, L"%s\\unpack_onramadv.py", outdir);
        upath[MAX_PATH * 4 - 1] = 0;
        FILE *fp = _wfopen(upath, L"wb");
        if (!fp) {
            printf("  FAILED to write embedded unpacker (err=%lu)\n", GetLastError());
        } else {
            fwrite(sect + p + 8, 1, pyLen, fp);
            fclose(fp);
            printf("  ");
            print_w(upath);
            printf(" (%u bytes, embedded unpacker)\n", (unsigned)pyLen);
        }
        break;
    }
    free(decomp);
    free(img);
    return n >= 0 ? 0 : 1;
}

/* CLI mode: unpack <container.exe> <outdir>. Called from WinMain. */
static int unpack_main(int argc, wchar_t **wargv) {
    if (argc < 2) {
        printf("usage: 7zboxgui unpack <container.exe> <outdir>\n");
        return 1;
    }
    return unpack_container_w(wargv[0], wargv[1]);
}

/* File menu: manually unpack an ONRAMADV container (extract the archive
 * embedded in its .7zrt section). */
static void do_unpackadv(void) {
    wchar_t container[MAX_PATH] = L"";
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g_hMain;
    ofn.lpstrFilter = L"Executable (*.exe)\0*.exe\0All files (*.*)\0*.*\0";
    ofn.lpstrFile = container;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    ofn.lpstrTitle = L"Select the ONRAMADV container to unpack";
    if (!GetOpenFileNameW(&ofn)) return;

    /* Ask for the output folder, starting in the container's directory. */
    wchar_t outdir[MAX_PATH] = L"";
    {
        wchar_t dir[MAX_PATH];
        wcscpy(dir, container);
        wchar_t *slash = wcsrchr(dir, L'\\');
        if (slash) *slash = 0; else wcscpy(dir, L".");
        BROWSEINFOW bi;
        memset(&bi, 0, sizeof bi);
        bi.hwndOwner = g_hMain;
        bi.lpszTitle = L"Select the output folder for the unpacked files";
        bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
        bi.pidlRoot = ILCreateFromPathW(dir);
        LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
        if (pidl) {
            if (!SHGetPathFromIDListW(pidl, outdir)) outdir[0] = 0;
            CoTaskMemFree(pidl);
        }
        if (bi.pidlRoot) CoTaskMemFree((LPVOID)bi.pidlRoot);
    }
    if (!outdir[0]) return; /* cancelled */

    /* Show progress in the Log tab, then run the CLI mode as a child. */
    TabCtrl_SetCurSel(g_hTab, 1);
    show_page(0);
    char **argv = (char **)malloc(sizeof(char *) * 3);
    if (!argv) return;
    argv[0] = dup_a(L"unpack");
    argv[1] = dup_a(container);
    argv[2] = dup_a(outdir);
    run_async(1, 3, argv);
}
/* ---- window procedure ---- */


static LRESULT CALLBACK WndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        /* Publish the handle before anything else: apply_lang() -> build_menu()
         * calls SetMenu(g_hMain, ...), and g_hMain is only assigned once
         * CreateWindowExW() returns, i.e. after this handler runs. Leaving it
         * NULL here made SetMenu() fail and the whole menu bar (language
         * switch, About) silently disappear. */
        g_hMain = h;
        INITCOMMONCONTROLSEX icc;
        icc.dwSize = sizeof icc;
        icc.dwICC = ICC_TAB_CLASSES | ICC_TREEVIEW_CLASSES;
        InitCommonControlsEx(&icc);

        /* Row 1: main exe */
        g_hLblMain = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE,
                      12, 16, 70, 20, h, NULL, g_hinst, NULL);
        g_hMainEdit = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                      86, 12, 490, 24, h, (HMENU)IDC_MAIN_EDIT, g_hinst, NULL);
        g_hBrowseMain = CreateWindowW(L"BUTTON", L"", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      584, 12, 92, 24, h, (HMENU)IDC_MAIN_BROWSE, g_hinst, NULL);
        /* Row 2: output */
        g_hLblOut = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE,
                      12, 48, 70, 20, h, NULL, g_hinst, NULL);
        g_hOutEdit = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                      86, 44, 490, 24, h, (HMENU)IDC_OUT_EDIT, g_hinst, NULL);
        g_hBrowseOut = CreateWindowW(L"BUTTON", L"", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      584, 44, 92, 24, h, (HMENU)IDC_OUT_BROWSE, g_hinst, NULL);
        /* Tabs */
        g_hTab = CreateWindowW(WC_TABCONTROLW, L"",
                      WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | TCS_TABS,
                      12, 78, 664, 412, h, (HMENU)IDC_TAB, g_hinst, NULL);
        {
            TCITEMW ti;
            memset(&ti, 0, sizeof ti);
            ti.mask = TCIF_TEXT;
            ti.pszText = (wchar_t *)L"Files";
            TabCtrl_InsertItem(g_hTab, 0, &ti);
            ti.pszText = (wchar_t *)L"Log";
            TabCtrl_InsertItem(g_hTab, 1, &ti);
        }
        /* Page 1: file list */
        g_hTree = CreateWindowW(WC_TREEVIEWW, L"",
                      WS_CHILD | WS_VISIBLE | WS_TABSTOP |
                      TVS_HASBUTTONS | TVS_HASLINES | TVS_LINESATROOT,
                      20, 110, 648, 286, h, (HMENU)IDC_TREE, g_hinst, NULL);
        {
            TVINSERTSTRUCT ti;
            memset(&ti, 0, sizeof ti);
            ti.hParent = TVI_ROOT;
            ti.hInsertAfter = TVI_FIRST;
            ti.item.mask = TVIF_TEXT;
            ti.item.pszText = (wchar_t *)L"7zBox Files";
            g_hRoot = TreeView_InsertItem(g_hTree, &ti);
        }
        DragAcceptFiles(g_hTree, TRUE);
        g_hHint = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE,
                      20, 400, 648, 18, h, (HMENU)IDC_HINT, g_hinst, NULL);
        g_hAdd = CreateWindowW(L"BUTTON", L"", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      20, 424, 92, 26, h, (HMENU)IDC_ADD, g_hinst, NULL);
        g_hEdit = CreateWindowW(L"BUTTON", L"", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      118, 424, 72, 26, h, (HMENU)IDC_EDIT, g_hinst, NULL);
        g_hRem = CreateWindowW(L"BUTTON", L"", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      196, 424, 72, 26, h, (HMENU)IDC_REMOVE, g_hinst, NULL);
        g_hOpts = CreateWindowW(L"BUTTON", L"", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      274, 424, 92, 26, h, (HMENU)IDC_OPTS, g_hinst, NULL);
        g_hClearAll = CreateWindowW(L"BUTTON", L"", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                      372, 424, 92, 26, h, (HMENU)IDC_CLEARALL, g_hinst, NULL);
        /* Page 2: log */
        g_hLog = CreateWindowW(L"EDIT", L"",
                      WS_CHILD | WS_BORDER | ES_MULTILINE |
                      ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                      20, 110, 648, 340, h, (HMENU)IDC_LOG, g_hinst, NULL);
        /* Bottom */
        g_hStatus = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT,
                      12, 498, 420, 18, h, (HMENU)IDC_STATUS, g_hinst, NULL);
        g_hPack = CreateWindowW(L"BUTTON", L"", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                      560, 492, 116, 30, h, (HMENU)IDC_PACK, g_hinst, NULL);
        /* Apply font */
        {
            HWND c = GetWindow(h, GW_CHILD);
            while (c) {
                SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
                c = GetWindow(c, GW_HWNDNEXT);
            }
        }
        apply_lang();
        show_page(1);
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        switch (id) {
        case IDC_MAIN_BROWSE: browse_main_exe(); return 0;
        case IDC_OUT_BROWSE:  browse_output();   return 0;
        case IDC_ADD:         btn_add();         return 0;
        case IDC_EDIT:        btn_edit();        return 0;
        case IDC_REMOVE:      btn_remove();      return 0;
        case IDC_OPTS:        open_options();    return 0;
        case IDC_CLEARALL:    btn_clear_all();   return 0;
        case IDC_PACK:        do_pack();         return 0;
        case IDM_SELMAIN:     browse_main_exe(); return 0;
        case IDM_SAVEAS:      browse_output();   return 0;
        case IDM_EXIT:        DestroyWindow(h);  return 0;
        case IDM_LANG_EN: case IDM_LANG_TW: case IDM_LANG_CN:
            g_lang = id - IDM_LANG_EN;
            apply_lang();
            return 0;
        case IDM_ADDFILE:   add_files_dialog(); return 0;
        case IDM_ADDFOLDER: add_folder_dialog(); return 0;
        case IDM_HELPUSE:   show_help();        return 0;
        case IDM_ABOUTBOX:  show_aboutbox();    return 0;
        case IDM_LICENSE:   show_license();     return 0;
        case IDM_UNPACKADV: do_unpackadv();     return 0;
        }
        return 0;
    }
    case WM_NOTIFY: {
        LPNMHDR nm = (LPNMHDR)lp;
        if (nm->hwndFrom == g_hTab && nm->code == TCN_SELCHANGE) {
            int sel = TabCtrl_GetCurSel(g_hTab);
            show_page(sel == 0);
            return 0;
        }
        break;
    }
    case WM_DROPFILES: {
        HDROP hd = (HDROP)wp;
        UINT n = DragQueryFileW(hd, 0xFFFFFFFF, NULL, 0);
        for (UINT i = 0; i < n; i++) {
            UINT len = DragQueryFileW(hd, i, NULL, 0);
            wchar_t *p = (wchar_t *)malloc(((size_t)len + 1) * sizeof(wchar_t));
            if (!p) continue;
            DragQueryFileW(hd, i, p, len + 1);
            const wchar_t *b = wcsrchr(p, L'\\');
            b = b ? b + 1 : p;
            tree_add_entry(b, p);
            free(p);
        }
        DragFinish(hd);
        return 0;
    }
    case WM_RUN_DONE: {
        int rc = (int)(intptr_t)wp;
        g_busy = 0;
        EnableWindow(g_hPack, TRUE);
        /* Switch to the log tab so failures are visible without hunting. */
        if (g_hTab) {
            TabCtrl_SetCurSel(g_hTab, 1);
            show_page(0);
        }
        /* Read the captured output file and append it to the log. */
        wchar_t logp[MAX_PATH];
        a2w(logp, MAX_PATH, g_logpath);
        FILE *fp = _wfopen(logp, L"rb");
        wchar_t hdr[160];
        swprintf(hdr, 160, L"\r\n--- %s (exit %d) ---\r\n",
                 rc == 0 ? L"OK" : L"FAILED", rc);
        log_append(hdr);
        if (fp) {
            /* Read up to 64 KiB so large packer traces are not silently dropped. */
            char abuf[1024 * 64];
            wchar_t buf[1024 * 64];
            size_t got = fread(abuf, 1, sizeof abuf - 1, fp);
            abuf[got] = 0;
            fclose(fp);
            if (got) {
                /* Child may write UTF-8 (our breadcrumbs) or ACP (CRT printf).
                 * Try UTF-8 first; fall back to ACP. */
                int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                            abuf, (int)got, buf,
                                            (int)(sizeof buf / sizeof buf[0]) - 1);
                if (n <= 0)
                    n = MultiByteToWideChar(CP_ACP, 0, abuf, (int)got, buf,
                                            (int)(sizeof buf / sizeof buf[0]) - 1);
                if (n < 0) n = 0;
                buf[n] = 0;
                log_append(buf);
                if (got == sizeof abuf - 1)
                    log_append(L"\r\n… (log truncated)\r\n");
            } else if (rc != 0) {
                log_append(L"(packer produced no output — see child exit code)\r\n");
            }
        } else {
            wchar_t miss[MAX_PATH + 64];
            swprintf(miss, MAX_PATH + 64,
                     L"(cannot open capture log: %s)\r\n", logp);
            log_append(miss);
        }
        /* Keep the log file for debugging (named ..._keep). */
        {
            wchar_t keep[MAX_PATH];
            swprintf(keep, MAX_PATH, L"%s_keep", logp);
            MoveFileW(logp, keep);
        }
        set_status(rc == 0 ? S(S_DONE) : S(S_FAILED));
        return 0;
    }
    case WM_DESTROY:
        tree_clear_all();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

/* ---- entry point ---- */

/* Re-bind CRT stdin/stdout/stderr to the OS standard handles. Required when
 * this -mwindows EXE is launched as a packer child with STARTF_USESTDHANDLES:
 * without this, printf/fprintf silently discard output and the GUI log is
 * empty even though packing failed. */
static void gui_cli_bind_stdio(void) {
    HANDLE ho = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE he = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE hi = GetStdHandle(STD_INPUT_HANDLE);
    int fd_out = -1;

    if (ho != NULL && ho != INVALID_HANDLE_VALUE) {
        HANDLE dup = INVALID_HANDLE_VALUE;
        if (DuplicateHandle(GetCurrentProcess(), ho, GetCurrentProcess(), &dup,
                            0, FALSE, DUPLICATE_SAME_ACCESS)) {
            fd_out = _open_osfhandle((intptr_t)dup, _O_APPEND | _O_WRONLY);
        } else {
            fd_out = _open_osfhandle((intptr_t)ho, _O_APPEND | _O_WRONLY);
        }
        if (fd_out >= 0) _dup2(fd_out, 1);
    }
    if (he != NULL && he != INVALID_HANDLE_VALUE) {
        if (he == ho) {
            _dup2(1, 2);
        } else {
            HANDLE dup = INVALID_HANDLE_VALUE;
            int fd = -1;
            if (DuplicateHandle(GetCurrentProcess(), he, GetCurrentProcess(), &dup,
                                0, FALSE, DUPLICATE_SAME_ACCESS))
                fd = _open_osfhandle((intptr_t)dup, _O_APPEND | _O_WRONLY);
            else
                fd = _open_osfhandle((intptr_t)he, _O_APPEND | _O_WRONLY);
            if (fd >= 0) _dup2(fd, 2);
        }
    }
    if (hi != NULL && hi != INVALID_HANDLE_VALUE) {
        HANDLE dup = INVALID_HANDLE_VALUE;
        int fd = -1;
        if (DuplicateHandle(GetCurrentProcess(), hi, GetCurrentProcess(), &dup,
                            0, FALSE, DUPLICATE_SAME_ACCESS))
            fd = _open_osfhandle((intptr_t)dup, _O_RDONLY);
        else
            fd = _open_osfhandle((intptr_t)hi, _O_RDONLY);
        if (fd >= 0) _dup2(fd, 0);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
}

int WINAPI WinMain(HINSTANCE hinst, HINSTANCE prev, LPSTR cmd, int show) {
    (void)prev;
    (void)cmd;
    g_hinst = hinst;

    /* CLI pass-through: if arguments were given, behave like the 7zbox CLI
     * (7zboxgui64.exe pack ... / info ...). For "pack" with no --loader, the
     * embedded loader matching the main EXE's bitness is used, so the single
     * EXE is fully self-contained from the command line too. */
    {
        int wargc = 0;
        LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
        if (wargv && wargc > 1) {
            if (_wcsicmp(wargv[1], L"unpack") == 0) {
                int rc = unpack_main(wargc - 2, wargv + 2);
                LocalFree(wargv);
                return rc;
            }
            /* -mwindows EXEs do not attach CRT stdio to STARTUPINFO handles
             * unless we re-bind them; without this the GUI child writes
             * nothing and the 記錄 tab stays blank on failure. */
            gui_cli_bind_stdio();
            setup_embedded_7z();
            int is_pack = (wargc > 1 && _wcsicmp(wargv[1], L"pack") == 0);
            int has_loader = 0, has_onramadv = 0;
            for (int i = 2; i < wargc; i++) {
                if (_wcsicmp(wargv[i], L"--loader") == 0) has_loader = 1;
                if (_wcsicmp(wargv[i], L"--onramadv") == 0 ||
                    _wcsicmp(wargv[i], L"--onramadv-runtime") == 0)
                    has_onramadv = 1;
            }
            wchar_t eldr[MAX_PATH];
            eldr[0] = 0;
            int extra = 0;
            /* ONRAMADV does not use the external loader; do not auto-inject one. */
            if (is_pack && !has_loader && !has_onramadv && wargc > 2) {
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

    HICON hIcon = LoadIconW(hinst, MAKEINTRESOURCEW(100));

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.hIcon = hIcon;
    wc.lpszClassName = L"7zBoxGuiWindow";
    if (!RegisterClassW(&wc)) return 1;

    g_hMain = CreateWindowExW(0, wc.lpszClassName, L"7zBox",
                              WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                              CW_USEDEFAULT, CW_USEDEFAULT, 700, 570,
                              NULL, NULL, hinst, NULL);
    if (!g_hMain) return 1;
    if (hIcon) {
        SendMessageW(g_hMain, WM_SETICON, ICON_BIG, (LPARAM)hIcon);
        SendMessageW(g_hMain, WM_SETICON, ICON_SMALL, (LPARAM)hIcon);
    }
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
