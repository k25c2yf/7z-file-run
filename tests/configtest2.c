/* configtest2.c - probe where a config file is reachable under 7zBox.
 * Reports CWD + EXE dir, then tries to read config.ini from:
 *   (a) EXE dir, (b) CWD, (c) "..\config.ini" (sibling of data dir = outside).
 * Build: i686-w64-mingw32-gcc -O2 -static -o configtest2.exe configtest2.c
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int try_read(const char *label, const char *path, char *out, size_t cap)
{
    FILE *f = fopen(path, "r");
    if (!f) { snprintf(out, cap, "%s: NOT FOUND (%s)", label, path); return 0; }
    char line[256];
    if (fgets(line, sizeof(line), f)) {
        size_t n = strlen(line);
        while (n && (line[n-1]=='\n'||line[n-1]=='\r')) line[--n]=0;
        snprintf(out, cap, "%s: OK -> %s", label, line);
    } else {
        snprintf(out, cap, "%s: exists but EMPTY (%s)", label, path);
    }
    fclose(f);
    return 1;
}

int WINAPI WinMain(HINSTANCE h, HINSTANCE p, LPSTR cmd, int show)
{
    (void)h;(void)p;(void)cmd;(void)show;
    char cwd[MAX_PATH], exe[MAX_PATH], dir[MAX_PATH];
    char a[300], b[300], c[300], msg[1200];
    GetCurrentDirectoryA(MAX_PATH, cwd);
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    char *bs = strrchr(exe, '\\');
    if (bs) { size_t n = bs - exe + 1; if (n >= sizeof(dir)) n = sizeof(dir)-1; memcpy(dir, exe, n); dir[n]=0; }
    else strcpy(dir, ".\\");

    char pexe[MAX_PATH], pcwd[MAX_PATH], ppar[MAX_PATH];
    snprintf(pexe, sizeof(pexe), "%sconfig.ini", dir);
    snprintf(pcwd, sizeof(pcwd), "%sconfig.ini", cwd);
    snprintf(ppar, sizeof(ppar), "%s..\\config.ini", dir);

    try_read("(a) EXE-dir ", pexe, a, sizeof(a));
    try_read("(b) CWD     ", pcwd, b, sizeof(b));
    try_read("(c) parent  ", ppar, c, sizeof(c));

    snprintf(msg, sizeof(msg),
        "7zBox config reachability probe\r\n\r\n"
        "CWD  = %s\r\nEXE dir = %s\r\n\r\n%s\r\n%s\r\n%s",
        cwd, dir, a, b, c);
    MessageBoxA(NULL, msg, "7zBox config probe", MB_OK | MB_ICONINFORMATION);
    return 0;
}