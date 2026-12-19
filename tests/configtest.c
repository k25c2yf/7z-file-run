/* configtest.c - 7zBox config-file access test.
 * Reads config.ini from the EXE's own directory, shows its content,
 * then writes a new value back. Verifies config read/write under 7zBox.
 * Build (32-bit): i686-w64-mingw32-gcc -O2 -static -o configtest.exe configtest.c
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static void exe_dir(char *out, size_t cap)
{
    char path[MAX_PATH];
    GetModuleFileNameA(NULL, path, MAX_PATH);
    /* truncate to last backslash */
    char *p = strrchr(path, '\\');
    if (p) {
        size_t n = (size_t)(p - path + 1);
        if (n >= cap) n = cap - 1;
        memcpy(out, path, n);
        out[n] = 0;
    } else {
        snprintf(out, cap, ".\\");
    }
}

int WINAPI WinMain(HINSTANCE h, HINSTANCE prev, LPSTR cmd, int show)
{
    (void)h; (void)prev; (void)cmd; (void)show;
    char dir[MAX_PATH];
    char cfg[MAX_PATH];
    char line[512];
    char msg[1024];

    exe_dir(dir, sizeof(dir));
    snprintf(cfg, sizeof(cfg), "%sconfig.ini", dir);

    FILE *f = fopen(cfg, "r");
    if (f) {
        if (fgets(line, sizeof(line), f)) {
            size_t n = strlen(line);
            while (n && (line[n-1]=='\n' || line[n-1]=='\r' || line[n-1]==' ')) line[--n]=0;
            snprintf(msg, sizeof(msg),
                "7zBox config test\r\n\r\nEXE dir: %s\r\n\r\nREAD config.ini OK:\r\n  %s\r\n\r\nNow writing new value...",
                dir, line);
        } else {
            snprintf(msg, sizeof(msg),
                "7zBox config test\r\n\r\nEXE dir: %s\r\n\r\nconfig.ini exists but is EMPTY.", dir);
        }
        fclose(f);
    } else {
        snprintf(msg, sizeof(msg),
            "7zBox config test\r\n\r\nEXE dir: %s\r\n\r\nREAD config.ini FAILED (err %lu).",
            dir, GetLastError());
    }
    MessageBoxA(NULL, msg, "7zBox config test", MB_OK | MB_ICONINFORMATION);

    /* write a new value */
    f = fopen(cfg, "w");
    if (f) {
        fprintf(f, "last_run=written_by_configtest\r\n");
        fclose(f);
    }
    return 0;
}