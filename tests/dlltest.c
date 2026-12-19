/* dlltest.exe - 7zBox same-dir DLL dependency test.
 *
 * Loads "helper.dll" by bare name (no path), which forces Windows to use the
 * default DLL search order. The first place it looks is the directory of the
 * running EXE. Under 7zBox the EXE runs as __7zbox_main.exe inside the
 * extracted <stem>_data folder, so helper.dll must have been extracted there
 * too (i.e. packed together with the EXE) for this to succeed.
 *
 * Shows a MessageBox with the result (visible via RustDesk) and returns a
 * process exit code (0 = PASS).
 */
#include <windows.h>
#include <stdio.h>

typedef int (__cdecl *MUL_FN)(int, int);
typedef int (__cdecl *VER_FN)(void);

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmd, int nShow)
{
    char msg[512];
    HMODULE h = LoadLibraryA("helper.dll");

    if (!h) {
        DWORD e = GetLastError();
        wsprintfA(msg,
            "7zBox DLL dependency test\r\n\r\n"
            "LoadLibraryA(\"helper.dll\") FAILED\r\n"
            "GetLastError = %lu\r\n\r\n"
            "helper.dll was NOT found next to the EXE.\r\n"
            "(It must be packed into the container so it lands in the data folder.)",
            e);
        MessageBoxA(NULL, msg, "7zBox DLL test", MB_OK | MB_ICONERROR);
        return 1;
    }

    MUL_FN mul = (MUL_FN)GetProcAddress(h, "helper_multiply");
    VER_FN ver = (VER_FN)GetProcAddress(h, "helper_version");
    if (!mul || !ver) {
        MessageBoxA(NULL, "GetProcAddress failed (helper_multiply / helper_version).",
                    "7zBox DLL test", MB_OK | MB_ICONERROR);
        return 2;
    }

    int r = mul(6, 7);
    int v = ver();
    int ok = (r == 42 && v == 42);

    wsprintfA(msg,
        "7zBox DLL dependency test\r\n\r\n"
        "helper.dll loaded from the SAME directory as the EXE.\r\n"
        "helper_multiply(6,7) = %d\r\n"
        "helper_version()     = %d\r\n\r\n"
        "%s",
        r, v, ok ? "PASS" : "FAIL");
    MessageBoxA(NULL, msg, "7zBox DLL test", MB_OK | MB_ICONINFORMATION);

    return ok ? 0 : 3;
}
