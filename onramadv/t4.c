#include <windows.h>

/* Full-path probe test: build "<exeDir>\sub\inner.txt" from our own module
 * path and read it. The archive stores the relative name "sub\inner.txt", so
 * the basename fallback (inner.txt) cannot match it - only the full-path
 * match (strip exeDir prefix) can. Control (unboxed) must FAIL because there
 * is no "sub" folder next to the EXE. */
int main(void){
    wchar_t exePath[520];
    DWORD n = GetModuleFileNameW(NULL, exePath, 520);
    if(n == 0 || n >= 520) return 2;

    /* index of the last separator; exeDir = exePath[0..slash-1] (no trailing sep) */
    DWORD slash = 0;
    for(DWORD j=0; j<n; j++) if(exePath[j]==L'\\' || exePath[j]==L'/') slash = j;
    if(slash == 0) return 3;

    wchar_t probe[600];
    DWORD p = 0;
    for(DWORD j=0; j<slash; j++) probe[p++] = exePath[j];
    const wchar_t *tail = L"\\sub\\inner.txt";
    while(*tail) probe[p++] = *tail++;
    probe[p] = 0;

    char buf[64];
    DWORD rd = 0;
    HANDLE h = CreateFileW(probe, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if(h != INVALID_HANDLE_VALUE){
        ReadFile(h, buf, sizeof(buf)-1, &rd, NULL);
        CloseHandle(h);
    }
    if(rd >= sizeof(buf)) rd = sizeof(buf)-1;
    buf[rd] = 0;

    HANDLE o = CreateFileW(L"t4_out.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if(o != INVALID_HANDLE_VALUE){
        DWORD w = 0;
        if(rd == 0) WriteFile(o, "FAIL\r\n", 6, &w, NULL);
        else        WriteFile(o, buf, rd, &w, NULL);
        CloseHandle(o);
    }
    return rd ? 0 : 1;
}
