#include <windows.h>
int main(void){
    char buf[64];
    DWORD n = 0;
    HANDLE h = CreateFileW(L"virt.txt", GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if(h != INVALID_HANDLE_VALUE){
        ReadFile(h, buf, sizeof(buf) - 1, &n, NULL);
        CloseHandle(h);
    }
    if(n >= sizeof(buf)) n = sizeof(buf) - 1;
    buf[n] = 0;
    HANDLE o = CreateFileW(L"t3_out.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if(o != INVALID_HANDLE_VALUE){
        DWORD w = 0;
        if(n == 0){
            WriteFile(o, "FAIL\r\n", 6, &w, NULL);
        }else{
            WriteFile(o, buf, n, &w, NULL);
        }
        CloseHandle(o);
    }
    return n ? 0 : 1;
}
