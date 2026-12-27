#include <windows.h>
int main(void){
    HANDLE h = CreateFileW(L"t2_self.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if(h != INVALID_HANDLE_VALUE){ DWORD w; WriteFile(h,"self",4,&w,NULL); CloseHandle(h); }
    return 0;
}
