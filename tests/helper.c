/* helper.dll - a tiny companion DLL for the 7zBox same-dir DLL dependency test.
 * Exports two functions that dlltest.exe loads via LoadLibraryA("helper.dll").
 */
#include <windows.h>

__declspec(dllexport) int __cdecl helper_multiply(int a, int b)
{
    return a * b;
}

__declspec(dllexport) int __cdecl helper_version(void)
{
    return 42;
}
