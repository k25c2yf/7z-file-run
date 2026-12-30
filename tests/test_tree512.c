/*
 * test_tree512.c — standalone verification of the gui.c 512-entry cap fix.
 *
 * Includes the real gui.c (its WinMain renamed) so we exercise the ACTUAL
 * tree_add_entry / tree_collect code and the exact count+malloc+collect
 * sequence used by do_pack(). Creates a real (hidden) TreeView control,
 * inserts 640 entries (the user's real-world folder size, well past the old
 * 512 cap), then collects and verifies nothing is dropped.
 *
 * Build (host, from the repo root):
 *   x86_64-w64-mingw32-gcc -O2 -mconsole -o test_tree512.exe tests/test_tree512.c \
 *       onramadv/lzma/LzmaDec.c -lcomdlg32 -lshell32 -lgdi32 -luser32 \
 *       -lole32 -lcomctl32 -luxtheme
 *
 * Exit code 0 = all checks passed.
 */
#define WinMain gui_real_WinMain
#include "../gui.c"
#undef WinMain

/* gui.c already pulled in windows.h / commctrl.h / stdio.h / stdlib.h / wchar.h */

static int failures = 0;
#define CHECK(cond, msg) do { \
    if (cond) { wprintf(L"[PASS] %s\n", msg); } \
    else { wprintf(L"[FAIL] %s\n", msg); failures++; } \
} while (0)

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    HINSTANCE hinst = GetModuleHandleW(NULL);

    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_TREEVIEW_CLASSES;
    InitCommonControlsEx(&icc);

    /* Hidden parent window to host the TreeView. */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = hinst;
    wc.lpszClassName = L"ZBoxTestParent";
    RegisterClassW(&wc);
    HWND parent = CreateWindowExW(0, L"ZBoxTestParent", L"", WS_OVERLAPPED,
                                  0, 0, 0, 0, NULL, NULL, hinst, NULL);

    /* Real TreeView control (hidden), same style flags gui.c uses. */
    g_hTree = CreateWindowExW(0, WC_TREEVIEWW, L"",
                              WS_CHILD | TVS_HASBUTTONS | TVS_HASLINES,
                              0, 0, 200, 200, parent, NULL, hinst, NULL);

    /* Root item, exactly as gui.c creates it. */
    {
        TVINSERTSTRUCT ti;
        memset(&ti, 0, sizeof ti);
        ti.hParent = TVI_ROOT;
        ti.hInsertAfter = TVI_FIRST;
        ti.item.mask = TVIF_TEXT;
        ti.item.pszText = (wchar_t *)L"7zBox Files";
        g_hRoot = TreeView_InsertItem(g_hTree, &ti);
    }

    /* Insert 640 entries via the real tree_add_entry (user's folder size). */
    const int N = 640;
    for (int i = 0; i < N; i++) {
        wchar_t vpath[260], src[MAX_PATH * 2];
        swprintf(vpath, 260, L"file_%04d.txt", i);
        swprintf(src, MAX_PATH * 2, L"C:\\testdir\\file_%04d.txt", i);
        tree_add_entry(vpath, src);
    }

    /* --- Replicate do_pack()'s count + malloc + tree_collect sequence --- */
    int count = 0;
    for (HTREEITEM c = TreeView_GetChild(g_hTree, g_hRoot); c;
         c = TreeView_GetNextSibling(g_hTree, c))
        count++;

    CHECK(count == N, L"count loop sees all 640 tree entries");

    wchar_t (*vp)[260] = (wchar_t (*)[260])malloc((size_t)count * sizeof *vp);
    wchar_t (*src2)[MAX_PATH * 2] =
        (wchar_t (*)[MAX_PATH * 2])malloc((size_t)count * sizeof *src2);
    CHECK(vp && src2, L"malloc for count entries succeeds");
    if (!vp || !src2) { free(vp); free(src2); return 1; }

    int n = tree_collect(vp, src2, count);
    CHECK(n == N, L"tree_collect returns all 640 (old code capped at 512)");

    /* Verify first / last / past-cap entries survived intact. */
    CHECK(n > 0 && wcscmp(vp[0], L"file_0000.txt") == 0, L"first entry vpath correct");
    CHECK(n > 0 && wcscmp(src2[0], L"C:\\testdir\\file_0000.txt") == 0, L"first entry src correct");
    CHECK(n > 512 && wcscmp(vp[600], L"file_0600.txt") == 0, L"entry 600 (past old 512 cap) present");
    CHECK(n == N && wcscmp(vp[N - 1], L"file_0639.txt") == 0, L"last entry (639) vpath correct");
    CHECK(n == N && wcscmp(src2[N - 1], L"C:\\testdir\\file_0639.txt") == 0, L"last entry (639) src correct");

    free(vp);
    free(src2);
    CHECK(1, L"free(vp)/free(src) completed without crash");

    wprintf(failures == 0 ? L"\nALL TESTS PASSED\n" : L"\n%d TEST(S) FAILED\n", failures);
    return failures == 0 ? 0 : 1;
}
