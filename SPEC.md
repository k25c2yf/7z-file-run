# 7zBox — Enigma Virtual Box 型 EXE 打包器 v1 Spec

日期：2026-12-12（設計決定已由使用者全部拍板）
狀態：spec 定稿、未開工

---

## 1. 定位

將「資料夾入面嘅軟件」變成**單一 EXE**：

- 採用 **7z 高壓縮**（LZMA2）
- 支援 **x86 同 x64** 目標程式
- 執行時提供**虛擬檔案系統**（唔使解壓去 temp）
- 寫入**回流去真實磁碟**
- 輸出 EXE 可以被 **7-Zip 直接開啟**（同 SFX 一樣由尾部 signature 識別）

無加密、無保護功能（呢啲係 Enigma Protector 嘅範圍，唔係本工具目標）。

## 2. 已拍板決定（2026-12-12）

| # | 問題 | 決定 |
|---|------|------|
| ① | 目標定位 | **通用工具**（唔限 BGI mod）；資料夾→單一 EXE；7z 高壓縮；**x86＋x64 都支援** |
| ② | 7z solid | **non-solid**（每檔獨立 offset、on-the-fly 即讀、無首次啟動解壓） |
| ③ | 虛擬路徑規則 | **v1 只做 `%DEFAULT FOLDER%` 相對映射**（資料夾掛做 app 目錄）；絕對路徑／磁碟機映射留 v2 |
| ④ | 寫入回流 | **全部寫入落地做 default**；「退出時刪除」做可選 flag（開＝改動用完即棄） |
| ⑤ | 虛擬登錄檔 | **v1 唔做**（EVB 嗰五個 root 留作 v2 清單） |

## 3. Container 格式

```
┌─────────────────────────┐
│ 原始 PE（主程式，不改）    │  ← loader 由 PE headers 計出 pe_end
├─────────────────────────┤
│ [metadata block 512B]   │  ← 一定喺 pe_end（loader 确定性搵到）
├─────────────────────────┤
│ [trailing data]         │  ← 原 exe 喺 PE image 之後嘅 bytes（如有）原樣保留
├─────────────────────────┤
│ [7z overlay]            │  ← non-solid 7z archive，結尾係 EOF
│   signature: 37 7A BC AF 27 1C
│   每個 entry 有獨立 data offset → on-the-fly 解壓
└─────────────────────────┘
```

- metadata block（512B）：magic `7ZBX`、version、flags（bit0=delete_on_exit）、mapping rule、pe_end、archive offset、archive size。
- 7-Zip 兼容性已實測（2026-12-13，7-Zip 23.01）：PE+7z、PE+meta+7z 兩種擺法都開到；archive 結尾係 EOF 係 7-Zip 最熟嘅 SFX 佈局。
- **修改檔案流程（v1 可接受）**：7-Zip 開 EXE 改檔 → 重新打包（offset 移位，做唔到 in-place 改）。

## 4. 執行時架構

```
7zBox.exe (輸出)
 ├─ loader stub（同目標同 bitness）
 │   1. 定位尾部 7z overlay（由檔尾搵 signature）
 │   2. 載入對應 bitness 嘅 hook DLL（內嵌兩份：x86／x64）
 │   3. 注入／映射 hook DLL 去主程式位址空間
 │   4. 將控制權交返俾原主程式 entry point
 └─ 原主程式（被 hook）
```

- **Hook library 分兩份**（x86／x64），打包時按目標 bitness 嵌入對應嗰份；container 入面可以两份都收（支援「Share to processes of any platforms」嗰類場景留 v2）。
- **必 hook 嘅 API（v1 最低限度）**：
  - `CreateFileW/A`、`CreateFile2`
  - `FindFirstFileW/A`、`FindNextFileW/A`、`FindFirstExW/A`
  - `GetFileAttributesW/A/ExW/A`
  - `DeleteFileW/A`、`MoveFileW/A`、`CopyFileW/A`（寫入回流需要）
  - `GetTempPath` 類唔處理（v1）
- **實作**：C ＋ LZMA SDK（public domain）＋ MinHook。
- **已知盲點（寫入文件）**：直接行 native syscall（`NtCreateFile`）嘅程式 hook 唔到；`CreateFileMapping`＋`MapViewOfSection`（DLL 載入路徑）v1 先用「executable 映射去 temp」應付（EVB「MAP 可執行文件使用臨時文件」同款），完整 section 物件虛擬化留 v2。

## 5. 虛擬路徑規則（v1）

- 唯一規則：**所選資料夾掛做 `%DEFAULT FOLDER%`**＝主程式所在目錄（相對映射）。
- 虛擬檔路徑解析：`<app dir>\<相對於所選資料夾嘅路徑>` → 先查 override dir（真實磁碟）→ 再查 7z overlay。
- 唔支援：絕對路徑映射、磁碟機代號映射、per-file 虚拟化開關（EVB「文件选项」嗰三個 checkbox）→ v2。

## 6. 寫入回流（v1）

- **Default：全部寫入落地**。任何 write／create／delete／rename 對虛擬路徑嘅操作：
  - 讀：override dir 有就用真實檔，冇就先從 7z 解壓到 override dir 再操作（copy-on-write 粒度＝整個檔案，non-solid 之下逐檔解壓好快）。
  - 寫／建：直接寫入 override dir。
  - 刪：override dir 有就刪真實檔；淨係虛擬 base 入面有嘅，喺 override dir 寫一個 tombstone（或 v1 簡化：解壓出嚟先刪）。
- **Override dir 位置**：`<EXE名>_data\`（放 EXE 隔離，跟 `%DEFAULT FOLDER%` 语义一致）。
- **「退出時刪除」flag**：開＝程式結束時清走 override dir 入面由本次執行產生嘅檔（還原原貌）；關（default）＝留低。
- **「ONRAM」flag（`--onram`，metadata bit 1）**：開＝打包嘅鬆散檔唔解壓落碟，loader 解壓入記憶體、寫成暫存 payload（`%TEMP%\7zbox_ram_<pid>.bin`），注入嘅 hook DLL 由記憶體供應讀取（EVB 風格，exeDir 保持乾淨）；關（default）＝照舊解壓去 `_data`。主程式 `__7zbox_main.exe` 始終要落地先啟動到。限制：payload 唔可以太大（成個解壓結果要放得落 RAM），程式結束先刪暫存檔。

## 7. 介面

- **CLI 先行**（`7zbox pack <main.exe> <folder> -o <out.exe> [--delete-on-exit] [--onram]`），GUI 後做。
- GUI 參考 EVB 佈局（使用者已貼截圖）：主程式／輸出檔兩個欄位＋檔案樹＋執行按鈕；v1 GUI 只需要「選資料夾＋選輸出＋退出時刪除 checkbox」三樣。

## 8. MVP 開工次序

1. **M1 — container 格式＋CLI pack** ✅ **完成（2026-12-13）**：`src/7zbox.c`＋`src/build.sh`。實測：pack 兩個 exe（包括有 10432 bytes trailing data 嘅 `enigmavb.exe`）、`7zbox info` consistency OK、7-Zip 開到輸出（`7z t` 通過）、Wine smoke test `packed.exe` 行到。
2. **M2 — loader stub＋container 格式升級** 🔨 **進行中（2026-12-13）**：
   - ✅ Loader stub 源碼 `src/loader.cpp`（C＋LZMA SDK 26.06）：喺 EXE 度行、搵 meta、抽 archive 去 `<EXE_stem>_data\`、執行目標、等佢行完、propagate exit code、optional cleanup。
   - ✅ Packer 升級 `src/7zbox.c`：加 `--loader <path>` 參數；loader stub 做外層 PE；原主程式嵌入 7z archive 做 `__7zbox_main.exe`。
   - ✅ Container 格式驗證（dev box）：pack＋info＋extract 全部通過；4 個檔包括 CJK 檔名同 `__7zbox_main.exe` 全部 MATCH。
   - ✅ Build scripts：`src/build_loader.sh`（dev box Linux）、`src/build_loader.bat`（host Windows x64/x86）、`src/build_packer.bat`（host Windows）。
   - ❌ Host 編譯未測試（用戶要喺 Windows host 行 `build_loader.bat` ＋ `build_packer.bat`）。
   - ❌ 端到端測試未做（用戶要 pack 一個真 exe、行個 packed exe、驗證佢解壓同執行）。
   - **已知限制**：loader 將 data directory 喺 `<EXE_stem>_data\`（EXE 隔離）。如果 EXE 喺唯讀目錄（例：Program Files），loader 無權建立 data directory → 會失敗。M3 加 fallback 去 `%TEMP%` 或 `%LOCALAPPDATA%`。
3. **M3 — 寫入回流＋data directory fallback**：create／write／delete／rename redirect 去 override dir＋copy-on-write；data directory 唯讀時 fallback 去 `%LOCALAPPDATA%`。
4. **M4 — x86 hook DLL**（同一套原始碼、第二個 build）。
5. **M5 — 「退出時刪除」flag＋GUI**。
6. **驗收**：用 `unmei_UTF8_FDX.exe`（BGI）做端到端 test case；本機 Wine 9.0 做初步兼容性測試。

### M1 開發踩坑記錄（Linux dev box）
- 呢部機嘅 gcc-13 標準 include／lib 目錄係**相對路徑** `../lib/gcc/...`，由 cwd 解析 → 喺 `/home/...` 下 compile 會「搵唔到 stddef.h／crtbeginS.o」。解法：`-B/usr/lib/gcc/x86_64-linux-gnu/13/ -idirafter .../include`＋`COMPILER_PATH=/usr/libexec/gcc/x86_64-linux-gnu/13:/usr/bin`（cc1 喺 `/usr/libexec/` 而唔係 `/usr/lib/`）。已寫入 `build.sh`。
- 7z CLI 會自動幫輸出檔加 `.7z` 后缀 → packer 要自己計個 `.7z` 路徑。
- 原 exe 可能有 trailing data（PE image 之後）→ meta 一定要喺 pe_end、trailing 保留喺 meta 之後，先至 loader 同原程式都食得。

## 9. 非目標（v1 明確唔做）

- 虛擬登錄檔
- 加密
- 絕對路徑／磁碟機映射
- COM／ActiveX 免註冊虛擬化
- 子進程共享虛擬系統（child process 繼承）
- 完整 section object 虛擬化（`CreateFileMapping` 全套）
- 保護／anti-debug（Enigma Protector 範圍）
