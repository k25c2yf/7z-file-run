# 7zBox

[English](README.md) | **繁體中文**

一個 Windows 應用程式嘅單檔打包器，概念上近似 Enigma Virtual Box／MoleBox：將成個程式資料夾包成**一個自包含嘅 EXE**，將高壓縮嘅 7z payload 附加喺 PE 檔尾。

- **Container 結構：** `[PE][meta @ pe_end][trailing data][7z archive @ EOF]`
  ——7z archive 係一個真正有效嘅 7z 檔、附加喺檔案最尾，所以 7-Zip 本身可以直接開啟同列出 container 入面嘅內容。
- **壓縮：** non-solid 7z（LZMA2），預設 level 7（可用 `--level 0..9` 調整）。
- **兩種模式：**
  - *Disk mode* ——loader 將 payload 抽到 container EXE 隔離嘅 `<stem>_data\` 資料夾，再喺度執行主程式。
  - *ONRAM mode*（`--onram`）——零磁碟足跡：payload 直接經注入嘅 VFS hook DLL 由記憶體服務；只有主 EXE 會短暫寫到磁碟、喺程式退出時刪除。
  - *抽檔行為*（`--extract once|always|hash`、disk mode）：`once`（預設）淨係喺 data dir 缺失時先抽；`always` 每次重抽；`hash` 逐檔比對 size＋CRC32、吻合就跳過。
- **ONRAM-adv prototype**（`onramadv/`、實驗性）：EVB 型單 container in-process model——runtime 經 TLS callback 注入、喺原 entry point 行之前由記憶體服務 payload（零解壓、零 child process）。封包入面嘅 DLL 若出現喺主程式靜態匯入表，會延後到 hook 就緒後再由暫存檔 LoadLibrary（EVB 同款），所以 64-bit 如 Firefox 可以把 `mozglue.dll` 一齊包入去。支援 PE32／PE32+（x86／x64）。Container 係自我描述嘅：每個 container 都內嵌一個指向呢個 repo 嘅 marker，以及 unpacker 嘅 Python 副本（`unpack`／`7zboxgui unpack` 會連 payload 一齊抽出佢）。見 `onramadv/`。
- **VFS hook**（Windows）：一個建基於 MinHook 嘅 DLL、注入到被打包嘅程式入面，將檔案開啟操作導向記憶體入面嘅 payload——程式讀數據檔時完全唔使碰磁碟。
- **Icon：** packer 會將主 EXE 嘅 `RT_ICON`／`RT_GROUP_ICON` 同 manifest 注入 container 自己嘅 `.rsrc`，Explorer 會喺 container EXE 上面顯示程式 icon。
- **位元數：** x86 同 x64 都支援（hook DLL 必須同被打包程式嘅位元數一致；loader 會將對應嘅 hook DLL 嵌入做 `RT_RCDATA`）。

## 已知限制

- **保護殼／完整性檢查主程式**（VMProtect、Themida 等同類）**不支援**。封包會改 PE（加 section、TLS callback），保護殼當篡改然後退出——Enigma Virtual Box 都會中招。已確認例子：DiskGenius 6.x。
- ONRAM-adv 仍屬實驗性；唔係特別需要 in-process model 就用 disk／ONRAM。

## 用法

```
7zbox64.exe pack <main.exe> <folder> -o <output.exe> [--loader <loader.exe>] [--onram] [--level N] [--delete-on-exit] [--no-aslr] [--extract once|always|hash]
7zbox64.exe info <container.exe>
```

Packer 係呼叫 7-Zip CLI 工作（`7z.exe` 必須喺 `PATH` 度）。

## 編譯

### Windows（host）

需要 MinGW-w64（x64＋32-bit）同 LZMA SDK 26.06、解壓到 `%USERPROFILE%\lzma2606`（確實檔案清單見 `build_loader.bat`）。

```bat
build_packer.bat x64      REM -> 7zbox64.exe（packer）
build_packer.bat x86      REM -> 7zbox32.exe
build_vfs.bat             REM -> vfs\vfs_hook.dll   （32-bit hook）
build_vfs.bat x64         REM -> vfs\vfs_hook64.dll （64-bit hook）
build_loader.bat x86      REM -> loader32.exe（嵌入 vfs\vfs_hook.dll）
build_loader.bat x64      REM -> loader64.exe（嵌入 vfs\vfs_hook64.dll）
```

注意：`build_loader.bat` 同 `build_packer.bat` 共用同一個 object 目錄、而且唔會自己清——切換位元數之前要手動刪除佢。

### Linux（dev box）

```sh
./build.sh                # packer（7zbox.c、純 C）
./build_loader.sh         # loader stub（需要 LZMA SDK 喺 /tmp/lzma2606）
```

## 目錄結構

```
7zbox.c            packer（純 C；呼叫 7z CLI）
loader.cpp         loader stub（C++、用 LZMA SDK；抽檔／服務 payload）
vfs/
  vfs_hook.c       建基於 MinHook 嘅 VFS hook DLL（ONRAM 檔案服務）
  vfs_hook.rc      resource script、將 hook DLL 嵌入 loader
  include/         MinHook.h
  minhook/         vendored MinHook（＋HDE 反組譯器）
onramadv/          實驗性 in-process runtime（rt2.c＋packer＋LZMA decoder＋測試）
build*.sh/.bat     build scripts（Linux dev box／Windows host）
tests/             小型測試程式（DLL 依賴、config 持久化）
SPEC.md            設計規格書
```

## 依賴

- [LZMA SDK](https://www.7-zip.org/sdk.html) 26.06（編譯 loader 用）
- [MinHook](https://github.com/TsudaKageyu/minhook)（vendored 喺 `vfs/minhook`）
- 7-Zip CLI。GUI 嵌入咗 7-Zip 24.09 Windows 版的 `7z.exe` 同 `7z.dll`，唔使另外裝 7-Zip 都 pack 到。CLI packer 仍然用 `PATH` 上的 `7z.exe`。

## 授權

7zBox 本身係 [MIT + NO CLAUDE 授權（MITNC-1.0）](LICENSE)——除咗 Anthropic, PBC 佢哋嘅關聯公司同自動化系統（Claude 等）之外，其他人一律享有 MIT 風格嘅寬鬆條款。SPDX 識別碼：`LicenseRef-MITNC-1.0`。

嵌入的 7-Zip 二進位檔**唔係** MIT。`7z.dll` 大部係 GNU LGPL 2.1 或之後版本，另有 BSD-3、BSD-2 同 unRAR 限制部分；其他嵌入的 7-Zip 檔案係 GNU LGPL。著作權同授權原文放喺 [THIRD_PARTY_7ZIP.txt](THIRD_PARTY_7ZIP.txt)，GUI 的 About 撥鈕亦顯示同一份內容。
