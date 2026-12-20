# wine-xwf-shim

Run a native Windows X-Tension DLL under Wine on Linux, driven by HexCraft.

An X-Tension is a Windows DLL that exports `XT_*` callbacks (`XT_Init`,
`XT_ProcessItem`, `XT_Finalize`, ...) and calls `XWF_*` host functions. Wine
can execute the DLL, but it cannot provide the `XWF_*` functions: those belong
to the host application. This helper is that host process. It loads the
plugin, calls its callbacks, and exports the `XWF_*` functions the plugin
imports; each of those forwards the call to HexCraft over a line-delimited
JSON protocol on stdin/stdout and returns HexCraft's answer.

```
HexCraft host (Linux)                     wine-xwf-shim.exe (Wine, Windows x86_64)
+--------------------+    NDJSON stdin    +--------------------------------------+
| src/wine_xtension  | -----------------> | protocol, driver, XWF_* export shims |
| (host side of the  |    stdout          |          |                           |
|  protocol)         | <----------------- |          v                           |
+--------------------+                    | sample_plugin.dll (XT_* callbacks)  |
                                          +--------------------------------------+
```

The helper is built for the Windows GUI subsystem (`build.rs` passes
`-Wl,--subsystem,windows`): it starts without a console, which is what lets a
plugin's `AllocConsole()` succeed under Wine — with the console subsystem
and piped stdio, Wine fails `AllocConsole` (error 5) and the
`freopen("CONOUT$")` that follows it (error 6), killing `XT_Python`
Greeter/Sample scripts. The shim itself needs no console: the protocol rides
duplicated inherited pipe handles in both directions (`src/protocol.rs`),
which also survive a plugin `AllocConsole` replacing the process std
handles. On startup `protocol::normalize_stderr()` also replaces an
inherited disk-file stderr (`FILE_TYPE_DISK`) with a drained pipe in
both CRTs and the Win32 std slot, forwarding diagnostics (up to 16 MiB)
to the original file: under Wine, a GUI-subsystem process with a
regular-file stderr makes bundled CPython fail `init_sys_streams` with
WinError 6, so this keeps `XT_Python` working for any host, even one
that does not pipe stderr. The host side runs on Linux, and the protocol is the boundary
between them, so a plugin loaded under Wine makes ordinary XWF calls and
HexCraft serves them against the open document.

On a Windows build the host spawns the shim with `CREATE_NO_WINDOW`, so no
console window appears when the host is a GUI process; the protocol rides the
piped stdin/stdout handles either way.

## Layout

| Path | What it is |
|---|---|
| `Cargo.toml`, `build.rs`, `exports.def` | The shim crate (standalone, not a HexCraft workspace member) and its PE export list. |
| `src/main.rs` | Entry point: handshake, plugin lifecycle, item loop. |
| `src/protocol.rs` | Framed NDJSON request/response protocol, bounded reader/writer. |
| `src/json.rs` | Small JSON value, parser and writer (no dependencies). |
| `src/base64.rs` | Base64 for binary read/write payloads. |
| `src/xwf.rs` | The exported `XWF_*` shims. |
| `src/plugin.rs`, `src/win.rs`, `src/abi.rs` | Loading the DLL and calling its callbacks through kernel32. |
| `sample-plugin/` | A sample X-Tension (Rust `cdylib`) that imports four XWF functions and reports one finding per item. |
| `host-reference/host.py` | Reference HexCraft host: serves one in-memory document and runs the sample under Wine. |
| `include/XWF_Shim.h` | C header for the ABI the shim exports. |
| `build.sh` | Builds the shim, the import library and the sample. |

## How the plugin finds the XWF functions

`XWF_*` are exported by `wine-xwf-shim.exe` itself, not by a separate DLL:

1. `exports.def` lists the exported names. `build.rs` passes it to the PE
   linker, so the executable gets an export table with exactly those symbols.
2. `build.sh` turns the same list into an import library with
   `dlltool --dllname wine-xwf-shim.exe`.
3. The plugin links against that import library, so its import descriptor
   names `wine-xwf-shim.exe`.
4. When the shim calls `LoadLibraryW` on the plugin, the Windows loader
   resolves the plugin's imports against the loaded modules - and the main
   executable is one of them. Wine does the same. Before loading, the shim
   adds the plugin's own directory to the DLL search path (`AddDllDirectory`,
   with `SetDllDirectoryW` as fallback), so a plugin with helper DLLs next
   to it loads natively; loading wide (`LoadLibraryW`) keeps non-ASCII
   plugin paths intact under any codepage.

Two consequences:

- **Keep the executable's name.** A renamed shim no longer matches the module
  name the plugin imports.
- **64-bit only.** On `x86_64-pc-windows-gnu` there is one calling convention
  and no `__stdcall` name decoration; a 32-bit plugin would import
  `XWF_Read@16` and is out of scope.

The vendor SDK's `X-Tension.h` declares the `XWF_*` names as *function-pointer
variables* that X-Ways fills in. This shim exports them as *functions*
instead, as HexCraft's XWF surface is a set of callable functions. A plugin
built against the unmodified SDK therefore has to declare them as extern
functions (the sample shows how) rather than reading the SDK's pointer
variables; see `include/XWF_Shim.h`.

## Building

```sh
cd tools/wine-xwf-shim
./build.sh
```

`build.sh` runs, in order:

```sh
cargo +1.97 build --manifest-path Cargo.toml \
    --target x86_64-pc-windows-gnu --release --target-dir target

x86_64-w64-mingw32-dlltool --dllname wine-xwf-shim.exe --def exports.def \
    --output-lib target/x86_64-pc-windows-gnu/release/libwine_xwf_shim.a

WINE_XWF_SHIM_IMPLIB=target/x86_64-pc-windows-gnu/release \
cargo +1.97 build --manifest-path sample-plugin/Cargo.toml \
    --target x86_64-pc-windows-gnu --release --target-dir target/sample
```

Outputs:

- `target/x86_64-pc-windows-gnu/release/wine-xwf-shim.exe`
- `target/x86_64-pc-windows-gnu/release/libwine_xwf_shim.a`
- `target/sample/x86_64-pc-windows-gnu/release/sample_plugin.dll`

`BUILD_DIR` moves the output tree, `MINGW_DLLTOOL` picks another `dlltool`.
The sample finds the import library through `WINE_XWF_SHIM_IMPLIB`, or by
default at `../target/x86_64-pc-windows-gnu/release`.

The protocol, JSON and base64 code is host-independent and unit-tested on
Linux:

```sh
cargo +1.97 test
```

## Running the sample under Wine

```sh
python3 host-reference/host.py \
    target/x86_64-pc-windows-gnu/release/wine-xwf-shim.exe \
    target/sample/x86_64-pc-windows-gnu/release/sample_plugin.dll
```

`host.py` is a complete, small implementation of the host side: it keeps a
43-byte document, one evidence item, a selection and a handle table, and
answers every request the shim sends. Plugin messages go to stderr, the
summary to stdout:

```
hello from 'sample_plugin.dll' (pid 260, limit 67108864)
plugin exports: XT_Init, XT_ProcessItemEx, XT_Finalize
[plugin] sample X-Tension: XT_Init(info=0x00000000, flags=0x00000001)
[plugin] sample X-Tension: item 0: first non-printable byte 0x0a at offset 27 (43 byte(s) read)
[plugin] sample X-Tension: XT_Finalize
done: {"items": 1, "stopped": false, "failed_calls": 0}

exports:  XT_Init, XT_ProcessItemEx, XT_Finalize
findings: 1
  item 0 offset 27 column 0: sample X-Tension: item 0: first non-printable byte 0x0a at offset 27 (43 byte(s) read)
messages: 3
plugin exit code: 0
```

`--document FILE` serves another document, `--wine PATH` another Wine binary.
A missing plugin produces an `abort` request and a non-zero exit:

```
wine-xwf-shim: LoadLibraryW("Z:\\...\\missing.dll") failed with Win32 error 126
aborted: LoadLibraryW("Z:\\...\\missing.dll") failed with Win32 error 126
```

## Protocol: `hexcraft-xwf-shim/1`

Transport: the shim's stdin/stdout. One JSON object per line, UTF-8, LF
terminated; a trailing CR is tolerated. Either side may send at most
**64 MiB (67,108,864 bytes)** per message before the newline. Binary data is
base64 (RFC 4648, padded), strings are UTF-8, numbers are integers in the
64-bit signed range, and there are no floats.

Request (shim to host):

```json
{"id":7,"method":"XWF_Read","params":{"handle":4096,"offset":0,"length":64}}
```

Response (host to shim):

```json
{"id":7,"ok":true,"result":{"data":"SGVsbG8="}}
```

or

```json
{"id":7,"ok":false,"error":"handle 4096 is not open"}
```

`id` starts at 1 and increases by one per request; the response must carry the
id of the request it answers. The shim rejects a mismatched id, malformed JSON,
a line over the limit, and invalid UTF-8, and exits with status 70 when the
protocol itself fails. A response may add `"stop": true` at the top level: the
shim then stops the item loop after the current callback returns.

### Handshake and lifecycle

1. Host: `wine wine-xwf-shim.exe PLUGIN.dll`
2. Shim sends `hello`; the host answers with the protocol tag and, optionally,
   the values handed to `XT_Init`/`XT_Prepare`.
3. Shim loads the DLL (`LoadLibraryW`) and resolves `XT_Init` (mandatory),
   `XT_Prepare`, `XT_ProcessItem`, `XT_ProcessItemEx`, `XT_Finalize`.
4. Shim sends `loaded` with the exported callback names.
5. Shim calls `XT_Init(version, flags, desktop_window, license_info)`
   (see the LicenseInfo layout below); a negative return aborts.
6. Shim calls `XT_Prepare(0, 0, op_type, NULL)` when exported; a non-zero
   return skips the item loop but still calls `XT_Finalize`.
7. Shim asks for items with `next_item`. For each one it calls
   `XT_ProcessItemEx(item, hItem, NULL)` - first obtaining `hItem` from the
   host with `open_item`, and closing it afterwards - or `XT_ProcessItem(item,
   NULL)` when only that is exported. A non-zero return or a `stop` request
   ends the loop.
8. Shim calls `XT_Finalize(0, 0, op_type, NULL)` if exported, frees the DLL and
   sends `done`.

Any failure before step 5 is reported with `abort` instead.

### Methods

Driver methods (shim to host):

| Method | Params | Result |
|---|---|---|
| `hello` | `protocol`, `plugin`, `pid`, `message_limit` | `protocol` (must match), optional `xt_init`: `{version, flags, op_type}` |
| `loaded` | `exports`: array of callback names | `{}` |
| `next_item` | `{}` | `{"item": null}` when finished, else `{"item": {id, name, size, selected}}` |
| `open_item` | `{volume, item, flags}` | `{handle}` - the `hItem` for `XT_ProcessItemEx` |
| `close` | `{handle}` | `{}` |
| `done` | `{items, stopped, failed_calls}` | `{}` |
| `abort` | `{error}` | `{}` |

XWF methods (plugin, through the shim, to host):

| Method | Params | Result |
|---|---|---|
| `XWF_GetItemSize` | `{item}` | `{size}` |
| `XWF_Read` | `{handle, offset, length}` | `{data}` base64 |
| `XWF_Write` | `{handle, offset, data}` base64 | `{written}` |
| `XWF_GetItemName` | `{item}` | `{name}` |
| `XWF_OpenItem` | `{volume, item, flags}` | `{handle}` |
| `XWF_Close` | `{handle}` | `{}` |
| `XWF_GetSelectedItems` | `{max}` | `{items}` array of item ids |
| `XWF_OutputMessage` | `{message, flags}` | `{}` |
| `XWF_ReportCell` | `{item, offset, column, text}` | `{ok}` |
| `XWF_Label` / `XWF_AddToReportTable` | `{item, label, flags}` | `{result}` 1 set/removed, 2 no change, 0 failure |
| `XWF_GetLabels` / `XWF_GetReportTableAssocs` | `{item, match_type}` | `{labels}` array of label names |
| `XWF_GetProp` | `{handle, prop}` | `{value}` or `{text}` for props 8/9 |
| `XWF_GetItemInformation` | `{item, info}` | `{value, success}` |
| `XWF_SetItemInformation` | `{item, info, value}` | `{result}` 1 on success |
| `XWF_GetVolumeName` / `XWF_GetVolumeInformation` | `{type}` / `{}` | `{text}` / `{fs, bytes_per_sector, sectors_per_cluster, cluster_count, first_cluster_sector}` |
| `XWF_GetSize` | `{handle, opt}` | `{value}` |
| `XWF_GetBlock` / `XWF_SetBlock` | `{handle}` / `{handle, start, end}` | `{exists, start, end}` / `{ok}` |
| `XWF_GetItemCount` | `{handle}` | `{value}` |
| `XWF_GetItemOfs` / `XWF_SetItemOfs` | `{item}` / `{item, def_ofs, start_sector}` | `{def_ofs, start_sector}` / `{result}` |
| `XWF_GetItemParent` / `XWF_SetItemParent` | `{item}` / `{item, parent}` | `{value}` / `{result}` |
| `XWF_SetItemName` / `XWF_SetItemSize` | `{item, name}` / `{item, size}` | `{}` / `{result}` |
| `XWF_GetItemType` | `{item}` | `{status, text}` (status always 2 = unknown) |
| `XWF_AddComment` / `XWF_GetComment` | `{item, text, flags}` / `{item}` | `{ok}` / `{text}` |
| `XWF_GetHashValue` | `{item}` | `{ok, hash}` base64, primary hash type |
| `XWF_GetReportTableInfo` | `{id}` | `{max}` for id -1, else `{name, flags}` |
| `XWF_GetFirstEvObj` / `XWF_GetNextEvObj` / `XWF_GetEvObj` | `{}` / `{evidence}` / `{id}` | `{handle}` (one evidence object) |
| `XWF_GetEvObjProp` | `{evidence, prop}` | `{value}` or `{text}` |
| `XWF_OpenEvObj` / `XWF_CloseEvObj` | `{evidence, flags}` / `{evidence}` | `{handle}` / `{}` |
| `XWF_GetVSProp` | `{prop, byte}` | `{value}` |
| `XWF_AddSearchTerm` / `XWF_GetSearchTerm` / `XWF_ManageSearchTerm` | `{term, flags}` / `{id}` / `{id, property, flags?, name?}` | `{value}` / `{text}` or `{count}` / `{value}` |
| `XWF_Search` | `{terms, flags}` | `{value}` hit count (literal/GREP/whole-word search) |
| `XWF_AddEvent` / `XWF_GetEvent` | `{evt_type, flags, timestamp, item, ofs, descr}` / `{index}` or `{count_only}` | `{result}` / event fields or `{value}` count |
| `XWF_CreateItem` / `XWF_CreateFile` | `{name, flags}` / `{name, parent, data}` | `{value}` new item id or -1 |
| `XWF_SetItemDataRuns` | `{item, runs:[{offset, length}]}` | `{}` (created item's data becomes the concatenated, non-overlapping volume extents in order; at most 8192 runs and 64 MiB total, all inside the volume; a second valid call replaces the first; `[]` restores its own bytes, or is a no-op success when no runs were set; served items are refused) |
| `XWF_FindItem` | `{parent, name, flags, start}` | `{value}` id or -1 |
| `XWF_GetFileCount` | `{dir}` | `{value}` recursive file count |
| `XWF_SelectVolumeSnapshot` | `{handle}` | `{value}` item count or -1 |
| `XWF_SectorIO` | `{sector, count, write}` | `{sectors, data}` base64 (512-byte sectors, reads only) |
| `XWF_GetText` | `{handle}` | `{text}` when the document is text, else `{}` |
| `XWF_GetMetadata` / `XWF_GetExtractedMetadata` / `XWF_AddExtractedMetadata` | `{item}` / `{item, text, flags}` | `{text}` / `{ok}` |
| `XWF_GetSize` / `XWF_GetBlock` / `XWF_SetBlock` | `{handle, opt}` / `{handle}` / `{handle, start, end}` | `{value}` / `{exists, start, end}` / `{ok}` |
| `XWF_GetItemCount` / `XWF_GetItemOfs` / `XWF_SetItemOfs` | `{handle}` / `{item}` / `{item, def_ofs, start_sector}` | `{value}` / `{def_ofs, start_sector}` / `{result}` |
| `XWF_SetItemName` / `XWF_SetItemSize` / `XWF_SetItemType` | `{item, name}` / `{item, size}` / `{item, text, status}` | `{}` / `{result}` / `{result}` |
| `XWF_GetItemType` | `{item}` | `{status, text}` |
| `XWF_GetHashValue` / `XWF_SetHashValue` (+ internal `XWF_GetHashValueLen`) | `{item}` / `{item, param, hash}` | `{ok, hash}` base64 / `{ok}` |
| `XWF_GetFirstEvObj` / `XWF_GetNextEvObj` / `XWF_GetEvObj` / `XWF_CreateEvObj` / `XWF_DeleteEvObj` | `{}` / `{evidence}` / `{id}` / `{path}` / `{evidence}` | `{handle}` |
| `XWF_GetCaseProp` | `{prop}` | `{value}` or `{text}` |
| `XWF_GetEvObjReportTableAssocs` | `{evidence, flags}` | `{pairs}` array of `[table_id, item_id]` |
| `XWF_CreateItem` / `XWF_CreateFile` / `XWF_FindItem` | `{name, flags}` / `{name, parent, data}` / `{parent, name, flags, start}` | `{value}` id or -1 |
| `XWF_GetFileCount` / `XWF_SelectVolumeSnapshot` | `{dir}` / `{handle}` | `{value}` |
| `XWF_GetSectorContents` | `{sector}` | `{exists, item, descr}` |
| `XWF_GetDriveInfo` | `{}` | `{bytes_per_sector, sector_count}` |
| `XWF_GetCellText` / `XWF_GetColumnTitle` | `{item, col}` / `{col}` | `{status, text}` / `{ok, text}` |
| `XWF_GetMetadataEx` | `{handle}` | `{text, flags}` or `{}` |
| `XWF_CreateContainer` / `XWF_CopyToContainer` / `XWF_CloseContainer` | `{name, flags}` / `{container, item_handle, flags, mode, start, end}` / `{container}` | `{handle}` / `{result}` 0 ok / `{result}` 1 ok |
| `XWF_GetRasterImage` | `{item, handle, flags, max_w, max_h}` | `{width, height, data}` base64 RGB24 (BMP/PNG/PNM/GIF/baseline-JPEG items only) |
| `XWF_GetItemIDForSector` | `{sector}` | `{value}` item id or -1 |

Shim-local (no host round trip): `XWF_ShouldStop` always returns 0,
`XWF_ShowProgress`/`XWF_SetProgressPercentage`/
`XWF_SetProgressDescription`/`XWF_HideProgress` are no-ops,
`XWF_GetUserInput` always returns -1 (cancel; the batch host has no
interactive dialog), `XWF_GetHashSetAssocs` always answers the empty
list (this host has no hash sets), and `XWF_AddSearchHit`/
`XWF_GetSearchHit`/`XWF_SetSearchHit` always return -1, exactly like
the vendor API itself, which does not implement search hits.

`XWF_GetCaseProp` answers from the case the host was started with. Without
one (`xwf wine` without `--case`) the host presents a stub case: id 1,
title "HexCraft case", creation 0, and empty examiner/file/directory
(prop 6 empty is substituted with the guest temp directory by the shim, so
plugins composing output paths can still proceed). With `--case FILE` the
host loads that HexCraft case before the shim starts (a missing or corrupt
file fails the run with the file named) and answers: prop 0 a stable
nonzero ID derived by FNV-1a hashing the case name, creation time and
selected examiner; prop 1 the case name; prop 2 the creation time as a
FILETIME; prop 3 the first lead examiner (else the first examiner, else
empty); prop 5 the absolute case file path; prop 6 its parent directory.
Plugins that refuse to run outside a case (empty title or directory) can
then proceed.

`XT_Init`'s fourth argument is a `LicenseInfo*`. The host presents a
compatible licensed-X-Ways-Forensics license context for plugin gating
(HexCraft is not X-Ways software and holds no X-Ways license; no tested
layout has serial-number or licensee fields, and none are invented). Two
SDK lineages read the same offsets, and the presented 48-byte buffer
satisfies both:

- Vendor SDK header (SourceForge `xwf-api` HEAD c46a1bd,
  `src/X-Tension.h:481`): `{ DWORD nVersion; DWORD nFlags; HANDLE
  hMainWnd; LicenseInfo* pLicInfo; }`, 24 bytes on x64 at default packing
  (the 21.5-series dongle/BYOD delivery).
- Jedson's `XwaysKPF_x64` (from disassembly of its `XT_Init`): requires
  the DWORD at +0 to equal 36, its own header copy's struct size
  (otherwise it logs "Invalid 'LicenseInfo' size: %u"), and bit 0 of the
  DWORD at +4 set (otherwise "License is Invalid: 0x%08x"); both failure
  paths continue initialization degraded, and its documentation states
  it requires a licensed X-Ways Forensics.

Presented layout: +0 `u32` = 36 (KPF's size word, in the HEAD lineage's
nVersion slot — no tested HEAD-lineage plugin reads that slot as a
license version: TruffleHog defines the struct and ignores the pointer,
HashExporter and the C# bindings ignore the fourth argument); +4 `u32`
= 1 (flags bit 0: KPF's licensed flag and HEAD's nFlags); +8 pointer =
the desktop window, identical to `XT_Init`'s hMainWnd argument (HEAD's
hMainWnd slot); +16 pointer = NULL (HEAD's pLicInfo next-pointer:
NULL terminates the single-entry chain, where a self-pointer would loop
a chain walker); +24..48 zero padding so a plugin whose struct copy is
larger than 36 never reads past the buffer.

Handles are opaque unsigned values owned by the host, kept below 2^53 so they
survive JSON numbers. Handle `0` is not a valid XWF handle but the shim
forwards it as "the active document", which `XWF_Read`/`XWF_Write` accept when
no item is open.

When a request fails, the shim returns the API's failure value to the plugin
(`-1`, `0`, or `NULL` depending on the function), writes the error to stderr
and counts it in `done.failed_calls`. It never unwinds into the plugin.

## XWF ABI

`Handle` is `*mut c_void`. The vendor-documented signatures come from the
X-Tensions API function list and the SDK's `X-Tension.h`.

| Export | Rust signature | Origin |
|---|---|---|
| `XWF_GetItemSize` | `extern "system" fn(i32) -> i64` | vendor |
| `XWF_Read` | `extern "system" fn(Handle, i64, *mut u8, u32) -> u32` | vendor |
| `XWF_Write` | `extern "system" fn(Handle, i64, *const u8, u32) -> i64` | vendor |
| `XWF_GetItemName` | `extern "system" fn(i32) -> *const u16` | vendor |
| `XWF_OpenItem` | `extern "system" fn(Handle, i32, u32) -> Handle` | vendor |
| `XWF_Close` | `extern "system" fn(Handle)` | vendor |
| `XWF_GetSelectedItems` | `extern "system" fn(*mut i32, i32) -> i32` | shim-defined |
| `XWF_OutputMessage` | `extern "system" fn(*const u16, u32)` | vendor |
| `XWF_ReportCell` | `extern "system" fn(i32, i64, i32, *const u16) -> i32` | shim-defined |
| `XWF_Label` / `XWF_AddToReportTable` | `extern "system" fn(i32, *const u16, u32) -> i32` | vendor |
| `XWF_GetLabels` / `XWF_GetReportTableAssocs` | `extern "system" fn(i32, *mut u16, u32) -> i32` | vendor |
| `XWF_GetProp` | `extern "system" fn(Handle, u32, *mut c_void) -> i64` | vendor |
| `XWF_GetItemInformation` | `extern "system" fn(i32, i32, *mut i32) -> i64` | vendor |
| `XWF_SetItemInformation` | `extern "system" fn(i32, i32, i64) -> i32` | vendor |
| `XWF_ShouldStop` | `extern "system" fn() -> i32` | vendor (always 0 here) |
| `XWF_ShowProgress` / `XWF_SetProgressPercentage` / `XWF_SetProgressDescription` / `XWF_HideProgress` | no-op shims | vendor |
| `XWF_GetUserInput` | `extern "system" fn(*const u16, *mut u16, u32, u32) -> i64` | vendor (always -1 here) |
| `XWF_GetVolumeName` / `XWF_GetVolumeInformation` / `XWF_GetSize` | `extern "system" fn(Handle, *mut u16, u32)` / `extern "system" fn(Handle, *mut i32, *mut u32, *mut u32, *mut i64, *mut i64)` / `extern "system" fn(Handle, *mut c_void) -> i64` | vendor |
| `XWF_GetBlock` / `XWF_SetBlock` / `XWF_GetItemCount` | `extern "system" fn(Handle, *mut i64, *mut i64) -> i32` / `extern "system" fn(Handle, i64, i64) -> i32` / `extern "system" fn(Handle) -> i64` | vendor |
| `XWF_GetItemOfs` / `XWF_SetItemOfs` / `XWF_GetItemParent` / `XWF_SetItemParent` | `extern "system" fn(i32, *mut i64, *mut i64)` / `extern "system" fn(i32, i64, i64) -> i32` / `extern "system" fn(i32) -> i64` / `extern "system" fn(i32, i32) -> i32` | vendor |
| `XWF_SetItemName` / `XWF_SetItemSize` / `XWF_SetItemType` / `XWF_GetItemType` | `extern "system" fn(i32, *const u16)` / `extern "system" fn(i32, i64) -> i32` / `extern "system" fn(i32, *const u16, i32) -> i32` / `extern "system" fn(i32, *mut u16, u32) -> i32` | vendor |
| `XWF_AddComment` / `XWF_GetComment` | `extern "system" fn(i32, *const u16, u32) -> i32` / `extern "system" fn(i32) -> *const u16` | vendor |
| `XWF_GetHashValue` / `XWF_SetHashValue` | `extern "system" fn(i32, *mut c_void) -> i32` / `extern "system" fn(i32, *const c_void, u32) -> i32` | vendor |
| `XWF_GetReportTableInfo` | `extern "system" fn(*mut c_void, i32, *mut i32) -> *const u16` | vendor |
| `XWF_GetFirstEvObj` / `XWF_GetNextEvObj` / `XWF_GetEvObj` / `XWF_CreateEvObj` / `XWF_DeleteEvObj` / `XWF_OpenEvObj` / `XWF_CloseEvObj` / `XWF_GetEvObjProp` | `extern "system" fn(*mut c_void) -> Handle` / `extern "system" fn(Handle, *mut c_void) -> Handle` / `extern "system" fn(u32) -> Handle` / `extern "system" fn(u32, i32, *const u16, *mut c_void) -> Handle` / `extern "system" fn(Handle) -> Handle` / `extern "system" fn(Handle, u32) -> Handle` / `extern "system" fn(Handle)` / `extern "system" fn(Handle, u32, *mut c_void) -> i64` | vendor |
| `XWF_GetCaseProp` / `XWF_GetEvObjReportTableAssocs` | `extern "system" fn(*mut c_void, i32, *mut u16, i32) -> i64` / `extern "system" fn(Handle, i32, *mut i32) -> *mut u8` | vendor |
| `XWF_GetVSProp` | `extern "system" fn(i32, *mut c_void) -> i64` | vendor |
| `XWF_AddSearchTerm` / `XWF_GetSearchTerm` / `XWF_ManageSearchTerm` / `XWF_Search` | `extern "system" fn(*const u16, u32) -> i32` / `extern "system" fn(i32, *mut c_void) -> *const u16` / `extern "system" fn(i32, i32, *mut c_void) -> i32` / `extern "system" fn(*const u8, *const u8) -> i32` | vendor |
| `XWF_AddEvent` / `XWF_GetEvent` | `extern "system" fn(*const u8) -> i32` / `extern "system" fn(u32, *mut u8) -> u32` | vendor |
| `XWF_CreateItem` / `XWF_CreateFile` / `XWF_FindItem` / `XWF_FindItem1` / `XWF_GetFileCount` / `XWF_SelectVolumeSnapshot` | `extern "system" fn(*const u16, u32) -> i32` / `extern "system" fn(*const u16, u32, i32, *const u8) -> i32` / `extern "system" fn(i32, *const u16, u32, i32) -> i32` / alias of `XWF_FindItem` (the name some SDK copies resolve; Polito extensions refuse to load without it) / `extern "system" fn(i32) -> i32` / `extern "system" fn(Handle) -> i64` | vendor |
| `XWF_SectorIO` / `XWF_GetSectorContents` / `XWF_GetDriveInfo` | `extern "system" fn(i32, i64, u32, *mut u8, *mut u32) -> u32` / `extern "system" fn(Handle, i64, *mut u16, *mut i32) -> i32` / `extern "system" fn(*mut u8) -> *mut u8` | vendor |
| `XWF_GetCellText` / `XWF_GetColumnTitle` | `extern "system" fn(i32, *mut c_void, u32, u16, *mut u16, u32) -> i32` / `extern "system" fn(u16, u16, *mut u16, u32) -> i32` | vendor |
| `XWF_GetText` / `XWF_PrepareTextAccess` | `extern "system" fn(Handle, u32, *mut i32, *mut u32, *mut u32) -> *const u16` / `extern "system" fn(u32, *const u8) -> i32` | vendor |
| `XWF_GetMetadata` / `XWF_GetMetadataEx` / `XWF_GetExtractedMetadata` / `XWF_AddExtractedMetadata` | `extern "system" fn(i32, Handle) -> *const u16` / `extern "system" fn(Handle, *mut u32) -> *const u16` / `extern "system" fn(i32) -> *const u16` / `extern "system" fn(i32, *const u16, u32) -> i32` | vendor |
| `XWF_GetHashSetAssocs` / `XWF_AddSearchHit` / `XWF_GetSearchHit` / `XWF_SetSearchHit` | `extern "system" fn(i32, *mut u16, i32) -> i32` / `extern "system" fn(*const c_void) -> i32` etc. | vendor (empty / -1 here, as in the vendor API) |
| `XWF_CreateContainer` / `XWF_CopyToContainer` / `XWF_CloseContainer` | `extern "system" fn(*const u16, u32, *mut c_void) -> Handle` / `extern "system" fn(Handle, Handle, u32, u32, i64, i64, *mut c_void) -> i32` / `extern "system" fn(Handle, *mut c_void) -> i32` | vendor (HexCraft container format) |
| `XWF_GetRasterImage` | `extern "system" fn(*mut u8) -> *mut u8` | vendor (BMP/PNG/PNM/GIF/baseline-JPEG items decoded; others NULL) |
| `XWF_GetItemIDForSector` / `XWF_ReleaseMem` | `extern "system" fn(Handle, i64) -> i64` / `extern "system" fn(*mut c_void) -> i32` | vendor |
| `XWF_GetWindow` | `extern "system" fn(u16, u16) -> Handle` | vendor (real hidden data-window handles; NULL for other window numbers/indexes) |
| `XWF_Mount` / `XWF_Unmount` | `extern "system" fn(i32, *mut u16, *mut c_void) -> i32` / `extern "system" fn(*const u16) -> i32` | vendor (`DefineDosDeviceW` drive-letter mapping) |
| `XWF_SetItemDataRuns` | `extern "system" fn(i32, *const c_void)` | vendor signature; buffer layout defined by this shim (see `XWF_Shim.h`), as the vendor documents none |

`XWF_GetWindow` answers real window handles owned by the shim
process: a hidden top-level data window (index 0) with child panels
for indices 1-9 and child buttons for 20-26 and 40-49, created once
and cached so handles stay stable for the process lifetime. Window
numbers 0 (the active data window) and 1 both address that one data
window set — this host serves one evidence object — and any higher
number, and any other index, answers NULL. No message loop pumps
these windows; they exist so that the Win32 calls a plugin makes on a
handle act on a window of this process instead of the desktop.
`XWF_Mount`/`XWF_Unmount` map a drive letter with `DefineDosDeviceW`
and fill it with the exported item payloads, so a mounted item is
browsable as a directory tree in the guest. Every other vendor
function is implemented against the host's single-document model;
evidence containers use this host's own `HXCTR1` format, not the
vendor's native container format.

Coverage notes, stated plainly: `XWF_Search` evaluates literal,
whole-word and GREP terms over the served items — GREP is the vendor
dialect (`#` digit wildcard, `\ddd` decimal escapes, `case:`/`grep:`/
tab prefixes) mapped onto the host's regex engine, and decode-text
also searches the format-extracted text (hits then carry offsets
into that text). `XWF_GetRasterImage` decodes BMP, PNG (including
Adam7-interlaced), PNM (P2/P3/P5/P6), GIF (first frame) and
baseline/progressive JPEG items (multi-scan spectral selection and
successive approximation decoded); arithmetic JPEG and other
formats answer NULL, as the vendor does for unsupported variants.
`XWF_GetText` extracts by format: plain UTF-8/UTF-16/UTF-32,
Office Open XML text, PDF content-stream strings, e-mail body, RTF
and HTML, with no OCR. Containers follow the vendor copy-mode
semantics (mode 1 physical contents fail negative and stop the
container; mode 3 slack-only records an empty entry in this model)
in the host's own `HXCTR1` format — the vendor's native container
byte format is undocumented, so these files are not readable by
X-Ways Forensics. `XWF_SetItemDataRuns` is
fully implemented here against the shim-defined extent layout in
`XWF_Shim.h` (at most 8192 runs, at most 64 MiB in total, every range
inside the active volume and non-overlapping — adjacent and
zero-length ranges are allowed; only plugin-created items, open or
not, may receive runs, and a second valid call replaces the first;
a count of 0 restores the item's own bytes, or is a no-op success
when no runs were set; a NULL buffer is ignored); the vendor API
documents no layout and does not implement the function.

`EventInfo` and `SearchInfo` are decoded by field offset: the shim
accepts both packed(2) (the SDK layout) and default MSVC packing,
selected by the struct's `nSize`. Plugin-supplied string pointers
outside the canonical user address range read as empty instead of
faulting the shim.

`XWF_GetSelectedItems` and `XWF_ReportCell` are not in the current vendor
function list; HexCraft models the first as the document selection and the
second as a structured finding (item, offset, column, text), and the
signatures above are the shim's own ABI.

`XWF_GetItemName` returns a pointer into a per-thread buffer in the shim that
stays valid until the next call on that thread, matching the host-owned
pointer of the real API. `XWF_OutputMessage` honours the API's `0x04` flag
(ANSI instead of UTF-16).

## Limits and design notes

- x86_64 Windows only; the shim is built for `x86_64-pc-windows-gnu`.
  Because `AddDllDirectory` is imported directly, native Windows runs
  require Windows 8 or later.
- **Resolved: `XT_Python.dll` 3.10** (2023-01-25 official build) runs
  Marker/basic and Greeter scripts to rc=0 under Wine both through the
  Rust host and via direct `wine wine-xwf-shim.exe ... 2>file` launches.
  It needs no shim-side Python support beyond the stderr normalization
  below: current official builds (Python 3.10, 2023-01-25, and 2.7)
  import the bundled `python310.dll`/`python27.dll`. An older build that
  imported an unshipped `ins.dll` is obsolete (import tables verified
  2026-12-29); run the 3.10 build with its `python310.dll` alongside.
  The shim exe, `XT_Python.dll`, `python310.dll`, the stdlib, and a
  `Python.cfg` naming the script(s) must sit in one folder (the cfg
  is read beside the host executable). Scripts that call
  `xwf.AllocConsole()` (the Greeter/Sample demos) run under Wine: the
  GUI subsystem lets the vendor wrapper allocate its console and
  reopen `CONOUT$`, its prints arrive as host messages via its output
  redirector (the console itself stays empty by design), and the
  duplicated protocol handles are unaffected by the std-handle swap
  `AllocConsole` performs. The shim deliberately does not
  pre-allocate a console: the GUI subsystem starts consoleless, so
  the plugin's own `AllocConsole` succeeds, whereas a shim-side
  allocation would swap the std handles (stderr included) before
  any plugin runs. Shim diagnostics written to stderr after a
  plugin `AllocConsole` go to that console instead of the inherited
  stderr and may be invisible under a headless Wine launch
  (the exit code still reaches the parent); on a native Windows CLI
  launch they reach the parent's console or redirected stderr
  through the inherited handles. A regular-file stderr in a
  GUI-subsystem process makes CPython's `init_sys_streams` fail the
  Python host DLL with WinError 6, so `normalize_stderr` replaces a
  disk-file stderr with a drained pipe that forwards to the original
  file (capped at 16 MiB) before any plugin loads. It runs after
  `protocol::connect` has duplicated the protocol handles: under
  Wine, redirecting CRT fd 2 closes the std handle whose slot is also
  Unix fd 2's mapping, so a later stdout duplicate could land on the
  parent's stderr file. The Rust host still pipes and drains stderr
  as well, forwarding lines to its own stderr.
- The protocol reads and writes duplicated stdin/stdout handles; the plugin's own
  CRT stdout (fd 1, e.g. `std::cout` logging) is redirected to NUL
  before the DLL is loaded, so plugin printing cannot corrupt the
  exchange (XT_RefineSearchTerm logs that way). `XWF_OutputMessage`
  remains the logging channel that reaches the host.
- Plugin entry callbacks (`XT_Init`/`XT_Prepare`/`XT_ProcessItem[Ex]`/
  `XT_Finalize`) run under a vectored-exception guard on the calling
  thread: an escaping MSVC/GCC C++ exception or access violation is
  contained and reported as that callback's failure value instead of
  aborting the shim. The default invocation context is
  `XT_ACTION_DBC` (directory browser context menu, matching this
  host's selected-items model); `--action rvs` selects volume
  snapshot refinement for plugins that only run there (Clees4All).
- The host serves requests sequentially; the shim serializes exchanges with a
  mutex, so a plugin that calls XWF functions from several threads is safe, at
  the cost of one exchange at a time.
- JSON nesting is capped at 32 levels and every message at 64 MiB; wide
  strings read from the plugin are capped at 1 Mi `UTF-16` units.
- The shim is one process per plugin run: no state survives beyond it.
- `target/` is build output, not source.
