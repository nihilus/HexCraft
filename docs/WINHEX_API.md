# WinHex API (whxapi) reference

`whxapi.dll` is X-Ways' Windows C API (stdcall, exported by name and
ordinal) exposing WinHex's hex/disk editing engine: random access to files
and disks at sector level, block editing, search and replace, clipboard,
format conversion and encryption. Most calls act on the currently open and
active file or disk and mirror WinHex script commands.

Sources: the vendor's *WinHex API 1.1 Documentation*
(<https://www.x-ways.net/winhex/api/>; no longer maintained, and the DLL/kits
are no longer offered) and the community .NET wrapper `kcherenkov/WinHex`
(`WinHex.cs`), whose XML docs carry the same semantics.

## Lifecycle and return conventions

- `WHX_Init(1)` must be called first (`APIVersion` is currently always `1`);
  WinHex must not already be running. If init fails, the API cannot be used.
- `WHX_Done()` must be called before the process exits; it frees the API
  resources and terminates the active part of WinHex. Without it the WinHex
  copy stays in memory and the next `WHX_Init` fails until it is killed in
  Task Manager.
- `WHX_Init` returns an `int`: `2` success (limited), `1` success, `0` general
  error, `-1` installation not ready, `-2` `APIVersion` incorrect, `-3` bad
  license (unused since 10.8).
- Every other function returns `BOOL` (nonzero = TRUE = success), except
  `WHX_WasFoundEx` (an `int` count). For `Find`/`Replace`, TRUE means the
  operation completed without error; use `WasFound`/`WasFoundEx` for that.
- Evaluation-mode limitation: `Init == 2` means the evaluation WinHex or only
  a personal license: everything works except `WHX_Save`, `WHX_SaveAs`,
  `WHX_SaveAll` and `WHX_Write`, which always fail. A clone has no licensing,
  so it can treat `2` like `1` but keeps the distinction for compatibility.

## Functions

Rust equivalents are the `snake_case` surface of `hexcraft::winhex_api`.
`WinHexApi` is an instance type: unlike WinHex's process-global state, each
instance owns its open objects, active object, position, block, clipboard and
last error.

| WHX function | Parameters | Returns | Rust equivalent |
|---|---|---|---|
| `WHX_Init` | `int APIVersion` (must be 1) | `int` (2/1/0/-1/-2/-3) | `init(api_version: i32) -> i32` (1 or -2 here) |
| `WHX_Done` | none | `bool` | `done` |
| `WHX_Open` | `const char *lpResName`: file path, logical drive (`D:`), or disk number (`80h`, `9Eh`) | `bool` | `open` |
| `WHX_Create` | `const char *lpPathName`, `int Size` | `bool` | `create` |
| `WHX_Close` | none | `bool` | `close` |
| `WHX_CloseAll` | none | `bool` | `close_all` |
| `WHX_NextObj` | none | `bool` | `next_obj` |
| `WHX_Save` | none | `bool` | `save` |
| `WHX_SaveAs` | `const char *lpNewFileName` | `bool` | `save_as` |
| `WHX_SaveAll` | none | `bool` | `save_all` |
| `WHX_OpenEx` | `const char *lpResName`, `int Param` (flags) | `bool` | `open_ex` |
| `WHX_Read` | `void *lpBuffer`, `int Bytes` | `bool` | `read` |
| `WHX_Write` | `const void *lpBuffer`, `int Bytes` | `bool` | `write` |
| `WHX_GetSize` | `LONGLONG *lpSize` | `bool` | `size() -> Option<u64>` |
| `WHX_Goto` | `LONGLONG Ofs` | `bool` | `goto` |
| `WHX_Move` | `LONGLONG Distance` (>0 forward, <0 backward) | `bool` | `move_by` |
| `WHX_CurrentPos` | `LONGLONG *lpOfs` | `bool` | `current_pos() -> Option<u64>` |
| `WHX_SetBlock` | `LONGLONG Ofs1`, `LONGLONG Ofs2` (-1/-1 clears) | `bool` | `set_block` |
| `WHX_Copy` | none | `bool` | `copy` |
| `WHX_CopyIntoNewFile` | `const char *lpNewFileName` | `bool` | `copy_into_new_file` |
| `WHX_Cut` | none | `bool` | `cut` / `cut_to_clipboard() -> Result<(), WinHexError>` |
| `WHX_Remove` | none | `bool` | `remove` |
| `WHX_Paste` | none | `bool` | `paste(data: &[u8])` |
| `WHX_WriteClipboard` | none | `bool` | `write_clipboard(data: &[u8])` |
| `WHX_Find` | `const char *lpData`, `const char *lpOptions` | `bool` | `find(needle, &FindOptions) -> bool` (true when found) |
| `WHX_Replace` | `const char *lpData1`, `const char *lpData2`, `const char *lpOptions` | `bool` | `replace(needle, replacement, &FindOptions) -> usize` |
| `WHX_WasFound` | none | `bool` | `was_found` |
| `WHX_WasFoundEx` | none (since 11.4) | `int` count | `was_found_ex() -> usize` |
| `WHX_Convert` | `const char *lpSrcFormat`, `const char *lpDstFormat` | `bool` | `convert` |
| `WHX_Encrypt` | `const char *lpKey` (max 16 bytes), `int Algorithm` (must be 1) | `bool` | `encrypt` |
| `WHX_Decrypt` | `const char *lpKey` (max 16 bytes), `int Algorithm` (must be 1) | `bool` | `decrypt` |
| `WHX_GetCurObjName` | `char *lpObjName` (buffer >= 256 bytes) | `bool` | `get_cur_obj_name() -> Option<String>` |
| `WHX_SetFeedbackLevel` | `int Level` (0..3) | `bool` | `set_feedback_level` |
| `WHX_GetLastError` | `char *lpErrorMsg` (buffer >= 256 bytes) | `bool` | `get_last_error() -> &str` |
| `WHX_SetLastError` | `const char *lpErrorMsg` (empty/NULL clears) | `bool` | `set_last_error` |
| `WHX_GetStatus` | `char *lpInstPath`, `LONG *lpWHXVersion`, `LONG *lpWHXSubVersion`, `LONG lpReserved` (NULL) | `bool` | `get_status() -> WinHexStatus`, `get_status_info() -> WinHexStatusInfo` |
| `WHX_GetByte` | `LONGLONG Ofs` | `bool`, byte out | `get_byte(offset: u64) -> Result<u8, WinHexError>` |
| `WHX_SetByte` | `LONGLONG Ofs`, `BYTE Value` | `bool` | `set_byte(offset: u64, value: u8) -> Result<(), WinHexError>` |
| `WHX_GetBlock` | `LONGLONG *lpOfs1`, `LONGLONG *lpOfs2` | `bool` | `get_block() -> Result<Option<Selection>, WinHexError>` |
| `WHX_GetCurrentDocumentInfo` | document info out | `bool` | `get_current_document_info() -> Result<FileInfo, WinHexError>` |
| `WHX_FindFirst` | `const char *lpData`, `const char *lpOptions` | `bool` | `find_first(needle, &FindOptions) -> Result<u64, WinHexError>` |
| `WHX_FindNext` | none | `bool` | `find_next() -> Result<u64, WinHexError>` |
| `WHX_ReplaceAll` | `const char *lpData1`, `const char *lpData2`, `const char *lpOptions` | `bool` | `replace_all(needle, replacement, &FindOptions) -> Result<usize, WinHexError>` |
| `WHX_GetChecksum` | `int Algorithm` | `bool`, string out | `get_checksum(algorithm: ChecksumAlgorithm) -> Result<String, WinHexError>` |
| `WHX_GetString` | `LONGLONG Ofs`, `int Length`, `int Encoding` | `bool`, string out | `get_string(offset: u64, length: usize, encoding: TextEncoding) -> Result<String, WinHexError>` |
| `WHX_SetString` | `LONGLONG Ofs`, `const char *Text`, `int Encoding` | `bool` | `set_string(offset: u64, text: &str, encoding: TextEncoding) -> Result<usize, WinHexError>` |
| `WHX_GetFileSize` | `LONGLONG *lpSize` | `bool` | `get_file_size() -> Result<u64, WinHexError>` |
| `WHX_GetEditMode` | `int *lpMode` | `bool` | `get_edit_mode() -> Result<EditMode, WinHexError>` |
| `WHX_SetEditMode` | `int Mode` (0 overwrite, 1 insert) | `bool` | `set_edit_mode(mode: EditMode) -> Result<(), WinHexError>` |
| `WHX_SaveFile` | none | `bool` | `save_file() -> Result<(), WinHexError>` |
| `WHX_Undo` | none | `bool` | `undo() -> Result<(), WinHexError>` |
| `WHX_Redo` | none | `bool` | `redo() -> Result<(), WinHexError>` |
| `WHX_GetSelectionSize` | `LONGLONG *lpSize` | `bool` | `get_selection_size() -> Result<u64, WinHexError>` |
| `WHX_CopyToClipboard` | none (alias of `WHX_Copy`) | `bool` | `copy_to_clipboard() -> Result<(), WinHexError>` |
| `WHX_PasteFromClipboard` | none (alias of `WHX_Paste`) | `bool` | `paste_from_clipboard() -> Result<(), WinHexError>` |
| `WHX_GetVersion` | none | `int` | `get_version() -> Result<ApiVersion, WinHexError>` |

Semantics worth keeping: `Read`/`Write` move the current position forward by
`Bytes`; `Write` overwrites and grows the file if needed. `Create` cannot make
a 0-byte or a >2^31-1-byte file. `Paste` inserts at the current position and
`WriteClipboard` overwrites there; neither moves the position. `Convert`
formats are `ANSI`, `IBM`, `EBCDIC`, `Binary`, `HexASCII`, `IntelHex`,
`MotorolaS`, `Base64`, `UUCode`. `Find` stops at the first hit and moves the
position there; `Replace` replaces every occurrence. `lpData` is
NUL-terminated raw data or hex-ASCII notation such as `0x123456` (NUL bytes
therefore need the hex form).

## Find/Replace option strings

`lpOptions` is one space-separated string of words, e.g.
`"Down MatchCase BlockOnly"`. Empty or NULL: whole file/disk, top-down,
case-insensitive, no whole-word, wildcard, Unicode or `SaveAllPos` matching.

| Option | Effect |
|---|---|
| `MatchCase` | Case-sensitive text matching (default: insensitive). |
| `MatchWord` | Whole words only. |
| `Down` | Search toward higher offsets; the default direction. |
| `Up` | Search toward lower offsets. |
| `BlockOnly` | Restrict to the current block, not the whole file/disk. |
| `SaveAllPos` | Accepted by `Find` only, off by default; the vendor page names it without describing its effect (apparently keeping all match positions). |
| `Wildcards` | The WinHex wildcard character (default `?`, 0x3F) matches exactly one byte. |
| `Unicode` | The pattern is Unicode text (UTF-16 on Windows). |

`Replace` accepts the same options except `SaveAllPos`. The .NET wrapper's
`[Flags] FindOptions` enum (0x1..0x80) is not the native interface, which takes the string.

## OpenEx flags (`Param`)

| Value | Meaning |
|---|---|
| `0x0` | Default edit mode (same as `Open`). |
| `0x1` | Read-only (view mode, write protection). |
| `0x2` | In-place edit: writes go directly and immediately to the file/disk, no temporary file, so `Save` is unnecessary. |
| `0x4` | Treat the file as an image file (raw image, EnCase image, evidence file); requires a specialist or forensic license. |

`0x1`/`0x2` are mutually exclusive and may combine with `0x4` (`0x5` = read-only image).

## Deviations for a cross-platform clone

Fully matchable: open/create/close of regular files, position and block
handling, read/write, remove, save/save-as, search/replace, conversion, and
PC1 encryption. WinHex does not use the entered key directly:
`WinHexApi::encrypt`/`decrypt` (algorithm 1) digest the 1-16 byte key with
PSCHF under WinHex's fixed key
(`F6 C7 24 95 17 9F 3F 03 C6 DE F1 56 F8 2A 85 38`), fold the 256-bit digest
to 128 bits, and use that as the raw PC1 key - the derivation documented for
WinHex backups. The PSCHF implementation is verified against Pukall's
reference C code; no fixture produced by a running WinHex was available, so
interoperability rests on that documented derivation plus the reference
vectors in `tests/pc1.rs`. Marked as deviations:

- **Disk access** (`open`, `open_ex`): WinHex addresses logical drives and
  physical disks with Windows names (`D:`, `80h`, `9Eh`) and returns
  language-dependent disk descriptions. A portable clone can open regular
  files and, where the OS permits, block devices (`/dev/sdX`), but cannot
  reproduce the Windows enumeration strings. Both need elevated privileges.
- **Clipboard** (`copy`, `cut`, `paste`, `write_clipboard`): these use the
  Windows clipboard. Cross-platform or headless builds can only offer an
  in-process clipboard (or the system one where available) and should fail
  cleanly when there is none.
- **Image flag `0x4`**: needs forensic container support (EnCase/evidence
  files). Only raw images map onto a plain byte document.
- **`get_status`**: reports the WinHex installation path and version; a clone
  has no WinHex installation and should report its own version or fail.
- **`set_feedback_level`**: message boxes and progress windows are WinHex UI.
  A library can accept and ignore the level, or map it to logging.
- **Global state**: the native API is a process-global singleton. A Rust
  implementation can keep state in one module-level object (matching the
  semantics) or in an instance struct; last-error text and the active object
  must stay consistent either way.
- **Known WinHex bug, do not reproduce**: in 10.92 SR-2..11.0 SR-1,
  `WHX_Write` on a disk opened in-place did not move the current position.

## Coverage

### WHX functions

Every WHX function documented above has a Rust counterpart. `yes` means the
behaviour is available as described; `deviation` means the Rust side differs
in the way the note (and the deviations section above) explains.

| WHX function | Status | Note |
|---|---|---|
| `WHX_Init` | yes | Always `1`: no evaluation mode. |
| `WHX_Done` | yes | |
| `WHX_Open` | deviation | Regular files and block devices only; no Windows drive/disk names. |
| `WHX_Create` | yes | Keeps WinHex's 1..2^31-1 byte limit. |
| `WHX_Close` | yes | |
| `WHX_CloseAll` | yes | |
| `WHX_NextObj` | yes | |
| `WHX_Save` | yes | No evaluation-mode licence limit. |
| `WHX_SaveAs` | yes | |
| `WHX_SaveAll` | yes | |
| `WHX_OpenEx` | deviation | Flags accepted; in-place and image have no extra effect here, read-only is honoured. |
| `WHX_Read` | yes | Moves the position forward. |
| `WHX_Write` | yes | Overwrites and grows the file; moves the position. |
| `WHX_GetSize` | yes | Also `get_file_size`. |
| `WHX_Goto` | yes | |
| `WHX_Move` | yes | |
| `WHX_CurrentPos` | yes | |
| `WHX_SetBlock` | yes | `-1/-1` clears it. |
| `WHX_Copy` | deviation | In-process clipboard only. |
| `WHX_CopyIntoNewFile` | yes | |
| `WHX_Cut` | deviation | In-process clipboard only. |
| `WHX_Remove` | yes | |
| `WHX_Paste` | deviation | Clipboard contents are passed to `paste`; in-process clipboard. |
| `WHX_WriteClipboard` | deviation | Clipboard contents are passed to `write_clipboard`. |
| `WHX_Find` | yes | |
| `WHX_Replace` | yes | |
| `WHX_WasFound` | yes | |
| `WHX_WasFoundEx` | yes | |
| `WHX_Convert` | yes | Same format pairs, named `Binary`, `HexASCII`, `Base64`, `ANSI`, `EBCDIC`, `IBM`. |
| `WHX_Encrypt` | yes | WinHex PC1: PSCHF-digested 128-bit key (see the PC1 note above), algorithm 1. |
| `WHX_Decrypt` | yes | Same, in reverse. |
| `WHX_GetCurObjName` | yes | Returns a `String`, so there is no 256-byte buffer. |
| `WHX_SetFeedbackLevel` | deviation | Stored only; there is no UI. |
| `WHX_GetLastError` | yes | |
| `WHX_SetLastError` | yes | |
| `WHX_GetStatus` | deviation | No WinHex installation path; reports this library's version. |
| `WHX_GetByte` | yes | Bounds-checked. |
| `WHX_SetByte` | yes | Honours `EditMode` (overwrite or insert). |
| `WHX_GetBlock` | yes | |
| `WHX_GetCurrentDocumentInfo` | deviation | Returns `FileInfo`; the edit mode comes from `WHX_GetEditMode`. |
| `WHX_FindFirst` | yes | Starts the stateful search. |
| `WHX_FindNext` | yes | Continues it; typed errors when there is no search or no more hits. |
| `WHX_ReplaceAll` | yes | Returns the count; `NotFound` when nothing matched. |
| `WHX_GetChecksum` | yes | Algorithm is the `ChecksumAlgorithm` enum. |
| `WHX_GetString` | deviation | Encoding is a `TextEncoding`; capped at `MAX_STRING_BYTES`. |
| `WHX_SetString` | deviation | Encoding is a `TextEncoding`; capped; honours `EditMode`. |
| `WHX_GetFileSize` | yes | |
| `WHX_GetEditMode` | yes | |
| `WHX_SetEditMode` | deviation | Affects `WHX_SetByte` and `WHX_SetString`; `write`/`write_block` stay overwrite-only. |
| `WHX_SaveFile` | yes | |
| `WHX_Undo` | yes | Uses the document's edit history. |
| `WHX_Redo` | yes | |
| `WHX_GetSelectionSize` | yes | 0 without a block. |
| `WHX_CopyToClipboard` | deviation | In-process clipboard only. |
| `WHX_PasteFromClipboard` | deviation | In-process clipboard only. |
| `WHX_GetVersion` | deviation | This library's version, not WinHex's DLL version. |

### X-Tension callbacks

The extension side is `hexcraft::xtension::Extension`. Every callback has a
default, so an extension only overrides what it needs.

| XT callback | Rust counterpart | Semantics here |
|---|---|---|
| `XT_Init` | `Extension::init` | Called once before the run; failing skips the run. |
| `XT_Prepare` | `Extension::prepare` | Called after init and before the run; failing skips the run. |
| `XT_Finalize` | `Extension::finalize` | Called after the run, also after failures. |
| `XT_ProcessItem` | `Extension::process_item` | Per item; returns `ItemAction::{Continue, Skip, Stop}`. |
| `XT_ProcessItemEx` | `Extension::process_item_ex` | Defaults to `process_item`. |
| `XT_PrepareSearch` | `Extension::prepare_search` | Adjusts the `SearchQuery` before the search. |
| `XT_ProcessSearchHit` | `Extension::process_search_hit` | Per hit; returns an `ItemAction`. |
| `XT_View` | `Extension::view` | Renders into a `Viewer`. |
| `XT_SectorIOInit` | `Extension::sector_io_init` | Gets the read-only `SectorSource`. |
| `XT_SectorIO` | `Extension::sector_io` | Reads sectors through the source. |
| `XT_FileIO` | `Extension::file_io` | Bounded read of the active document as `FileRequest`/`FileResponse`. |

`SectorSource` (implemented over a document by `DocumentSectors`) has no write
method, so an extension cannot change evidence through the sector seam.

### XWF host functions

`HostApi`, implemented in-process by `InProcessHost`, covers these host
functions:

| XWF host function | `HostApi` method |
|---|---|
| `XWF_Read` | `read` |
| `XWF_Write` | `write`, `replace` |
| `XWF_GetItemSize` | `document_len` |
| `XWF_OpenItem`, `XWF_Close`, `XWF_GetItemName` | `document` (the active document is already open) |
| `XWF_GetSelectedItems` | `selection`, `set_selection`, `clear_selection` |
| `XWF_OutputMessage` | `message` |
| `XWF_ReportCell` | `finding` |
| `XWF_CreateReportTable`, `XWF_AddToReportTable`, `XWF_SaveReportTable` | `artifact` |

### What remains impossible

- **The native Windows DLL ABI**: `whxapi.dll` is a stdcall C library with
  pointer out-parameters. This crate is a Rust API with `Result` values, so a
  Windows program that loads the DLL cannot load it.
- **WinHex's Windows UI and licensing**: message boxes, progress windows,
  evaluation mode and the personal-licence write restrictions have no
  counterpart; `set_feedback_level` only stores the level.
- **The Windows clipboard**: only an in-process clipboard is offered.
- **Windows drive/disk enumeration**: only POSIX paths and block devices that
  the OS exposes can be opened.
- **X-Ways report tables**: artifacts are in-memory named blobs, not the report
  tables X-Ways writes into a case. (Per-item labels are covered:
  `XWF_Label`/`XWF_AddToReportTable` and `XWF_GetLabels`/
  `XWF_GetReportTableAssocs` are exported by the shim and answered by the
  host, with assigned labels returned in the run result.)
- **The vendor XWF surface**: the Wine shim exports every function in
  the current vendor list plus the `XWF_FindItem1` alias and the
  legacy `XWF_GetItemTimeStamps`/`XWF_SetItemTimeStamps` pair (91
  unique names in `exports.def`, verified by counting the export
  table against the official `XWF_functions.html` list). Implemented
  against this host's single-document model: item I/O, labels and
  report-table info/associations, `XWF_GetProp`, item
  information get/set, the legacy bulk timestamp pair
  (`XWF_GetItemTimeStamps`/`XWF_SetItemTimeStamps`: the six FILETIMEs
  behind item-information types 32–37 — creation, modification, last
  access, entry modification, deletion, internal creation — where a
  null or unreadable pointer is skipped on get and leaves that time
  unchanged on set, and an unknown item leaves every pointer
  untouched), volume name/information/size, block selection,
  item count/offset/parent/name/size/type accessors, comments, hash
  get/set with `XWF_GetVSProp` hash types (`XWF_GetHashValue`
  forwards the buffer's leading selector DWORD: 1 primary, 2
  secondary, both bits for the concatenated pair, 0x10 compute
  flag; `>= 0x100` PhotoDNA requests fail typed, and a failed slot
  writes nothing — never another slot's digest; hash-type lengths
  are defined for the vendor codes 1–19 and 24, while the composite
  codes 20–23 answer no length), evidence-object enumeration
  and creation (`XWF_GetFirstEvObj`/`XWF_GetNextEvObj`/`XWF_GetEvObj`/
  `XWF_CreateEvObj`/`XWF_DeleteEvObj`/`XWF_OpenEvObj`/`XWF_CloseEvObj`/
  `XWF_GetEvObjProp`), case properties (`XWF_GetCaseProp`; a stub case
  by default, or a loaded HexCraft case via `xwf wine --case FILE`:
  stable derived ID, title, creation FILETIME, lead/first examiner,
  case file path and directory), search
  terms (add/get/manage) and search with recorded hits
  (`XWF_Search`: literal, whole-word and GREP terms), the internal event list
  (`XWF_AddEvent`/`XWF_GetEvent` with `nSize`-selected EventInfo
  layouts: the canonical packed(2) 48-byte form, the 56-byte
  MSVC-default form, and a legacy 44-byte form; a claimed layout
  whose span is not backed by accessible memory is refused),
  item creation/find (`XWF_CreateItem`/`XWF_CreateFile`/`XWF_FindItem`),
  file counts, snapshot selection, sector reads
  (`XWF_SectorIO`, 512-byte sectors over the active document), sector
  contents, drive info, cell text (name/extension/type columns),
  column titles (the documented indices), format-aware text
  extraction (`XWF_GetText`), extracted metadata
  (add/get, incl. the deprecated `XWF_GetMetadata`), evidence
  containers in this host's own `HXCTR1` format (not X-Ways-native),
  and raster images for BMP, PNG, PNM, GIF and baseline/progressive JPEG items. `XWF_Mount`/`XWF_Unmount` map a
  drive letter with `DefineDosDeviceW` and fill it with the exported
  item payloads. `XWF_SetItemDataRuns` is implemented against the
  shim's defined extent-buffer layout (the vendor documents no layout
  and does not implement the function): only items this plugin created
  may receive runs (served items are refused), overlapping ranges are
  rejected, caps are 8192 runs / 64 MiB total inside the volume, a
  second valid call replaces the first, the item's data becomes the
  concatenation of the given byte ranges of the active volume in
  order, and a count of 0 restores the item's own bytes (a no-op when
  no runs were set). Search evaluates GREP
  terms (the vendor dialect mapped onto this host's regex engine:
  `#` is the digit wildcard, `\ddd` decimal byte escapes, and the
  `case:`/`grep:`/tab term prefixes are honoured) and the
  whole-words and decode-text flags; raster images decode BMP, PNG
  (including Adam7-interlaced), PNM, GIF and baseline/progressive
  JPEG items (arithmetic JPEG answers NULL, as the vendor does
  for unsupported variants); and
  `XWF_GetText` extracts text by format — plain UTF-8/UTF-16/UTF-32,
  Office Open XML, PDF content streams, e-mail body, RTF and HTML —
  with no OCR. Evidence containers keep the vendor's copy-mode
  semantics (mode 1 physical contents fail negative and stop the
  container) in this host's own `HXCTR1` format; the vendor's native
  container byte format is undocumented, so containers written here
  are not readable by X-Ways Forensics. Progress helpers are
  no-ops, `XWF_GetUserInput` always cancels, `XWF_GetHashSetAssocs`
  always answers empty (no hash sets in this host), and the
  search-hit trio answers -1 exactly like the vendor API, which does
  not implement search hits either. `XWF_GetWindow` answers real
  created hidden windows (window numbers 0 and 1 both address the one
  data-window set: index 0 the data window, 1-9 child panels, 20-26
  and 40-49 child buttons; higher window numbers and any other index
  answer NULL).
  The Wine host reports the directory-browser invocation context
  (`XT_ACTION_DBC`, matching its selected-items model) by default;
  `hexcraft-cli xwf wine --action rvs` selects volume snapshot
  refinement for plugins that only run there. The shim also exports
  the `XWF_FindItem1` alias some SDK copies resolve, isolates the
  protocol from plugin `stdout` logging, and contains exceptions
  escaping plugin entry callbacks. Verified end-to-end under Wine against the official `XT_Demo64.dll`,
  Jedson's `XwaysKPF_x64.dll` and its Semantics21/ZIUZ/JSON variants,
  `XMBRSum`, and the in-tree sample plugin. (The Python host DLL's
  current official builds — 3.10 (2023-01-25) and 2.7 — import the
  bundled `python310.dll`/`python27.dll`; the `ins.dll` an older
  build required but did not ship is gone. Import tables verified
  2026-12-29. **RESOLVED (2027-01-01): `XT_Python.dll` 3.10** runs
  bundled scripts through the shim end-to-end (Marker/basic scripts
  complete Init/Prepare/Process/Finalize in both invocation contexts;
  Greeter with `xwf.AllocConsole()` also rc=0), both through
  `hexcraft-cli xwf wine` and direct `wine wine-xwf-shim.exe` launches
  with `2>file`. The earlier CPython `init_sys_streams` WinError 6 on a
  regular-file stderr was fixed by `normalize_stderr` in the shim,
  called after `protocol::connect` duplicates the protocol handles.
  Scripts calling `xwf.AllocConsole()` (Greeter/Sample) run under
  Wine: the shim is a GUI-subsystem executable, so the vendor
  wrapper's `AllocConsole` + `freopen("CONOUT$")` succeed, its prints
  arrive via its output redirector as host messages (leaving the
  console itself empty by design), and the protocol's duplicated
  stdin/stdout handles survive the std-handle swap `AllocConsole`
  performs — with a console-subsystem shim the wrapper died under
  Wine's pipe-stdio handling and shim reads were rerouted to the new
  console, failing the exchange with exit 70.) CPython under Wine also
  survives a regular-file host stderr: the shim replaces a disk-file
  stderr with a drained pipe before loading any plugin (after the
  protocol handles are duplicated), and the Rust host still drains the
  shim's stderr through a pipe as well; `WineOptions::with_param` appends
  validated `XTParam:<key>:<value>` tokens after the plugin path for
  plugins reading `GetCommandLine`; the shim's CLR bootstrap sets
  `AppDomainSetup.ApplicationName` in the default domain before a
  managed plugin loads and wraps its entries. The JSON protocol
  between host and shim is capped at 1,000,000 values per message
  by both parsers (host and shim alike).
