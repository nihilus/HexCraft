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

The helper is a Windows console executable; the host side runs on Linux. The
protocol is the boundary between them, so a plugin loaded under Wine makes
ordinary XWF calls and HexCraft serves them against the open document.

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
4. When the shim calls `LoadLibraryA` on the plugin, the Windows loader
   resolves the plugin's imports against the loaded modules - and the main
   executable is one of them. Wine does the same.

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
wine-xwf-shim: LoadLibraryA("Z:\\...\\missing.dll") failed with Win32 error 126
aborted: LoadLibraryA("Z:\\...\\missing.dll") failed with Win32 error 126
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
3. Shim loads the DLL (`LoadLibraryA`) and resolves `XT_Init` (mandatory),
   `XT_Prepare`, `XT_ProcessItem`, `XT_ProcessItemEx`, `XT_Finalize`.
4. Shim sends `loaded` with the exported callback names.
5. Shim calls `XT_Init(version, flags, 0, NULL)`; a non-zero return aborts.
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
- stdout belongs to the protocol: a plugin that prints to stdout corrupts it.
  `XWF_OutputMessage` is the logging channel.
- The host serves requests sequentially; the shim serializes exchanges with a
  mutex, so a plugin that calls XWF functions from several threads is safe, at
  the cost of one exchange at a time.
- JSON nesting is capped at 32 levels and every message at 64 MiB; wide
  strings read from the plugin are capped at 1 Mi `UTF-16` units.
- The shim is one process per plugin run: no state survives beyond it.
- `target/` is build output, not source.
