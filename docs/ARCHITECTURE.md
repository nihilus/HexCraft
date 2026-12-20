# Architecture

HexCraft is a Rust library (`hexcraft`, `src/lib.rs` re-exports every module)
with a thin eframe/egui shell on top. All editing logic lives in the library so
it can be tested without a display; the GUI only lays it out and forwards input.

## Crate layout

Modules grouped by layer:

| Layer | Modules | Contents |
|---|---|---|
| Data model | `document`, `bookmarks` | `Document` (bytes, path, dirty/read-only flags, undo/redo, saved marker), `Selection`, `Edit`; `Bookmarks` (offset -> name, `BTreeMap`) |
| Codecs | `encoding`, `inflate`, `compress` | `TextEncoding` (10 encodings: Latin-1/-9, CP1252, CP437, CP037, UTF-8/16/32 both orders), `BytePattern` masks, hex/base64/URL codecs, statistical detection; DEFLATE/zlib/gzip; gzip, bzip2, xz/lzma, zstd, lz4 (frame, legacy, raw) and PKWARE DCL decoders |
| Queries | `search`, `compare`, `inspector`, `regex` | `Pattern` (hex, text, GREP regex) + `find`/`find_all`/`replace_all`, logical search across decoded containers; byte-wise `compare` with MinHash similarity clustering; `inspect` into labelled `InspectorRow`s; byte regex engine (captures, lookaround, backreferences) |
| Integrity | `checksums` | `Algorithm` (CRC-16, CRC-32, Adler-32, MD5, SHA-1/256/512), streaming `Checksummer` |
| Structures | `template`, `winhex_template` | HexCraft's own field-overlay DSL (parser, evaluator, `BUILTINS`); WinHex/X-Ways `.tpl` interpreter |
| API and decryption | `winhex_api`, `xwf`, `xtension`, `wine_xtension`, `luks`, `bitlocker`, `filevault`, `veracrypt`, `dpapi`, `pc1` | WinHex-compatible API; XWF API host and Rust extension registry; LUKS, BitLocker, FileVault/APFS keybags, VeraCrypt/TrueCrypt headers, ciphers and cascades; DPAPI master-key and credential decryption; a Wine bridge that runs native Windows X-Tension DLLs through `tools/wine-xwf-shim` (natively on Windows, under Wine on Linux/macOS) |
| Disks and forensics | `disk`, `partition`, `analysis`, `forensics`, `encryption`, `image`, `ewf`, `aff4`, `lvm`, `raid`, `slack`, `superimpose`, `logfile`, `ldm`, `browser`, `vss`, `remote` | Sector access with overlays; partition schemes; image analysis; acquisition, cloning, rescue, carving, reports; encryption detection; VHD/VHDX/VDI/VMDK/QCOW2, EWF and AFF4 images; LVM2; md RAID including RAID 6; slack/free space; sector overlays; $LogFile; dynamic disks; browser artifacts; shadow copies; NBD remote sources |
| Filesystems | `filesystem`, `ntfs`, `hfs`, `hfsplus`, `apfs`, `btrfs`, `xfs`, `iso9660`, `udf`, `squashfs`, `jfs`, `hpfs`, `reiserfs`, `reiser4`, `ufs`, `qnx`, `jffs2`, `f2fs`, `minix`, `zfs`, `ubi`, `ubifs` | Read-only readers with a common entry/read-file shape; UBI maps PEBs to volume LEBs and UBIFS extracts files from NAND images |
| Windows artifacts | `registry`, `lnk`, `evtx`, `prefetch`, `usn`, `jumplist`, `recycle`, `artifacts`, `thumbcache`, `email`, `vss`, `memory`, `symbols`, `wmi` | Hives (incl. SAM/LSA, shellbags, Amcache/Shimcache), shortcuts, event logs, prefetch, USN journal, jump lists, Recycle Bin, registry artifacts, thumbnail cache, mail, shadow copies, memory images with ISF symbols, WMI repository |
| Linux and macOS artifacts | `journald`, `macos_log` | systemd journal parsing; macOS Unified Log (tracev3) with catalog and string resolution |
| Containers and binaries | `zip`, `rar`, `pdf`, `sqlite`, `ole`, `tar`, `pe`, `elf`, `macho`, `plist`, `exif`, `media`, `filetype`, `stegano`, `signatures`, `inflate`, `pcap`, `disasm` | Archive/document/database/executable/metadata parsers, media identification, steganography heuristics, signature database, YARA subset, packet captures, multi-ISA disassembly |
| Case and search | `case`, `hashset`, `index`, `events`, `blockhash`, `sigma`, `ingest`, `kape`, `registry_report`, `fuzzyhash`, `ioc`, `server` | Evidence, timeline, annotations and reports; known-file sets; ranked full-text index; cross-artifact correlation; block hashing; Sigma hunting; ingest pipeline; KAPE collection; automated registry report; ssdeep/FuzZyDoc; threat-intel indicator matching; multi-user case server |
| Cross-platform artifacts | `cloud`, `docker`, `mobile` | Cloud-sync client data, container image layers, mobile backups |
| Agent interface | `mcp` | Model Context Protocol (JSON-RPC over stdio) server exposing the library as 17 agent tools |
| UI | `app`, `hex_view`, `dialogs` | Application state and editing model; the virtualized hex grid; dialog windows |

Entry points: `src/main.rs` starts `eframe` and opens `argv[1]`;
`src/bin/hexcraft-cli.rs` is a scriptable CLI (`info`, `dump`, `find`,
`replace`, `hash`, `compare`, `convert`, `carve`, `acquire`, `analyze`, `fs`,
`archive`, `foremost`, `template`, `file`, `steg`) over the
same library; `examples/file_summary.rs` summarizes a file.
`app.rs` is the centre: `Tab` holds one `Document` plus cursor, anchor,
bookmarks, insert mode and pending nibble; `HexCraftApp` holds the tabs,
`ViewSettings`, dialog visibility and per-dialog state.

Most forensic parsers are library modules: they are reachable from the CLI,
from `analysis`, or from Rust, and only the editor dialogs are wired into the
GUI so far.

## Data flow of an edit

1. egui delivers a key/text event; `HexCraftApp::handle_input` (`app.rs`)
   routes it (hex digit, ASCII character, paste, arrow, delete, ...).
2. It calls a `Tab` method: `type_hex_digit`, `type_text`, `write_bytes`,
   `delete_selection`, `backspace`, `undo`, ...
3. `Tab` resolves selection/insert mode and calls `Document::replace`,
   `overwrite`, `insert` or `delete`.
4. `Document::replace` splices the buffer and calls `record`, which pushes one
   `Edit::Replace { offset, old, new }` onto the undo stack (coalescing runs of
   same-length overwrites) and marks the document dirty.
5. `Tab` re-clamps the cursor; `hex_view::draw` then repaints from the document
   on the next frame, reading `tab.doc.get(index)` per visible cell - there is
   no separate invalidation step.

## Key invariants

- **Cursor/selection clamping.** `Tab::clamp_cursor` keeps `cursor` and
  `anchor` at or below `len - 1` (saturating; an empty document clamps to 0)
  and drops bookmarks past the end; every move and edit path clamps. A
  `Selection` is inclusive (`anchor..=cursor`), and `span()` saturates at
  `usize::MAX` instead of overflowing.
- **One undo step per logical change.** `Document::record` merges only
  consecutive same-length overwrites (typing a byte, nibble edits at one
  offset); inserts and length-changing replaces start a new step. `UNDO_LIMIT`
  is 256; a new edit after undo discards the redo branch and bumps
  `history_id` so a stale save point cannot match again.
- **`replace_many` is one edit.** It sorts ranges, clamps each start to the
  previous end (non-overlapping), skips no-ops, rebuilds the span in one pass
  and records a single `Edit`, so "replace all" undoes atomically.
- **Read-only documents.** `Document::replace` refuses when `read_only`, so
  every mutation is blocked at one point. Raw devices and pseudo files
  (`/proc`, `/sys`, `/dev`) open read-only, and saving to them is refused.
- **Bounded reads.** Block devices open read-only at their full size by default
  (a setting can lower the limit); sources of unknown size fall back to
  `MAX_DEVICE_BYTES` (64 MiB), new files are capped at the same size, search
  highlighting is truncated at `MAX_SEARCH_HITS` (1,000,000), and templates
  only report fields that fit.
- **Tests live in `tests/`, not inline** (the face-detection unit tests in
  `src/media.rs` are the exception, because they cover crate-private helpers);
  otherwise every test is an integration test against the public API.

## Dependencies

- `eframe`/`egui` 0.37 - native window, immediate-mode widgets, input events.
- `rfd` 0.14 - native open/save file dialogs.
- `arboard` 3.7 - system clipboard for copy/paste.
- `crc32fast` - CRC-32; `md-5`, `sha1`, `sha2` - MD5, SHA-1, SHA-256/512.
- `bzip2` (pure-Rust `libbz2-rs-sys` backend) - bzip2 for EWF2 chunks.

Hand-written instead: CRC-16/XMODEM and Adler-32, the code-page tables,
base64 and percent-encoding, hex parsing/formatting with wildcards, the
template language, the diff, IPv6/GUID/DOS-time formatting and civil-date
conversion. No dev-dependencies: property tests carry inline PRNGs.

## Extending

- **A dialog:** add a flag to `Dialogs` (`app.rs`), a `*_window` method in
  `dialogs.rs` registered in `dialogs`, a menu entry, and a `ui_smoke` case.
- **A command:** add a `HexCraftApp` method for the active tab, wire it in
  `handle_input` and the menu, and keep the logic on `Tab` so it is testable
  in `tests/app_helpers.rs` without a window.
- **A template type:** add a `FieldKind` variant plus its arms in `len`,
  `type_name`, `parse_type` and `format_value` (`template.rs`); exhaustive
  matches make the compiler list the rest. Test in `tests/template.rs`.
- **An encoding:** add a `TextEncoding` variant, list it in `ALL`, and cover
  `label`, `table`/`decode`/`encode`/`display_byte`/`display_column`, `bom`.
  `tests/unicode_matrix.rs` fails if a variant is missing from its groups.
## Testing strategy

Tests are in `tests/`, one file per module (plus focused extras), except the
face-detection unit tests in `src/media.rs`:

- **Unit/integration per module:** `document`, `encoding`, `search`,
  `inspector`, `compare`, `bookmarks`, `checksums`, `template`, `app_helpers`,
  `app_editing`, `conversion_rows`.
- **Property tests:** `document_properties` and `search_properties` drive a
  model or brute-force reference with deterministic xorshift/splitmix PRNGs,
  covering undo/redo history round-trips and all find directions/wrap modes.
- **Exhaustive matrices:** `codecs_exhaustive`, `unicode_matrix` (every byte of
  each single-byte code page, every truncated prefix, all base64 lengths).
- **Large-file stress:** `large_file` runs search, compare and document edits
  on a deterministic 4 MiB buffer with exact undo/redo checks.
- **Robustness:** `template_robustness` feeds hostile template source,
  `usize::MAX` offsets and huge counts and asserts no panic plus a time bound.
- **Headless UI smoke:** `ui_smoke` runs the real `HexCraftApp::draw` in an
  `egui::Context` with default `RawInput`, covering every dialog and view
  configuration without a window.
- **Format parsers:** one suite per module (`ntfs`, `hfsplus`, `apfs`, `btrfs`,
  `xfs`, `iso9660`, `registry`, `lnk`, `evtx`, `prefetch`, `zip`, `pdf`,
  `sqlite`, `ole`, `tar`, `pe`, `elf`, `macho`, `partition`, `disk`,
  `encryption`, `luks`, `case`, `hashset`, `forensics`, `analysis`, `inflate`,
  `winhex_api`, `winhex_template`), each building synthetic images/headers and
  checking hostile and truncated input for panics.

Not testable headlessly, left to manual checks: the real eframe event loop
and window, native `rfd` dialogs, the system clipboard, real disks and raw
devices, visual appearance and interaction feel.
