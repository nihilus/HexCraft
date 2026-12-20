# HexCraft

<img src="docs/icon.png" alt="HexCraft icon" width="120" align="right" />

Cross-platform [WinHex](https://www.x-ways.net/winhex/)-class hex editor written in Rust.

![HexCraft showing a file in the hex editor with the data inspector](docs/screenshot.png)

The GUI is built with [egui](https://github.com/emilk/egui) / [eframe](https://github.com/emilk/egui/tree/master/crates/eframe) (native desktop on Linux, macOS and Windows) and [rfd](https://github.com/RustFileDialog/rfd) for native file dialogs. The editing engine, codecs, search, inspector, checksums, templates, compare and the WinHex-compatible API live in the library crate, where they are tested without a display.

## Features

### Documents and files
- Multiple documents in tabs, with a dirty marker and close/quit prompts
- Open, save, save as, revert, recent files, and a path from the command line
- Raw block devices and `/proc`, `/sys`, `/dev` files open read-only: block devices default to the whole device (a per-device limit can lower it), unknown-size pseudo sources fall back to a 64 MiB safety cap, and saving to them is refused, so a mistaken open cannot destroy a disk
- Untitled files of any useful size, filled with a repeating byte pattern

### Viewing
- Offset, hex and ASCII columns, 8 to 256 bytes per row
- Byte grouping 1/2/4/8, optionally reversed inside a group (little-endian reading)
- Uppercase or lowercase hex, ASCII column on/off
- Toolbar with the common commands, and modified bytes shown in the theme's accent colour like WinHex's blue
- Dark, light, or follow-the-operating-system theme (on Linux and BSD read with `gsettings`, at startup and when the window regains focus)
- Nine character sets for the ASCII column and text operations
- Virtualized grid: only the visible rows are laid out, so large files stay responsive
- Data inspector side panel that follows the cursor

### Editing
- Overwrite and insert modes (`Insert`)
- WinHex-style nibble entry: the first hex digit sets the high nibble, the second sets the low nibble and advances
- Editing in the hex column or the ASCII column (in any supported encoding)
- Mouse selection: click, drag, Shift+click, Shift+arrows; select all and deselect
- Cut, copy (hex or text), paste (auto-detected, forced hex or forced text)
- Delete, Backspace, fill with a repeating pattern
- Undo/redo (256 steps), with grouping of typing into single steps and a saved-state marker

### Search and replace
- Hex patterns with nibble wildcards (`DE ?? ?F 4?`)
- Text patterns in every supported encoding, with full Unicode case folding (`ß` matches `ss`)
- Forward/backward, wrap around, find all with highlighting, replace and replace all
- Integer and floating-point values, and several terms at once (one per line)

### Data inspector
At the cursor (up to 16 bytes): `uint8`/`int8`, binary, char, `uint16`/`int16` in both byte orders, `uint32`/`int32`/`float32` in both, `uint64`/`int64`/`float64` in both, IPv4, IPv6, GUID, Unix time (32/64), Windows FILETIME, DOS date/time, and a text preview in every character set.

### Checksums and hashes
CRC-16 (XMODEM), CRC-32 (IEEE), Adler-32, MD5, SHA-1, SHA-256, SHA-512 over the whole file or the selection, and the TLSH similarity hash (`hexcraft-cli hash --algorithm tlsh`, `compare --tlsh`).

### Forensic file formats
Read-only, bounds-checked parsers in the library (each with its own test suite):
- **Filesystems:** FAT12/16/32, exFAT, ext2/3/4, NTFS, HFS, HFS+/HFSX, APFS, btrfs, XFS, ISO 9660/Joliet, UDF, SquashFS, JFS, HPFS, ReiserFS, UFS1/UFS2, QNX4/QNX6, JFFS2, UBI, UBIFS
- **Windows artifacts:** registry hives, LNK shortcuts, EVTX event logs, Prefetch, USN journals, Jump Lists, Recycle Bin, thumbnail caches, shadow copies, dynamic disks, `$LogFile`, browser databases, ESE databases (Exchange, SRUM, Windows Search)
- **Documents and containers:** ZIP, PDF, SQLite, OLE compound files, TAR/CPIO, RAR, PE, ELF, Mach-O, COFF (including Windows `.obj`), MIPS and Alpha ECOFF, AIX XCOFF, UPX-packed ELF and DJGPP COFF (unpacked without UPX), plists, EXIF, media metadata
- **Disks and encryption:** MBR/GPT, VHD/VHDX/VDI/VMDK/QCOW2 images, LVM2, Linux md RAID, LUKS unlocking, BitLocker/FileVault/VeraCrypt (including hidden volumes) detection and unlocking, WinHex PC1 encrypt/decrypt
- **Compression:** DEFLATE/zlib/gzip, plus the codecs embedded in the container formats (bzip2, LZ4 frame/legacy, Zstandard, PPMd, LZX, XPRESS/LZXPRESS-Huffman, LZNT1, LZO)

File types are identified in the spirit of `file(1)` (executable, document, archive, media, database, filesystem, disk image, encrypted or text), and steganography detection looks for trailing data, embedded archives, LSB anomalies, zero-width text and polyglots.

### Structure templates
- HexCraft's own declarative template language (see below) with six built-in templates (PNG, ZIP local header, ELF64, BMP, GIF, DOS/PE)
- An interpreter for the WinHex/X-Ways `.tpl` template language (`winhex_template`), including positioning, sections, repetitions and conditional chains

### Forensics
- Verified raw, EWF and AFF4 image acquisition (hash the source, read the image back, compare), disk cloning and restore with a bad-sector map, rescue acquisition of damaged media, and range (snippet) imaging
- Logical acquisition of a directory tree with a hashed manifest, skeleton images (metadata only) and cleansed images (allocated data only)
- File carving by signature, GREP rules and Foremost `.conf` rule sets, with deep carving and recursive extraction of embedded containers
- One-shot disk-image analysis in the GUI and CLI: partitions (MBR/GPT/APM/BSD, lost-partition scan), encrypted-volume detection, carving and all checksums, exported as text or HTML
- Encrypted-volume detection and unlocking: LUKS1/2, BitLocker, APFS/FileVault and CoreStorage keybags, VeraCrypt/TrueCrypt volumes (six KDF hashes, cipher cascades, hidden volumes, password lists), password-protected Office, PDF, ZIP and RAR files, SQLCipher v3/v4 databases and PST files
- Packet-capture parsing and dissection (pcap/pcapng): flows, TCP stream reassembly, HTTP, DNS, TLS SNI and payload extraction
- Sigma rule hunting over EVTX records and YARA-subset scanning of carved or extracted content
- systemd journal (with hash-chain verification, `journal --verify`) and macOS Unified Log (`tracev3`) reading
- SQLite Explorer (GUI and `sqlite-explorer` CLI): schema, bounded rows, PRAGMA properties, custom read-only SQL, Designer and Forensics views, plus copy-based edits (export tables, change a column type, add a converted timestamp column) that never modify the input, and `csv-to-sqlite` CSV/TSV import
- Read-only IMAP4rev1 client (`mail`) with keyword search (server-side fields with RFC 2047 decoded-header fallback, attachment filename and attachment-text/PDF text-layer search), date filters and `.eml` fetch
- OCR (Tesseract), skin-tone and frontal-face detection, and video frame extraction with keyframe face scan (`video faces`, GUI Video frames → Scan faces)
- Filesystem readers for FAT/exFAT/TFAT, NTFS, Ext2/3/4, ISO 9660/Joliet, UDF, HFS/HFS+/HFSX, APFS, Btrfs, XFS, ReiserFS/4, UFS, QNX4/6, SquashFS, JFS, HPFS, JFFS2, F2FS, Minix, ZFS, UBI and UBIFS (UBIFS file extraction including LZO, zlib and Zstandard data nodes)
- Live process memory viewing and `/proc/kcore` kernel memory on Linux (the library's guarded process-memory write helper is not exposed in the GUI or CLI), plus a read-only NBD remote-device client
- Disassembly view with decoders for x86, x86-64, AArch64/32 and RISC-V 32/64 in both byte orders, MIPS (big- and little-endian), PowerPC 32/64 (big- and little-endian), s390x (big-endian), Alpha, LoongArch64/32 and nanoMIPS (little-endian), and NDS32 (both storage orders)
- Ingest pipeline with file type, hashing, known-file sets, YARA, Sigma, artifact and timeline modules, progress and cancel
- KAPE-compatible target/module collection with hashing and dedupe
- Portable case export: a self-contained HTML/CSV/JSONL package with a SHA-256 manifest
- HTML or text case reports with hashes, carved files and notes
- Read-only sector access for raw devices and disk images (`disk` module), with virtual sector overlays

### Firmware records and patches
- Intel HEX and Motorola S-record import and export (File menu, `hexcraft-cli convert`), keeping the load address
- IPS and IPS32 patch export from a comparison (compare window, `hexcraft-cli compare --ips`)
- Tolerant record reading: Intel HEX and S-record files with damaged lines keep every record that parses (`convert --tolerant`)

### Event log gaps
- Missing record numbers and silent stretches per EVTX channel (`hexcraft-cli evt --gaps`); missing numbers also appear in the timeline extracted from the open document
- EVTX recovery: records left in chunk slack or beyond the last written record of a dirty log are recovered (flagged `recovered`), with a cross-chunk BinXML template cache, through `Evtx::recover`

### Scheduled tasks
- Windows Scheduled Task XML: principals, triggers and actions (`hexcraft-cli parse`, Tools > Describe file), and the registration time in the extracted timeline

### FSEvents
- macOS `/.fseventsd` logs, versions 1 to 3: event id, flags, inode and path (`hexcraft-cli parse`, Tools > Describe file); the logs record no times

### Shim databases
- Windows `.sdb` application compatibility databases as their tag tree: shimmed programs, matching files, shim references with command lines, layers and patches (`hexcraft-cli parse`, Tools > Describe file)

### Compare
Byte-wise file comparison with diff blocks, exact differing-byte counts, bounded previews for huge files, and click-to-jump. An alignment-aware mode resynchronizes after insertions and deletions instead of reporting every later byte as modified.

### Conversions
Hex, Base64, URL encoding, and encode/decode in every character set.

### Bookmarks
Named positions per document, next/previous navigation.

### Encodings and Unicode
Every text operation can use any of:

| Encoding | Notes |
|---|---|
| Latin-1 (ISO-8859-1) | one byte per character |
| Latin-9 (ISO-8859-15) | Latin-1 plus `€` and seven other substitutions |
| Windows-1252 | the "ANSI" code page |
| Extended ASCII (CP437) | the classic DOS code page |
| EBCDIC (CP037) | IBM mainframe code page |
| UTF-8 | lossy on invalid input |
| UTF-16 LE / UTF-16 BE | surrogate pairs, odd tails as U+FFFD |
| UTF-32 LE / UTF-32 BE | astral code points, invalid units as U+FFFD |

The ASCII column decodes multi-byte sequences in both byte orders (the character at the first byte, `.` on continuation bytes), BOMs can be stripped for viewing, and the data inspector shows a preview for every code page.

### WinHex API
`hexcraft::winhex_api` is a WinHex-compatible programmatic API over the document model: init/done, open/create/close/next, save, read/write, go to/move, block operations, find/replace with options, conversions and error reporting. See [docs/WINHEX_API.md](docs/WINHEX_API.md) for the reference function list and the deliberate deviations.

### Extensibility
X-Ways extends its product with X-Tensions, native DLLs built on the XWF API. HexCraft's extension surface is the Rust library (`hexcraft`), a Rust XWF-style extension host (`xtension`/`xwf`) with manifests, capabilities and artifacts, the WinHex-compatible API, the WinHex template and script language, a Model Context Protocol server (`mcp`) for AI agents, and the `hexcraft-cli` command line (which also has a machine-readable JSON mode). Existing X-Tension binaries are Windows DLLs; they can run through the Wine bridge (`tools/wine-xwf-shim`): the shim hosts the DLL natively on Windows or under Wine on Linux and macOS, forwarding its XWF calls to HexCraft, and the same kind of automation is also expressible in Rust, in a template script or through the CLI.

### Command line
`hexcraft-cli` drives the same library from a script:

```sh
hexcraft-cli info FILE
hexcraft-cli dump FILE [--offset N] [--length N] [--width N]
hexcraft-cli find FILE PATTERN [--text] [--encoding NAME] [--ignore-case] [--all]
hexcraft-cli replace FILE PATTERN REPLACEMENT [--output FILE] [--in-place]
hexcraft-cli hash FILE [--algorithm NAME]
hexcraft-cli compare FILE1 FILE2
hexcraft-cli convert FILE --from ENC --to ENC [--output FILE]
hexcraft-cli carve FILE [--output DIR]
hexcraft-cli acquire SOURCE IMAGE [--max N]
hexcraft-cli analyze IMAGE [--sector-size N] [--carve] [--output FILE]
hexcraft-cli fs IMAGE [--start N] [--length N] [--sector N] [--extract DIR]
hexcraft-cli archive FILE [--extract DIR]
hexcraft-cli foremost FILE [--config FILE] [--output DIR]
hexcraft-cli template FILE --source FILE [--winhex] [--output FILE]
hexcraft-cli file PATH
hexcraft-cli steg PATH
hexcraft-cli find FILE PATTERN --logical [--in LIST]
hexcraft-cli acquire --logical DIR OUT | --skeleton SRC IMG | --cleansed SRC IMG
hexcraft-cli decrypt office|pdf|zip|rar FILE --password PW [--extract DIR]
hexcraft-cli pcap FILE [--flows] [--packets] [--extract DIR]
hexcraft-cli sigma RULES... EVTX
hexcraft-cli esedb FILE [--table NAME] [--rows N] [--key FILE]
hexcraft-cli xwf wine --plugin DLL FILE [--shim FILE] [--timeout SECONDS] [--action dbc|rvs]
```

Every command also accepts `--json` and then prints one typed, deterministic JSON document instead of text, `-` as the input file reads stdin for the streamable commands (`info`, `dump`, `find`, `hash`, `file`), and `schema [command]` (or `help --json`) prints the machine-readable command schema. Exit codes are stable: `0` success, `1` no match, `2` usage error, `3` I/O or parse error, `4` unsupported.

## Keyboard shortcuts

`Ctrl` is the platform command key (`Cmd` on macOS).

| Keys | Action |
|---|---|
| `Ctrl+O` / `Ctrl+S` / `Ctrl+Shift+S` | Open / save / save as |
| `Ctrl+N` / `Ctrl+W` / `Ctrl+Q` | New file / close tab / quit |
| `Ctrl+F` or `Ctrl+H` / `Ctrl+G` | Find dialog / go to offset |
| `F3` / `Shift+F3` | Find next / previous |
| `Ctrl+Z` / `Ctrl+Y` or `Ctrl+Shift+Z` | Undo / redo |
| `Ctrl+A` / `Esc` | Select all / deselect |
| `Ctrl+C` / `Ctrl+Shift+C` | Copy as hex / copy as text |
| `Ctrl+X` / `Ctrl+V` / `Ctrl+Shift+V` | Cut / paste / paste as hex |
| `Insert` | Toggle insert mode |
| `Delete` / `Backspace` | Delete selection / byte before cursor |
| Arrows, `Shift`+arrows | Move cursor, extend selection |
| `PageUp`/`PageDown`, `Home`/`End`, `Ctrl+Home`/`Ctrl+End` | Page, row, file bounds |
| `0-9`, `A-F` in the hex column | Type a nibble |
| Printable keys in the ASCII column | Type a character |
| Click, drag, `Shift`+click | Place cursor, select, extend |

Shortcuts that overlap text editing (`Ctrl+A`, `Ctrl+C`, `Ctrl+V`, `Ctrl+X`, `Ctrl+Z`, `Ctrl+Y`) are only handled when no text field has focus.

## Template language

HexCraft templates are a small field overlay:

```text
# PNG signature and IHDR chunk
@0 hex[8] signature
@8 u32be length
@12 char[4] type
u32be width
u32be height
u8 bit_depth
```

- A line is `[@offset] [pad N] type [name]`; `#` starts a comment and blank lines are ignored.
- `@offset` is an absolute offset (decimal or `0x` hex); without it the field follows the previous one.
- `pad N` skips N bytes without showing a field.
- Types: `u8 i8 u16le u16be i16le i16be u32le u32be i32le i32be u64le u64be i64le i64be f32le f32be f64le f64be`, plus `char[N] string[N] hex[N]` (alias `bytes[N]`).
- The name is optional and defaults to the type token.
- Fields that do not fit in the data are reported as errors instead of showing a wrong value.

A second, richer language is also available: the WinHex/X-Ways `.tpl` format (templates are evaluated from the template dialog or `hexcraft-cli template --winhex`; full script execution with output, edits, messages and exit codes is available in the library) and a C-like template engine with structs, unions, control flow, functions and pointers. See [docs/SCRIPTING.md](docs/SCRIPTING.md) for the script reference and examples.

## Build and run

Requires Rust 1.97+ (CI pins 1.97.1):

```sh
cargo-1.97 run                       # GUI
cargo-1.97 run -- path/to/file.bin    # GUI with a file open
cargo-1.97 run --bin hexcraft-cli -- --help
cargo-1.97 build --release
```

On Debian/Ubuntu the GUI needs the usual eframe/X11/Wayland development packages (`libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev pkg-config`); CI installs exactly those.

### App icon

The window and taskbar icon is compiled into the program. What a file manager or launcher shows depends on the system:

- **Windows:** the build embeds the icon in the `.exe`. Cross-compiling needs the MinGW `windres`.
- **Linux, BSD:** run `hexcraft --install-desktop` once, and again after moving the binary. It writes `applications/hexcraft.desktop` and an `icons/hicolor/<size>/apps/hexcraft.png` per size under `$XDG_DATA_HOME` (default `~/.local/share`); delete those files to remove the menu entry.
- **macOS:** `packaging/macos/bundle.sh` wraps `target/release/hexcraft` in `target/HexCraft.app`.

`packaging/icons.sh` regenerates the raster icons after `docs/icon.svg` or `docs/icon-small.svg`, the simpler drawing for 64 px and below, changes.

## Tests and quality gates

```sh
cargo-1.97 test --locked --all-targets
cargo-1.97 fmt --check
cargo-1.97 clippy --all-targets --locked
```

The test suite covers every library module with integration tests under `tests/`: deterministic property tests against reference models, exhaustive codec matrices, 4 MiB large-file stress tests, template robustness/fuzz tests, and headless egui smoke tests that draw the whole UI and every dialog without a window. The tree currently contains 170 test files, 5581 `#[test]` functions and 3 ignored tests (two Wine X-Tension tests and the live-journal reader). The full locked/offline suite on the 2026-12-28 tree passed 163 test targets with 5275 tests, 0 failures and 2 ignored, plus 62 doc tests (four further regression tests — two ZIP LZ4, one big-endian SquashFS dispatch, one APFS encrypted-volume tree decryption — were added afterwards and pass in their suites); it ran in 20-target groups with the same flags because a single build-all pass exceeds the available disk (see `docs/FEATURE_GAPS.md`).

## Project layout

```
Cargo.toml
src/
  main.rs, lib.rs
  app.rs, hex_view.rs, dialogs.rs          GUI: state and editing model, grid, dialogs
  document.rs, bookmarks.rs               byte buffer with undo/redo, named positions
  encoding.rs, search.rs, inspector.rs    code pages and Unicode, patterns, data interpreter
  checksums.rs, compare.rs               hashes, diff
  template.rs, winhex_template.rs        native templates, WinHex .tpl interpreter
  winhex_api.rs                          WinHex-compatible API
  disk.rs, partition.rs, analysis.rs      sector access, MBR/GPT, one-shot image analysis
  forensics.rs, encryption.rs, luks.rs    acquisition, carving, reports, encryption, LUKS
  lvm.rs, raid.rs, image.rs               volume assembly and disk-image containers
  filesystem.rs, ntfs.rs, hfs.rs,         filesystem readers
  hfsplus.rs, apfs.rs, btrfs.rs, xfs.rs,
  iso9660.rs, udf.rs, squashfs.rs, jfs.rs,
  hpfs.rs, reiserfs.rs, reiser4.rs, ufs.rs,
  qnx.rs, jffs2.rs
  registry.rs, lnk.rs, evtx.rs, prefetch.rs,   Windows artifacts
  usn.rs, jumplist.rs, recycle.rs, artifacts.rs,
  thumbcache.rs, vss.rs, ldm.rs, logfile.rs, email.rs
  sqlite.rs, zip.rs, pdf.rs, ole.rs, tar.rs,   container and binary formats
  pe.rs, elf.rs, macho.rs, plist.rs, exif.rs,
  media.rs, filetype.rs, stegano.rs, signatures.rs
  inflate.rs                             DEFLATE/zlib/gzip
  hashset.rs, case.rs                    known-file sets, case management
  blockhash.rs                           block-hash database over aligned windows
  report.rs                              describe dispatch shared by CLI parse and GUI
  desktop.rs                             app icon, Linux menu entry and theme
  pcap.rs, sigma.rs, disasm.rs            packet captures, Sigma hunting, multi-ISA disassembly
  ingest.rs, kape.rs                     ingest pipeline, KAPE-compatible collection
  macos_log.rs, journald.rs              macOS Unified Log, systemd journal
  remote.rs                              NBD remote evidence source
  f2fs.rs, minix.rs, zfs.rs               additional filesystems
  ubi.rs, ubifs.rs                        UBI/UBIFS flash images
  veracrypt.rs, aff4.rs, ewf.rs           VeraCrypt, AFF4 and EWF images
  symbols.rs, server.rs                  ISF symbols, multi-user case server
  ioc.rs, cloud.rs, docker.rs, mobile.rs  threat intel, cloud, container and mobile artifacts
  wmi.rs, dpapi.rs                       WMI repository, DPAPI credentials
  esedb.rs                               ESE databases incl. encrypted columns
  wine_xtension.rs                       Wine X-Tension host (hexcraft-xwf-shim protocol)
  pc1.rs, compress.rs                    WinHex PC1 cipher, embedded-format codecs
  mcp.rs                                 Model Context Protocol server for AI agents
  bin/hexcraft-cli.rs                    command-line front end
packaging/             platform icons, macOS bundle script
tests/                 integration tests, one file per module
examples/              file_summary example
docs/                  architecture, WinHex API, CLI, parity and robustness notes
```

## Limitations

- The GUI opens large files through windowed paging; the whole-file limit for tools that need the content in one piece is a setting (2 GiB by default, 512 MiB to 16 GiB or unlimited), large changes are applied in bounded parts as a single undo step, and raw devices default to the whole device (a setting can lower it), always opened read-only.
- Indexed search runs in a background job with Cancel, and the acquisition, cloning, rescue, carving, extraction and logical-acquisition APIs accept a `CancelToken`: cancellation is checked between chunks, the written prefix is kept and hashed, and an already-cancelled token writes nothing.
- APFS keys bound to a Secure Enclave cannot be unwrapped from a passphrase, PhotoDNA matching is a proprietary API, and a hardware write blocker is a physical device.
- The Windows build runs under Wine with `WGPU_BACKEND=gl`: the default wgpu backend needs a Vulkan/D3D stack that Wine cannot initialise here, while OpenGL works. Native X-Tension DLLs run through the Wine bridge described above.
- The native template language is a field overlay with expressions; a separate C-like template engine (`template::CTemplate`) adds structs, unions, control flow, user-defined functions, pointers, member access and a preprocessor, and the WinHex `.tpl` interpreter covers the documented template and script language (validated against 324 real templates).
- PC1 encryption/decryption (WinHex Pukall Cipher 1, 128-bit; 256-bit extension) is implemented (`src/pc1.rs`), wired to the WinHex API hook and the CLI (`encrypt pc1` / `decrypt pc1`); see [docs/WINHEX_API.md](docs/WINHEX_API.md) for remaining API deviations.

## License

MIT OR Apache-2.0 (dual licensed, same as egui/eframe).
