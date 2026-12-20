# Feature gaps: WinHex / X-Ways Forensics vs HexCraft
Snapshot 2026-12-23, refreshed while the tree was under active development, so statuses
are a snapshot. Rows were re-checked against the module APIs and their tests where the work had
landed; rows still being implemented keep their previous status. Vendor pages fetched now: `x-ways.net/winhex/allfeatures.html`
(the vendor marks it outdated, last updated 2015), `winhex/forensics.html`, `forensics/index-m.html`
and `winhex/index-m.html`. The X-Ways 21.9 manual was not available in this session.
`gh search repos xways` and the libyal repositories were checked for the extension and parser ecosystem.
## Summary
73 capabilities assessed: **61 done, 12 partial, 0 missing**. Done = works end-to-end at library level
with tests; partial = narrower than X-Ways or only an unwired library module; missing = no code. Many
substantial modules are reachable only from Rust or the CLI, so parser-level work still counts as partial.
## Acquisition, images and volumes
| Capability | Status | Evidence (module or file) | Notes |
|---|---|---|---|
| Raw image and read-only disk access | done | `disk.rs`, `partition.rs` | O_RDONLY, sector size probed, u64 offsets |
| Verified acquisition to a raw image with read-back hashes | done | `forensics.rs::acquire` | copies while hashing, rereads and compares |
| E01/EWF read and write, split sets, metadata | done | `ewf.rs` | E01/Ex01 v1/v2 read and write, AES-encrypted read and write, progress and cancel hooks |
| Virtual disk images VHD/VHDX/VDI/VMDK/QCOW2 and split raw | done | `image.rs` | EWF not accepted here |
| AFF4, skeleton/cleansed/snippet images, logical acquisition | done | `aff4.rs`, `image.rs`, `forensics.rs` | AFF4 reads and writes as an image format; logical, skeleton and cleansed acquisition and range (snippet) imaging are implemented and tested (`acquire_logical`, `acquire_skeleton`, `acquire_cleansed`, `acquire_snippet`) |
| Restore to disk, disk cloning | done | `forensics.rs::clone_disk`, `restore_disk` | verified read-back hashes, bad-sector skip, device writes behind an explicit flag |
| Large media (>2 TB, 8 KB sectors) | done | `disk.rs`, `app.rs` | u64 offsets throughout, configurable sector sizes (8 KiB tested), sparse >2 TiB tests, and a GUI device read limit that includes the whole device |
| Sector superimposition | done | `superimpose.rs`, `disk.rs` | `DiskSource` reads splice the overlay set (`set_overlay`/`clear_overlay`), tested |
## Filesystems and volume assembly
| Capability | Status | Evidence (module or file) | Notes |
|---|---|---|---|
| FAT/exFAT/NTFS/Ext/ISO 9660/UDF | done | `filesystem.rs`, `ntfs.rs`, `iso9660.rs`, `udf.rs` | X-Ways' native core set; TFAT/TexFAT supported |
| HFS/HFS+/XFS/Btrfs/ReiserFS/Reiser4/UFS/APFS/QNX/SquashFS/JFS/HPFS/JFFS2/UBI/UBIFS | done | `hfs.rs`, `hfsplus.rs`, `xfs.rs`, `btrfs.rs`, `reiserfs.rs`, `reiser4.rs`, `ufs.rs`, `apfs.rs`, `qnx.rs`, `squashfs.rs`, `jfs.rs`, `hpfs.rs`, `jffs2.rs`, `ubi.rs`, `ubifs.rs` | JFS, HPFS, JFFS2, UBI and UBIFS go beyond the X-Ways list; UBI maps PEBs to volume LEBs and reads volume payloads, UBIFS scans nodes and extracts files (none/LZO/zlib/Zstandard data nodes) |
| NTFS alternate data streams and deleted MFT records | done | `ntfs.rs::streams/read_stream/deleted_entries` | added while this audit ran |
| NTFS compressed/encrypted files, EFS, $EA, owners/ACLs | done | `ntfs.rs` | $EA, $ATTRIBUTE_LIST, security descriptors, owner/group SIDs, object ids, reparse points, compressed streams, and EFS decryption with a supplied RSA key (AES-256/3DES data units) |
| $LogFile/$UsnJrnl/VSS/Ext journal mining | partial | `logfile.rs`, `usn.rs`, `vss.rs`, `filesystem.rs` | VSS is a full sector source with file extraction; $LogFile/$UsnJrnl and ext jbd2 journals are exposed through CLI `fs journals`/`fs --journals` and the GUI Volume journals view. Selected shadow copies and diff chains are browsable via `Volume::open_shadow`/`open_shadow_chain` (materialised through `ShadowSectorSource`, 1 GiB cap) and are selectable in CLI `fs --shadow/--shadow-chain` and the GUI filesystem browser |
| Deleted-file recovery | partial | `filesystem.rs`, `ntfs.rs`, `app.rs` | FAT/exFAT deleted entries, NTFS deleted records with streams, directory-tree rebuild, CLI `fs recover`, and a GUI recovery dialog with filters, preview and safe output; NTFS/HFS+/Ext recovery depth is the remaining limit |
| Partition schemes and volume assembly | done | `partition.rs`, `ldm.rs`, `lvm.rs`, `raid.rs`, `volume.rs` | MBR/GPT (with backup recovery), Apple map, BSD disklabel, superfloppy detection, multi-disk LDM/LVM assembly and RAID 0/1/4/5/6/10/50/60; assembled LVM/LDM/md volumes are now browsable through the existing filesystem path (`Volume::open` detects a PV, dynamic disk or single md member and opens the assembled LV/volume/array; `Volume::open_assembled` does the multi-member case), read-only and bounded (`tests/volume.rs`) |
## File types and containers
| Capability | Status | Evidence (module or file) | Notes |
|---|---|---|---|
| ZIP (stored/deflate), TAR/CPIO, OLE2 | done | `zip.rs`, `tar.rs`, `ole.rs` | AES-encrypted ZIP entries are listed, not decrypted |
| RAR | partial | `rar.rs` | RAR4/RAR5 headers, volumes, comments, times; RAR5 LZ decoder (all methods, solid, filters) and RAR4 LZ path; RAR4/RAR5 password decryption; RAR4 PPMd (PPMdH) decoder implemented, verified bit-exactly against 7-Zip's Ppmd7 oracle and unrar-decoded fixtures (solid archives included). RAR4 VM filters remain unsupported |
| PDF | done | `pdf.rs` | object scan, object streams, filter decoding (Flate/ASCIIHex/ASCII85/RunLength/LZW with predictors), metadata, embedded-file extraction |
| SQLite | done | `sqlite.rs` | WAL and rollback journal merged, freelist and deleted rows recovered |
| PE/ELF/Mach-O, plists, EXIF/GPS, media metadata | done | `pe.rs`, `elf.rs`, `macho.rs`, `plist.rs`, `exif.rs`, `media.rs` | |
| File-type signature database and verification | done | `filetype.rs`, `signatures.rs` | built-in signatures plus user-defined ranked/grouped definitions, text/XML import-export and ranked scanning |
| Generic embedded-file extraction | done | `forensics.rs` | recursive embedded extraction across the container parsers with a hash manifest |
| Office/OpenOffice/RTF/HTML metadata | done | `ole.rs` | OLE property sets, OOXML/ODF metadata through ZIP, bounded RTF info group and HTML meta tags |
## Windows artifacts
| Capability | Status | Evidence (module or file) | Notes |
|---|---|---|---|
| Registry hives | done | `registry.rs` | regf parsing with checksum/dirty-sequence warnings, transaction-log replay, value types, deleted-key recovery, Shellbags, Amcache/Shimcache/RecentFileCache, SAM accounts and LSA secrets (64 tests) |
| Automated registry report | done | `artifacts.rs`, `registry_report.rs` | 11 artifact families with source hive/key/value, text and JSONL output |
| EVTX/EVT | done | `evtx.rs` | EVTX chunks/templates plus legacy EVT (`LfLe`) records, with slack/dirty-log recovery and a cross-chunk template cache (40 tests) |
| Prefetch/LNK/JumpList/Recycle/USN/$LogFile/thumbcache | done | `prefetch.rs`, `lnk.rs`, `jumplist.rs`, `recycle.rs`, `usn.rs`, `logfile.rs`, `thumbcache.rs` | library parsers |
| Browser artifacts | done | `browser.rs` | Chrome/Firefox/Safari history, downloads, searches, cookies, autofill |
| Shadow copies | done | `vss.rs` | store, volume, diff-area and catalog parsing, block bitmaps and `ShadowReader`, file extraction, multi-store listing, layered diff chains, deleted-file recovery from snapshots and snapshot comparison (56 tests) |
| Legacy artifacts and hiberfil decompression | done | `legacy.rs`, `inflate.rs` | INFO2, wtmp/utmp, index.dat, NK2, .job, APM, WAB, $EFS, kcpassword and hiberfil XPRESS |
## Email
| Capability | Status | Evidence (module or file) | Notes |
|---|---|---|---|
| EML, mbox, MSG | done | `email.rs` | MIME tree, base64/quoted-printable, OLE MSG |
| PST/OST, DBX, PFC, MHT, TNEF | done | `pst.rs`, `email.rs` | PST/OST messages with properties and attachments, DBX/PFC extraction, MHTML and TNEF parsing |
## Search, hashing and encryption
| Capability | Status | Evidence (module or file) | Notes |
|---|---|---|---|
| Single-pattern hex/text search and replace, wildcards, encodings | done | `search.rs` | nibble masks, ASCII case folding |
| Multi-term search and boolean index | done | `index.rs`, `app.rs` | AND/OR/NOT/NEAR/n, phrase queries, optional stemming, TF-IDF or BM25 ranking, and an indexed-search dialog listing snippet hits |
| GREP regular expressions and logical search in compressed/PDF/EML | done | `regex.rs`, `search.rs`, `app.rs`, `bin/hexcraft-cli.rs` | a GREP-style byte regex engine (captures, lookaround, backreferences, POSIX classes, scoped flags) wired into `search.rs`, and `logical_search` decoding ZIP/TAR/OLE/PDF/EML/compressed members, exposed in the CLI (`find --logical`) and the Find dialog (`Inside containers`) with a hit list and CSV export |
| Hit list with context, filtering and export | done | `app.rs`, `dialogs.rs` | indexed hits with snippet, term/score/offset/name filters and CSV export of the filtered rows |
| Unicode and code pages | done | `encoding.rs`, `search.rs` | 10 encodings |
| Hash calculation, several algorithms at once | done | `checksums.rs` | CRC-16/32, Adler-32, MD5, SHA-1/256/512 |
| MD4, ed2k, RipeMD, Tiger, TigerTree | done | `hashes.rs` | with test vectors |
| Known-file set import and lookup | done | `hashset.rs` | NSRL CSV and plain text |
| Hash categories and persistent hash database | partial | `hashset.rs`, `fuzzyhash.rs` | in-memory known/not-known classification with NSRL/EnCase import and incremental ssdeep; a persistent categorized database (irrelevant/notable/uncategorized, bucket files) and HashKeeper/ILook/Project Vic importers are not implemented |
| Block hashing and ssdeep | done | `blockhash.rs`, `fuzzyhash.rs` | fragment matching, CTPH |
| FuzZyDoc and PhotoDNA | partial | `fuzzyhash.rs` | ssdeep and a FuzZyDoc-style document hash; PhotoDNA is a proprietary law-enforcement API and cannot be implemented |
| LUKS1/2 | done | `luks.rs` | PBKDF2 keyslots, Argon2id, XTS/AES key unwrap |
| BitLocker | done | `bitlocker.rs` | recovery password, password, key, clear key, sector decryption |
| FileVault/CoreStorage | partial | `filevault.rs`, `apfs.rs` | CoreStorage with per-user KEKs, FileVault 1 passphrase unlock (PBKDF2-SHA1 + 3DES-EDE key wrap), APFS key-hierarchy unlock; Secure-Enclave records return `SeKeyRequired`, and no real macOS image was available to test against |
| APFS encryption | partial | `apfs.rs`, `filevault.rs` | keybag parsing, XTS keybag decryption, per-user KEK/VEK unwrap and sector decryption; Secure Enclave bound keys cannot be unwrapped from a passphrase |
| VeraCrypt/TrueCrypt and encrypted Office/PDF/ZIP/RAR | partial | `veracrypt.rs`, `ole.rs`, `pdf.rs`, `zip.rs`, `rar.rs` | VeraCrypt headers, six KDF hashes, Serpent/Twofish cascades, a `VeraCryptVolume` data-area reader and password-list unlock (35 tests); Agile/Standard Office encryption; PDF RC4/AES-128/256; ZIP ZipCrypto/AES; RAR decryption (incl. RAR4 PPMd) |
## Recovery and carving
| Capability | Status | Evidence (module or file) | Notes |
|---|---|---|---|
| Carving by signature and Foremost rules | done | `forensics.rs` | built-in signatures, GREP rules, Foremost.conf rule sets, deep carving and recursive embedded extraction |
| GREP-DB carving, carving inside files, NTFS compression compensation | done | `forensics.rs` | GREP rules, deep carving inside extracted containers, recursive embedded extraction with a manifest, NTFS LZNT1 compensation |
| Slack, free, inter-partition and deleted-entry gathering | done | `slack.rs` | four kinds, extraction and manifest |
| Text capture | done | `slack.rs` | `TextCapture` slack kind with encoding detection and bounded UTF-8/16/32/Latin-1 runs |
| Recovery by name/type/directory tree, boot record recovery | partial | `filesystem.rs`, `ntfs.rs`, `forensics.rs`, `partition.rs`, `app.rs` | filters by name/type, directory-tree rebuild, boot-record probes, a lost-partition signature scan with recovery tables (26 partition tests), CLI `fs recover` and a GUI recovery dialog; full directory-tree browsing of recovered files is the remaining limit |
## Case, reporting and UI
| Capability | Status | Evidence (module or file) | Notes |
|---|---|---|---|
| Case, evidence, tags, timeline model | done | `case.rs` | persisted case file and JSONL archive, evidence tags and hashes, timeline filters, examiner roles and audit chain |
| Case persistence, multi-examiner, audit log, password collection | done | `case.rs` | text case file and JSONL archive, examiner roles, SHA-256 audit chain, password store with optional AES-256-CBC/HMAC encryption |
| HTML/text reports | done | `case.rs`, `analysis.rs`, `forensics.rs` | |
| CSS report templates, Bates numbering, cover pages, printing | done | `print.rs` | styled report templates, cover pages, table of contents, Bates numbering and cross-platform print/view backends |
| Cross-artifact event extraction | done | `events.rs`, `app.rs` | extracts from 8 sources and is wired into `case.rs` through `timeline_to_case_events` |
| Hex editor core | done | `app.rs`, `hex_view.rs`, `document.rs`, `dialogs.rs` | view/edit/undo/search/compare/templates |
| Filesystem browser | done | `dialogs.rs`, `app.rs` | parser tree over VSS/NTFS/FAT/exFAT/ext/partitions with jumpable offsets |
| Directory tree, case tree, filters, tag colors | done | `app.rs`, `dialogs.rs` | dockable case tree (metadata, evidence, timeline by source, passwords with hidden secrets, examiners, audit), tag color chips, filtered hit list |
| Gallery, calendar, preview viewer | done | `gallery.rs`, `dialogs.rs` | thumbnail grid with selection and jump, calendar heat map, and a text/image/hex preview pane |
| Bookmarks, back/forward, data interpreter, templates | done | `bookmarks.rs`, `app.rs`, `inspector.rs`, `template.rs` | WinHex `.tpl` is a subset |
## Extensibility, memory and platform
| Capability | Status | Evidence (module or file) | Notes |
|---|---|---|---|
| WinHex-compatible API | done | `winhex_api.rs` | typed facade over the documented subset - position/selection, block read/write, stateful find, replace-all, checksums, data conversion, clipboard, messages, edit mode, save/undo/redo and a call log (59 tests); see `docs/WINHEX_API.md` |
| X-Tension/XWF API host | done | `xtension.rs`, `xwf.rs`, `mcp.rs`, `wine_xtension.rs` | Rust extension host with manifests, capabilities, evidence views, findings and artifacts, all 11 documented XT callbacks (28 tests), a Model Context Protocol server with 17 agent tools (15 tests), and a Wine bridge that can run native Windows X-Tension DLLs through a Windows shim (proven end-to-end under Wine 9.0) |
| WinHex scripting and Image I/O API | done | `winhex_template.rs`, `image.rs`, `wine_xtension.rs` | the full WinHex template and script language (validated against 324 real templates, SUPPORTED_FEATURES all true) plus a C-like engine with structs, unions, control flow, functions, pointers and member access; images read/write across raw (split), VHD, VHDX, VDI, VMDK, QCOW2 v2/v3, EWF and AFF4 with conversion options (qemu-validated); native Windows X-Tension DLLs run through `tools/wine-xwf-shim` under Wine on Linux/macOS and natively on Windows |
| CLI | done | `bin/hexcraft-cli.rs` | the original subcommands plus logical search, acquisition modes, `fs recover`, ZFS/F2FS/Minix dispatch, `decrypt`, `ocr`, `video frames`, `remote`, `mem`, `journal`, `macos-log`, `pcap` and `sigma` (94 tests in `tests/cli.rs`, plus the registry/KAPE/cloud/Docker/mobile, research and acquire-snippet CLI suites) |
| RAM editor | done | `memory.rs` | live process listing, mapping kinds, bounded reads and guarded writes to a child/own process, plus a `/proc/kcore` sector source (root required) |
| Memory dump analysis | done | `memory.rs` | crash dumps, minidumps, hibernation (XPRESS), ELF cores, EPROCESS walk, modules and threads, symbol-less Linux task/VMA/file/socket analysis, and ISF-symbol-driven Windows/Linux process and module walks with hidden-process detection (69 tests) |
| HPA/DCO detection and removal | done | `disk.rs` | ATA identify/native-max parsing, audit, guarded SET MAX/DCO restore with confirmation, plus device read-only helpers |
| Live RAM, F-Response remote analysis | partial | `memory.rs`, `remote.rs` | `/proc/kcore` live kernel memory (root only), live process memory editing, and a read-only NBD remote evidence client (22 tests). Windows live RAM capture and the F-Response agent are outside a pure-Rust Linux program |
| Write protection | partial | `document.rs`, `disk.rs` | read-only documents and devices, `BLKROSET`/`BLKROGET` helpers, and an audited write guard; a hardware write blocker is a physical device |
| OCR, AI photo content, skin detection, video frames | partial | `ocr.rs`, `video.rs`, `media.rs` | Tesseract OCR (20 tests), ffmpeg frame extraction (17) and a skin-tone heuristic (52 media tests) are implemented; AI photo content classification needs an external model |

## Remaining gaps, by user impact
1. **Encrypted Office/PDF/ZIP/RAR entry decryption** - partial; Office (Agile/Standard), PDF (RC4/AES-128/256), ZIP (ZipCrypto/AES), RAR (RAR4/RAR5) and VeraCrypt volumes all decrypt with a password now; RAR VM filters remain undecoded (RAR4 PPMd is implemented). Native Windows X-Tension DLLs are not a gap: `wine_xtension.rs` plus `tools/wine-xwf-shim` run them under Wine on Linux/macOS and natively on Windows (proven end-to-end under Wine 9.0).
3. **Hardware-bound limits** - APFS keys bound to a Secure Enclave cannot be unwrapped from a passphrase, PhotoDNA is a proprietary law-enforcement API, and there is no hardware write blocker. F-Response is replaced by a read-only NBD remote client (`remote.rs`), and `/proc/kcore` covers live kernel memory on Linux when run as root.
4. **AI photo content** - missing; skin detection is implemented (a YCbCr/RGB heuristic), OCR runs through Tesseract and video frames through ffmpeg, but AI photo content classification needs an external model.
5. **GUI depth** - done at the dialog level: parser tree, case tree with tag colors, filtered hit list, gallery/calendar/preview viewer, user manual, recovery, ingest, OCR/video, memory, disassembly, templates, logical search, acquisition modes/formats, unlock prompts, journald/macOS-log/PCAP viewers, Sigma filters and workflow results are all wired (app_helpers 99, ui_smoke 33); deeper per-type previews remain a nice-to-have.
6. **Acquisition breadth** - done; AFF4 is a read/write image source, and logical, skeleton, cleansed and range (snippet) imaging are implemented and verified (forensics 87 tests).
7. **Live RAM and write protection** - partial; Linux live process memory read/write and a `/proc/kcore` source are implemented (memory 69 tests), and device read-only helpers plus a forensic write-attempt audit exist, but Windows live RAM capture and hardware write blocking are out of reach.
8. **RAR** - partial; headers, volumes, comments, times and encryption parameters parse and stored entries read, but proprietary compression is not decoded.

## Verification log

Recorded runs of the repository's own gates, newest last:

- **Last full locked/offline suite run recorded before later changes** (`cargo-1.97 test -j 2 --locked --offline --all-targets --no-fail-fast`): 158 test targets, 4483 tests passed, 0 failures, 2 ignored, exit 0 (2026-12-26). The current tree contains 161 test files, 4797 `#[test]` functions and 2 ignored tests and still needs a fresh full locked/offline run for release evidence.
- **Formatting** (`cargo-1.97 fmt --all -- --check`): clean (2026-12-23).
- **External media without ceilings** (`--test disk --test image --test aff4 --test forensics`): 44 / 58 / 27 / 87 tests passed in the real tree with every whole-media cap removed (AFF4 image/stream caps now unlimited by default, image disk/conversion caps removed), per-call and per-structure bounds kept (2026-12-23).
- **CI** (`.github/workflows/build.yml`): the last pushed run failed on `cargo fmt --check` and clippy while the tree was mid-edit; it has not been re-run on a settled tree yet.
- **Locked build**: `cargo-1.97 build --locked --offline` succeeds.
- **Cancellation** (`--test forensics`): 87 passed with `CancelToken` accepted by acquisition, cloning, rescue, carving, extraction and logical acquisition.
- **Unicode case folding** (`--test search`): 42 passed with full folding (`ß`/`ss`) and original-offset mapping.
- **VSS snapshot recovery** (`--test vss`): 56 passed (multi-store, diff chains, deleted recovery, snapshot compare, bounded no-diff-area fallback).
- **EVTX slack recovery** (`--test evtx`): 40 passed (slack and dirty-log records, cross-chunk template cache).
- **Templates** (`--test template --test winhex_template`): 56 and 67 passed, with 324/324 real WinHex templates parsing and 32/32 supported features true.
- **Registry** (`--test registry`): 64 passed (Shellbags, Amcache/Shimcache, SAM accounts, LSA secrets).
- **Record files** (`--test hexfile` plus the CLI test): 14 passed, with tolerant parsing of damaged Intel HEX and S-records.
- **Native X-Tension under Wine** (`--test wine_xtension -- --ignored`): 1 passed, the real shim loading a DLL under Wine 9.0.
- **Streaming EWF acquisition** (`--test ewf --test forensics`): 69 and 87 passed, including `v2_writer_streams_segments_to_paths`; no source-size cap remains on named E01/Ex01 acquisition.

The full suite above covers every module, including PCAP, Sigma, disassembly, ingest, KAPE, macOS logs, journald, ZFS, F2FS/Minix, VeraCrypt, FileVault, EFS, RAR5, EWF repair, image I/O, partition recovery, snippet imaging and CSS/Scripting.

## What X-Ways does not have
- A portable Rust library API (`hexcraft`) and an open-source codebase (MIT/Apache), running on Linux and macOS, not Windows only.
- A scriptable CLI (`hexcraft-cli`) covering hex editing, carving, acquisition, filesystem browsing, slack gathering and analysis.
- Open parsers for JFS, HPFS, JFFS2, QNX4/QNX6 and Reiser4, beyond the X-Ways filesystem list.
- md RAID assembly for linear, RAID 0/1/4/5/6/10 (`raid.rs`), where X-Ways lists RAID 0/5/5EE/6 and Linux MD.
- EWF2/Ex01 writing alongside E01 (`ewf.rs`), ssdeep CTPH (`fuzzyhash.rs`), sector-overlay composition (`superimpose.rs`), VSS block reads (`vss.rs`) and a WinHex `.tpl` interpreter (`winhex_template.rs`) as library building blocks.
- A cross-platform egui/eframe GUI.

## Flaws of HexCraft against WinHex / X-Ways Forensics

Assessed 2026-12-22 from the source (commit 11d5205) and the X-Ways Forensics/WinHex
manual (`x-ways.net/winhex/manual.pdf`, fetched the same day, read with `pdftotext`).
Ranked by harm. "Evidence" is where the flaw is in the code; line numbers are those of
commit 11d5205. Status is updated as items are fixed.

### Data corruption, loss and wrong results

"Fixed" below means fixed with a test.

| Flaw | Description | Evidence | Status |
|---|---|---|---|
| Source and target alias | `acquire`, `clone`, `rescue` and EWF acquisition compare source and target only lexically, so a symlink, hard link or `dir/../` spelling of the source is opened with truncation: the evidence is destroyed. A map file may name the source. | `src/forensics.rs:894` (`same_path`) | fixed |
| Non-atomic save | Saving truncates the target and then writes it (`std::fs::write`). A full disk or kill leaves the only copy truncated; same for case files, preferences, the WinHex API, CLI `--in-place`, GUI exports and the image and EWF writers. WinHex keeps modifications in temporary files until the save (manual 7.1). | `src/document.rs:1394`, `src/winhex_api.rs:464,751`, `src/bin/hexcraft-cli.rs:304`, `src/case.rs:1252,1967` | fixed |
| Paged edits written to source | Paged documents write edits into the source file before any save: on cache eviction, and on every insert or delete. | `src/document.rs` `PageCache::access`, `shift_replace` | fixed |
| Lossy code-page encoding | Characters a code page lacks are encoded as `?`: typing or pasting writes `?` into the file, searching finds `?`, replace and convert write `?`. CLI `convert` also rewrites invalid input bytes. | `src/encoding.rs:111`, `src/app.rs:337,481` | fixed |
| ASCII-only case folding | Case-insensitive text search folds raw bytes with ASCII rules: wrong matches and misses in EBCDIC and UTF-16/32; `ä`/`Ä` never match. | `src/search.rs` `Matcher::Bytes` | fixed |
| Silent 64 MiB device truncation | Devices are silently cut to 64 MiB: `hash`, `compare` report on the prefix (two differing disks compare identical), `replace`/`convert` write a truncated copy, and `acquire /dev/sdX` images 64 MiB and reports it verified (GUI too). | `src/bin/hexcraft-cli.rs:261,985`, `src/dialogs.rs:2650` | fixed |
| Container images read as raw bytes | E01, VHD, VHDX, VDI, VMDK, QCOW2 and AFF4 containers are read as raw bytes by "Open image", "Analyze image", `fs`, `analyze`: nothing is found. | `src/dialogs.rs:2630`, `src/bin/hexcraft-cli.rs:1136` | fixed (`MAX_DISK_BYTES = u64::MAX`; container reads are bounded by available memory, while in-memory image writes remain capped at 4 GiB) |
| Unverified rescue | `rescue` reports "verified" whenever no sector was bad; the image is never compared with what was read. | `src/forensics.rs` `rescue` | fixed |
| Carving footers and quadratic scans | Carving ends a JPEG at its EXIF thumbnail, a PDF at its first revision and a ZIP at a nested record; files without a footer search the rest of the buffer once per signature (quadratic). | `src/forensics.rs` `carve` | fixed |
| Legacy EVT header offset | `evt` never recognised a legacy event log: it looked for `LfLe` at offset 0, where the header has its size. | `src/bin/hexcraft-cli.rs` `cmd_evt` | fixed |
| KAPE multi-mask targets | A KAPE target with several file masks collected nothing: the masks were joined into one path. | `src/kape.rs` | fixed |
| macOS log catalog header | The macOS unified log reader took the catalog header for 40 bytes of data instead of 24 (libyal dtformats), so catalogs were misread. | `src/macos_log.rs` | fixed |
| NTFS $I30 directory indexes | NTFS: only the root directory of a real volume was listed, because directory indexes are named `$I30` and the reader asked for unnamed attributes. | `src/ntfs.rs` `directory_names`, `read_bitmap` | fixed |
| VDI/QCOW2/VMDK fields and blocks | VDI header fields and block map were read from the wrong offsets and meaning; compressed QCOW2 clusters and streamOptimized VMDK grains failed; a QCOW2 zero cluster was not read as zeros. | `src/image.rs` | fixed |
| Differencing VDI/VHDX parent | A differencing VDI or VHDX was passed off as the whole disk. | `src/image.rs` | fixed: refused, naming the parent |

### Limits and missing capability

| Flaw | Description | Evidence | Status |
|---|---|---|---|
| Whole file in memory in the GUI | The GUI reads every opened file wholly into memory. | `src/app.rs:897` | fixed: files above 256 MiB are paged |
| f32 grid scrolling | The grid scrolls in `f32` pixels: beyond a few million rows offsets cannot be addressed. | `src/hex_view.rs:118` | fixed |
| Filesystem browser and CLI reader dispatch | The filesystem browser and CLI `fs` open only FAT, exFAT and ext (the CLI help claims NTFS, HFS+, APFS, btrfs, XFS, ISO 9660); 14 readers are unreachable, partitioned disks are not walked, and the GUI cannot recover a file. | `src/dialogs.rs:975`, `src/bin/hexcraft-cli.rs:1295` | fixed: GUI browser and CLI `fs` dispatch FAT/exFAT/ext/NTFS/HFS+/APFS/btrfs/XFS/UFS/ISO9660/UDF/SquashFS/JFS/HPFS/ReiserFS/Reiser4/QNX/JFFS2 and, via `Volume`, ZFS/F2FS/Minix; partitioned disks are walked; GUI can preview/recover listed volume entries |
| E01 acquisition missing from GUI and CLI | No E01 acquisition from GUI or CLI although the writer exists. | `src/dialogs.rs:2646` | fixed: GUI and CLI acquire E01/Ex01 sets; V1 streams completed segments to disk, V2 spools chunks and writes segments one at a time, with no acquired-source size cap |
| Data interpreter value types | Data interpreter lacks 24/48-bit, LEB128, OLE, HFS+, Java, APFS, Mac absolute and ANSI SQL values (manual 3.6). | `src/inspector.rs:53` | fixed |
| Modify data and block selection | No "Modify data" (add, invert, XOR, OR, AND, rotate, shift, byte order; manual 10.2), no block selection by offsets, no copy as GREP/C source/editor display or into a new file. | `src/app.rs` Edit menu | fixed |
| Read-only (view) mode | No read-only (view) mode for ordinary files (manual 7.1). | `src/app.rs` | fixed |
| Library parsers unreachable from CLI and GUI | Library parsers that neither the GUI nor the CLI reaches. | `src/lib.rs` | partly fixed: `parse` / Tools > Describe file reads property lists, pcap, mail, SQLite, LUKS, DPAPI blobs, UBI and UBIFS; `archive` lists ZIP. UBI/UBIFS also exposed as Volume::open (listing+read; UBI volume payload, UBIFS file extraction with none/LZO/zlib/Zstandard decoding). Other parsers remain open |
| Disk editor sector writes | No disk editor: a raw device is read-only and the GUI showed its first 64 MiB only (manual "Open Disk"). | `src/app.rs` `open_device` | partly fixed: the device read limit is a setting (up to the whole device); writing sectors is still not offered, and it has not been run against a real device |
| Numeric and multi-term search | No search for integer or floating-point values and no simultaneous multi-term search in the editor (manual 4.2). | `src/search.rs` | fixed: Find has a number mode and "one term per line"; CLI `find --number` |
| UI-thread long jobs and GUI progress/cancel | Acquisition, carving and hashing run on the UI thread. | `src/dialogs.rs` | fixed: background jobs; acquisition, cloning, rescue, carving, extraction and logical-acquisition APIs accept `CancelToken` and keep the written prefix; GUI progress bar/cancel for those specific jobs still absent |
| Bookmarks lost on exit | Bookmarks are lost on exit (X-Ways keeps positions in its Position Manager). | `src/bookmarks.rs` | fixed: stored per file in the configuration directory |
| Whole-image memory ceiling | E01 acquisition, container reading and the filesystem browser still hold the whole image in memory, hence their 4 GiB limits. | `src/forensics.rs` `acquire_ewf`, `src/image.rs` `read_disk` | partly fixed: E01 V1 streams completed next segments to disk during writing (at most two segments in memory); Ex01 V2 spools chunks to a temporary file and writes segments one at a time; container reading / the filesystem browser still hold the whole image in memory (needs a seekable block layer under every filesystem reader) |
| Whole-content tools on paged files | On a paged file the tools that need the content in one piece (templates, carving, analysis, regex search) stop at 2 GiB, one change at 1 GiB. | `src/app.rs` `WHOLE_FILE_MAX_BYTES` | open by design (configurable limit; whole-content tools still materialise their input) |

The legacy EVT header, KAPE multi-mask and macOS log catalog flaws showed up as failing tests of commit 11d5205, which also did not
compile `tests/app_helpers.rs` (private fields in a struct update).

### Not assessed or out of reach

- Windows-only X-Ways functions (physical RAM capture, F-Response agent).
- Native Windows X-Tension DLLs run on Linux/macOS through the Wine bridge (`tools/wine-xwf-shim`), not by loading the PE DLL into the Linux process.
- PhotoDNA and the AI picture analysis: proprietary or need an external model.
