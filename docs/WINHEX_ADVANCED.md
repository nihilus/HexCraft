# WinHex / X-Ways Forensics: advanced features

Research note, 2026-12-21, for features not covered in [XWAYS_FEATURES.md](XWAYS_FEATURES.md).
Sources: the WinHex/X-Ways 21.9 manual (`manual.pdf`, read as text with `pdftotext -layout`),
the X-Tensions pages (`x-tensions.html`, `api.html`, `XWF_functions.html`, `XT_functions.html`),
GitHub: kacos2000/WinHex_Templates, chadgough/x-tensions, forensenellanebbia/xways-forensics,
ThomasVogl/xwf-api-rs; and this tree.
Legend: **[S]** = verified in a source read for this note (manual, API page or code); **[D]** = my design
suggestion or general format knowledge, not verified from those sources.

## 1. Sector superimposition / virtual sector overlays

- **Feature.** [S] Manual 10.4: overlays raw sectors on a read-only disk or interpreted image to repair a bad
  magic, partition nibble or `$MFT` pointer. A sector file applies from the cursor sector, or at sector *n*
  when named `n.sector`; whole sectors only, one disk at a time, inherited by its partitions, remembered per
  evidence object.
- **Structures.** [D] `(start_sector, data, source)` in a sorted non-overlapping set: a sector map, the seam
  §5 and §13 reuse.
- **HexCraft.** [D] `disk.rs`: `SectorOverlay` and a `SectorSource` trait applied in `DiskSource::read_at`;
  `case.rs` persists overlays; CLI `overlay`.
- **Tests.** A zeroed MBR signature hides the partition and the overlay restores it; random overlays equal a
  manual splice; the base file is unchanged.

## 2. HPA and DCO detection and removal

- **Feature.** [S] Manual 4.11: with a forensic license X-Ways detects host-protected areas (HPA) and device
  configuration overlays (DCO) on ATA/SATA disks, warns when the size was artificially reduced and lists the
  real sector count.
- **Structures.** [D] IDENTIFY max LBA words 60-61/100-103; HPA when READ NATIVE MAX (0xF8) exceeds it; DCO
  via DEVICE CONFIGURATION IDENTIFY (0xC2) can exceed both. Removal writes SET MAX ADDRESS (0xF9/0x37) or
  DEVICE CONFIGURATION SET (0xC0) on a non-frozen drive; never on open.
- **HexCraft.** [D] New `ata.rs` used by `disk.rs`; `DiskInfo { reported, native, dco }`; explicit `hpa remove`.
- **Tests.** Canned IDENTIFY/NATIVE MAX/DCO fixtures; frozen refusal via a mock transport; hardware `#[ignore]`.

## 3. RAM editing and memory-dump analysis

- **Feature.** [S] Manual 7.5: edits physical RAM and process memory live; pages concatenated, gaps as "?";
  in-place editing only, keyboard-only undo, physical RAM access XP 32-bit only. Main memory analysis
  (forensic license) opens a dump like a disk, lists processes including hidden ones, and offers
  signature-based structure search; complete Windows 2000..7 dumps, 32-bit fully.
- **Structures.** [D] A dump is a physical address space; the process walk is EPROCESS via `ActiveProcessLinks`
  from KPCR/KDBG plus page tables (CR3); hiberfil.sys is XPRESS-Huffman. Verify against Volatility symbols.
- **HexCraft.** [D] New `memory.rs`: `MemoryRegion` and a `MemorySource` over a dump; dumps open read-only;
  region listing and carving via `forensics.rs`; hiberfil needs a new codec (`inflate.rs` is DEFLATE only).
- **Tests.** Synthetic crash-dump header and two-process EPROCESS chain; fuzzed region tables; hiberfil page
  round-trip.

## 4. Windows dynamic disks and LDM

- **Feature.** [S] Manual 3.3.1: WinHex understands LDM dynamic disks (MBR and GPT style) and simple,
  spanned, striped and RAID 5 volumes. [S] `src/ldm.rs` here parses the database into
  `Ldm { disks, partitions, volumes }` with `LdmVolume { volume_type, extents }` and
  `LdmExtent { disk_index, start_sector, sector_count, volume_offset }`.
- **Structures.** [S] PRIVHEAD, TOCBLOCK, VMDB and VBLK records, big-endian, in the last MiB of an MBR-style
  dynamic disk or an LDM Metadata partition in GPT style.
- **HexCraft.** Done: `Volume::open`/`open_assembled` assemble LVM/LDM/md RAID volumes (including nested
  RAID 50/60 and RAID 5 parity rebuild for a missing member) into one browsable volume.
- **Tests.** Extent lookup at every boundary of a striped and a RAID 5 volume; parity rebuild; out-of-range
  `disk_index` rejected.

## 5. Volume shadow copies

- **Feature.** [S] Manual 6.2.2: VSS host files are parsed optionally; snapshots yield files gone from `$MFT`
  and previous versions, reconstructed up to 1 GB and marked "SC #"; duplicates up to 128 MB are suppressed.
  [S] `src/vss.rs` here scans stores, volume records, catalogs and diff areas into `Vss`, exposing
  `ShadowCopy { original_offset, original_length, block_size, data_offset, mappings, bitmap }` and `BlockMapping`.
- **Structures.** [S] A diff area holds a block bitmap and mapping pairs from original to stored blocks under
  `System Volume Information`.
- **HexCraft.** Done at library level: `Volume::open_shadow` / `open_shadow_chain` materialise a copy (or
  its layered diff chain) through the §1 sector map (stored block for set bits, live volume otherwise),
  reconstruction capped at 1 GiB, browsable through CLI `fs --shadow` and the GUI filesystem browser.
  Previous-version marks are not implemented (`case.rs` has none).
- **Tests.** A synthetic diff area with one changed block returns shadowed bytes there and live bytes
  elsewhere; bitmap/mapping disagreement warns; mapping overflow rejected.

## 6. Deleted-file recovery and carving inside files

- **Feature.** [S] Manual 8.1-8.2, 6.2.2: deleted entries are recovered via Recover/Copy; carving by header
  signature writes files by type or lists them in a virtual directory, optionally as children of existing
  files; NTFS `$LogFile` and the Ext3/4 journal reconnect deleted files. [S] Here `filesystem.rs` lists deleted
  FAT entries and `ntfs.rs` walks live MFT records (`deleted_entries()`/`recover_data()` since added).
- **Structures.** [D] NTFS: MFT flags bit 0 = in use, sequence number, `$DATA` runs; FAT: name byte 0xE5, start
  cluster; ext4: extents, inode bitmap, journal.
- **HexCraft.** [D] `ntfs.rs::deleted_entries()` keeping runs whose clusters were not reallocated; ext inode scan
  in `filesystem.rs`; `forensics.rs::carve_in_file(parent)`; results in `case.rs`.
- **Tests.** Synthetic NTFS with one intact and one reallocated deleted record; FAT deleted entry; ext4 extent
  tree; carving inside an archive member; truncated records.

## 7. Indexing, full-text search and hit lists

- **Feature.** [S] Manual 5.10-5.14, 6.3.10: simultaneous search over an unlimited term list in up to six code
  pages; logical search per file including slack; hit list with absolute/relative offset, description and
  context; terms combine OR by default, "+" = AND, "-" = NOT, plus NEAR/NOT NEAR with a byte distance,
  "1 hit per item" and fuzzy AND; index 5-25% of the data, min word length 4. [S] Here
  `search.rs` holds one `Pattern` at a time and has no index. (Update: `index.rs` now provides the ranked full-text index described above.)
- **Structures.** [D] Inverted index term → postings (item, relative offset); query AST
  `Term/And/Or/Not/Near(distance)` evaluated by intersecting sorted postings, proximity by offset windows.
- **HexCraft.** [D] New `index.rs` (`Index::build`, `Index::query`); `search.rs` stays the brute-force reference;
  `case.rs` gains `SearchTerm` and `SearchHit { item, rel, abs, codepage, slack }`; hit list in `dialogs.rs`.
- **Tests.** Property test: index results equal filtering `search::find_all` for random corpora and queries;
  hostile posting counts; one-hit-per-item dedup; NEAR boundary distances.

## 8. Event lists, timelines and calendar views

- **Feature.** [S] Manual 5.15: metadata extraction compiles events from filesystem timestamps, registry,
  EVTX/EVT, browser histories, e-mail, memory and many artifact types into a hit-list-like view with timestamp,
  type, category and description, filterable by date. [S] Manual 3.3.5: the Calendar
  shows all six timestamp columns (or events) as a heat map, darker = more activity, weekends marked, hover
  count, click sets the filter boundary, minimum year 2000. [S] `case.rs` already has `TimelineEvent`/`EventKind`.
- **HexCraft.** [D] Add `timeline.rs` or extend `case.rs`: an `EventSource` trait implemented by `registry.rs`,
  `evtx.rs`, `prefetch.rs`, `lnk.rs`, `sqlite.rs`, `ntfs.rs`; a pure `calendar_grid(year, events)`; rendering in
  `dialogs.rs`.
- **Tests.** Fixture artifacts produce exact event lists; bucketing across leap days, DST and out-of-range years;
  inclusive filter boundaries; stable sort.

## 9. Disk imaging formats and containers

- **Feature.** [S] Manual 10.7: imaging writes WinHex backup (.whx), evidence file (.e01) or raw; .whx/.e01 are
  Deflate-compressed, .e01 is splittable, has an integrated hash and description, is AES-CTR encryptable and
  readable/writable. [S] `image.rs` here reads and writes Raw, VHD, VHDX, VDI, VMDK, QCOW2, E01/EWF and AFF4 (`ImageFormat::Ewf`, `Aff4`).
  [S] AFF4 reaches X-Ways through the Image I/O API.
- **Structures.** [D] E01/EWF: 13-byte file header (`EVF`…), 76-byte section descriptors (type, next offset,
  size, padding, Adler-32), sections header/volume/disk/sectors/table/digest/hash/done, 32 KiB compressed
  chunks. AFF4: ZIP with RDF metadata and a bevy-segmented image stream. Verify against libewf and the AFF4 spec.
- **HexCraft.** [D] `image.rs`: `ImageFormat::Ewf` and `Aff4`, a `SegmentReader` for split files;
  `forensics.rs::acquire` gains an output format and verifies the container hash.
- **Tests.** An E01 fixture from an independent tool (never only our writer); malformed section offsets and chunk
  tables; an AFF4 fixture; acquisition verify round-trip.

## 10. Hash sets and block hashing

- **Feature.** [S] Manual 5.18, 6.2.4: hash databases of 257 `.xhd` bucket files; sets are
  irrelevant/notable/uncategorized and import from NSRL RDS 2.x, HashKeeper, ILook, Project Vic JSON or a simple
  text file; a separate block hash database (default 512 B) finds fragments of known files in free space,
  combines contiguous matches and skips trivial blocks. [S] `hashset.rs` here imports NSRL CSV and plain text,
  looks up and filters. (Update: block hashing exists in `blockhash.rs`, and
  `hashset.rs` now persists a categorized database as one bucket file per
  (category, algorithm) pair; importers assign categories — NSRL as
  irrelevant, Project VIC as notable, EnCase binary from its set category,
  HashKeeper `.hke` `notable_flag` via `import_hashkeeper_with_hke`, and the
  CSV column round-trips.)
- **HexCraft.** [D] `hashset.rs`: `HashSetCategory`, `HashDatabase` with 256 on-disk buckets plus a manifest,
  `BlockHasher` over aligned windows; `checksums::Algorithm` already has MD5/SHA-1/256.
- **Tests.** Import/export round-trip; duplicates and category merges; a block match across a fragmented file;
  bounded memory; hostile line lengths.

## 11. X-Tensions API and a Rust extension surface

- **Feature.** [S] API pages: an X-Tension is an in-process Windows DLL exporting `XT_*` callbacks and calling
  `XWF_*`. Mandatory `XT_Init`; optional `XT_Prepare`/`XT_Finalize`/`XT_ProcessItem[Ex]`/`XT_PrepareSearch`/
  `XT_ProcessSearchHit`; viewer `XT_View`; disk I/O `XT_SectorIOInit`/`XT_SectorIO`/`XT_FileIO`.
  [S] ThomasVogl/xwf-api-rs models this as an `XTension` trait; chadgough/x-tensions is the C# port.
- **HexCraft.** [S] Implemented: `xtension.rs` and `xwf.rs` provide the Rust extension host
  (manifests, capabilities, evidence views, findings, artifacts and the documented `XT_*` callbacks);
  `winhex_api.rs` is the WinHex-compatible API over the document model; `wine_xtension.rs` plus
  `tools/wine-xwf-shim` run native Windows X-Tension DLLs natively on Windows and under Wine on
  Linux/macOS; `mcp.rs` exposes the library to AI agents.
- **Tests.** `tests/xtension.rs`, `tests/xwf.rs`, `tests/mcp.rs` and `tests/wine_xtension.rs`
  (including the ignored real-Wine integration test with the sample DLL); callback order, bounds,
  error propagation and evidence immutability.

## 12. Templates and the template manager

- **Feature.** [S] Manual 7.6, Appendix A: a `.tpl` file is a dialog for viewing/editing a structure. Types:
  integers to 64-bit, `uint_flex`, `binary`, floats, `char`/`char16`/`string`/`string16`/`zstring`, booleans,
  `hex`, DOS/FileTime/OLE/SQL/Unix/Java dates, `GUID`. Body: formulas, arrays with `unlimited`,
  `goto`/`gotoex`/`move`, sections, numbered blocks, `IfEqual`/`IfGreater`/`Else`/`EndIf`, `ExitLoop`, `Exit`.
- **HexCraft.** [S] `winhex_template.rs` already interprets the header, `goto`/`move`, sections, repetition,
  conditional chains, formulas, `uint_flex`, `GUID` and most integer/string types; its docs do not list the
  float, date, binary, zstring or boolean types. (Update: `SUPPORTED_FEATURES` and `docs/SCRIPTING.md` now list them.) [D] Add those, then a `TemplateManager` scanning `.tpl` files
  with lazy header parsing and per-field edit widgets in `dialogs.rs`.
- **Tests.** Every shipped template parses (already `tests/winhex_templates_real.rs`); each new type against a
  hand-computed field; an edit round-trip changes only the intended bytes; hostile templates stay bounded.

## 13. Encryption: BitLocker, FileVault, LUKS

- **Feature.** [S] Manual: BitLocker volumes decrypt without Windows given a password, recovery key or startup key
  (.BEK), clearkey needing nothing; the case password list is tried and a verified key is stored in the evidence
  description. [S] FileVault and LUKS decryption are not documented in the manual (TrueCrypt/VeraCrypt only when
  mounted). [S] Here `encryption.rs` detects LUKS1/2, BitLocker, APFS/FileVault/CoreStorage and VeraCrypt;
  `luks.rs` unlocks PBKDF2 keyslots only, Argon2 keyslots are reported but not computed.
- **Structures.** [D] BitLocker: FVE metadata (`-FVE-FS-`), key protectors, VMK wrapped in AES-CCM, data in
  AES-XTS/CBC. FileVault 2: CoreStorage or APFS crypto with a keybag. Verify against dislocker/libbde and the
  APFS reference.
- **HexCraft.** [D] New `bitlocker.rs` (parse, unlock, sector decryption); Argon2id in `luks.rs`; FileVault/APFS
  classification in `encryption.rs`; password collection in `case.rs`; decryption as a `SectorSource` decorator.
- **Tests.** Self-built FVE metadata with a recovery protector (a wrong password fails cleanly); AES-CCM and XTS
  known vectors; Argon2 RFC vectors; a decrypted synthetic NTFS volume matching the plaintext.
