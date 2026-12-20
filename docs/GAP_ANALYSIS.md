# Gap analysis: the 15 `partial` rows of FEATURE_GAPS.md

Audit date 2026-12-22, commit `3b9932f`. Each row of `docs/FEATURE_GAPS.md` marked
`partial` was re-checked against the module source (public API, limits, caps) and its
tests in `tests/`, not against the doc label. Cross-checked with `docs/XWAYS_FEATURES.md`,
`docs/WINHEX_ADVANCED.md` and `docs/RESEARCH_FEATURES.md`.

Verdicts: **feasible** = closable in software on Linux; **blocked** = needs key material
or hardware (named); **impossible** = proprietary/Windows-only ABI; **stale** = already
complete. Effort S ≈ days, M ≈ weeks, L ≈ months for one engineer, tests included.

## Status update (2026-12-23)

Several gaps from this audit have since been closed and verified:

- **Snippet imaging** (`acquire_snippet`, `CloneOptions::start`) - forensics 87 tests.
- **Lost-partition scan** with recovery tables - partition 43 tests.
- **Logical / skeleton / cleansed acquisition** - forensics 87 tests.
- **AFF4 as an image source and writer** - aff4 23, image 34.
- **FileVault 1 passphrase unlock** (3DES-EDE) - filevault 26, apfs 23.
- **VeraCrypt volume source** with a password list - veracrypt 35.
- **CLI reach for the library** (logical search, acquisition modes, recovery, decryption, OCR, video, NBD, memory, journal, macOS log, pcap, Sigma, ioc, blockhash, wipe) - CLI 84 tests.
- **GUI reach** for every dialog listed here (acquisition, unlock, viewers, Sigma filters, recovery, ingest, memory, disassembly, templates, workflow results) - app_helpers 122, ui_smoke 35.
- **Logical search in containers** - wired in both the CLI and the Find dialog.
- **CoreStorage transaction-log fallback** (`filevault.rs::resolve_log_model`, tried only after the strict libfvde layout fails) - a real dfVFS CoreStorage image now unlocks; section 8's "no real macOS image" is superseded.
- **$LogFile undo / resurrection delivery**: `logfile::apply_undo`, multi-page record reassembly and `resurrect_records`, CLI `fs journals --redo MFT --out FILE`, and GUI Apply redo/undo (`app.rs`/`dialogs.rs`); ext recovery now scans the whole journal and uses journal inode copies (`filesystem.rs`).
- **NTFS recovery hardening**: allocation-aware `recover_data` (cut at the first cluster a live record now claims) and `$I30` slack entries listed as deleted entries (`ntfs.rs`).
- **VSS real layout**: the libvshadow layout is the primary scan path (`src/vss.rs`, verified byte-for-byte against dfvfs `vss.raw`; the legacy compact model is kept only as a fallback), and shadow copies open as browsable volumes in the GUI (`Volume::open_shadow`/`open_shadow_chain` via `dialogs.rs`) - superseding section 3's "cannot be opened as a browsable volume".
- **APFS/HFS+ parser corrections**: APFS symlink targets from the `com.apple.fs.symlink` xattr, B-tree node kinds 2 and 3 accepted, and keybag constants/flags corrected (`apfs.rs`); HFS+ catalog names stripped of control-character padding (`hfsplus.rs`).
- **Frontal face detection**: std-only Viola-Jones Haar cascade in `media.rs` (`detect_faces`, embedded cascade data, no new crate) - library-level only, not yet GUI/CLI-wired; AI photo-content classification remains open.

Update: $LogFile/Ext journal integration into the volume view, snippet (range) acquisition, the `logfile::` consumer in `VolumeJournals`, and CLI/GUI `fs recover` workflows described as missing below have since been implemented. RAR4 PPMd has since been implemented (PPMdH decoder, bit-exact against the 7-Zip Ppmd7 oracle; solid archives included), and RAR4 VM filters are decoded by an in-tree VM interpreter. Still open from the audit: the hardware-bound rows (Secure Enclave APFS keys, PhotoDNA, hardware write blocker, Windows live RAM, AI photo content). The full test suite has since passed: 163 targets, 5275 tests, 0 failures (2 ignored, 2026-12-28; see `FEATURE_GAPS.md` for the chunked-run accounting).

## Staleness update (2027-01-02)

Re-check of the current source tree against the Missing paragraphs below; these claims are superseded:

- **§1:** snippet acquisition exists (`forensics::acquire_snippet`, `src/forensics.rs:422`; CLI `acquire --start/--length`, `hexcraft-cli.rs:10752`; GUI snippet mode `app.rs:97,3755`), and CLI/GUI acquisition covers logical/skeleton/cleansed plus image conversion; the AFF4 read cap is unlimited (`MAX_IMAGE_SIZE = 0`, `src/aff4.rs:45`), only the in-memory writers keep the 4 GiB cap (`src/image.rs:432`).
- **§3:** `logfile::` is consumed by `filesystem::VolumeJournals` (`src/filesystem.rs:61,4740,4963`), GUI volume journals (`app.rs:5324,5427`; `dialogs.rs:2836`) and CLI `fs journals`/`--redo` (`hexcraft-cli.rs:4222`); ext jbd2 replay exists (`parse_ext_journal_full`/`replay_ext_journal`, `filesystem.rs:5611,5819`); shadows are browsable via `Volume::open_shadow`/`open_shadow_chain` (`volume.rs:580,600`) in `dialogs.rs:1575-1577` and CLI `fs --shadow` (`hexcraft-cli.rs:3532-3534`). The module header's "No journal replay" (`filesystem.rs:35`) is itself stale.
- **§4:** CLI `fs recover` (`hexcraft-cli.rs:3743`) and GUI Deleted-file recovery (`app.rs:6987`, `dialogs.rs:2990`) exist; NTFS deleted entries are handled via `Ntfs::parse`/`recover_data` in both. The CLI `fs recover --manifest FILE` writes a JSON-lines manifest of the listed deleted entries with `extracted_to` and SHA-256 (`hexcraft-cli.rs:3983,4035`; test `tests/cli.rs:6091`). Still open: recovered output is not written to the case.
- **§5:** RAR4 PPMd is implemented (`PpmdModel`, `src/rar.rs:5614`; `decode_ppmd_block`, `:3952`) and RAR4 VM filters too (`apply_vm_filters`/`run_vm_filter`, `:4268,4323`); real PPMd fixtures/tests exist (`tests/rar.rs:1316,1378`). The module doc claim at `rar.rs:14-15` ("detected, not undone") remains stale.
- **§6:** `logical_search` is called by GUI Find (`app.rs:4944,4975`; `dialogs.rs:191`) and CLI `find --logical` (`hexcraft-cli.rs:1298,10596`).
- **§8:** FV1 passphrase unlock is implemented with in-tree DES/3DES (`unlock_legacy`, `src/filevault.rs:3609`; `TripleDes`, `:3971`; tests `tests/filevault.rs:933,1058`) and CoreStorage metadata falls back to the transaction log in `resolve_log_model` (`filevault.rs:1047,1921`); Secure Enclave KEKs remain blocked.
- **§10:** `VeraCryptVolume` exposes `read_at` (`src/veracrypt.rs:1940,2175`), `encryption::unlock_veracrypt` exists (`src/encryption.rs:1564`), and CLI `unlock` (`hexcraft-cli.rs:11291`) consumes `--case` via `case_passwords` (`:7759,7916`); the GUI Unlock dialog exists (`app.rs:5642`, `dialogs.rs:4126`) but still reads only the typed password/list, not the case store.
- **§11:** lost-partition scan exists (`partition::scan_lost_partitions`, `src/partition.rs:4077`; `analysis::find_lost_partitions`, `src/analysis.rs:961`) and is exposed in CLI `analyze` (`hexcraft-cli.rs:2959`) and the GUI Analyze image report (`dialogs.rs:1255,1311`); a boot-record/partition repair workflow is still not exposed.
- **§12:** image conversion is exposed in CLI `image convert` (`hexcraft-cli.rs:2814`, calling `image::convert_to` at `:2854`; definition `src/image.rs:691`) and the GUI Convert image dialog (`app.rs:4630`, `dialogs.rs:4430`); §12's later sentence already says so, but its Plan item "Add hexcraft-cli image ..." is done.
- **§13:** memory and NBD are reachable: CLI `remote`/`mem` (`hexcraft-cli.rs:11337,11455`; `NbdClient::connect` `:8016`; `KcoreSource` `:9415`) and GUI Open remote device (`app.rs:5010`, `dialogs.rs:3627`) and Memory analysis (`app.rs:5076`, `dialogs.rs:3697`). No NBD sector-source adapter, Windows live RAM and F-Response remain as stated.
- **§14:** `AuditWriteGuard` is used in production `forensics::clone_disk` for block-device targets (`src/forensics.rs:1399`), reachable through CLI `clone --allow-device` (`hexcraft-cli.rs:2611,2621`); the refused-write log is surfaced in `CloneReport::refused_writes` and in CLI `clone` text/JSON output (not yet persisted to a case file), and the hardware blocker is unchanged.
- **§15:** OCR, video frames/faces and skin/face heuristics are wired: GUI (`app.rs:4803,4872,4916`; `dialogs.rs:4225,4322,2044,2049`), CLI `ocr`/`skin`/`video` (`hexcraft-cli.rs:10447,10518,10582`, specs `:11874,11886,11894`); `skin` decodes BMP/PNG/PNM/GIF/JPEG through `media::skin_stats_in_image` and AI photo-content classification remains open. The 2026-12-23 status update's "face detection library-level only, not yet GUI/CLI-wired" is also stale.

No stale Missing claim in §2, §7 or §9; §9's Secure-Enclave-only APFS blocker still holds.

## Summary

15 rows: **12 feasible, 1 blocked, 1 impossible, 1 stale**. Mixed rows (feasible main
gap plus a blocked/impossible sub-item named in its section): 8, 12, 13, 14, 15.

The tree is far ahead of the doc snapshot: several notes are already stale
("directory-tree rebuild in progress", "AFF4 missing", "Office only detected",
"RAR4 LZ unsupported"). The dominant real gap is reach, not capability - many finished
modules are callable only from Rust, not from the GUI or `hexcraft-cli`
(rows 1, 4, 6, 10, 11, 13, 14, 15).

| # | Capability (FEATURE_GAPS row) | Current evidence | Verdict | Effort |
|---|---|---|---|---|
| 1 | AFF4, skeleton/cleansed/snippet, logical acquisition | `aff4.rs`, `image.rs`, `forensics.rs` all implement except snippet (no range offset) and wiring | feasible | S/M |
| 2 | Large media (>2 TB, 8 KB sectors) | u64 offsets, 8 KiB and >2 TiB tests, GUI limit is a setting incl. unlimited | stale | – |
| 3 | $LogFile/$UsnJrnl/VSS/Ext journal mining | parsers complete; $UsnJrnl and VSS listed in tree; no $LogFile consumer, no ext journal replay | feasible | M |
| 4 | Deleted-file recovery | NTFS deleted records+streams, FAT/ext tree rebuild and filters done; no CLI/GUI workflow | feasible | S/M |
| 5 | RAR | RAR4 LZ, RAR5 LZ+filters, RAR4/5 password decryption done; RAR4 PPMd and VM filters refused | feasible | L |
| 6 | GREP regex and logical search in containers | regex wired; `logical_search` covers 6 containers with tests; no caller outside tests | feasible | S |
| 7 | FuzZyDoc and PhotoDNA | ssdeep, document sketch and TLSH exist; real FuzZyDoc/PhotoDNA not obtainable | impossible | – |
| 8 | FileVault/CoreStorage | FV2 + APFS unlock done; FV1 passphrase unlock needs 3DES-EDE; SE keys blocked; no real image | feasible | S |
| 9 | APFS encryption | keybag, KEK/VEK unwrap, XTS sector decryption done and tested | blocked | – |
| 10 | VeraCrypt/TrueCrypt + encrypted Office/PDF/ZIP/RAR | all decrypt primitives done; no volume source, no unlock path consuming case passwords | feasible | M |
| 11 | Recovery by name/type/tree, boot record recovery | boot record find/repair, filters, deleted tree done; no lost-partition scan, no workflow | feasible | S/M |
| 12 | WinHex scripting and Image I/O API | broad script subset; all 8 image formats writable; native Windows X-Tension DLLs run through the Wine bridge (`wine_xtension.rs`, `tools/wine-xwf-shim`) | done at library level; CLI/GUI reach tracked in the status update | – |
| 13 | Live RAM, F-Response | Linux live memory + `/proc/kcore` + NBD client done; none wired; Windows capture blocked | feasible | S |
| 14 | Write protection | read-only docs/devices, audited guard done; guard unused by app; no hardware blocker | feasible | S |
| 15 | OCR, AI photo content, skin detection, video frames | OCR, ffmpeg frames, skin heuristic done and tested; not wired; AI content needs a model | feasible | S/M |

---

## 1. Acquisition breadth (`aff4.rs`, `image.rs`, `forensics.rs`)

**Exists.** AFF4 is a full image format in both directions: `ImageFormat::Aff4`
(`src/image.rs:54`), read through `open_aff4` (`src/image.rs:1081`) and
`Aff4Reader` (`src/aff4.rs:537`), write at `src/image.rs:455` via `write_aff4`
(`src/aff4.rs:1728`) with `WriteOptions` (`src/aff4.rs:1708`). Logical acquisition
`acquire_logical` (`src/forensics.rs:3796`, options 3652, manifest 3640), skeleton
`acquire_skeleton` (`src/forensics.rs:5220`), cleansed `acquire_cleansed` (`:5280`),
with region kinds and reports (`:4504`, `:4512`, `:4533`). Tests: `tests/aff4.rs`,
`tests/forensics.rs:1841` (logical), `:2042` (skeleton).

**Missing.** (a) Snippet image: no acquisition of a chosen range. `acquire` only
takes a prefix cap `max_bytes` (`src/forensics.rs:36`; `CloneOptions` 565 has no start
offset), so sectors N..M cannot be imaged. (b) Wiring: `hexcraft-cli acquire`
(`src/bin/hexcraft-cli.rs:1269`) is raw/EWF only; no CLI/GUI path for skeleton,
cleansed, logical or image conversion. (c) AFF4 is capped at 256 MiB
(`MAX_IMAGE_SIZE`, `src/aff4.rs:32`).

**Plan.** Add `start: u64` to `CloneOptions`, seek the source before cloning
(`clone_reader` already seeks at `src/forensics.rs:768`), hash the range and verify the
read-back: that is the snippet image. Then add `acquire --offset/--length`,
`--skeleton`, `--cleansed`, `--logical` and `--format raw|ewf|aff4|vhd|vhdx|vdi|vmdk|qcow2`
to the CLI, and an acquisition dialog reusing `image::write_image_to`
(`src/image.rs:473`). Tests: a snippet of a known slice equals the manually sliced
image with matching hashes; range past EOF rejected; one CLI end-to-end per mode.

**Risks.** "Snippet" semantics differ by vendor (byte range vs selected files); the AFF4
writer is in-memory, so large images need a streaming writer.

## 2. Large media (>2 TB, 8 KB sectors) (`disk.rs`, `app.rs`)

**Exists.** 64-bit offsets throughout `DiskSource` (`src/disk.rs:1389`), configurable
sector size (`DiskSource::open_with_sector_size`, `src/disk.rs:1432`). Tested: 8 KiB
sectors (`tests/disk.rs:638`, `:687`), a sparse file beyond 2 TiB with last-sector reads
(`tests/disk.rs:686`). The GUI device limit is a setting with choices 64 MiB to 4 GiB and
0 = whole device (`DEVICE_LIMIT_CHOICES`, `src/app.rs:39-45`; resolver
`effective_device_limit`, `:4179`), and device sector sizes come from sysfs
(`src/app.rs:4113`).

**Verdict: stale.** The row's stated gap ("unlimited in progress") is closed. The only
remaining bound is that the GUI device tab reads the device into a `Vec`
(`src/app.rs:1310-1335`), so "unlimited" is limited by RAM; that is the whole-file-in-memory GUI flaw
and the disk-editor gap (paged device backing), not media-size support. The library can address a 2 TiB disk; the GUI
tab cannot hold it.

## 3. $LogFile/$UsnJrnl/VSS/Ext journal mining (`logfile.rs`, `usn.rs`, `vss.rs`, `filesystem.rs`)

**Exists.** Full `$LogFile` parser with redo/undo operations (`src/logfile.rs:522`
`LogFile`, `:464` `JournalOperation`); `$UsnJrnl` parser (`src/usn.rs:304`), wired into
the parser tree (`src/app.rs:4613`) and timeline events (`src/events.rs:37`); VSS store,
catalog, diff area, `ShadowReader`/`ShadowSectorSource`/`read_shadow`
(`src/vss.rs:744`, `:862`, `:1427`), listed in the tree (`src/app.rs:4792`, `:4884`);
tests `tests/logfile.rs`, `tests/usn.rs`, `tests/vss.rs` (incl. an NTFS volume
materialised from a shadow copy, `tests/vss.rs:835`).

**Missing.** `logfile::` has no consumer outside its own module (grep across `src/`), so
`$LogFile` never reconnects a deleted file. ext journal: only `journal_inode` is exposed
(`src/filesystem.rs:561`, `:2596`) and the module says "No journal replay"
(`src/filesystem.rs:33`). VSS shadow copies are listed in the tree but cannot be opened
as a browsable volume in the GUI (no `ShadowReader` use in `dialogs.rs`).

**Plan.** (a) NTFS: replay redo ops onto an MFT index overlay (create/rename/delete/set
runs), expose `ntfs::recover_from_log()` returning `DeletedEntry`s for the recovery UI.
(b) ext: parse jbd2 descriptor/data/commit blocks, replay the block list, re-list deleted
inodes. (c) VSS: wrap a shadow copy in `ShadowSectorSource` and open it as a second
read-only tab. Tests: synthetic `$LogFile` containing a deleted file's redo; one ext
journal transaction; shadow tab lists the pre-change file. Effort M over all three.

**Risks.** Log wraparound and stale redo records, LSN ordering, ext4 metadata checksums,
and duplicated hits against the existing USN path.

## 4. Deleted-file recovery (`filesystem.rs`, `ntfs.rs`)

**Exists.** NTFS: deleted MFT records with path guess, streams and data-run reads
(`src/ntfs.rs:1430-1462`, scan `:1819`, `guess_paths` `:1916`), tested
(`tests/ntfs.rs:1275`). Other filesystems: `Filesystem::recover` descends deleted
directories, salvages VFAT long names and ext slack (`src/filesystem.rs:879`), with
name/extension/magic filters (`RecoveryFilter`, `:629`, `recover_entries`, `:989`),
tested (`tests/filesystem.rs:1316-1547`). The note "no directory-tree rebuild" is
stale.

**Missing.** No user-facing workflow: no `recover` subcommand in the CLI and no GUI
action (grep). NTFS recovery is not reachable through `Filesystem::recover` (NTFS is
parsed by `ntfs.rs`, `src/filesystem.rs:50`), and recovered output is not written to the
case or a manifest.

**Plan.** CLI `recover <image> --output DIR [--name GLOB] [--ext E] [--magic HEX]
[--deleted] [--hash sha256]`: open NTFS via `Ntfs::parse` or others via
`Filesystem::recover`, filter, write each file and emit a CSV/JSONL manifest with
original path, MFT index or cluster, timestamps, hash and status. GUI dialog with the
same fields feeding the case tree. Tests: synthetic NTFS with one intact and one
reallocated record (second reported, not silently written); filter combinations;
manifest round-trip. Effort S/M.

**Risks.** Reallocated clusters yield plausible garbage, so the allocator bitmap must be
checked before claiming success; best-effort paths must stay labelled.

## 5. RAR (`rar.rs`)

**Exists.** RAR4/5 headers, volumes, comments, recovery; RAR5 LZ decoding with delta/x86/
ARM filters (`src/rar.rs:8`, `extract_rar5` `:1170`); RAR4 LZ (`Unpacker4`, `src/rar.rs:3590`,
used by `extract_rar4` `:1083`) and RAR4/5 password decryption (`extract_with_password`,
`:1057`; RAR4 key schedule `:4102`). Tests `tests/rar.rs`.

**Missing.** RAR4 PPMd (`src/rar.rs:3783-3784` returns `Unsupported`) and RAR4 VM filter
code (module doc `:1022`). There is no PPMd fixture. Note: the module header (`:15-18`)
still says encryption is "detected, not undone", which contradicts `:1057` - a doc defect.

**Plan.** Implement PPMd variant H with RAR's model and sub-allocator behind the
`read_tables` branch, plus the RAR4 VM filter interpreter (same filter families as the
RAR5 path). Validate byte-exactly against `unrar` on archives made with `rar -m5 -mdG`
(PPMd). Effort L.

**Risks.** The exact model details are documented only in unrar's source, whose licence
forbids reuse; the implementation must be written from the public PPMd description
(e.g. 7-Zip's LGPL PPMd) and validated bit-exactly. Solid archives multiply decoder state.

## 6. GREP regular expressions and logical search (`regex.rs`, `search.rs`)

**Exists.** `Pattern::Regex` (`src/search.rs:41`) is wired into search and the CLI
(`src/bin/hexcraft-cli.rs:698`); the REGEX engine is in-tree with explicit caps
(`src/regex.rs:43-52`, `Regex` `:1369`). `logical_search` (`src/search.rs:708`) descends
ZIP, OLE, PDF, TAR, gzip/zlib and EML/mbox (`LogicalTarget`, `:566`) with depth/byte/
member/hit caps (`:554-562`), tested for every target (`tests/search.rs:481-623`).

**Missing.** `logical_search` has no caller outside tests (grep of `app.rs`,
`dialogs.rs`, `bin/`), so "search inside compressed/PDF/EML" is not reachable from the
product. The note "being added" is stale for the library.

**Plan.** CLI `find --logical [--in zip,pdf,email,...] [--depth N]` and a GUI Find
checkbox, mapping `LogicalHit` into the existing hit list with its member path; jumping
opens the container view at `member_offset`. Tests: nested ZIP→PDF hit through the CLI;
OLE stream hit in a MSG; caps enforced. Effort S.

**Risks.** Hit offsets are member-relative and need a view mapping; large archives hit
the byte caps quickly.

## 7. FuzZyDoc and PhotoDNA (`fuzzyhash.rs`)

**Exists.** ssdeep/CTPH (`src/fuzzyhash.rs:146`, `:154`), a FuzZyDoc-style document
min-hash sketch (`DocumentHash`, `:628`; `fuzzy_document`, `:741`) and TLSH (`:1112`),
all with their own formats.

**Verdict: impossible.** PhotoDNA is a proprietary Microsoft algorithm served through a
law-enforcement API with a hash database; X-Ways integrates the vendor interface, it
does not compute it. FuzZyDoc is X-Ways' undocumented proprietary algorithm, so
interop with its hashes cannot be achieved - the existing sketch is a substitute, not
FuzZyDoc. Free perceptual hashes (pHash/dHash, S) are different algorithms and not
interoperable; TLSH already narrows the similarity gap.

## 8. FileVault/CoreStorage (`filevault.rs`, `apfs.rs`)

**Exists.** CoreStorage/FV2 passphrase unlock and XTS reads (`src/filevault.rs:657`,
`:702`, `:760`), APFS FileVault unlock (`:1563`), legacy FV1 header parse plus
`unlock_with_keys` (`:716`), Secure Enclave records classified (`FileVaultError::SeKeyRequired`,
`:131-132`). Tests `tests/filevault.rs` (incl. real plist blobs at `:492`, `:524`).

**Missing.** FV1 passphrase unlock: the key blob is 3DES-EDE wrapped and the crate has no
DES primitive (`unlock` returns `Unsupported`, `src/filevault.rs:702-712`). No real
macOS image was available for validation. SE-bound KEKs cannot be unwrapped without the
Secure Enclave (blocked: Apple hardware).

**Plan.** Implement DES and 3DES-EDE-EDE (or add a `des` crate), derive the legacy
wrapping key as vfdecrypt does and unwrap the key blob so `unlock()` works for FV1; add
a vfdecrypt-compatible test vector. Effort S. **Risks.** Only synthetic/known-vector
validation until a real image and passphrase are supplied.

## 9. APFS encryption (`apfs.rs`, `filevault.rs`)

**Exists.** Keybag parsing (`src/apfs.rs:1938`), KEK protection classification (`:2126`),
crypto user records (`:2153`), `KeyHierarchy` (`:2313`), `VolumeEncryption` (`:2511`),
keybag-area decryption (`:2638`), `unlock_hierarchy` (`:633`), and FileVault's APFS
unlock (`src/filevault.rs:1563`). Tested with synthetic keybag images
(`tests/apfs.rs:867-916`).

**Verdict: blocked.** The only missing unwrap is for KEKs bound to the Secure Enclave
(`KekProtection::SecureEnclave`, `src/apfs.rs:2126`; `KeybagError::SeKeyRequired`,
`:2408`, `:2593`). That needs the Mac's Secure Enclave with the user's credentials - a
hardware root of trust, not reproducible on Linux. Everything else in the row is
complete.

## 10. VeraCrypt/TrueCrypt and encrypted Office/PDF/ZIP/RAR (`veracrypt.rs`, `ole.rs`, `pdf.rs`, `zip.rs`, `rar.rs`)

**Exists at library level.** VeraCrypt/TrueCrypt header decrypt and sector ciphers,
cascades included (`src/veracrypt.rs:1138`, `:1176`, `:1551`), tested in
`tests/veracrypt.rs`; Office Standard/Agile package decryption with HMAC
(`src/ole.rs:3135`); PDF RC4/AES-128/AES-256 (`src/pdf.rs:840`); ZIP ZipCrypto and AES
(`src/zip.rs:655`); RAR password decryption (`src/rar.rs:1057`). The note "Office only
detected" is stale.

**Missing.** No volume-level integration: `veracrypt.rs` exposes primitives but no
readable sector source (no `read_at`/`SectorSource` impl), and no GUI/CLI unlock exists
("unlock" appears nowhere in `app.rs`, `dialogs.rs`, `bin/`). The case password store
(`src/case.rs:533`, `:925`, shown at `src/app.rs:5966`) is not consumed by any
decryption. RAR4 PPMd is counted in section 5.

**Plan.** (a) Introduce a small sector-source trait (or extend `DiskSource`, the only
source type today, `src/disk.rs:1389`) and a `VeraCryptVolume` over
`decrypt_sector_with_cascade`, opened read-only in a tab (hidden/system header flags
included). (b) A "Try passwords" action iterating the case password entries through the
existing unlock functions (FileVault, PDF, ZIP, RAR, Office), recording verified ones in
the case audit chain. (c) "Decrypt member" actions in the archive/PDF/OLE views. Tests:
a synthetic VeraCrypt volume whose plaintext is a FAT image, browsed after unlock;
password-store round-trip; wrong password audited once. Effort M.

**Risks.** 500k-iteration PBKDF2 per candidate makes bulk attempts slow; sector
alignment and hidden-volume offsets; UI for partial-success results.

## 11. Recovery by name/type/directory tree, boot record recovery (`filesystem.rs`, `ntfs.rs`, `forensics.rs`, `partition.rs`)

**Exists.** `find_boot_record`/`repair_boot_record` (`src/filesystem.rs:3382`, `:3424`),
tested (`tests/filesystem.rs:1497-1521`); the recovery filters and deleted-tree rebuild of
section 4; backup-GPT recovery (`src/partition.rs:663`, `find_backup_gpt_header`), tested
in `tests/partition.rs`.

**Missing.** No lost-partition search: `partition.rs` only recovers the backup GPT of a
disk whose primary is damaged; there is no scan of the disk for orphaned boot sectors
(`XWAYS_FEATURES.md` parity table records the same). No CLI/GUI recovery workflow exists
for boot records or partition tables.

**Plan.** `partition::scan_lost(image, sector_size)` walking both sector sizes and
validating candidates with `filesystem::find_boot_record`, returning `{offset, kind,
label, size}`; CLI `recover --boot-record|--lost-partitions` that writes a repaired copy
(never the evidence) and a report; GUI dialog listing candidates with offsets. Tests: a
disk with a wiped MBR/GPT and three intact volumes finds all three; repairs happen only
on the copy; overlapping/false-positive candidates rejected by a filesystem parse.
Effort S/M.

**Risks.** False positives from embedded filesystem data; must never write to the
evidence file.

## 12. WinHex scripting and Image I/O API (`winhex_template.rs`, `image.rs`)

**Exists.** Template/script interpreter with a broad statement set (module doc
`src/winhex_template.rs:48-65`; `evaluate_script` `:2419`, `run_script` `:2431`),
`docs/WINHEX_API.md` for the API; all eight image formats writable (`can_write`,
`src/image.rs:78`; `write_image_with_options`, `:444`; `convert_to`, `:626`); the Rust
XWF/X-Tension host (`src/xtension.rs`, `src/xwf.rs`). Tests `tests/winhex_template.rs`,
`tests/winhex_templates_real.rs`, `tests/image.rs`.

**Missing.** Exact coverage of the vendor script language cannot be verified here (the vendor manual/reference was not supplied as a fixture in this session). Image write/convert was exposed later through the CLI/GUI conversion paths and `image::write_image_to` (see the status update). Native Windows X-Tension DLLs do not load into the Linux process directly; they run through `tools/wine-xwf-shim` (`src/wine_xtension.rs`) under Wine on Linux/macOS or natively on Windows, proven end-to-end under Wine 9.0.

**Plan.** Add `hexcraft-cli image <in> --to FORMAT` and a GUI Save As using
`write_image_to`; diff the script statement list against the WinHex script reference when
available and add what is missing. Tests: round-trip each format; one script per
statement class. Effort M.

**Risks.** No vendor reference in session; AFF4 and in-memory image writers remain capped at 4 GiB (`src/image.rs`).

## 13. Live RAM, F-Response remote analysis (`memory.rs`, `remote.rs`)

**Exists.** Linux live process list, mappings, bounded read and guarded write
(`src/memory.rs:2727`, `:2796`, `:2848`), `/proc/kcore` as a sector-addressable source
(`KcoreSource`, `:3250`, `reads_at` `:3311`), dump analysis (`MemoryImage`, `:700`), and
a read-only NBD client (`src/remote.rs:281`, `read_at` `:358`, `list_exports` `:543`).
Tests `tests/memory.rs` (kcore at `:1780`), `tests/remote.rs` (mock NBD server).

**Missing.** Neither module is reachable from the GUI or CLI (grep: zero references
outside their own files and tests). No adapter makes NBD a sector source for the disk
view. Windows live RAM capture is blocked (needs a signed kernel-mode driver, not a
userspace Rust program). The F-Response agent is a proprietary Windows binary -
impossible; NBD is the portable substitute.

**Plan.** A sector-source adapter over `NbdClient` (same small trait as section 10),
CLI `remote --host --port --export` and GUI "Open remote device"; a memory tab over a
dump path or `/proc/kcore` using the existing analysis. Tests: reuse the NBD mock
server; kcore fixtures. Effort S.

**Risks.** Root needed for kcore; an NBD server must exist on the other side; adding a
new tab kind to the GUI is the larger part.

## 14. Write protection (`document.rs`, `disk.rs`)

**Exists.** Read-only documents refusing writes (`src/document.rs:1044-1130`), devices
opened read-only (`src/app.rs:1329`), read-only mode toggle (`src/app.rs:1809`), device
read-only ioctls (`src/disk.rs:1203`, `:1235`), and an audited write guard with a bounded
log (`WriteAttemptLog` `:1006`, `AuditWriteGuard` `:1061`), tested (`tests/disk.rs:926-944`).

**Missing.** The `AuditWriteGuard` is used by `forensics::clone_disk` for block-device
targets, and its refused-write log is surfaced in `CloneReport::refused_writes` and CLI
`clone` output (`refused writes: N` and JSON `refused_writes`), but the log is not yet
persisted to a case file or shown in the app. A hardware write blocker is a physical
device (blocked: needs e.g. a Tableau bridge).

**Plan.** Wrap every device handle opened by the app/CLI in `AuditWriteGuard`, and append
refused attempts to the case audit chain (`src/case.rs`) with a view in the case tree.
Tests: an app-level attempt to write a read-only device is refused and logged. Effort S.

**Risks.** Low; the guard API and tests already exist.

## 15. OCR, AI photo content, skin detection, video frames (`ocr.rs`, `video.rs`, `media.rs`)

**Exists.** Tesseract OCR with hOCR/ALTO/TSV parsing (`src/ocr.rs:186`, `:414`, parsers
`:497-929`), ffmpeg frame extraction and probe (`src/video.rs:46`), a documented
skin-tone heuristic (`src/media.rs:5980`, `skin_ratio` `:6081`). Tests `tests/ocr.rs`,
`tests/video.rs`, `tests/media.rs`.

**Missing.** None of these is referenced by `app.rs`, `dialogs.rs` or the CLI (grep), so
they are library-only. AI photo content classification has no model: inference is
possible with pure-Rust `tract`, but the capability depends on externally licensed model
weights and training data (blocked until such a model is supplied; output would then be
a generic classifier, not X-Ways').

**Plan.** Tools-menu entries and CLI subcommands (`ocr --lang`, `frames --every N`,
`skin`) writing results into case artifacts; OCR of embedded images via the existing
container walk; optionally `photo-content --model path.onnx` behind a user-supplied
model. Tests: fixture image OCR text, frame count, skin stats. Effort S/M.

**Risks.** tesseract/ffmpeg are optional external binaries; AI model licensing, not
code, is the blocker.
