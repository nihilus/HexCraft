# Research: features modern DFIR and hex-editing tools offer that HexCraft lacks

Date: 2026-12-22. Research-only task; no code changed.
The tree was under active development while this was written, and `docs/FEATURE_GAPS.md` is
explicitly a snapshot. Every candidate below was therefore checked against the module
documentation in `src/` (and greps for the capability) before being listed as absent. Where a
capability already landed (AFF4 in `image.rs`, registry transaction-log replay, Amcache/Shimcache,
live Linux process-memory editing, printing with Bates numbering and cover pages), it is not
proposed again.

Scope: capabilities of X-Ways Forensics/WinHex, Autopsy/Sleuth Kit, FTK, EnCase, Magnet AXIOM,
Plaso/Timesketch, Velociraptor, KAPE, the Eric Zimmerman tools, Volatility 3, Chainsaw/Hayabusa,
010 Editor/HxD/ImHex, and the Rust DFIR projects artemis, forensic-rs, juntei, reg_hunter and
chat4n6.

## Legend

- **Rust/Linux**: `Yes` = implementable in pure Rust on Linux with no external C library or
  Windows-only API; `Partial` = possible but limited by platform APIs, hardware or secrets;
  `No` = blocked. Effort: **S** ≈ days, **M** ≈ weeks, **L** ≈ months for one engineer,
  including tests, following the tree's conventions.
- **Module**: the existing HexCraft module a feature would extend, or a proposed new one in the
  tree's naming style (`yara.rs`, `disasm.rs`, ...).
- **Blocker**: hardware, proprietary API, or none.

Abbreviations: 010E = 010 Editor; ImHex; HxD; XWF = X-Ways Forensics/WinHex;
Autopsy = Autopsy/Sleuth Kit; FTK; EnCase; AXIOM = Magnet AXIOM; Plaso; Timesketch;
Velociraptor; KAPE; EZ = Eric Zimmerman tools; Vol3 = Volatility 3; Chainsaw; Hayabusa.

## 1. Hex editing and binary analysis

| Candidate (what it is) | Seen in | Rust/Linux | Module | Blocker |
|---|---|---|---|---|
| C-like binary templates: structs, unions, bitfields, `if`/`for`/`while`, functions, editable fields written back to the file | 010E (Binary Templates), ImHex (Pattern Language), XWF (`.tpl` subset) | Yes, M for control flow + structs on top of the existing interpreter, L for a full C-like language | `template.rs`, `winhex_template.rs` | None |
| Disassembly view: architecture-aware instruction decoding beside the hex | 010E (x86, ARM, MIPS, PPC, SPARC, SystemZ, XCore), ImHex (Capstone) | Yes, M with `iced-x86` and `yaxpeax-*` (Capstone itself is C) | New `disasm.rs`, shown from `hex_view.rs`/`dialogs.rs` | None |
| YARA/YARA-X rule scanning with match highlighting | ImHex, Autopsy, Velociraptor | Yes, M via the Rust `yara-x` crate | New `yara.rs`, or extend `signatures.rs` | None |
| Embedded scripting language with a file API, batch mode and debugger | 010E (~350 functions), XWF scripting, ImHex patterns/plugins | Yes, M for a useful API over Rhai or Boa, L for 010E-level breadth | `xtension.rs`, `xwf.rs`, `winhex_api.rs` | None |
| Data-processor node graph: decode/decrypt data before display without touching the source | ImHex | Yes, M | `transform.rs`, `app.rs` | None |
| Large-file paging: partial load and block cache instead of whole-file memory | HxD (8 EiB, partial load), 010E (50 GB+) | Yes, M/L | `document.rs` (README limitation: whole files in memory) | None |
| Intel HEX / Motorola S-record import-export, IPS/IPS32 patch export | HxD, ImHex, 010E | Yes, S | `transform.rs`, `compare.rs` | None |
| "Copy as" source arrays and formatted text (C, Rust, Python, HTML, Markdown) | ImHex, HxD, 010E | Yes, S | `app.rs`, `hex_view.rs` | None |
| Byte histogram and entropy/digram visualisation | ImHex, 010E | Yes, S | `dialogs.rs`, `hex_view.rs` | None |
| Column/block editing: rectangular selections and multi-line inserts | 010E | Yes, S/M | `hex_view.rs`, `document.rs` | None |
| Extra data sources: GDB remote, SSH/SFTP, UDP stream, process memory | ImHex, HxD, XWF | Partial, M: GDB/SFTP are pure Rust; live process memory already exists for Linux in `memory.rs`; Windows process memory needs Win32 APIs | `disk.rs`, `document.rs`, `memory.rs` | Platform API only |
| Template repository with magic/MIME-based auto-load | 010E, ImHex | Yes, S/M | `template.rs` + `filetype.rs` | None |
| Coloured bookmarks with comments, open bookmark in a tab | ImHex | Yes, S | `bookmarks.rs` | None |
| Structured diff across data sources with patch export | ImHex | Yes, S | `compare.rs` | None |

## 2. Acquisition and disk handling

| Candidate (what it is) | Seen in | Rust/Linux | Module | Blocker |
|---|---|---|---|---|
| Logical acquisition and evidence-file containers; skeleton, cleansed and snippet images | XWF, EnCase (L01), FTK Imager | Yes, M | `forensics.rs`, `image.rs`, `case.rs` | None |
| AFF4 writing (the tree reads AFF4 today) | XWF via Image I/O, Autopsy/TSK | Yes, S/M | `aff4.rs` | None |
| HPA/DCO detection and removal via ATA commands | XWF | Partial, M: Linux SG_IO as root, destructive ATA commands | `disk.rs` | Hardware/driver dependent |
| Software write-block enforcement plus hardware-blocker integration | EnCase/Tableau, XWF | Partial: read-only enforcement and auditing is S and partly present; a hardware blocker is a physical device | `disk.rs`, `document.rs` | Physical hardware for the blocker |
| Image format writing/conversion (VHD/VHDX/VDI/VMDK/QCOW2 output) | X-Ways Imager, FTK Imager | Yes, M (readers already exist) | `image.rs` | None |
| Live RAM acquisition | WinPmem, FTK Imager, Magnet RAM Capture, XWF | Partial/No: Windows needs a signed kernel driver; Linux can read `/proc/kcore` as root with restrictions | `memory.rs` | Kernel driver on Windows |

## 3. Windows artifacts

| Candidate (what it is) | Seen in | Rust/Linux | Module | Blocker |
|---|---|---|---|---|
| Shellbags: folder-view history from `UsrClass.dat`/`NTUSER.DAT` | SBECmd/Registry Explorer, Autopsy, AXIOM | Yes, M | `artifacts.rs`, `registry.rs` | None |
| SRUM: per-app/network/energy usage from `SRUDB.dat` with provider names from SOFTWARE | SrumECmd, Chainsaw, AXIOM | Yes, M | `esedb.rs` (generic reader exists, no SRUM mapping) | None |
| ActivitiesCache (`ActivitiesCache.db`, Windows 10/11 activity history) | WxTCmd, AXIOM | Yes, S/M | `sqlite.rs` | None |
| SUM/UAL user-access logs and Windows Search (`Windows.edb`) | SumECmd, Autopsy | Yes, S/M | `esedb.rs` | None |
| `$J`/`$SDS`/`$I30`/`$Boot` dumps and viewers | MFTECmd | Yes, S/M | `ntfs.rs`, `usn.rs` | None |
| Shim database (`.sdb`) parsing | SDB Explorer | Yes, M | New `shimdb.rs` | None |
| WMI repository (`OBJECTS.DATA`) parsing | EnCase, AXIOM, FTK | Yes, L | New `wmi.rs` | None |
| DPAPI master-key/credential decryption (browser cookies, Credential Manager) | Commercial suites, Mimikatz | Partial, M: needs the user password or domain backup key | `encryption.rs`, `case.rs`, new `dpapi.rs` | Secret material required |
| LSA secrets and SAM hash extraction | Commercial suites | Partial, M: same secret dependency | `registry.rs`, `case.rs` | Secret material required |
| Scheduled Tasks XML parsing and correlation with EVTX/registry | AXIOM, FTK | Yes, S | `artifacts.rs` | None |

## 4. Cross-platform artifacts (macOS, Linux, mobile, cloud)

| Candidate (what it is) | Seen in | Rust/Linux | Module | Blocker |
|---|---|---|---|---|
| macOS Unified Logs (`.tracev3`, UUID text, DSC) | Plaso (`unified_logging`), AXIOM, `mandiant/macos-UnifiedLogs` (Rust) | Yes, L | New `macos_log.rs` | None |
| FSEvents: file activity history | Plaso (`fseventsd`), AXIOM | Yes, M | New `fsevents.rs` | None |
| systemd journal (`/var/log/journal`, `.journal` files) | Plaso (`systemd_journal`) | Yes, M | New `journald.rs` | None |
| Linux artifact report: auth.log/auditd, bash history, cron, systemd units, container layers | Plaso | Yes, M | `artifacts.rs`, `events.rs` | None |
| APFS snapshots and snapshot mounting | AXIOM, TSK | Yes, M | `apfs.rs` | None |
| iOS backup parsing (`Manifest.db`, keybag, app SQLite) | AXIOM, FTK, Magnet | Yes, M | New `mobile.rs` | Full-device extraction blocked |
| Android app artifacts and chat parsers (WhatsApp, Signal, Telegram) | AXIOM, FTK, chat4n6 | Yes, L: schemas change every release | `sqlite.rs` + new chat parsers | Full-device extraction blocked |
| Cloud collection: M365, Google Workspace/Takeout, Slack/Teams | AXIOM, FTK (190+ connectors) | Yes but L | New `cloud.rs` | Credentials and network access |

## 5. Timeline, hunting and triage

| Candidate (what it is) | Seen in | Rust/Linux | Module | Blocker |
|---|---|---|---|---|
| Bodyfile export/import and Timesketch JSONL | TSK `mactime`, Plaso, Timesketch, artemis | Yes, S | `events.rs`, `case.rs` | None |
| Timeline analyzers/aggregations: sessionization, browser timeframes, similarity, tags | Timesketch (analyzers directory) | Yes, M | `events.rs` | None |
| Sigma hunting across MFT/registry/shimcache/EVTX with level/status filtering | Chainsaw, Hayabusa, Timesketch (`sigma_tagger`) | Partial, S/M: `sigma.rs` already parses rules and matches EVTX-derived events | `sigma.rs`, `ntfs.rs`, `registry.rs` | None |
| EVTX gap detection: RecordID and time gaps from selective log tampering | Chainsaw (`analyse gaps`) | Yes, S | `evtx.rs` | None |
| KAPE-compatible target/module engine: file masks, categories, dedup, container output, transfers | KAPE | Yes, M | `forensics.rs`, `case.rs`, `artifacts.rs` | Locked-file raw read is Windows-only |
| Velociraptor-style artifact collection, hunts and VQL | Velociraptor | Partial: local artifact collection on Linux is M (`artifacts.rs` already parses Forensic Artifacts catalogues); VQL and server/hunts are L | `artifacts.rs` + new `vql.rs`/server | Windows live collection needs Windows APIs |
| Super-timeline breadth: many parsers into one normalized event model | Plaso | Yes, M/L | `events.rs` (8 collectors today) | None |
| Ingest pipeline: parallel modules, progress, cancellation | Autopsy | Yes, M | New `ingest.rs`, or extend the `xwf.rs` host | None |
| Anti-forensics/timestomp detection (SQLite header tampering, ROWID reuse, `$SI` vs `$FN`) | Timesketch (`ntfs_timestomp`), chat4n6, Chainsaw gaps | Yes, M | `events.rs`, `ntfs.rs`, `sqlite.rs` | None |
| Entity/communication graph across artifacts | FTK entity management, AXIOM Connections | Yes, M | `events.rs`, `app.rs` | None |

## 6. Memory forensics

| Candidate (what it is) | Seen in | Rust/Linux | Module | Blocker |
|---|---|---|---|---|
| Symbol-driven memory framework: ISF/JSON symbols, plugin trait, virtual-address translation | Vol3 | Yes, L | `memory.rs` + memory plugin modules | None; Volatility symbol packs are VSL-licensed, so generate our own from public sources |
| Linux memory analysis from BTF + kallsyms, no external symbols | `trailofbits/mquire` | Yes, M | `memory.rs` | None |
| Memory plugins: malfind, netscan, dumpfiles, yarascan, credential extraction, registry-hive extraction | Vol3 (windows/linux plugin sets) | Yes, L overall, S each | `memory.rs` | None |
| Symbol generation from DWARF/BTF (`dwarf2json` equivalent) | Vol3, mquire | Yes, M | New memory symbol module | None |

## 7. Case, reporting and UI

| Candidate (what it is) | Seen in | Rust/Linux | Module | Blocker |
|---|---|---|---|---|
| Portable case export for offline review | FTK, AXIOM | Yes, M | `case.rs` | None |
| Report templates/branding and Word/PDF export | EnCase, FTK, XWF (CSS report formats) | Yes, S/M | `print.rs` (styles, Bates, cover page, TOC already exist) | None |
| Case tree with dynamic filters and tag colours | XWF, AXIOM | Yes, M | `app.rs`, `dialogs.rs` | None |
| Gallery/thumbnail viewer and calendar heat map | XWF, AXIOM, Autopsy | Yes, M | `gallery.rs`, `app.rs` | None |
| Multi-user collaborative case server | Autopsy multi-user, Timesketch, Magnet One | Yes, L | New `server.rs` + `case.rs` (axum + SQLite/Postgres) | None |
| Native X-Tension binary plugins | XWF | Partial: DLLs run under Wine through `tools/wine-xwf-shim` (`wine_xtension.rs`); pure-Rust `xwf.rs`/`xtension.rs` hosts cover portable plugins; EnScript is not implemented | `xwf.rs`, `xtension.rs`, `wine_xtension.rs` | Windows PE DLL plus Wine on non-Windows hosts |

## 8. Hashing and similarity

| Candidate (what it is) | Seen in | Rust/Linux | Module | Blocker |
|---|---|---|---|---|
| TLSH/LZJD/SimHash similarity hashing | Several DFIR tools | Yes, S | `fuzzyhash.rs`, `hashes.rs` | None |
| PhotoDNA perceptual image matching | XWF (law-enforcement interface) | No | - | Proprietary API and hash database |
| FuzZyDoc textual similarity | XWF | Partial: proprietary; ssdeep is already present, TLSH would narrow the gap | `fuzzyhash.rs` | Proprietary algorithm |

## 9. What the Rust DFIR ecosystem brings

- **artemis** (`puffyCid/artemis`): 40+ artifact parsers, TOML collector configs, JSON/JSONL/CSV
  output, cloud upload, a Boa JavaScript runtime for custom parsers, and Timesketch-compatible
  timelines. Directly relevant: the collector-config model and the Timesketch timeline format.
- **forensic-rs** (`ForensicRS/forensic-rs`): traits (`RegistryReader`, `SqlStatement`,
  `VirtualFileSystem`) that decouple an artifact analyzer from where the bytes come from
  (live registry, hive, ZIP, nested OLE). It is the same layering HexCraft's parser modules
  already use, and a good reference for a future ingest interface.
- **juntei** (`Yamato-Security/juntei`): 52 Windows artifact parsers, in-memory ESE log replay
  for dirty SRUM/WebCache/Windows.edb files, and native VHDX/E01 reading on Linux/macOS. Shows
  the demand for image-native Windows artifact parsing without mounts or admin rights.
- **reg_hunter** (`theflakes/reg_hunter`): registry triage/hunt rules with JSONL output and a
  parent-data-type chain (Registry → ShellLink → File). A rule-driven variant of
  `registry_report.rs`.
- **chat4n6** (`SecurityRonin/chat4n6`): pure-Rust SQLite recovery eight layers deep (live, WAL,
  rollback journal, freelist, FTS, intra-page gaps, unallocated), per-record provenance and
  confidence, anti-forensics detection, HTML reports. The recovery strategy applies to any
  SQLite-backed artifact, not just chat apps.
- Also seen and relevant: `dfir-dd/dfir-toolkit` (Rust CLI artifact tools such as
  `pf2bodyfile`, `cleanhive`), `trailofbits/mquire` (BTF-based Linux memory forensics),
  `mandiant/macos-UnifiedLogs` (Rust Unified Log parser), `janstarke/ntdsextract2` (AD
  database extraction).

## Implemented since this report (2026-12-23)

All ten ranked recommendations now have an implementation in the tree:

| # | Recommendation | Implementation | Tests |
|---|---|---|---|
| 1 | Timeline interop | `events.rs`: bodyfile and Timesketch JSONL export, Plaso JSON and bodyfile import | events 39, case 34 |
| 2 | Sigma hunting | `sigma.rs`: rule parser/matcher, collectors for EVTX/NTFS/registry/execution artifacts, level/status/tag filters | sigma 43 |
| 3 | YARA-X scanning | `signatures.rs`: YARA-subset engine (text/hex/regex strings, conditions, counts, `of them`) | signatures 43 |
| 4 | Disassembly view | `disasm.rs`: 16 ISA variants mirroring `alf`, decoders for x86/x86-64, AArch64/32, RISC-V 32/64, MIPS (big- and little-endian), PowerPC 32/64, s390x, Alpha, LoongArch64/32, NDS32, nanoMIPS | disasm 30 |
| 5 | C-like template engine | `template.rs`: structs/unions/typedefs, loops, expressions, print/assert, bounded | template 27 |
| 6 | KAPE-compatible collection | `kape.rs`: `.tkape`/`.mkape` parsing, globbing, hashing, dedupe, caps | kape 43 |
| 7 | Shellbags, SRUM, ActivitiesCache | `registry.rs`, `esedb.rs`, `sqlite.rs` | registry 52, esedb 61, sqlite 48 |
| 8 | macOS Unified Logs | `macos_log.rs`: tracev3 header/catalog/firehose/chunksets, string cache | macos_log 36 |
| 9 | Large-file paging | `document.rs`: `PagedBacking` with an LRU page cache, `Document::open_paged` | document 39 |
| 10 | Ingest pipeline | `ingest.rs`: module trait, built-in modules, progress, cancellation | ingest 24 |

Honourable mentions also implemented: systemd journal (`journald.rs`, 24 tests), chat-app SQLite extraction (39), portable case export, a memory-analysis framework, and selective NBD remote device access (22).

Still not implemented from the report: full YARA-X compatibility. (A Volatility-style ISF symbol framework is implemented in `src/symbols.rs`, and a multi-user case server in `src/server.rs`, reachable via `hexcraft-cli server`.)

Rounds 9-11 addendum (2026-12-29): iOS `voicemail.db` and Instagram Download-Your-Information conversation readers (`mobile.rs`, describe-wired in `report.rs`), against the section 4 mobile rows; NTFS `$I30` slack entries listed as deleted entries with allocation-aware `recover_data` (`ntfs.rs`), against the section 3 `$I30` row; and frontal face detection as a std-only Haar cascade (`media.rs`, see Explicitly not feasible #9) - library-level, not yet GUI/CLI-wired.

## Top-10 ranked recommendations

Ranked by expected value for HexCraft's users divided by effort, with leverage of existing
modules as a tiebreaker. Value weighs both the hex-editor and the forensic audience.

1. **Timeline interop: bodyfile + Timesketch JSONL, then Timesketch-style analyzers**
   (S/M, `events.rs`, `case.rs`). The normalized timeline from 8 collectors already exists;
   exporting bodyfile and Timesketch JSONL and importing Plaso output connects HexCraft to the
   whole Plaso/Timesketch/Autopsy ecosystem at very low cost. Sessionization, browser
   timeframes, EVTX-gap and Sigma-tagging analyzers are small pure functions over the same
   events.
2. **Sigma hunting across MFT, registry, shimcache and EVTX, with level/status filters**
   (S/M, `sigma.rs`). The rule engine already parses Sigma and matches EVTX events; adding
   event collectors for the other artifacts and rule filtering yields Chainsaw/Hayabusa-class
   triage without a new engine.
3. **YARA-X scanning** (M, new `yara.rs`). Expected in every DFIR tool and useful in both the
   editor and the case pipeline. `yara-x` is Rust, so no C dependency.
4. **Disassembly view** (M, new `disasm.rs` + `hex_view.rs`). A defining feature of 010 Editor
   and ImHex; pure-Rust decoders cover x86 and several embedded architectures, which fits
   HexCraft's firmware/embedded audience.
5. **C-like binary template engine** (M/L, `template.rs`, `winhex_template.rs`). 010 Editor's
   signature capability. HexCraft already has two template interpreters, so extending one with
   control flow, structs and editable fields is incremental; full functions/script integration
   is the L part.
6. **KAPE-compatible collection engine** (M, `forensics.rs`, `case.rs`, `artifacts.rs`).
   Artifact triage is a core forensic workflow, `.tkape`/`.mkape` files are simple INI, and
   `artifacts.rs` already understands Forensic Artifacts definitions. Dedup, hashing, ZIP/VHDX
   output and transfers reuse existing modules.
7. **Windows artifact pack: shellbags, SRUM, ActivitiesCache** (M, `artifacts.rs`,
   `esedb.rs`, `sqlite.rs`). Common activity/execution evidence not yet parsed; the ESE and
   SQLite readers already exist, so the work is schema mapping, provider resolution and
   fixtures.
8. **macOS Unified Logs** (L, new `macos_log.rs`). The richest macOS artifact. HexCraft's
   macOS support is otherwise filesystem-level, and a Rust implementation exists to validate
   against.
9. **Large-file paging** (M/L, `document.rs`). The whole-file-in-memory limitation is the main
   scalability gap against HxD and 010 Editor and the architectural groundwork for multi-TB
   images, indexing and concurrency.
10. **Ingest pipeline with parallel modules, progress and cancellation** (M, new `ingest.rs`
    or the `xwf.rs` host). The Autopsy model: it multiplies the value of every other item by
    letting parsers, hash sets, YARA, Sigma and timeline steps run as independent modules.

Honourable mentions, just outside the top 10: Vol3-style memory framework (L, `memory.rs`),
logical acquisition and evidence containers (M, `forensics.rs`), portable case (M, `case.rs`),
systemd journal (M, new `journald.rs`), chat-app SQLite parsers (L, `sqlite.rs`), multi-user
server (L, new `server.rs`).

## Explicitly not feasible

1. **EnScript binary plugins** - EnCase's script ABI is not implemented. Native Windows
   X-Tension DLLs are handled on Windows and under Wine on Linux/macOS by `wine_xtension.rs`
   and `tools/wine-xwf-shim` (tested end-to-end under Wine 9.0).
2. **PhotoDNA matching** - proprietary law-enforcement API and hash database. X-Ways itself
   only integrates the vendor interface. Free perceptual hashes (pHash, dHash) are different
   algorithms and not interoperable with PhotoDNA.
3. **Graykey/Verakey-class mobile extraction and iOS full-disk decryption** - proprietary
   hardware and exploits combined with the Secure Enclave. Not reproducible in software.
4. **APFS keys bound to the Secure Enclave** - hardware root of trust; they cannot be
   unwrapped from a passphrase. Already recorded as a limitation in `docs/FEATURE_GAPS.md`.
5. **Hardware write blockers** - physical devices. Only software read-only enforcement and
   auditing can be implemented portably.
6. **Live RAM acquisition on Windows** - requires a signed kernel-mode driver (WinPmem, LiME),
   not a pure-Rust userspace program. Memory *analysis* of a dump is feasible.
7. **RAR4 VM filters** - RAR5 methods 1-5, the RAR4 LZ path, the RAR4 PPMd (PPMdH)
   decoder and the RAR4 VM filter interpreter are decoded by `rar.rs` (solid streams and
   filters, validated against `unrar` fixtures and bit-exactly against 7-Zip's Ppmd7
   oracle for PPMd).
8. **BitLocker TPM-only unlock without a recovery key or password** - needs the TPM's sealed
   secret. Recovery-password/password/key unlock is already implemented.
9. **AI photo content and face recognition as a self-contained feature** - inference is
   possible with pure-Rust `tract`, but the capability depends on externally licensed models
   and training data, and the PhotoDNA-style hash matching is proprietary. Frontal face
   *detection* (not recognition) has since landed std-only as a Viola-Jones Haar cascade
   in `src/media.rs` (`detect_faces`, cascade embedded, no `tract` dependency); identity
   recognition and general AI photo-content classification remain as described.

## Sources read

Vendor and commercial documentation:
- https://www.x-ways.net/forensics/
- https://www.x-ways.net/winhex/forensics.html
- https://www.x-ways.net/winhex/manual.pdf (273 pages, converted with `pdftotext -layout`; sections 5.20 PhotoDNA, 5.21 FuZzyDoc, 7.3 X-Tensions API, 10.10 Skeleton Images, calendar and skin-colour sections)
- https://www.sleuthkit.org/autopsy/
- https://www.sleuthkit.org/autopsy/features.php
- https://www.magnetforensics.com/products/magnet-axiom/
- https://www.exterro.com/digital-forensics-software/ftk-forensic-toolkit
- https://www.exterro.com/digital-forensics-software/ftk
- https://www.exterro.com/ftk81 (via search results)
- https://store.exterro.com/pages/ftk (via search results)
- https://www.opentext.com/products/encase-forensic
- https://www.sweetscape.com/010editor/
- https://en.wikipedia.org/wiki/HxD
- https://ericzimmerman.github.io/
- https://ericzimmerman.github.io/KapeDocs/
- https://www.kroll.com/en/services/cyber/reactive-services/kroll-artifact-parser-and-extractor-kape (via search results)
- https://github.com/EricZimmerman/KapeFiles

Open-source projects and documentation:
- https://github.com/Plaso/plaso and its parser directory (`plaso/parsers`, listed via `gh api`)
- https://github.com/google/timesketch and its analyzers directory (`timesketch/lib/analyzers`, via `gh api`)
- https://github.com/volatilityfoundation/volatility3 and its Windows/Linux plugin directories (`gh api`)
- https://github.com/Velocidex/velociraptor
- https://github.com/WithSecureLabs/chainsaw
- https://github.com/Yamato-Security/hayabusa
- https://github.com/WerWolv/ImHex
- https://github.com/puffyCid/artemis
- https://github.com/ForensicRS/forensic-rs
- https://github.com/Yamato-Security/juntei
- https://github.com/theflakes/reg_hunter
- https://github.com/SecurityRonin/chat4n6
- https://github.com/dfir-dd/dfir-toolkit
- https://github.com/trailofbits/mquire
- https://github.com/VirusTotal/yara-x
- https://github.com/icedland/iced
- https://github.com/iximeow/yaxpeax-x86, https://github.com/iximeow/yaxpeax-arm
- https://github.com/rhaiscript/rhai, https://github.com/boa-dev/boa, https://github.com/sonos/tract
- https://github.com/mandiant/macos-UnifiedLogs
- https://github.com/janstarke/ntdsextract2

`gh search repos` queries run: `artemis forensic`, `forensic-rs`, `rust forensics`, `juntei`,
`reg_hunter`, `chat4n6`, `yara-x`, `iced-x86`, `yaxpeax`, `rhai`, `boa javascript engine rust`,
`tract onnx`.
