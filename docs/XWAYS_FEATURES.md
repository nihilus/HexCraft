# X-Ways Forensics: capabilities and HexCraft parity

Research notes, 2026-12-21. X-Ways Forensics is at v21.9 (official release 2026-09-14).

Sources read: `x-ways.net/forensics/`, `winhex/allfeatures.html`, `winhex/forensics.html`,
`forensics/x-tensions.html`, the X-Tensions API pages, and the v21.9 manual (`manual.pdf`,
148 pages, converted with `pdftotext -layout`). Release notes came from the 21.9 newsletter
(#182) and vendor/partner pages for 21.8 down to 21.0 seen in search results. There is no
single changelog page; the vendor feature list is marked "last updated May 23, 2015", so the
manual and release notes are more current. The full API reference and forum threads were only
available as search excerpts. GitHub: `gh search repos "X-Ways"`/`xways`,
`gh search code "X-Tension"`, and the READMEs of forensenellanebbia/xways-forensics,
chadgough/x-tensions, slackspace-lab/x-tension-c-sharp, ThomasVogl/xwf-api-rs, the PolitoInc
extensions, kacos2000/WinHex_Templates and kev365/xways-xtension-builder-skill.

## 1. What X-Ways Forensics is

X-Ways Forensics is the forensic edition of WinHex, a Windows-only, portable, case-based
forensics environment built on the same code base as the WinHex hex/disk editor.

- **Evidence acquisition and image formats.** Disk cloning and imaging to raw images and
  .e01 (read/write, optionally AES-256 encrypted); reads file-system structures inside raw
  (.dd), ISO, VHD, VHDX, VDI and VMDK images; disks and images over 2 TB with sectors up to
  8 KB; JBOD, RAID 0/5/5EE/6, Linux MD RAID, Windows dynamic disks and LVM2; lost/deleted
  partition detection; skeleton, cleansed and snippet images; logical acquisition into
  evidence file containers; strict write protection; HPA/DCO handling; RAM capture and
  F-Response remote analysis.
- **Filesystem support.** Native FAT12/16/32, exFAT, TFAT, NTFS, Ext2/3/4,
  CDFS/ISO9660/Joliet and UDF, plus HFS/HFS+/HFSJ/HFSX, XFS, Btrfs, ReiserFS/4, UFS1/2, APFS,
  QNX and SquashFS. Partition schemes MBR, GPT, Apple, Windows dynamic disks, LVM2 and
  superfloppy. Volume shadow copies, `$LogFile` and Ext `.journal` are mined for deleted-file
  traces.
- **File type recognition.** A maintained file-header signature database in GREP notation,
  file type verification by signature plus specialized algorithms, and user-defined file
  types, categories, ranks and groups.
- **Artifact analysis.** Registry hive viewer with an automated registry report; EVTX/EVT,
  LNK, Prefetch, `$LogFile`, `$UsnJrnl`, restore points, Task Scheduler `.job`, `$EFS`,
  INFO2, wtmp/utmp, index.dat/browser cache, SQLite databases (Firefox, Chrome, Safari,
  Skype), OLE2, PDF, Office/OpenOffice/RTF/HTML metadata, e-mail archives (PST/OST/EDB/DBX/
  PFC/mbox/MSG/EML/MHT/TNEF), thumbnails, jump lists, Windows.edb and PLists. Embedded-file
  extraction, OCR, picture-content AI and video frame capture sit on top.
- **Search/indexing.** Physical and logical search of many terms at once, GREP regular
  expressions, Unicode and code pages, searching compressed files and decoded PDF/HTML/EML,
  an index with AND/fuzzy AND/NEAR/NOTNEAR/+/- operators, a hit list with context preview,
  hit sorting/filtering and HTML export.
- **Hashing and known-file sets.** Many algorithms at once (CRC32, MD5, SHA-1/256, RipeMD,
  Tiger, TigerTree, ed2k, Adler32...), two internal hash databases with irrelevant/notable
  categories, a block hash database for fragments of known files, FuzZyDoc and PhotoDNA,
  and imports of NSRL RDS 2.x/3, HashKeeper, ILook and Project Vic.
- **Timeline and event analysis.** Event lists compiled from filesystem timestamps, registry,
  event logs, browser databases, e-mail, Exif/GPS and memory; chronological timeline, calendar
  view of activity hotspots, date-range filtering and notable-event marks.
- **Case management.** `.xfc` case file plus folder, evidence objects, tags, labels, comments,
  report-table associations, multiple examiners with separate or shared results, activity log,
  case properties, password collection (`Passwords.txt`) and auto-save.
- **Reporting.** HTML case report that Word or any HTML consumer can process, CSS report
  formats, Bates numbering, metadata cover pages and printing.
- **Scripting/X-Tensions.** The X-Tension API: DLLs called during volume snapshot refinement,
  simultaneous search or from the Tools menu. C/C++/Delphi/VB directly, with community C#,
  Rust and Python bindings. Disk I/O X-Tensions can decrypt on the fly, and the Image I/O API
  adds image formats since v19.5. WinHex scripts, the WinHex API and a remembered
  `X-Tensions.txt` list complete this.
- **Encryption support.** BitLocker decryption by password, recovery key or `.BEK` file;
  encrypted `.e01`; automatic detection of encrypted Office/PDF files; encrypted archives
  opened with the case password collection; TrueCrypt/VeraCrypt volumes usable when mounted as
  drive letters. APFS is documented as unencrypted at least for the Lab edition. What else
  X-Ways decrypts natively is not stated clearly on the pages read.
- **Recovery.** File recovery by name and by type, deleted files and directory trees, carving
  (including files inside files, with NTFS-compression compensation), slack/free/inter-
  partition space and text gathering, partition/boot-record recovery, RAID reconstruction and
  recovery from the directory browser.
- **UI workflow.** Directory browser with columns and FlexFilters, case tree, mode buttons,
  gallery and calendar views, integrated viewer plus a 270+ file-type viewer component,
  position manager, bookmarks, multi-step back/forward navigation, tag colors, data
  interpreter, templates and disk/RAM editor.

## 2. Parity table

Status: **done** = works end-to-end; **partial** = the code exists but is narrower than
X-Ways or is not wired into a workflow; **missing** = no code.

| X-Ways capability | HexCraft status | Where in our code |
|---|---|---|
| Raw image and physical disk access | done | `disk.rs` (read-only sector access, overlay sets), `partition.rs` (MBR/GPT/APM/BSD/superfloppy), `forensics.rs::acquire` |
| E01/EWF, VHD/VHDX/VDI/VMDK images | done | `ewf.rs` (E01/Ex01 read and write, AES), `image.rs` (raw, VHD, VHDX, VDI, VMDK, QCOW2, AFF4, EWF) |
| RAID/LVM/dynamic-disk assembly | done | `raid.rs` (0/1/4/5/6/10/50/60), `lvm.rs`, `ldm.rs` |
| Partition discovery, including lost partitions | done | `partition.rs` detects GPT/MBR/APM/BSD disklabel/superfloppy, recovers the backup GPT, and scans unallocated space for lost volumes with size estimates and MBR/GPT recovery tables |
| Filesystem coverage | done | FAT/exFAT/TFAT, NTFS, Ext2/3/4, ISO9660/Joliet, UDF, HFS/HFS+/HFSX, APFS, Btrfs, XFS, ReiserFS/4, UFS, QNX4/6, SquashFS, JFS, HPFS, JFFS2, F2FS, Minix, ZFS, UBI (EC/VID/VTBL CRC, PEB/LEB map, volume read, damaged-EC scan, Volume::open listing+read), UBIFS (superblock/master/node scan, inode/dent/data parse, LZO/zlib/Zstandard data decoding, file extraction by block number, index-tree walk, journal log scan and LPT parsing (geometry, pnode/nnode/ltab/lsave with CRC-16), Volume::open listing+read; authentication-hash verification for root/LPT/index branches implemented (HMAC auth-node chain needs the volume key)) |
| Deleted-file recovery | partial | FAT/exFAT deleted entries, NTFS deleted MFT records with streams, directory-tree rebuild in `filesystem.rs`, CLI `fs recover` and a GUI recovery dialog with filters and preview |
| NTFS depth (ADS, `$LogFile`, `$UsnJrnl`, VSS) | done | `ntfs.rs` (ADS, deleted records, $EA, ACL, $I30, $SDS, EFS), `logfile.rs`, `usn.rs`, `vss.rs` |
| File type recognition/verification | done | `filetype.rs`, `signatures.rs` (ranked user-defined signature database) |
| Embedded file and archive exploration | done | `zip.rs`, `rar.rs`, `tar.rs`, `ole.rs`, `pdf.rs`, `forensics.rs::extract_embedded` |
| Windows artifact parsing | done | `registry.rs`, `lnk.rs`, `evtx.rs`, `prefetch.rs`, `jumplist.rs`, `recycle.rs`, `thumbcache.rs`, `usn.rs`; shown in the GUI parser tree |
| Automated registry report | done | `registry_report.rs` |
| E-mail extraction | done | `email.rs` (EML/MBOX/MSG/MHT/TNEF/DBX/PFC), `pst.rs` (PST/OST) |
| Browser-artifact interpretation | done | `browser.rs` |
| Simultaneous/logical search | done | `search.rs` (hex, text, GREP regex, logical search in containers), `index.rs` |
| Indexing | done | `index.rs` with ranked boolean, phrase and proximity queries |
| Hash calculation | done | `checksums.rs` (CRC-16/32, Adler-32, MD5, SHA-1/256/512) |
| Known-file hash databases, categories, block hashing | done | `hashset.rs` (NSRL, EnCase, categories), `blockhash.rs`, `fuzzyhash.rs` (ssdeep, document hash) |
| Event list and timeline | done | `events.rs` super-timeline and correlation, `case.rs` persistence, calendar view in the GUI |
| Case management | done | `case.rs` persistent case, examiners, audit chain, password store, archive |
| Reporting | done | `print.rs` (styled templates, cover pages, TOC, Bates numbering), `case.rs` (HTML/text/CSV/JSONL) |
| Scripting/plugin API | done | `winhex_api.rs`, `winhex_template.rs` (template and script language), `xtension.rs`, `xwf.rs` |
| Encryption detection/decryption | done | LUKS, BitLocker, FileVault/APFS keybags, VeraCrypt, encrypted Office/PDF/ZIP/RAR content |
| Slack/free/inter-partition space and text capture | done | `slack.rs` (four kinds plus text capture) |
| Carving | done | `forensics.rs` signatures, GREP rules, Foremost rule sets, deep carving and recursive extraction |
| Directory browser and volume-snapshot UI | done | parser tree, case tree and hit list in `app.rs`/`dialogs.rs` |
| Gallery, calendar and thumbnail preview | done | gallery grid, calendar heat map and preview pane in `dialogs.rs` |
| Write protection of evidence | partial | read-only access, device read-only ioctls and audited write attempts; a hardware write blocker is a physical device |

## 3. Next 10 things

1. **E01/EWF and VHD/VMDK/VDI image layer.** One `ImageSource` reader trait behind
   `disk.rs`, so partition and analysis code do not care where sectors come from. Touches
   `disk.rs`, `partition.rs`, `analysis.rs`.
2. **Volume snapshot plus directory browser.** A common volume trait (entries, streams,
   timestamps) implemented by the existing FS readers, shown as a tree in the GUI. Touches
   `filesystem.rs`, `ntfs.rs`, `hfsplus.rs`, `apfs.rs`, `btrfs.rs`, `xfs.rs`, `iso9660.rs`,
   `app.rs`, `dialogs.rs`.
3. **Finish NTFS.** Enumerate alternate data streams, walk deleted MFT records, parse
   `$UsnJrnl`/`$LogFile` and expose shadow copies. Touches `ntfs.rs`, `case.rs`.
4. **Automatic event extraction.** Feed registry, EVTX, Prefetch, LNK and SQLite timestamps
   into the case timeline with source/kind labels. Touches `registry.rs`, `evtx.rs`,
   `prefetch.rs`, `lnk.rs`, `sqlite.rs`, `case.rs`.
5. **Indexed multi-term search.** Build a token index per evidence object and evaluate
   AND/NEAR/NOT queries against it, instead of rescanning bytes. Touches `search.rs`,
   `case.rs`, `app.rs`.
6. **Hash database with categories.** Keep two persistent sets (irrelevant/notable) and add
   block hashing for fragments, reusing `checksums.rs`. Touches `hashset.rs`, `checksums.rs`.
7. **Artifact reports and viewers.** Registry report, browser-history views and a mailbox
   extractor on top of the existing parsers. Touches `registry.rs`, `sqlite.rs`, `ole.rs`,
   `pdf.rs`, `dialogs.rs`.
8. **RAID/LVM assembly.** Reconstruct JBOD/RAID 0/5/6, Linux MD and LVM2 into one virtual
   sector source. Touches `partition.rs`, new `raid.rs`, `disk.rs`.
9. **Decryption beyond LUKS.** BitLocker (password, recovery key, `.BEK`) and APFS/FileVault
   keys, with a case password collection. Touches `encryption.rs`, `luks.rs`, new
   `bitlocker.rs`, `case.rs`.
10. **X-Tension-style plugin host.** A stable Rust/FFI trait with call contexts (snapshot
    refinement, search hits, menu) and a `hexcraft-cli` automation path. Touches
    `winhex_api.rs`, `forensics.rs`, new `plugin.rs`, `bin/hexcraft-cli.rs`.
