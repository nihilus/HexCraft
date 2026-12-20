# Damaged-data policy

HexCraft reads evidence, disk images and hostile files. None of that input is
trusted, and none of it is expected to be intact: a carved file is often a
fragment, an image often has a corrupt sector, and a parser that gives up at
the first bad byte hides everything after it. The policy below is what the
readers aim for; `tests/robustness_matrix.rs` checks the part that can be
checked mechanically.

## What "liberal" means for us

- **Parse what is trustworthy.** A structure is accepted field by field when
  its own checks pass (magic, checksum, bounds), not because the file as a
  whole claims to be valid. A bad checksum is a warning when the content can
  still be read safely, and an error only when it cannot.
- **Skip damaged regions with warnings, and resync on known magic.** One bad
  tree block, event record or directory entry must not discard its siblings.
  Parsers collect a note per skipped region (`Evtx::warnings`,
  `ApfsContainer::warnings`, `Ntfs::warnings`, `UsnJournal::warnings`, the
  `issues` of a SQLite header, ...) and continue at the next known structure.
  Carving is the same idea across file boundaries: scan for a signature, stop
  at the footer or the next signature, resume after the carved file.
- **Return partial results instead of failing the whole image.** A function
  that is asked "what is in here?" answers with what it found:
  `partition::parse` returns a table with `errors`/`warnings` rather than a
  `Result`, a broken MBR still yields the readable entries, and analysis always
  produces a report. `Result` is for callers that cannot act on half an
  answer (a PDF without any header, a ZIP without an end record).
- **Never trust a length without a bounds check.** Every offset, count and
  size comes from the file and is checked with `checked_add`/`checked_mul`
  against the input before a slice is taken. A declared size larger than the
  remaining bytes is an error or a warning, never an allocation.
- **Cap the work so damage cannot become a hang or an OOM.** Recursion depth,
  entry counts, table levels, chain lengths, output size and total bytes are
  capped (`MAX_SECTIONS`, `MAX_ENTRIES`, `MAX_DEPTH`, `MAX_OUTPUT_SIZE`, ...),
  and chains that a corrupt file could turn into loops are cycle-checked or
  length-bounded. A cap hit is reported, not silently ignored.

The matrix tests the first invariant only: **a parser returns (`Ok` or `Err`,
or a partial value) without panicking and without pathological runtime**. It
does not judge how much was recovered; that is what each format's own tests
cover.

## The matrix

`tests/robustness_matrix.rs` feeds every parser the same inputs:

| Input | Size |
|---|---|
| empty, 1 byte, 3 bytes | 0-3 B |
| all zeroes, all `0xFF`, all `0x55` | 1 KiB each |
| deterministic SplitMix64 noise | 4 KiB and 64 KiB |
| seed (see below), every truncation (strided above 4 KiB), single-byte flips and zeroing, header + garbage, seed + garbage | seed |

Seeds are minimal valid samples built inline where that is cheap (MBR, FAT12,
NTFS boot sector, HFS+ header, APFS superblock, btrfs superblock with a correct
CRC-32C, XFS superblock, ISO 9660 descriptor, registry hive, shell link, EVTX
header, Prefetch, ZIP, PDF, SQLite, OLE, TAR, PE, ELF, LUKS1, zlib/gzip, plist,
EXIF/TIFF, Mach-O, USN record, recycle item, EML, md RAID superblock, LVM
label, SquashFS, UDF recognition sequence, jump-list OLE container, LDM
database, NTFS $LogFile restart page, PNG). Most of them parse successfully;
the ones that are only magic-bearing headers (NTFS, HFS+, btrfs, UDF, LVM,
SquashFS) are still useful for truncation and mutation because those are
exactly the cases where a bounds check matters.

Each call is timed; a call taking 2 s in a debug build fails the test, and a
panic is reported with the parser, the case label and the first bytes of the
input.

## Per-parser behaviour

The behaviour column is the design intent read from the module documentation
and API, not a measurement of how much data each parser recovers.

### Disk, filesystem and image parsers

| Parser | Damaged-input behaviour | Test |
|---|---|---|
| `partition::parse` | partial: returns the table it could read plus `errors`/`warnings`; never fails | `partition_table` |
| `filesystem::Filesystem::open` | hard error when no family is detected; inside a family entries are skipped with caps | `filesystem_metadata` |
| `ntfs::Ntfs::parse` | partial + warnings: unreadable child records are skipped; an unreadable root is an error | `ntfs_volume` |
| `hfsplus::HfsPlus::parse` | hard error for a bad volume header or B-tree; walks are capped | `hfsplus_volume` |
| `apfs::ApfsContainer::parse` | partial + warnings: only a missing `NXSB` is fatal, damaged parts yield fewer volumes/entries | `apfs_container` |
| `btrfs::Btrfs::parse` | hard error (bad magic, CRC-32C, unsupported multi-device); tree walks are capped | `btrfs_image` |
| `xfs::Xfs::parse` | hard error for an invalid superblock; bad AG headers are ignored, inode walks are capped | `xfs_volume` |
| `iso9660::Iso9660::parse` | hard error without a primary descriptor; directory walk is depth- and count-capped | `iso9660_volume` |
| `udf::Udf::parse` | hard error when the anchor or a descriptor is missing; tree walk is capped | `udf_volume` |
| `squashfs::Squashfs::parse` | hard error for an invalid superblock or table; table and tree reads are capped | `squashfs_volume` |
| `raid::MdSuperblock::parse` | partial: `None` when no superblock is valid, otherwise the fields that could be read | `md_raid_superblock` |
| `lvm::Lvm::parse` | hard error for a bad label, checksum or metadata; metadata tree is bounded | `lvm_physical_volume` |
| `ldm::Ldm::parse` | hard error without a PRIVHEAD, TOCBLOCK or VMDB; VBLK counts and lengths are capped | `ldm_database` |
| `image::Image::open_bytes` | partial: raw images always open; an unsupported or malformed container is an error | `image_container` |
| `analysis::analyze` | partial: always returns a report (hashes, partitions, carving) for whatever could be read | `whole_image_analysis` |
| `forensics::carve` | partial: returns every non-overlapping carved file it found | `forensic_carving` |

### Windows and application formats

| Parser | Damaged-input behaviour | Test |
|---|---|---|
| `registry::RegistryHive::parse` | partial + warnings for checksums and dirty sequence numbers; hard error for a structurally broken hive; keys/values are capped | `registry_hive` |
| `lnk::ShellLink::parse` | hard error with bounds-checked optional blocks | `windows_shortcut` |
| `evtx::Evtx::parse` | partial + warnings: bad checksums, chunks without magic and damaged records are noted; signature/version/truncation are errors | `evtx_log` |
| `logfile::LogFile::parse` | partial + warnings: corrupt record pages are skipped and truncated pages are parsed as far as present; page, record and operation counts are capped | `logfile_journal` |
| `prefetch::Prefetch::parse` | hard error for a bad signature, version or size; MAM decompression is capped | `prefetch_file` |
| `zip::ZipArchive::parse` | hard error without a plausible end record; entry offsets are bounds-checked | `zip_archive` |
| `pdf::Pdf::parse` | partial: the header is required, objects are found by scanning and malformed pieces are skipped; counts, depths and chains are capped | `pdf_document` |
| `sqlite::Sqlite::parse` | partial + warnings for header inconsistencies; hard error for bad magic/page size; b-trees are cycle-checked and capped | `sqlite_database` |
| `ole::CompoundFile::parse` | hard error for an invalid sector reference or loop; every chain is bounds-checked | `ole_compound_file` |
| `tar::Archive::parse` | hard error for a bad checksum or truncation; entry counts and sizes are capped | `tar_archive` |
| `pe::Pe::parse` | hard error with every offset, RVA and count bounds-checked and capped | `pe_image` |
| `elf::Elf::parse` | hard error with every offset and count bounds-checked and capped | `elf_object` |
| `macho::MachO::parse` | hard error with bounded load commands and sections | `macho_object` |
| `luks::LuksVolume::open` | hard error for a bad magic, version or header; key slots may be inactive | `luks_header` |
| `plist::Plist::parse` | hard error for malformed XML/binary plists; nesting is capped | `property_lists` |
| `exif::Exif::parse` | hard error when no EXIF block is found or the TIFF structure is malformed; IFD chain is capped | `exif_metadata` |
| `media::Media::parse` | hard error for an unknown or truncated container; offsets, tag/entry counts and strings are capped | `media_metadata` |
| `usn::UsnJournal::parse` | partial + warnings: corrupt records are dropped and parsing continues to the cap | `usn_journal` |
| `recycle::RecycleItem::parse` | hard error for bad metadata; content is capped | `recycle_bin_item` |
| `email::Mailbox::parse` | hard error for an unreadable message; MSG goes through the OLE parser | `email_mailbox` |
| `jumplist::JumpList::parse` | hard error through the OLE container and stream checks | `jump_list` |
| `signatures::Signature::parse` | hard error for an invalid pattern; alternatives and expansion are capped | `signature_patterns` |

### Byte utilities and text-driven parsers

| Parser | Damaged-input behaviour | Test |
|---|---|---|
| `document::Document::from_bytes` | accepts any bytes | `document_model` |
| `checksums::checksums` | total: defined for any input | `checksum_algorithms` |
| `compare::compare` | total: defined for any input | `binary_compare` |
| `encryption::detect` | partial: returns every header it recognised, empty when none | `encryption_detection` |
| `inflate::{inflate, zlib_decompress, gzip_decompress, gunzip_members}` | hard error with an output cap | `inflate_streams` |
| `search::find_all` | total for a valid pattern; compiling a damaged hex pattern is an error | `search_patterns` |
| `encoding::TextEncoding::decode` and text decoders | total for bytes; malformed encoded text is an error | `text_encodings` |
| `template::Template::parse` / `evaluate` | parse is an error with a line number; evaluation is partial with per-field errors | `structure_template_language` |
| `winhex_template::WinHexTemplate::parse` / `evaluate` | parse is an error with a diagnostic; evaluation is partial with per-field errors; loops are capped | `winhex_template_language` |
| `hashset::KnownFiles::import_*` | hard error when nothing could be imported; rows that fail are counted, not fatal | `hash_set_imports` |
| `inspector::inspect` | partial: rows only for what could be interpreted | `inspector_rows` |
| `filetype::identify` | total: always returns a type (`data` at worst); reads are bounded to the first 64 KiB and structure parsers are guarded | `file_type_identification` |
| `stegano::analyze` | partial: returns bounded findings for whatever it could inspect; scans and findings are capped | `stegano_detection` |

### Modules outside the seed matrix

`browser` and `thumbcache` are exercised by the matrix's truncation cases, and
`vss` by its truncated-input rejection test.

These take no in-memory bytes and are covered elsewhere or not at all:
`disk::DiskSource` and `winhex_api::WinHexApi` (file-backed, tested in
`tests/disk.rs` and `tests/winhex_api.rs`), `case` (evidence files, not a
format parser), `artifacts` (operates on an already-parsed registry hive, so
`registry_hive` covers its input), `bookmarks`, `hex_view`, `app`, `dialogs`
(editor state and UI).

## Known limits

- The time bound is per call, checked after the call returns. A true infinite
  loop shows up as the test never finishing, not as a failure message; the
  matrix's small inputs and the parsers' own caps are what keep that from
  happening. There is no per-call watchdog.
- An out-of-memory abort cannot be caught; a damaged length that allocates
  before checking would kill the test process rather than fail one test.
- Inputs stop at 64 KiB of noise (plus seeds). A parser whose cost grows badly
  only at megabytes would not be seen here.
- Mutations are single-byte flips and zeroing. Insertions, deletions of
  interior bytes and multi-byte corruption are represented only by truncation
  and by the garbage cases.
- Seeds for the complex on-disk formats are headers, not complete valid
  images. Truncation and mutation exercise the header and bounds paths; deep
  tree recovery is covered by each format's own tests.
- The matrix checks for panics and slowness, not for data loss or wrong
  values. It is a floor, not a recovery-quality test.
- It runs single-threaded; shared-state or thread-safety bugs are out of
  scope.
