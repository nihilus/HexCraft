# Size limits inventory

Every `MAX_*`, `*_CAP`, `*_LIMIT`, `*_BYTES` and `*_SIZE` constant in `src/`
was grepped, then the ones that bound a **whole input** - a file, buffer,
stream or document read as one unit - were checked against their definition
and use sites. Structural caps (header sizes, maximum entries, counters,
work steps, display rows) are out of scope here; they bound a structure, not
an input.

Three kinds are distinguished:

- **Safety bound** - protects against hostile or endless input (a length
  field that claims 2^60 bytes, a decompression bomb, a pseudo file that never
  ends). It must stay, even when it is generous.
- **Product limit** - an arbitrary ceiling on ordinary input. It should be
  configurable or streaming.
- **Memory/work bound** - caps resident memory or CPU for an operation. Keep,
  but document the number.

## Summary

| Constant | Value | Module | Bounds | Kind | On exceed |
|---|---|---|---|---|---|
| `WHOLE_FILE_MAX_BYTES` | 2 GiB (default) | app | whole content a one-piece tool loads from a paged document | product limit | typed refusal naming the limit and `whole_file_limit`; **now a persisted setting** (`preferences::whole_file_limit`, default 2 GiB, 0 = unlimited; non-zero values clamped to 16 GiB), applied to `whole_file_max` |
| `WHOLE_FILE_LIMIT_CHOICES` | 512 MiB … 16 GiB, 0 | app | offered values of that setting | - | - |
| `INDEX_DEFAULT_BUDGET_BYTES` | 512 MiB (default) | app | text the indexed search feeds to the index | product limit | index stops at the budget; **`IndexBudget.max_bytes`**, 0 = whole document |
| `INDEX_CHUNK_BYTES` | 64 KiB | app | one streamed chunk of the indexed search | memory bound | never exceeded; the document is read chunk by chunk |
| `INDEX_MAX_TEXT_BYTES` | 32 MiB | app | bytes the histogram/entropy analysis samples | memory/work bound | analysis runs on the sample only; the document is streamed, never refused |
| `MAX_DEVICE_BYTES` | 64 MiB | app | fallback read of a raw source whose size is unknown (`/proc`, `/sys`, serial ports) | safety bound | read stops at the cap; block devices default to the whole device (`device_limit = 0`) |
| `DEVICE_LIMIT_CHOICES` | 64 MiB … 4 GiB, 0 | app | offered device read limits | - | - |
| `IDENTIFY_BYTES` | 1 MiB | app | prefix read to recognise a file type | work bound | only the prefix is inspected |
| `PAGED_FILE_BYTES` | 256 MiB | app | file size above which a document opens paged | threshold, not a cap | larger files are paged, not refused |
| `PAGE_CACHE_BYTES` | 64 MiB | app | resident page cache of a paged document | memory bound | pages are evicted |
| `MAX_SEARCH_HITS` | 1,000,000 | app | stored search highlights | memory bound | extra hits are dropped |
| `MAX_PREVIEW_BYTES` | 4 KiB | app | bytes one preview pane inspects | memory bound | preview is short |
| `MAX_RECORD_FILE_BYTES` | was 4 × `hexfile::MAX_IMAGE_BYTES` (1 GiB) | app | record file imported whole | memory bound | **removed**: the import now reads under `whole_file_max` |
| `PNG_MAX_BYTES` | 64 MiB | app | IDAT data decoded for a gallery preview | safety bound | decoding stops, no preview |
| `MAX_INGEST_ITEMS` | 500 | app | items queued by one ingest run | work bound | extra items are not queued |
| `MAX_TREE_ROWS` / `MAX_TREE_DEPTH` | 100,000 / 64 | app | parser tree output | memory bound | tree is truncated |
| `MAX_GALLERY_THUMBS` | 128 | app | thumbnails drawn | display cap | extra items are hidden |
| `MAX_UNLOCK_PASSWORDS` | 64 | app | password candidates tried | work bound | extra candidates are skipped |
| `MAX_PROCESSOR_NODES` | 32 | app | nodes in a processor chain | work bound | chain is refused |
| `INDEX_MAX...` (query limits) | see `IndexConfig` | index | query depth, tokens, chars, expansions, postings | safety bound | typed `QueryError` |
| `MAX_FUZZY_DISTANCE` | 2 | index | edit distance of a fuzzy query | safety bound | `InvalidFuzzy` |
| `MAX_PROXIMITY_STEPS` | 1,000,000 | index | proximity matching work | work bound | match set is truncated |
| `IndexConfig::max_documents` | 100,000 | index | documents kept | memory bound | `add_document` returns `None` |
| `IndexConfig::max_terms` | 1,000,000 | index | distinct terms kept | memory bound | later terms are not indexed |
| `IndexConfig::max_postings_per_term` | 1,000,000 | index | postings per term | memory bound | later postings are dropped |
| `IndexConfig::max_tokens` | 1,000,000 | index | token positions per document | memory bound | document is truncated at the cap |
| `DEFAULT_PAGE_SIZE` | 1 MiB | document | page size of the paged backing | performance | - |
| `EDIT_PART_BYTES` | 64 MiB | document | one internal part of a large change | memory bound | larger changes are split into parts that undo together |
| `UNDO_LIMIT` | 256 | document | undo steps kept | memory bound | oldest step is dropped |
| `MAX_INPUT_LEN` | 256 MiB | regex | haystack of one regex evaluation | product limit | typed `RegexError` |
| `SEARCH_WINDOW_BYTES` | 4 MiB | search | window scanned at a time | memory bound | streamed |
| `LOGICAL_MAX_BYTES` | 64 MiB | search | logical (container) content searched | product limit | search stops there |
| `LOGICAL_MAX_MEMBER_BYTES` | 16 MiB | search | one embedded member | product limit | member is skipped |
| `MAX_YARA_SCAN_LEN` | 64 MiB | signatures | bytes one YARA scan reads | product limit | scan is bounded |
| `MAX_YARA_SCAN_WORK` | 1 GiB | signatures | work budget of a scan | work bound | scan stops |
| `MAX_SCAN_BYTES` | 64 MiB | stegano | bytes scanned for hidden data | product limit | scan is truncated |
| `MAX_UNLOCK_INPUT_BYTES` | 1 GiB | encryption | encrypted container read whole | memory bound (input plus decrypted copy held) | typed error |
| `MAX_UNLOCK_OUTPUT_BYTES` | 64 MiB | encryption | decrypted result | memory bound | typed error |
| `MAX_DISK_BYTES` | `u64::MAX` (no limit) | image | virtual disk / container image read for analysis | configurable product limit | bounded only by available memory |
| `MAX_WRITE_SIZE` | 4 GiB | image | one in-memory image written or converted | product limit | refused |
| `PARSE_IMAGE_LIMIT` | 256 MiB | forensics | image parsed for carving | product limit | refused |
| `RAW_FALLBACK_BYTES` | 1 MiB | forensics | raw fallback probe | work bound | probe only |
| `MAX_IMAGE_BYTES` | 256 MiB | hexfile | imported record image | memory bound | refused |
| `MAX_TEMPLATE_FILE` | 1 MiB | template | template source file | product limit | refused |
| `MAX_CTEMPLATE_SOURCE` | 1 MiB | template | C-like template source | product limit | refused |
| `MAX_CTEMPLATE_OUTPUT` | 1 MiB | template | template output | product limit | truncated |
| `MAX_CTEMPLATE_RETAINED` | 64 MiB | template | retained template data | memory bound | refused |
| `MAX_TEMPLATE_SOURCE` | 4 MiB | winhex_template | WinHex template source | product limit | refused |
| `MAX_SCRIPT_DOCUMENT` | 64 MiB | winhex_template | template document | product limit | refused |
| `MAX_RETAINED_BYTES` | 64 MiB | winhex_template | retained template data | memory bound | refused |
| `DEFAULT_NODE_OUTPUT_LIMIT` | 64 MiB | transform | one processor node's output | memory bound | typed error |
| `DEFAULT_TOTAL_OUTPUT_LIMIT` | 256 MiB | transform | whole processor chain output | memory bound | typed error |
| `MAX_OUTPUT_SIZE` | 256 MiB | inflate | decompressed output | safety bound | error (bomb guard) |
| `MAX_LZMA_DICTIONARY` | 1 GiB | compress | LZMA dictionary | safety bound | error |
| `MAX_LZO_OUTPUT` | 256 MiB | compress | LZO output | safety bound | error |
| `MAX_SEGMENT_SIZE` | 2 GiB | ewf | one EWF segment | safety bound | error |
| `MAX_CHUNK_DATA_SIZE` | 128 MiB | ewf | one EWF chunk | safety bound | error |
| `Aff4Limits::max_stream_size` | 0 (no limit) default | aff4 | one AFF4 data or Map stream | configurable product limit | error only when a caller sets a non-zero limit |
| `Aff4Limits::max_image_size` / `MAX_IMAGE_SIZE` | 0 (no limit) default | aff4 | one AFF4 image | configurable product limit | error only when a caller sets a non-zero limit |
| `MAX_CAPTURE_BYTES` | 256 MiB | pcap | capture read whole | product limit | truncated |
| `MAX_PACKET_BYTES` | 16 MiB | pcap | one packet | safety bound | packet skipped |
| `MAX_UNCOMPRESSED_BYTES` | 64 MiB | prefetch | decompressed prefetch file | safety bound | error |
| `MAX_OUTPUT_BYTES` | 64 MiB | plist | plist output | safety bound | error |
| `MAX_HIVE_BINS_SIZE` | 1 GiB | registry | registry hive | safety bound | error |
| `MAX_RECOVERED_DATA` | 64 MiB | registry | recovered registry data | memory bound | truncated |
| `MAX_PAYLOAD` | 64 MiB | sqlite | one SQLite payload | safety bound | error |
| `MAX_RECOVERED_BYTES` | 64 MiB | sqlite | recovered rows | memory bound | truncated |
| `MAX_WRITE_PAYLOAD` | 64 MiB | sqlite | one record payload written (past the leaf local cap it spills to overflow pages) | safety bound | error (`CellTooLarge`) |
| `MAX_DECOMPRESSED_SIZE` | 256 MiB | hfsplus | decompressed attribute | safety bound | error |
| `MAX_JOURNAL_SIZE` | 1 GiB | hfsplus | journal replayed | safety bound | error |
| `MAX_READ_BYTES` | 256 MiB | ntfs/jfs | one file read | product limit | error |
| `MAX_DELETED_READ_BYTES` | 64 MiB | ntfs | one deleted file read for recovery | safety bound | no data recovered (`None`) |
| `MAX_FILE_BYTES` | 64–256 MiB | apfs, btrfs, f2fs, filesystem, hpfs, jffs2, qnx, reiser4, reiserfs, squashfs, ubifs, udf, ufs, zfs … | one extracted file per filesystem reader | product limit | short read / refused |
| `MAX_MESSAGE_BYTES` | 1 MiB | server | one MCP/JSON message | safety bound | error |
| `MAX_READ_BYTES` | 32 MiB | remote | one remote read | safety bound | error |
| `MAX_READ_BYTES` | 4 MiB | disk | one device read | safety bound | chunked |
| `MAX_READ_BYTES` | 16 MiB | veracrypt | one encrypted read | safety bound | error |
| `MAX_BODY_BYTES` / `MAX_ATTACHMENT_BYTES` | 64 MiB | email, pst | one body/attachment | product limit | truncated/skipped |
| `MAX_EML_BYTES` | 128 MiB | pst | one exported message | product limit | skipped |
| `MAX_EXPORT_BYTES` | 8 GiB | pst | one export run | product limit | stops |
| `MAX_STREAM_BYTES` / `MAX_DECODED_STREAM` | 64 MiB | pdf | one PDF stream | safety bound | skip |
| `MAX_OBJECT_STREAM_BYTES` / `MAX_SIGNED_DIGEST_BYTES` | 256 MiB | pdf | object stream / signed digest | product limit | skip |
| `MAX_ENTRY_SIZE` | 256 MiB | zip | one archive entry | product limit | skipped |
| `MAX_WRITE_ARCHIVE_SIZE` | 8 GiB | zip | written archive | product limit | stops |
| `MAX_UNPACKED_SIZE` | 512 MiB | rar | one unpacked entry | product limit | skipped |
| `MAX_TOTAL_SIZE` | 4 GiB | rar, tar | all unpacked data | product limit | stops |
| `MAX_STREAM_MEMBER` | 256 MiB | tar | one streamed member | product limit | skipped |
| `MAX_SPARSE_EXPAND` | 256 MiB | tar | expanded sparse file | safety bound | skipped |
| `MAX_UNPACKED_BYTES` | 512 MiB | upx, img4 | unpacked output | safety bound | error |
| `DEFAULT_MATERIALIZE_LIMIT` / `DEFAULT_MAX_FILE_BYTES` / `DEFAULT_MAX_TOTAL_BYTES` | 64 MiB | vss | VSS file materialised | product limit | skipped |
| `MAX_JOURNAL_BYTES` | 64 MiB | filesystem | one journal stream read whole (`$LogFile`, `$UsnJrnl:$J`, ext journal inode) | memory bound | NTFS stream skipped with a warning; ext journal is an error |
| `MAX_EXT_APPLIED_BYTES` | 16 MiB | filesystem | ext inode-table/directory blocks applied from the journal onto an in-memory copy | memory bound | further blocks not applied (a replacement of an already-applied block still is) |
| `MAX_REASSEMBLED_RECORD_SIZE` / `MAX_RECORD_FRAGMENTS` | 1 MiB / 4096 | logfile | one multi-page `$LogFile` record reassembled | safety bound | first fragment / fragments gathered so far kept, marked truncated |
| `MAX_APPLIED_FILE_SIZE` | 64 MiB | logfile | file data produced by applying redo/undo | safety bound | write rejected or skipped |
| `MAX_SHADOW_VOLUME_BYTES` | 1 GiB | volume | shadow-copy volume materialized whole (`open_shadow` / `open_shadow_chain`) | memory bound | `None` (shadow not opened) |
| `MAX_DATA_RUN_BYTES` | 64 MiB | wine_xtension | total length of one `XWF_SetItemDataRuns` call | safety bound | error response |

## Verdicts

**Fixed (removed or made configurable in this session's files)**

- `PAGED_EDIT_MAX_BYTES` (1 GiB, document) - removed. A change larger than
  one internal part is now applied in `EDIT_PART_BYTES` parts recorded as one
  undo step; only a failed allocation returns `BackingError::OutOfMemory`.
- `WHOLE_FILE_MAX_BYTES` (2 GiB, app) - now the default of the
  `whole_file_max` setting (`WHOLE_FILE_LIMIT_CHOICES`: 512 MiB, 1, 2, 4,
  16 GiB, 0 = unlimited). The refusal names the limit and the setting.
- `INDEX_DEFAULT_BUDGET_BYTES` (512 MiB, app) - `IndexBudget::max_bytes`,
  0 indexes the whole document. The indexed search streams a document in
  64 KiB chunks through `Document::read_range`, so document size is no
  longer limited by memory.
- Device read limit - the default is now 0 (whole device). Block devices open
  paged and read-only when unlimited; character/pseudo files of unknown size
  keep the 64 MiB `MAX_DEVICE_BYTES` fallback. The setting
  (`DEVICE_LIMIT_CHOICES`) can still lower it.

**Configurable**

- `IndexConfig::{max_documents, max_terms, max_postings_per_term, max_tokens}`
  via `IndexConfig`/`IndexBudget`; `max_bytes` and `max_terms` are the caps
  the indexed search sets.

**Safety bounds (keep)**

- `regex::MAX_INPUT_LEN`, `inflate::MAX_OUTPUT_SIZE`,
  `compress::MAX_LZMA_DICTIONARY` / `MAX_LZO_OUTPUT`,
  `ewf::MAX_SEGMENT_SIZE` / `MAX_CHUNK_DATA_SIZE`, `pcap::MAX_PACKET_BYTES`,
  `prefetch::MAX_UNCOMPRESSED_BYTES`, `plist::MAX_OUTPUT_BYTES`,
  `registry::MAX_HIVE_BINS_SIZE`, `sqlite::MAX_PAYLOAD` /
  `sqlite::MAX_WRITE_PAYLOAD`,
  `hfsplus::MAX_DECOMPRESSED_SIZE` / `MAX_JOURNAL_SIZE`, `index` query limits,
  `app::MAX_DEVICE_BYTES`, `app::MAX_SEARCH_HITS`.
  These face hostile input (length fields, compression bombs, endless pseudo
  files) and are not product choices.

**Reasoning**

A whole-input hard ceiling is not a safety bound when the input is an
ordinary file the user opened: a 3 GiB forensic image is legitimate. What
needs bounding there is *memory*, not input length - so the answer is
streaming or paging, with a memory guard, not a refusal. A bound *is*
justified when the size comes from the input itself (a decompressor that can
expand a KiB into TiB, a header claiming a 2^60-byte stream, a `/proc` file
that never ends) or when a single allocation would otherwise be unbounded.

## Prioritized next steps (outside this session's files)

1. **Filesystem readers' per-file caps** (`MAX_FILE_BYTES`, 64-256 MiB in
   apfs, btrfs, f2fs, hpfs, jffs2, qnx, reiser4, reiserfs, squashfs, ubifs,
   udf, ufs, zfs, ntfs, jfs, hfsplus): extracting a file from an image is the core
   task and these are arbitrary product limits. Make them one configurable
   read limit or stream the file out through `Document`/`Write`.
2. **`regex::MAX_INPUT_LEN` (256 MiB)** - stream regex over a paged document
   with a sliding window and overlap so the ceiling disappears.
3. **`signatures::MAX_YARA_SCAN_LEN` / `MAX_YARA_SCAN_WORK`** - expose the
   scan length as a setting; keep the work budget as a safety bound.
4. **`forensics::PARSE_IMAGE_LIMIT` and `image::MAX_WRITE_SIZE`** - these
   remain fixed product limits on the carving-parse and in-memory image-write
   paths (`image::MAX_DISK_BYTES` is already unlimited; EWF acquisition streams
   V1 segments and spools V2 chunks, with no source-size cap); make them
   settings with an unlimited option.
5. **`encryption::MAX_UNLOCK_INPUT_BYTES` / `MAX_UNLOCK_OUTPUT_BYTES`** -
   configurable, and stream the output where the cipher allows it.
6. **`template` / `winhex_template` source and output caps** - a template is
   user-authored input, not hostile; raise the source cap and make the output
   cap configurable.
7. **Archive and email entry caps** (`zip`, `rar`, `tar`, `pst`, `email`) -
   per-entry limits are product choices; keep the total-work budget and make
   the per-entry one configurable.
