# hexcraft-cli

`hexcraft-cli` is the scriptable command-line front end of HexCraft, built on
the same library as the GUI: patterns, encodings, checksums, comparison,
carving and disk-image analysis.

## Invocation
```sh
cargo run --bin hexcraft-cli -- <command> [options] [arguments]   # source tree
target/debug/hexcraft-cli <command> [options] [arguments]         # built binary
```

No arguments prints the command list and exits 0. `--help`, `help` and
`help <command>` print help; `-h`/`--help` after a command prints its help.
Options accept `--name value` and `--name=value`, before or after the file;
numbers (`dump` only) are decimal or `0x` hex; hex patterns allow `?` nibble
wildcards (`DE AD ?F 4?`); algorithm and encoding names ignore case and
punctuation (`SHA-256` = `sha256` = `sha_256`).

Examples use `sample.bin` = `Hello, HexCraft!\n` followed by `DE AD BE EF`.

### Machine-readable output

Every command accepts `--json` (before or after the command name; it is a
global switch) and then writes one JSON object or array to stdout instead of
its human text. The document has a `"command"` field naming the command and
typed fields for its result, never free-form text where a value is structured.
Binary results that would normally be raw stdout bytes (`convert` without
`--output`, `decrypt office` without `--output`, `unlock` without `--output`,
`video frames` without `--output`) are carried as `"text"` (when they are UTF-8) and `"data_base64"`
(the exact bytes, base64). Objects built from maps (hash names, template
fields, encryption fields) are sorted by key, so the same input gives
byte-identical output.

`--json` never changes what a command does, only how it reports it: `--output`
still writes the text report it always did, and the JSON document goes to
stdout. Progress and warnings never mix into the JSON document; warnings the
command has no field for go to stderr.

The command schema - command names, summaries, options with types and
defaults, and the JSON output shape of each - is printed by `schema` (all
commands) or `schema <command>` (one), and `help --json` is the same as
`schema`:

```sh
hexcraft-cli schema | jq '.commands[] | {name, summary}'
hexcraft-cli schema dump | jq '.output.fields.rows'
```

### stdin

`-` as the input file reads stdin for the commands that read their input
whole and stream it out: `info`, `dump`, `find`, `hash` and `file`. The CLI
never prompts; everything it needs comes from arguments, stdin or the files
it is given.

```sh
cat firmware.bin | hexcraft-cli hash - --algorithm sha256
hexcraft-cli dump - --width 8 < header.bin
```

### info - file summary
`info FILE` prints size, first 16 bytes in hex, detected encoding (BOM,
UTF-16/32 zero layout, UTF-8 validity, Latin-1 fallback) and a quoted preview
(controls as dots).
```text
$ hexcraft-cli info text.txt
file: text.txt
size: 17 bytes
first bytes: 48 65 6C 6C 6F 2C 20 48 65 78 43 72 61 66 74 21
detected encoding: UTF-8
preview: "Hello, HexCraft!."
```
### dump - hex and ASCII rows
`dump FILE [--offset N] [--length N] [--width N]` - first byte (0), byte
count (to the end), bytes per row 1-256 (16); decimal or `0x` hex. The offset
clamps to the size and the length to the end.
```text
$ hexcraft-cli dump text.txt
00000000  48 65 6C 6C 6F 2C 20 48 65 78 43 72 61 66 74 21  |Hello, HexCraft!|
00000010  0A                                               |.               |
$ hexcraft-cli dump text.txt --offset 7 --length 4 --width 4
00000007  48 65 78 43  |HexC|
```
### find - locate a pattern
`find FILE PATTERN [--text] [--encoding NAME] [--ignore-case] [--all] [--regex]
[--number TYPE] [--big-endian]`

Hex pattern with nibble wildcards unless `--text`; `--encoding` (UTF-8) and
`--ignore-case` need `--text`; `--all` lists every match. `--number` searches
for a value as it is stored (`int8`, `int16`, `int32`, `int64`, `float32`,
`float64`; little-endian unless `--big-endian`). One hex offset per match;
exit 1 if none.
```text
$ hexcraft-cli find sample.bin 'DE AD ??'
0x00000011
```
### replace - replace a pattern
`replace FILE PATTERN REPLACEMENT [--output FILE] [--in-place] [--all]`

The pattern may have wildcards, the replacement is plain hex (`?` rejected).
First match or `--all`; `--output` and `--in-place` exclude each other, and
without either only the count is printed. Exit 0 even when nothing matched.
```text
$ hexcraft-cli replace sample.bin 'DE AD' 'CA FE'
would replace 1 occurrence(s) (use --in-place or --output to write)
```
### hash - checksums and digests
`hash FILE [--algorithm NAME]`

`--algorithm tlsh` prints the TLSH similarity digest instead (`T1` and 70 hex
digits, or `none` below 50 bytes and for uniform data); `compare --tlsh` gives
the distance between two files.

Default: all seven, in order CRC-16 (XMODEM), CRC-32 (IEEE), Adler-32, MD5,
SHA-1, SHA-256, SHA-512. Names: `crc16`/`crc16xmodem`, `crc32`/`crc32ieee`,
`adler32`, `md5`, `sha1`, `sha256`, `sha512`.
```text
$ hexcraft-cli hash sample.bin --algorithm sha256
SHA-256: F641AC743CCE3097DC91EF1CED46BC649C4F903D0FFB125732199F50D1DC1B4E
```
### compare - diff two files
`compare FILE1 FILE2 [--ips FILE] [--ips32 FILE] [--tlsh]` prints `identical (N bytes)` and exits 0, or each run of
differing offsets with both sides in hex (16 per line, `--` when a side is
shorter) plus a summary, and exits 1. Offset-aligned: an insertion shifts
every later difference. `--ips` and `--ips32` also write the patch that turns
FILE1 into FILE2 (IPS32 cannot shorten a file; IPS ends below 16 MiB).
```text
$ hexcraft-cli compare sample.bin other.bin
0x00000014: 1 byte(s)
  00000014  left   EF
  00000014  right  00
1 block(s), 1 differing byte(s)
```
### convert - re-encode text and data
`convert FILE --from ENC --to ENC [--output FILE] [--tolerant]` - both codec options are
required. Text codecs: `utf8`; `utf16`/`utf16le`, `utf16be`; `utf32`/`utf32le`,
`utf32be`; `latin1`/`latin`/`iso88591`; `cp1252`/`windows1252`/`ansi`;
`cp437`/`dos437`/`extendedascii`; `ebcdic`/`cp037`. Pseudo-codecs:
`base64`/`b64`, `url`/`urlencode`/`percent`, `hex`. A source BOM is dropped,
none is written. Raw bytes to stdout (no trailing newline), or `--output FILE`
(prints `wrote FILE (N bytes)`).

`ihex` and `srec` are Intel HEX and Motorola S-records, and `raw` is the bytes
as they are. Decoding places the data from the lowest address on, fills gaps
with `--fill BYTE` (default 0xFF) and, with `--output`, names that base
address. Encoding starts at `--base ADDR` (default 0). Between `ihex` and
`srec`, addresses, gaps and the start address are kept.
```text
$ hexcraft-cli convert fw.bin --from raw --to ihex --base 0x08000000 --output fw.hex
$ hexcraft-cli convert fw.hex --from ihex --to srec
```
```text
$ hexcraft-cli convert ebcdic.bin --from ebcdic --to utf-8
Hello
```

### carve - find embedded files
`carve FILE [--output DIR]` - scans for the signatures of PNG, JPEG, PDF, ZIP,
SQLite, gzip, ELF, PE, 7z, RAR and GIF data and prints `0xOFFSET  N bytes  TYPE
(.ext)` per hit. With `--output` each hit is also written to `DIR` as
`OFFSET_TYPE.ext`. Prints `no files carved` when nothing matches.
```text
$ hexcraft-cli carve sample.bin
0x00000040          24 bytes  PNG image (.png)
0x00000098          14 bytes  JPEG image (.jpg)
```
### acquire - verified image acquisition
`acquire SOURCE IMAGE [--max N]` - copies the source to the image while hashing
it, then reads the image back and compares all seven digests. An image named
`.E01` or `.Ex01` is written as an EWF set, any other name as a raw image. Files
and block devices are copied whole; character devices and `/proc` and `/sys`
entries, which may never end, default to the 64 MiB read cap. Prints the byte
count and every digest; exits 1 if verification fails.
```text
$ hexcraft-cli acquire sample.bin sample.dd
230 bytes -> sample.dd
CRC-32 (IEEE): 0A89A194
...
verified: image hashes match the source
```
### analyze - one-shot image analysis
`analyze IMAGE [--sector-size N] [--carve] [--output FILE]` - parses the MBR/GPT
partition table (512-byte sectors by default), detects LUKS, BitLocker,
APFS/FileVault and other encrypted-volume headers in the image and every
partition, optionally carves embedded files, and prints all checksums.
`--output` writes the report too; a `.html` path writes an HTML report.
```text
$ hexcraft-cli analyze sample.bin
Image analysis (230 bytes, 512-byte sectors)
  CRC-32 (IEEE): 0A89A194
  ...
No partition table found
```

### fs - list and extract a filesystem
`fs IMAGE [--start N] [--length N] [--sector N] [--extract DIR]` (also `fs journals IMAGE` / `fs --journals IMAGE [--activity SOURCE]`, `fs IMAGE --shadows`, and `fs IMAGE --shadow N [--shadow-chain]`) - opens the
filesystem inside an image, partition slice or partitioned disk, raw or in an
E01, VHD, VHDX, VDI, VMDK, QCOW2 or AFF4 container. Reads FAT12/16/32, exFAT,
ext2/3/4, NTFS, HFS, HFS+, APFS, btrfs, XFS, UFS, ISO 9660, UDF, SquashFS, JFS,
HPFS, ReiserFS, Reiser4, QNX, JFFS2, F2FS, Minix, ZFS, UBI and UBIFS; deleted files still found are marked.
`--start`/`--length` are byte offsets (`0x` hex accepted), `--sector` is the
logical sector size (512), and `--extract` writes the files below `DIR` (below
`DIR/partitionN` for a partitioned disk), rejecting absolute paths and `..`.
Missing `--length` means to the end of the image. `fs journals` lists merged
NTFS `$LogFile`/`$UsnJrnl` and ext jbd2 activity instead of files; `--activity`
filters it by source. `fs --shadows` lists VSS shadow copies;
`fs --shadow N` lists/extracts shadow copy N, and `--shadow-chain` layers its
diff chain (oldest first, newest stored blocks win).
```text
$ hexcraft-cli fs ext4.img
filesystem: ext4
volume: "" type "ext4"
uuid: 8330291C572D44F38FB2CB95C34F2DE6
       16384  lost+found/
          30  hello.txt
        4096  subdir/
          16  subdir/data.bin
$ hexcraft-cli fs ext4.img --extract out && diff -r --exclude=lost+found source out
```

### foremost - carve with a foremost configuration
`foremost FILE [--config FILE] [--output DIR]` - carves with foremost's
configuration format
(`extension case-sensitive max-size header [footer] [FORWARD|REVERSE|NEXT]`,
with `\xHH`, `\OOO`, `\s` escapes and `?` wildcards). Without `--config` a
small built-in configuration is used. `--output` writes one directory per type
plus `audit.txt`, like foremost.
```text
$ hexcraft-cli foremost sample.bin
0x00000040          24 bytes  png (.png)
0x00000098          14 bytes  jpg (.jpg)
2 file(s) carved
```
### template - apply a structure template
`template FILE --source FILE [--winhex] [--output FILE]` - applies HexCraft's
own field language by default, or the WinHex/X-Ways `.tpl` language with
`--winhex`.
```text
$ hexcraft-cli template png.bin --source png.tpl --winhex
0x00000000          hex  signature                 89 50 4E 47 0D 0A 1A 0A
0x00000008       uint32  chunk length              13
0x0000000C         char  chunk type                IHDR
0x00000010       uint32  width                     8
0x00000014       uint32  height                    4
```

### archive - list and extract ZIP, TAR or CPIO
`archive FILE [--extract DIR]` - parses ZIP, ustar/PAX/GNU TAR and CPIO
newc/crc/odc, prints the kind, entry count and every entry, and with
`--extract` writes them below `DIR` (absolute paths and `..` are rejected, the
archive root `.` entry is skipped). Exit 1 when a ZIP member cannot be
extracted (encrypted, damaged or an unsupported method).
```text
$ hexcraft-cli archive test.cpio
CPIO archive, 4 entries
           0  directory  .
           0  directory  sub
          12  file       sub/nested.txt
          11  file       hello.txt
```
### slack - file slack and free space
`slack IMAGE [--start N] [--length N] [--sector N] [--extract DIR]` - opens the
filesystem in the image, marks every allocated extent, and reports file slack
(the tail of each file's last cluster) and the free space between them.
`--extract` writes every item below `DIR` with a `manifest.txt`. The image is
read like `fs`: ordinary files whole, devices and pseudo files bounded.
### esedb - inspect an ESE database
`esedb FILE [--table NAME] [--rows N]` - prints the page size, version, state
and every table (id, name, columns, rows). With `--table` the columns and up to
`N` rows (default 20) are decoded into the values of each column. ESE is the
engine behind SRUM, Windows.edb and many other Windows artifacts.

### evt - Windows event logs
`evt FILE [--limit N] [--xml] [--timeline] [--csv] [--gaps]
[--min-gap-minutes N] [--output FILE]` - a summary and the records of an EVTX or
legacy EVT log, or its forensic timeline (missing record numbers included). `--gaps` (EVTX) reports, per channel,
record numbers that are missing, as after records were removed, and stretches of
at least N minutes without a record (default 30, 0 for none).
```text
$ hexcraft-cli evt Security.evtx --gaps
EVTX event log: 3 record(s), 1 chunk(s), version 3.1
Security: 3 record(s) missing: 11 -> 15, 2024-01-02 03:04:05 UTC to 2024-01-02 03:09:00 UTC
1 gap(s)
```

### file - identify a file type
`file PATH` - a `file(1)`-style description, MIME type, extension, category
and the parsed details behind the answer (executables, documents, archives,
media, databases, filesystems, disk images, encrypted volumes, text).
### parse - describe a file by its content
`parse PATH [--all]` - reads what the signature announces: a property list, a pcap or
pcapng capture, a mail file, a SQLite schema, a LUKS header, a Windows
Scheduled Task definition, a macOS FSEvents log (a `/.fseventsd` file, as it
lies on disk), a Windows shim database (`.sdb`, printed as its tag tree), Jump
Lists, LDM/LVM/md RAID, WMI repositories, DPAPI blobs, EXIF metadata, Outlook
PST/OST stores, UBI/UBIFS images, registry hives and transaction logs, Docker
image tars and repositories, cloud-storage configs, KAPE targets/modules,
Android ADB backups, and iOS backup manifests / iCloud metadata. Listings
stop at 1000 items unless `--all` is given. Exit 1 for any other content. The
GUI offers the same as Tools > Describe file.

### steg - steganography indicators
`steg PATH` - runs the heuristic checks (data after a container's declared
end, embedded archives, repeated end markers, suspicious metadata, size
mismatches, LSB anomalies, zero-width or whitespace text, polyglots, high
entropy regions) and prints each finding with offset, length, confidence and
details. Indicators, not proof.

## Exit codes

Exit codes are stable and the same for every command:

| Code | Meaning |
| --- | --- |
| 0 | success (also `replace` with no match, and help) |
| 1 | no match, no results, files differ or verification failed (`find`, `compare`, `acquire`, `clone`, a member that could not be extracted) |
| 2 | usage error: unknown command or option, missing value, bad number, width out of range, conflicting flags |
| 3 | I/O or parse error: unreadable, malformed or undecodable input, a bad pattern/regex/encoding, a wrong password, a refused write |
| 4 | unsupported: no reader for the format, or the feature is unavailable (non-Linux memory access, a missing Tesseract or ffmpeg) |

A command that ran but found nothing still prints its result (`find` prints
nothing and exits 1; `--json` prints `{"matches":[]}` and exits 1). Errors go
to stderr as `hexcraft-cli: <message>`.

## File safety

- Ordinary files are read whole (`hash` and `compare` stream them); directories
  are rejected.
- `hash`, `compare` and `acquire` read a block device whole. Character devices
  and `/proc`, `/sys`, `/dev` entries are read up to 64 MiB
  (`MAX_DEVICE_BYTES`), e.g. `info /dev/null`. Commands that hold their input in
  memory cap every device there and say so; `replace` and `convert`, whose
  output would be incomplete, refuse instead.
- A target is replaced only once it has been written whole, so a failed write
  leaves the old file.
- Write targets (`--output`, `--in-place`) must be ordinary files (a missing
  one is created); devices, FIFOs and pseudo files are refused with exit 1:
  `refusing to write to /dev/null: not a regular file`.

## Scripting recipes
```sh
hexcraft-cli hash firmware.bin --algorithm sha256                        # hash an image
hexcraft-cli replace firmware.bin 'DE AD BE EF' 'CA FE BA BE' --all --output patched.bin
hexcraft-cli compare old.bin new.bin || echo "images differ"              # exit 1 = differ
hexcraft-cli convert report.ebcdic --from ebcdic --to utf-8 --output report.txt
hexcraft-cli analyze disk.img --carve --output case.html                    # triage a disk image
hexcraft-cli acquire /dev/sdb evidence.dd --max 1048576                      # verified 1 MiB image
hexcraft-cli fs disk.img --start 1048576 --length 67108864 --extract files   # pull files out of partition 1
hexcraft-cli foremost disk.img --output carved                               # foremost-style carving
hexcraft-cli template boot.bin --source mbr.tpl --winhex                     # parse a boot sector
hexcraft-cli archive rootfs.cpio --extract rootfs                            # unpack initramfs
hexcraft-cli file suspicious.exe                                            # what is this?
hexcraft-cli steg holiday.png                                               # hidden-data indicators
hexcraft-cli slack disk.img --extract slack                                   # file slack and free space
hexcraft-cli esedb SRUDB.dat --table SruDbIdMapTable --rows 5                  # read an ESE table
```

## Commands added with the forensic modules

Each of these prints its full help with `hexcraft-cli help <command>`.

### find / search extensions
```text
find <file> <pattern> [--text] [--encoding NAME] [--ignore-case] [--all]
     [--regex] [--number TYPE] [--big-endian]
     [--logical] [--in LIST] [--depth N]
```
`--regex` treats the pattern as a GREP-style regular expression, `--number`
searches for a stored integer or float value, and `--logical` searches inside
containers (ZIP, TAR, OLE, PDF, email, gzip/zlib) instead of the raw bytes,
listing each hit as its offset inside the decoded member plus the member path
(`--in` selects the kinds, `--depth` the nesting limit).

### acquire modes
```text
acquire <source> <image> [--max N]
acquire <source> <image> --start N --length N [--max N] [--sector N] [--skip-bad] [--no-verify] [--map FILE]
acquire --logical <source-dir> <target-dir> [--max-files N] [--include-dirs] [--manifest csv|jsonl]
acquire --skeleton|--cleansed <source> <image> [--sector N] [--skip-bad] [--no-verify] [--map FILE]
```
An image named `.E01`/`.Ex01` is written as an EWF set, anything else as raw.
`--start`/`--offset` with `--length` copies one byte range (a snippet image;
JSON mode reports `"mode":"snippet"` with `start` and `length`),
`--logical` copies a directory tree file by file with a hashed manifest,
`--skeleton` keeps only filesystem metadata and `--cleansed` only allocated
data (free space and slack become holes). The snippet, skeleton and cleansed
acquisitions accept `--sector`, `--skip-bad`, `--no-verify` and `--map`.

### fs recover and new filesystems
```text
fs <image> [--start N] [--length N] [--sector N] [--extract DIR]
fs recover <image> [--start N] [--length N] [--sector N] [--extract DIR]
```
`fs` now also dispatches ZFS, F2FS and Minix images by magic. `fs recover`
lists the deleted records of an NTFS, FAT12/16/32, exFAT or ext2/3/4 volume
and extracts the recoverable ones with `--extract`. NTFS records are listed
by MFT index, size and path guess and extracted files are named by MFT
index. The other families use the same library recovery as the GUI: deleted
entries, deleted directories and their children, directory slack and
orphans reattached through `..`, from a backup boot record when the primary
one is unusable; their extracted files keep the rebuilt path and recovered
directories are created. In both cases a record is marked recoverable only
when its full contents can still be read; directories are listed but hold
no data. `--json` reports each record in `deleted_records` with
`volume_offset`, `kind`, `mft_index` (NTFS only, otherwise null), `inode`
(ext only, otherwise null), `size`, `recovered`, `is_dir` and `path`.

### decrypt
```text
decrypt office <file> --password TEXT [--output FILE]
decrypt pdf    <file> --password TEXT [--extract DIR] [--output FILE]
decrypt zip    <file> --password TEXT [--extract DIR]
decrypt rar    <file> --password TEXT [--extract DIR]
```
A wrong password is a typed error, never garbage output.

### unlock
```text
unlock <file> [--password TEXT] [--password-file FILE] [--password-list FILE]
       [--case FILE [--case-passphrase TEXT]] [--pim N] [--output FILE]
```
Detects any supported encrypted container from its signature — LUKS,
BitLocker, FileVault/APFS, VeraCrypt/TrueCrypt (tried last, by header magic),
encrypted Office, PDF, ZIP, RAR or EWF — and tries each password in the order
given: every `--password`, the one in `--password-file` (trailing newline
ignored), each non-empty line of `--password-list`, then every secret in a
`--case` password store (an encrypted case archive needs
`--case-passphrase`). Each distinct password is tried once; `--pim N` sets
the VeraCrypt personal iterations multiplier. With `--output` the unlocked
bytes are written there and the kind and detail printed; without it the
bytes go to stdout raw, and with `--json` they are carried as `data_base64`
beside `kind`, `detail` and `bytes`. Nothing is written when unlocking
fails: a wrong password exits 3, an unknown or unsupported container 4, and
no password given 2. Inputs above 256 MiB and results above 64 MiB are
refused.

### remote, memory, logs and captures
```text
remote --server HOST:PORT --export NAME [--offset N] [--length N] [--output FILE]
mem proc --pid N --offset X --length L [--output FILE]
mem kcore [--path FILE] [--address X --length L]
journal <file> [--limit N] [--newest-first]
macos-log <file> [--limit N]
pcap <file> [--flows] [--packets] [--limit N] [--extract DIR]
sigma <rule...> <evtx> [--jsonl]
ocr <image> [--lang LANG] [--psm N] [--tesseract PATH]
video frames <file> --at SECONDS [--width N] [--output FILE]
```
`remote` reads a disk image over NBD (the open substitute for F-Response)
without ever writing to it; `mem` reads live process memory or `/proc/kcore`
(Linux, root for kernel memory); `journal` and `macos-log` read systemd and
macOS Unified Log files; `pcap` summarizes, dissects and extracts payloads
from packet captures; `sigma` hunts Sigma rules over an EVTX log; `ocr` and
`video frames` use Tesseract and ffmpeg when installed. All of them take the
global `--json`, and `journal`/`macos-log` then print their summary and
entries as one JSON document (the entries themselves are objects).

### Indicators, block hashing and wiping
```text
ioc <file...>
blockhash <file> [--block-size N] [--compare OTHER]
wipe <file> [--pattern zero|random|dod|gutmann] [--verify]
```
`ioc` parses indicator files (STIX 2 JSON, MISP JSON, OpenIOC XML, or plain
text/CSV) and prints the parsed indicators. `blockhash` hashes fixed-size
blocks (default 4096 bytes) and, with `--compare OTHER`, reports similarity and
matching block offsets. `wipe` overwrites a file with the chosen pattern, then
truncates and removes it; `--verify` reads back to confirm the final pass.

### Registry reports, KAPE, cloud, Docker and mobile backups
```text
registry-report <hive> [--format text|csv|html] [--include-keys] [--path TEXT]
               [--name TEXT] [--type TYPE] [--min-size N] [--max-rows N]
registry-report --artifacts <hive...> [--jsonl] [--max-items N]
kape inspect <definition...>
kape collect <root> <definition...> [--output DIR] [--dedupe]
             [--algorithm NAME[,NAME...]] [--max-files N]
             [--max-total-bytes N] [--max-depth N] [--max-path-length N]
             [--var NAME=VALUE]
cloud detect <path...>
cloud extract <path...>
docker list <path>
docker layers <path> <image>
docker read <path> <image> <file> [--output FILE]
mobile list <backup> [--limit N]
mobile extract <backup> <domain> <path> [--output FILE]
```
`registry-report` walks a hive into one row per value (plus one per key with
`--include-keys`) and renders text, CSV or HTML; `--path`, `--name`, `--type`,
`--min-size` and `--max-rows` filter it. `--artifacts` extracts the 11 known
forensic artifact families from one or more hives (text, JSONL with `--jsonl`, or
one JSON document with `--json`).

`kape inspect` reads `.tkape` targets and `.mkape` modules. `kape collect` maps
the targets' Windows paths below `<root>` (e.g. `C:\Windows\Logs` is
`<root>/Windows/Logs`), expands `%Name%` variables from the process environment
and `--var`, hashes the matching files (MD5, SHA-1 and SHA-256 by default) and
with `--output DIR` copies them keeping their layout.

`cloud detect` names the provider of each path (OneDrive, Dropbox, Google
Drive, iCloud) and its local sync roots. `cloud extract` reads known cloud
artifact files by name; a directory is walked for those names. `docker list`
opens a Docker data root or a `docker save`/OCI image tar, `docker layers` the
ordered stack of an image (id, short id or tag), and `docker read` reads one file
through that stack (whiteouts and opaque directories applied); without
`--output` the bytes go to stdout. `mobile list` opens an iOS backup directory,
an `adb backup` stream or an Android app data directory tree, prints the backup
metadata and artifact report, and lists the first `--limit` files (default 50, 0
for all); `mobile extract` reads one file by domain and path.

All of them take the global `--json` for one JSON document.

### Agent and case servers
```text
mcp
server [--bind HOST:PORT]
```
`mcp` serves the Model Context Protocol (JSON-RPC 2.0, one message per line)
on stdin/stdout. `server` runs the multi-user case server on TCP (default
`127.0.0.1:7341`) accepting line-delimited JSON requests. These two commands
run a service instead of printing a one-shot report, so `--json` does not
apply to them.

### Clone, image, rescue, case, obj, unpack, xwf and encrypt
```text
clone <source> <target> [--max N] [--sector N] [--skip-bad] [--no-verify] [--map FILE] [--allow-device]
image info <image>
image convert <source> <target> --format FMT [--split-size N] [--compress]
rescue <source> <image> [--max N] [--map FILE]
case archive <case-file> [--output FILE] [--passphrase TEXT]
case report <case-file|archive> [--html] [--passphrase TEXT] [--output FILE]
obj [--symbols] [--disasm] <path>
unpack <path> --output <path>
xwf list
xwf run <extension> <evidence> [--case NAME] [--output DIR]
encrypt pc1 <file> --password KEY [--key-hex HEX] [--output FILE]
```
`clone` copies and verifies a disk, device or image (block-device targets
need `--allow-device`). `image info`/`convert` read and write raw, EWF, AFF4,
VHD, VHDX, VDI, VMDK and QCOW2 containers. `rescue` copies a failing source
sector by sector with an optional ddrescue-style map. `case archive`/`report`
convert and print cases (an encrypted case password store needs
`--passphrase`). `obj` prints object/executable headers, symbols and code.
`unpack` decompresses UPX-packed ELF/DJGPP programs and Apple IMG4/IM4P/
complzss kernelcaches without running them. `xwf` lists and runs the built-in
Rust XWF extensions (`ascii-strings`, `signatures`, `carve-artifacts`).
`encrypt pc1` is the counterpart of `decrypt pc1` below: the 1-16 byte key is
digested with PSCHF to the actual WinHex PC1 key, interoperable with WinHex
Encrypt/Decrypt.

## JSON examples
```sh
$ hexcraft-cli info sample.bin --json
{"command":"info","file":"sample.bin","size":21,"first_bytes":"48 65 6C 6C 6F 2C 20 48 65 78 43 72 61 66 74 21","encoding":"Latin-1 (ISO-8859-1)","preview":"\"Hello, HexCraft!.Þ\\u{ad}¾ï\""}
$ hexcraft-cli find sample.bin 'DE AD' --json
{"command":"find","file":"sample.bin","pattern":"DE AD","logical":false,"matches":[{"offset":17,"path":null}]}
$ hexcraft-cli hash sample.bin --algorithm md5 --json
{"command":"hash","file":"sample.bin","algorithm":"md5","hashes":{"MD5":"0CA0D5269EE809633C9E518B7A5D9E38"},"tlsh":null}
```

