//! Robustness matrix: every byte-taking parser must return (`Ok` or `Err`)
//! without panicking and without pathological runtime on damaged input.
//!
//! Each parser gets the same matrix: empty and tiny inputs, runs of one byte
//! value, 0x55, deterministic noise at 4 KiB and 64 KiB, then a seed image.
//! The seed is a minimal valid sample where one is cheap to build inline,
//! otherwise a magic-bearing header with the fields the parser reads first.
//! On top of the seed come every truncation length (strided for large seeds),
//! single-byte mutations, a header followed by garbage and the seed followed
//! by garbage.
//!
//! A panic or a call slower than [`TIME_LIMIT`] is a real finding, not a
//! flaky case: the failure names the parser, the case and the first bytes of
//! the input that triggered it.
//!
//! Modules that take no bytes (paths, UI state, the case database) are not in
//! the matrix; they are listed in `docs/ROBUSTNESS.md` instead.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use hexcraft::analysis;
use hexcraft::apfs::ApfsContainer;
use hexcraft::btrfs::Btrfs;
use hexcraft::checksums::{self, Algorithm};
use hexcraft::compare;
use hexcraft::document::Document;
use hexcraft::elf::Elf;
use hexcraft::email::Mailbox;
use hexcraft::encoding::{self, TextEncoding};
use hexcraft::encryption;
use hexcraft::evtx::Evtx;
use hexcraft::exif::Exif;
use hexcraft::filesystem::Filesystem;
use hexcraft::filetype::{identify, is_text};
use hexcraft::forensics;
use hexcraft::hashset::KnownFiles;
use hexcraft::hfsplus::HfsPlus;
use hexcraft::image::Image;
use hexcraft::inflate;
use hexcraft::inspector;
use hexcraft::iso9660::Iso9660;
use hexcraft::jumplist::JumpList;
use hexcraft::ldm::Ldm;
use hexcraft::lnk::ShellLink;
use hexcraft::logfile::LogFile;
use hexcraft::luks::LuksVolume;
use hexcraft::lvm::Lvm;
use hexcraft::macho::MachO;
use hexcraft::media::Media;
use hexcraft::ntfs::Ntfs;
use hexcraft::ole::CompoundFile;
use hexcraft::partition;
use hexcraft::pdf::Pdf;
use hexcraft::pe::Pe;
use hexcraft::plist::Plist;
use hexcraft::prefetch::Prefetch;
use hexcraft::raid::MdSuperblock;
use hexcraft::recycle::RecycleItem;
use hexcraft::registry::RegistryHive;
use hexcraft::search::{self, Pattern, SearchOptions};
use hexcraft::signatures::Signature;
use hexcraft::sqlite::Sqlite;
use hexcraft::squashfs::Squashfs;
use hexcraft::stegano;
use hexcraft::tar::Archive;
use hexcraft::template::Template;
use hexcraft::udf::Udf;
use hexcraft::usn::UsnJournal;
use hexcraft::winhex_template::WinHexTemplate;
use hexcraft::xfs::Xfs;
use hexcraft::zip::ZipArchive;

/// A call taking longer than this on at most a few hundred KiB of input is a
/// hang in the making. Debug builds are slow, so the bound is generous.
const TIME_LIMIT: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// Matrix helpers
// ---------------------------------------------------------------------------

/// Deterministic SplitMix64, so a failing case is reproducible without a
/// dependency.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }
}

fn noise(seed: u64, len: usize) -> Vec<u8> {
    Rng::new(seed).bytes(len)
}

struct Sample {
    label: String,
    bytes: Vec<u8>,
}

impl Sample {
    fn new(label: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            label: label.into(),
            bytes: bytes.into(),
        }
    }
}

fn preview(bytes: &[u8]) -> String {
    let shown: Vec<String> = bytes
        .iter()
        .take(32)
        .map(|byte| format!("{byte:02X}"))
        .collect();
    if shown.is_empty() {
        return "<empty>".to_string();
    }
    if bytes.len() > shown.len() {
        format!("{} … ({} bytes)", shown.join(" "), bytes.len())
    } else {
        shown.join(" ")
    }
}

/// Inputs every parser gets, whatever its format.
fn standard_inputs() -> Vec<Sample> {
    vec![
        Sample::new("empty", Vec::new()),
        Sample::new("1 byte", [0x00]),
        Sample::new("3 bytes", [0xDE, 0xAD, 0xBE]),
        Sample::new("1 KiB zeroes", vec![0u8; 1024]),
        Sample::new("1 KiB 0xFF", vec![0xFF; 1024]),
        Sample::new("1 KiB 0x55", vec![0x55; 1024]),
        Sample::new("4 KiB noise", noise(0x4B1D_0001, 4096)),
        Sample::new("64 KiB noise", noise(0x64B1_D000, 65536)),
    ]
}

/// Truncations, mutations and garbage around one seed.
fn seed_matrix(seed: &[u8]) -> Vec<Sample> {
    let mut samples = vec![Sample::new("seed", seed.to_vec())];

    let stride = (seed.len() / 256).max(1);
    if seed.len() <= 4096 {
        for len in 0..seed.len() {
            samples.push(Sample::new(
                format!("seed truncated to {len}"),
                seed[..len].to_vec(),
            ));
        }
    } else {
        for len in (0..seed.len()).step_by(stride) {
            samples.push(Sample::new(
                format!("seed truncated to {len}"),
                seed[..len].to_vec(),
            ));
        }
    }

    if seed.len() <= 1024 {
        for index in 0..seed.len() {
            let mut mutated = seed.to_vec();
            mutated[index] ^= 0xFF;
            samples.push(Sample::new(format!("seed byte {index} flipped"), mutated));
        }
    } else {
        let stride = (seed.len() / 256).max(1);
        for index in (0..seed.len()).step_by(stride) {
            let mut flipped = seed.to_vec();
            flipped[index] ^= 0xFF;
            samples.push(Sample::new(format!("seed byte {index} flipped"), flipped));
            let mut zeroed = seed.to_vec();
            zeroed[index] = 0;
            samples.push(Sample::new(format!("seed byte {index} zeroed"), zeroed));
        }
    }

    let mut header_and_garbage = seed[..seed.len().min(64)].to_vec();
    header_and_garbage.extend_from_slice(&noise(0x6A6B_1D17, 4096));
    samples.push(Sample::new(
        "header followed by garbage",
        header_and_garbage,
    ));

    let mut seed_and_garbage = seed.to_vec();
    seed_and_garbage.extend_from_slice(&noise(0x7B7A_11E5, 4096));
    samples.push(Sample::new("seed followed by garbage", seed_and_garbage));

    samples
}

/// Standard inputs plus the matrix of every seed.
fn inputs_with(seeds: &[&[u8]]) -> Vec<Sample> {
    let mut samples = standard_inputs();
    for seed in seeds {
        samples.extend(seed_matrix(seed));
    }
    samples
}

/// Run every sample through `parse`, failing on a panic or a slow call.
fn exercise(parser: &str, samples: &[Sample], mut parse: impl FnMut(&[u8])) {
    for sample in samples {
        let started = Instant::now();
        let outcome = catch_unwind(AssertUnwindSafe(|| parse(&sample.bytes)));
        let elapsed = started.elapsed();
        assert!(
            outcome.is_ok(),
            "{parser} panicked on \"{}\" ({} bytes): {}",
            sample.label,
            sample.bytes.len(),
            preview(&sample.bytes)
        );
        assert!(
            elapsed < TIME_LIMIT,
            "{parser} took {elapsed:?} (limit {TIME_LIMIT:?}) on \"{}\" ({} bytes)",
            sample.label,
            sample.bytes.len()
        );
    }
}

/// Same contract for parsers that take text.
fn exercise_text(parser: &str, sources: &[String], mut parse: impl FnMut(&str)) {
    for source in sources {
        let started = Instant::now();
        let outcome = catch_unwind(AssertUnwindSafe(|| parse(source)));
        let elapsed = started.elapsed();
        assert!(
            outcome.is_ok(),
            "{parser} panicked on {:?}",
            truncate_for_message(source)
        );
        assert!(
            elapsed < TIME_LIMIT,
            "{parser} took {elapsed:?} (limit {TIME_LIMIT:?}) on {:?}",
            truncate_for_message(source)
        );
    }
}

fn truncate_for_message(source: &str) -> String {
    let mut out: String = source.chars().take(120).collect();
    if out.len() < source.len() {
        out.push('…');
    }
    out
}

/// A valid text source, every prefix of it, single-character mutations and
/// fixed garbage, as the text counterpart of [`seed_matrix`].
fn text_matrix(valid: &str) -> Vec<String> {
    let mut sources = vec![
        String::new(),
        " ".to_string(),
        "\n".to_string(),
        "\0".to_string(),
        "u8".to_string(),
        "u8[".to_string(),
        "char[".to_string(),
        "char[999999999999999999999] x".to_string(),
        "@18446744073709551616 u8 x".to_string(),
        "hex[-1] x".to_string(),
        "template".to_string(),
        "begin".to_string(),
        "end".to_string(),
        "ifEqual".to_string(),
        "[[[[[[[[".to_string(),
        "}}}}}}}}".to_string(),
        "é中\u{3000}".to_string(),
        valid.to_string(),
    ];
    for (end, _) in valid.char_indices() {
        sources.push(valid[..end].to_string());
    }
    for (start, ch) in valid.char_indices() {
        if ch == 'x' {
            continue;
        }
        let mut mutated = String::from(&valid[..start]);
        mutated.push('x');
        mutated.push_str(&valid[start + ch.len_utf8()..]);
        sources.push(mutated);
    }
    sources
}

/// Small data buffers for evaluating a parsed template.
fn small_data_inputs() -> Vec<Vec<u8>> {
    let mut rng = Rng::new(0xDA7A_1234);
    vec![
        Vec::new(),
        vec![0],
        vec![0xFF; 3],
        vec![0x55; 3],
        vec![0; 16],
        vec![0xFF; 16],
        vec![0x55; 16],
        rng.bytes(64),
        rng.bytes(1024),
    ]
}

// ---------------------------------------------------------------------------
// Little byte writers used by the seeds
// ---------------------------------------------------------------------------

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn u16le(bytes: &mut [u8], at: usize, value: u16) {
    put(bytes, at, &value.to_le_bytes());
}

fn u32le(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_le_bytes());
}

fn u64le(bytes: &mut [u8], at: usize, value: u64) {
    put(bytes, at, &value.to_le_bytes());
}

fn u16be(bytes: &mut [u8], at: usize, value: u16) {
    put(bytes, at, &value.to_be_bytes());
}

fn u32be(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_be_bytes());
}

fn u64be(bytes: &mut [u8], at: usize, value: u64) {
    put(bytes, at, &value.to_be_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    u32::from_be_bytes(
        Algorithm::Crc32
            .raw(data)
            .try_into()
            .expect("CRC-32 is four bytes"),
    )
}

/// CRC-32C (Castagnoli), the btrfs superblock checksum.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// Seeds
// ---------------------------------------------------------------------------

/// MBR with one bootable Linux partition.
fn seed_mbr() -> Vec<u8> {
    let mut mbr = vec![0u8; 512];
    mbr[446] = 0x80;
    mbr[450] = 0x83;
    u32le(&mut mbr, 454, 2048);
    u32le(&mut mbr, 458, 8192);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

/// 16-sector FAT12 volume with an empty root directory.
fn seed_fat12() -> Vec<u8> {
    let mut image = vec![0u8; 512 * 16];
    put(&mut image, 0, &[0xEB, 0x3C, 0x90]);
    put(&mut image, 3, b"MSDOS5.0");
    u16le(&mut image, 11, 512); // bytes per sector
    image[13] = 1; // sectors per cluster
    u16le(&mut image, 14, 1); // reserved sectors
    image[16] = 2; // FAT copies
    u16le(&mut image, 17, 16); // root entries
    u16le(&mut image, 19, 16); // total sectors
    image[21] = 0xF8; // media descriptor
    u16le(&mut image, 22, 1); // sectors per FAT
    u16le(&mut image, 24, 18); // sectors per track
    u16le(&mut image, 26, 2); // heads
    image[38] = 0x29; // extended boot signature
    u32le(&mut image, 39, 0x1234_5678);
    put(&mut image, 43, b"HEXCRAFT   ");
    put(&mut image, 54, b"FAT12   ");
    image[510] = 0x55;
    image[511] = 0xAA;
    // First FAT: media byte and two end-of-chain entries.
    put(&mut image, 512, &[0xF8, 0xFF, 0xFF]);
    image
}

/// ext2 superblock with a magic number and plausible geometry; the group
/// descriptors and inodes are left empty, so the walk stops there.
fn seed_ext2() -> Vec<u8> {
    let mut image = vec![0u8; 4096];
    let sb = 1024;
    u32le(&mut image, sb, 32); // inodes count
    u32le(&mut image, sb + 4, 4); // blocks count
    u32le(&mut image, sb + 20, 1); // first data block
    u32le(&mut image, sb + 24, 0); // 1 KiB blocks
    u32le(&mut image, sb + 32, 4); // blocks per group
    u32le(&mut image, sb + 40, 32); // inodes per group
    u16le(&mut image, sb + 56, 0xEF53);
    u16le(&mut image, sb + 58, 1); // cleanly unmounted
    u32le(&mut image, sb + 76, 1); // dynamic revision
    u32le(&mut image, sb + 88, 128); // inode size
    image
}

/// NTFS boot sector; the MFT record at the declared LCN is zeroes.
fn seed_ntfs() -> Vec<u8> {
    let mut image = vec![0u8; 4096];
    put(&mut image, 0, &[0xEB, 0x52, 0x90]);
    put(&mut image, 3, b"NTFS    ");
    u16le(&mut image, 11, 512); // bytes per sector
    image[13] = 1; // sectors per cluster
    image[21] = 0xF8;
    u16le(&mut image, 24, 63);
    u16le(&mut image, 26, 255);
    u64le(&mut image, 40, 8); // total sectors
    u64le(&mut image, 48, 4); // MFT LCN
    u64le(&mut image, 56, 5); // MFT mirror LCN
    image[64] = 1; // clusters per FILE record
    image[68] = 1; // clusters per index buffer
    u64le(&mut image, 72, 0x0123_4567_89AB_CDEF);
    image[510] = 0x55;
    image[511] = 0xAA;
    image
}

/// HFS+ volume header at 1024 with a one-block catalog fork.
fn seed_hfsplus() -> Vec<u8> {
    let mut image = vec![0u8; 4096];
    let at = 1024;
    u16be(&mut image, at, 0x482B); // H+
    u16be(&mut image, at + 2, 4);
    u32be(&mut image, at + 40, 512); // block size
    u32be(&mut image, at + 44, 8); // total blocks
    u32be(&mut image, at + 48, 8); // free blocks
    // Catalog file fork at header + 272: logical size, clump, blocks, extent.
    let catalog = at + 272;
    u64be(&mut image, catalog, 512);
    u32be(&mut image, catalog + 8, 4096);
    u32be(&mut image, catalog + 12, 1);
    u32be(&mut image, catalog + 16, 3); // start block
    u32be(&mut image, catalog + 20, 1); // block count
    image
}

/// APFS container superblock: NXSB at 32, one 4 KiB block.
fn seed_apfs() -> Vec<u8> {
    let mut image = vec![0u8; 4096];
    u32le(&mut image, 24, 1); // object type: NX superblock
    put(&mut image, 32, b"NXSB");
    u32le(&mut image, 36, 4096); // block size
    u64le(&mut image, 40, 1); // block count
    u64le(&mut image, 48, 0); // features
    put(&mut image, 72, &[0x11; 16]); // uuid
    u64le(&mut image, 88, 1); // next oid
    u64le(&mut image, 96, 1); // next xid
    u32le(&mut image, 180, 0); // max file systems
    image
}

/// btrfs superblock at 64 KiB with a correct CRC-32C.
fn seed_btrfs() -> Vec<u8> {
    const SUPERBLOCK: usize = 65536;
    let mut image = vec![0u8; SUPERBLOCK + 4096];
    let image_len = image.len() as u64;
    let sb = &mut image[SUPERBLOCK..];
    put(sb, 32, &[0x22; 16]); // fsid
    u64le(sb, 48, SUPERBLOCK as u64); // bytenr
    put(sb, 64, b"_BHRfS_M");
    u64le(sb, 72, 1); // generation
    u64le(sb, 80, 0); // root
    u64le(sb, 88, 0); // chunk root
    u64le(sb, 112, image_len); // total bytes
    u64le(sb, 120, 4096); // bytes used
    u64le(sb, 128, 6); // root dir objectid
    u64le(sb, 136, 1); // devices
    u32le(sb, 144, 4096); // sector size
    u32le(sb, 148, 4096); // node size
    u32le(sb, 152, 4096); // leaf size
    u32le(sb, 156, 4096); // stripe size
    u32le(sb, 160, 0); // system chunk array size
    u16le(sb, 196, 0); // CRC-32C
    // Device item.
    u64le(sb, 208, 1); // devid
    u64le(sb, 216, image_len);
    u64le(sb, 224, 4096);
    u32le(sb, 232, 4096);
    u32le(sb, 236, 4096);
    u32le(sb, 240, 4096);
    u64le(sb, 248, 0); // type
    u64le(sb, 256, 1); // generation
    u64le(sb, 264, 0); // start offset
    put(sb, 280, &[0x33; 16]); // device uuid
    put(sb, 296, &[0x22; 16]); // device fsid
    let checksum = crc32c(&sb[32..]);
    u32le(sb, 0, checksum);
    image
}

/// XFS v4 superblock with one allocation group.
fn seed_xfs() -> Vec<u8> {
    let mut image = vec![0u8; 4096];
    u32be(&mut image, 0, 0x5846_5342); // XFSB
    u32be(&mut image, 4, 4096); // block size
    u64be(&mut image, 8, 64); // data blocks
    put(&mut image, 32, &[0x44; 16]); // uuid
    u64be(&mut image, 48, 50); // log start
    u64be(&mut image, 56, 128); // root inode
    u32be(&mut image, 80, 1); // extent size
    u32be(&mut image, 84, 64); // blocks per AG
    u32be(&mut image, 88, 1); // AG count
    u32be(&mut image, 96, 4); // log blocks
    u16be(&mut image, 100, 0x34B4); // v4
    u16be(&mut image, 102, 512); // sector size
    u16be(&mut image, 104, 512); // inode size
    u16be(&mut image, 106, 8); // inodes per block
    put(&mut image, 108, b"HEXCRAFT");
    image[120] = 12; // blocklog
    image[121] = 9; // sectlog
    image[122] = 9; // inodelog
    image[123] = 3; // inopblog
    image[124] = 6; // agblklog
    image[127] = 25; // imax_pct
    u64be(&mut image, 128, 1); // inode count
    u64be(&mut image, 144, 64); // free data blocks
    image[193] = 9; // log sector log
    u16be(&mut image, 194, 512); // log sector size
    image
}

/// ISO 9660 with a primary volume descriptor and an empty root directory.
fn seed_iso9660() -> Vec<u8> {
    const SECTOR: usize = 2048;
    let mut image = vec![0u8; 20 * SECTOR];
    let pvd = 16 * SECTOR;
    image[pvd] = 1; // primary volume descriptor
    put(&mut image, pvd + 1, b"CD001");
    image[pvd + 6] = 1;
    put(&mut image, pvd + 8, b"HEXCRAFT");
    put(&mut image, pvd + 40, b"HEXCRAFT VOLUME");
    let both = |image: &mut [u8], at: usize, value: u32| {
        u32le(image, at, value);
        u32be(image, at + 4, value);
    };
    both(&mut image, pvd + 80, 20); // volume space size
    both(&mut image, pvd + 120, 1); // volume set size
    both(&mut image, pvd + 124, 1); // volume sequence number
    both(&mut image, pvd + 128, SECTOR as u32); // logical block size
    both(&mut image, pvd + 132, SECTOR as u32); // path table size
    u32le(&mut image, pvd + 140, 19); // L path table
    u32be(&mut image, pvd + 148, 20); // M path table
    // Root directory record at 156.
    let root = pvd + 156;
    image[root] = 34;
    both(&mut image, root + 2, 18);
    both(&mut image, root + 10, SECTOR as u32);
    image[root + 25] = 2; // directory
    both(&mut image, root + 28, 1);
    image[root + 32] = 1;
    image[root + 33] = 0;
    image[pvd + 881] = 1; // file structure version
    // Volume descriptor terminator.
    image[17 * SECTOR] = 255;
    put(&mut image, 17 * SECTOR + 1, b"CD001");
    image[17 * SECTOR + 6] = 1;
    // Root directory: ".", ".." and a terminator.
    let dir = 18 * SECTOR;
    for (slot, name) in [(0usize, 0u8), (34, 1)] {
        let at = dir + slot;
        image[at] = 34;
        both(&mut image, at + 2, 18);
        both(&mut image, at + 10, SECTOR as u32);
        image[at + 25] = 2;
        both(&mut image, at + 28, 1);
        image[at + 32] = 1;
        image[at + 33] = name;
    }
    image
}

/// Registry hive: base block plus one hive bin with a root key node.
fn seed_registry() -> Vec<u8> {
    const BIN: usize = 4096;
    let mut hive = vec![0u8; BIN + 4096];
    put(&mut hive, 0, b"regf");
    u32le(&mut hive, 4, 1);
    u32le(&mut hive, 8, 1);
    u32le(&mut hive, 0x14, 1); // major version
    u32le(&mut hive, 0x18, 5); // minor version
    u32le(&mut hive, 0x1C, 0); // primary file
    u32le(&mut hive, 0x20, 1); // direct memory load
    u32le(&mut hive, 0x24, 0x20); // root cell
    u32le(&mut hive, 0x28, 4096); // hive bins size
    u32le(&mut hive, 0x2C, 1); // clustering factor
    let name: Vec<u8> = "hexcraft"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    put(&mut hive, 0x30, &name);
    let mut checksum = 0u32;
    for chunk in hive[..508].chunks_exact(4) {
        checksum ^= u32::from_le_bytes(chunk.try_into().expect("four bytes"));
    }
    u32le(&mut hive, 508, checksum);

    put(&mut hive, BIN, b"hbin");
    u32le(&mut hive, BIN + 4, 0);
    u32le(&mut hive, BIN + 8, 4096);
    let cell = BIN + 0x20;
    put(&mut hive, cell, &(-80i32).to_le_bytes());
    let nk = cell + 4;
    put(&mut hive, nk, b"nk");
    u16le(&mut hive, nk + 0x02, 0x2C); // flags: ASCII name
    u32le(&mut hive, nk + 0x10, 0xFFFF_FFFF); // parent
    u32le(&mut hive, nk + 0x1C, 0xFFFF_FFFF); // subkey list
    u32le(&mut hive, nk + 0x20, 0xFFFF_FFFF); // volatile subkey list
    u32le(&mut hive, nk + 0x28, 0xFFFF_FFFF); // value list
    u32le(&mut hive, nk + 0x2C, 0xFFFF_FFFF); // security
    u32le(&mut hive, nk + 0x30, 0xFFFF_FFFF); // class
    // The rest of the bin is one free cell, so the bin's cells tile it exactly.
    u32le(&mut hive, cell + 80, (4096 - 0x20 - 80) as u32);
    hive
}

/// Shell link header with no optional blocks and a terminal block.
fn seed_lnk() -> Vec<u8> {
    let mut link = vec![0u8; 0x4C + 4];
    u32le(&mut link, 0, 0x4C);
    put(
        &mut link,
        4,
        &[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ],
    );
    u32le(&mut link, 0x14, 0); // no flags
    u32le(&mut link, 0x3C, 1); // show normal
    link
}

/// EVTX file header with no chunks.
fn seed_evtx() -> Vec<u8> {
    let mut evtx = vec![0u8; 4096];
    put(&mut evtx, 0, b"ElfFile\0");
    u32le(&mut evtx, 0x20, 128); // header size
    u16le(&mut evtx, 0x24, 1); // minor version
    u16le(&mut evtx, 0x26, 3); // major version
    u16le(&mut evtx, 0x28, 4096); // header block size
    u16le(&mut evtx, 0x2A, 0); // chunk count
    evtx
}

/// Prefetch version 30 with empty sections.
fn seed_prefetch() -> Vec<u8> {
    const INFO: usize = 0x54;
    const INFO_SIZE: usize = 212;
    let end = INFO + INFO_SIZE;
    let mut prefetch = vec![0u8; end];
    u32le(&mut prefetch, 0, 30);
    put(&mut prefetch, 4, b"SCCA");
    u32le(&mut prefetch, 12, end as u32); // declared file size
    let name: Vec<u8> = "HEXCRAFT.EXE"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    put(&mut prefetch, 0x10, &name);
    u32le(&mut prefetch, 0x4C, 0x1234_5678);
    u32le(&mut prefetch, INFO, 0x128); // metrics offset selects the Win10 layout
    for at in [INFO + 8, INFO + 16, INFO + 24] {
        u32le(&mut prefetch, at, end as u32); // trace, strings and volumes offsets
    }
    prefetch
}

/// Zip archive with one stored entry.
fn seed_zip() -> Vec<u8> {
    let name = b"a";
    let data = b"hexcraft";
    let crc = crc32(data);
    let mut zip = Vec::new();
    zip.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(name);
    zip.extend_from_slice(data);

    let cd_offset = zip.len() as u32;
    zip.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes()); // made by
    zip.extend_from_slice(&20u16.to_le_bytes()); // needed
    zip.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip.extend_from_slice(&0u16.to_le_bytes()); // stored
    zip.extend_from_slice(&0u16.to_le_bytes()); // time
    zip.extend_from_slice(&0u16.to_le_bytes()); // date
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment
    zip.extend_from_slice(&0u16.to_le_bytes()); // disk
    zip.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
    zip.extend_from_slice(&0u32.to_le_bytes()); // external attributes
    zip.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    zip.extend_from_slice(name);
    let cd_size = zip.len() as u32 - cd_offset;

    zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // disk
    zip.extend_from_slice(&0u16.to_le_bytes()); // central directory disk
    zip.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
    zip.extend_from_slice(&1u16.to_le_bytes()); // total entries
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment length
    zip
}

/// Small PDF with a catalog object and a trailer.
fn seed_pdf() -> Vec<u8> {
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n");
    pdf.extend_from_slice(b"trailer\n<< /Size 3 /Root 1 0 R >>\n");
    pdf.extend_from_slice(b"startxref\n0\n%%EOF\n");
    pdf
}

/// One-page SQLite database with an empty table page.
fn seed_sqlite() -> Vec<u8> {
    let mut db = vec![0u8; 4096];
    put(&mut db, 0, b"SQLite format 3\0");
    u16be(&mut db, 16, 4096); // page size
    db[18] = 1; // write version
    db[19] = 1; // read version
    db[20] = 0; // reserved bytes
    db[21] = 64;
    db[22] = 32;
    db[23] = 32;
    u32be(&mut db, 24, 1); // change counter
    u32be(&mut db, 28, 1); // page count
    u32be(&mut db, 40, 0); // schema cookie
    u32be(&mut db, 44, 4); // schema format
    u32be(&mut db, 48, 0); // default cache size
    u32be(&mut db, 56, 1); // UTF-8
    u32be(&mut db, 96, 3_045_000); // sqlite version
    // Page 1 b-tree header: empty table leaf.
    let page = 100;
    db[page] = 0x0D;
    u16be(&mut db, page + 1, 0); // first freeblock
    u16be(&mut db, page + 3, 0); // cell count
    u16be(&mut db, page + 5, 4096); // cell content start
    db[page + 7] = 0; // fragmented free bytes
    db
}

/// Compound file: header, one FAT sector and one directory sector holding
/// just the root entry.
fn seed_ole() -> Vec<u8> {
    const HEADER: usize = 512;
    const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
    const FREESECT: u32 = 0xFFFF_FFFF;
    const FATSECT: u32 = 0xFFFF_FFFD;
    const NOSTREAM: u32 = 0xFFFF_FFFF;

    let mut file = vec![0u8; HEADER * 3];
    put(
        &mut file,
        0,
        &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
    );
    u16le(&mut file, 24, 0x3E); // minor version
    u16le(&mut file, 26, 3); // major version
    u16le(&mut file, 28, 0xFFFE); // little endian
    u16le(&mut file, 30, 9); // 512-byte sectors
    u16le(&mut file, 32, 6); // 64-byte mini sectors
    u32le(&mut file, 40, 0); // directory sector count
    u32le(&mut file, 44, 1); // FAT sector count
    u32le(&mut file, 48, 1); // first directory sector
    u32le(&mut file, 56, 4096); // mini stream cutoff
    u32le(&mut file, 60, ENDOFCHAIN); // first mini FAT sector
    u32le(&mut file, 64, 0); // mini FAT sector count
    u32le(&mut file, 68, ENDOFCHAIN); // first DIFAT sector
    u32le(&mut file, 72, 0); // DIFAT sector count
    u32le(&mut file, 76, 0); // FAT sector 0
    for slot in 1..109 {
        u32le(&mut file, 76 + slot * 4, FREESECT);
    }

    // FAT sector 0: the FAT itself and the directory chain.
    u32le(&mut file, HEADER, FATSECT);
    u32le(&mut file, HEADER + 4, ENDOFCHAIN);

    // Directory sector 1: the root entry, then three unused entries.
    let dir = HEADER * 2;
    let root_name: Vec<u8> = "Root Entry"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    put(&mut file, dir, &root_name);
    u16le(&mut file, dir + 64, (root_name.len() + 2) as u16);
    file[dir + 66] = 5; // root storage
    file[dir + 67] = 1; // black
    for field in [68, 72, 76] {
        u32le(&mut file, dir + field, NOSTREAM);
    }
    u32le(&mut file, dir + 116, ENDOFCHAIN); // start sector
    file
}

/// TAR with one regular file.
fn seed_tar() -> Vec<u8> {
    let data = b"hexcraft";
    let mut header = [0u8; 512];
    put(&mut header, 0, b"a.txt");
    put(&mut header, 100, b"0000644\0");
    put(&mut header, 108, b"0000000\0");
    put(&mut header, 116, b"0000000\0");
    put(
        &mut header,
        124,
        format!("{:011o}\0", data.len()).as_bytes(),
    );
    put(&mut header, 136, b"00000000000\0");
    header[156] = b'0';
    put(&mut header, 257, b"ustar");
    put(&mut header, 263, b"00");
    for byte in &mut header[148..156] {
        *byte = b' ';
    }
    let checksum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
    put(&mut header, 148, format!("{checksum:06o}\0 ").as_bytes());
    let mut tar = header.to_vec();
    tar.extend_from_slice(data);
    tar.resize(1024, 0);
    tar.extend_from_slice(&[0u8; 1024]);
    tar
}

/// PE32+ image with no sections.
fn seed_pe() -> Vec<u8> {
    let mut pe = vec![0u8; 0x400];
    put(&mut pe, 0, b"MZ");
    u32le(&mut pe, 0x3C, 0x80);
    put(&mut pe, 0x80, b"PE\0\0");
    let coff = 0x84;
    u16le(&mut pe, coff, 0x8664); // AMD64
    u16le(&mut pe, coff + 2, 0); // no sections
    u16le(&mut pe, coff + 16, 0xF0); // optional header size
    u16le(&mut pe, coff + 18, 0x22);
    let optional = coff + 20;
    u16le(&mut pe, optional, 0x20B); // PE32+
    pe[optional + 2] = 1; // linker version
    u64le(&mut pe, optional + 24, 0x1_4000_0000); // image base
    u32le(&mut pe, optional + 32, 0x1000); // section alignment
    u32le(&mut pe, optional + 36, 0x200); // file alignment
    u16le(&mut pe, optional + 40, 6); // OS version
    u16le(&mut pe, optional + 48, 6); // subsystem version
    u32le(&mut pe, optional + 56, 0x1000); // image size
    u32le(&mut pe, optional + 60, 0x200); // headers size
    u16le(&mut pe, optional + 68, 3); // console subsystem
    u16le(&mut pe, optional + 70, 0x8160); // DLL characteristics
    u64le(&mut pe, optional + 72, 0x100000); // stack reserve
    u64le(&mut pe, optional + 80, 0x1000); // stack commit
    u64le(&mut pe, optional + 88, 0x100000); // heap reserve
    u64le(&mut pe, optional + 96, 0x1000); // heap commit
    u32le(&mut pe, optional + 108, 16); // data directories
    pe
}

/// Minimal ELF64 executable header with no segments or sections.
fn seed_elf() -> Vec<u8> {
    let mut elf = vec![0u8; 64];
    put(&mut elf, 0, &[0x7F, b'E', b'L', b'F']);
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little endian
    elf[6] = 1; // current version
    u16le(&mut elf, 16, 2); // ET_EXEC
    u16le(&mut elf, 18, 62); // x86-64
    u32le(&mut elf, 20, 1);
    u64le(&mut elf, 32, 64); // program header offset
    u16le(&mut elf, 52, 64); // ELF header size
    u16le(&mut elf, 54, 56); // program header entry size
    u16le(&mut elf, 58, 64); // section header entry size
    elf
}

/// LUKS1 header: version 1, aes-xts-plain64, sha256, no active key slots.
fn seed_luks1() -> Vec<u8> {
    let mut luks = vec![0u8; 592];
    put(&mut luks, 0, b"LUKS\xba\xbe");
    u16be(&mut luks, 6, 1);
    put(&mut luks, 8, b"aes");
    put(&mut luks, 40, b"xts-plain64");
    put(&mut luks, 72, b"sha256");
    u32be(&mut luks, 104, 4096); // payload offset in sectors
    u32be(&mut luks, 108, 32); // key bytes
    put(&mut luks, 112, &[0x11; 20]); // master key digest
    put(&mut luks, 132, &[0x22; 32]); // digest salt
    u32be(&mut luks, 164, 1000); // digest iterations
    put(
        &mut luks,
        168,
        b"01234567-89ab-cdef-0123-456789abcdef\0\0\0\0",
    );
    luks
}

/// zlib stream with one stored deflate block.
fn seed_zlib() -> Vec<u8> {
    let data = b"hexcraft";
    let mut zlib = vec![0x78, 0x01, 0x01];
    zlib.extend_from_slice(&(data.len() as u16).to_le_bytes());
    zlib.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
    zlib.extend_from_slice(data);
    zlib.extend_from_slice(&checksums::adler32(data).to_be_bytes());
    zlib
}

/// gzip stream with one stored deflate block.
fn seed_gzip() -> Vec<u8> {
    let data = b"hexcraft";
    let mut gzip = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255];
    gzip.push(0x01);
    gzip.extend_from_slice(&(data.len() as u16).to_le_bytes());
    gzip.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
    gzip.extend_from_slice(data);
    gzip.extend_from_slice(&crc32(data).to_le_bytes());
    gzip.extend_from_slice(&(data.len() as u32).to_le_bytes());
    gzip
}

// ---------------------------------------------------------------------------
// Document model
// ---------------------------------------------------------------------------

#[test]
fn document_model() {
    exercise("document", &standard_inputs(), |bytes| {
        let document = Document::from_bytes(bytes.to_vec());
        let _ = document.len();
        let _ = document.get(document.len().saturating_sub(1));
        let _ = document.file_name();
    });
}

// ---------------------------------------------------------------------------
// Partitioning and filesystems
// ---------------------------------------------------------------------------

#[test]
fn partition_table() {
    let inputs = inputs_with(&[&seed_mbr()]);
    exercise("partition", &inputs, |bytes| {
        let table = partition::parse(bytes, 512);
        let _ = table.is_valid();
        let _ = table.partitions.len();
        let _ = partition::parse(bytes, 4096);
    });
    // Degenerate sector sizes are rejected, not divided by.
    for sector in [0usize, 1, 511, 513, usize::MAX] {
        let _ = partition::parse(&seed_mbr(), sector);
    }
}

#[test]
fn filesystem_metadata() {
    let fat = seed_fat12();
    let ext = seed_ext2();
    let inputs = inputs_with(&[&fat, &ext]);
    exercise("filesystem", &inputs, |bytes| {
        for sector in [512usize, 4096] {
            if let Ok(filesystem) = Filesystem::open(bytes, sector) {
                let _ = filesystem.kind();
                let _ = filesystem.volume_info();
                let _ = filesystem.entries();
            }
        }
    });
}

#[test]
fn ntfs_volume() {
    let inputs = inputs_with(&[&seed_ntfs()]);
    exercise("ntfs", &inputs, |bytes| {
        if let Ok(ntfs) = Ntfs::parse(bytes) {
            let _ = ntfs.volume_info();
            let _ = ntfs.entries();
            let _ = ntfs.warnings();
        }
    });
}

#[test]
fn hfsplus_volume() {
    let inputs = inputs_with(&[&seed_hfsplus()]);
    exercise("hfsplus", &inputs, |bytes| {
        if let Ok(hfs) = HfsPlus::parse(bytes) {
            let _ = hfs.volume_info();
            let _ = hfs.entries();
        }
    });
}

#[test]
fn apfs_container() {
    let inputs = inputs_with(&[&seed_apfs()]);
    exercise("apfs", &inputs, |bytes| {
        if let Ok(container) = ApfsContainer::parse(bytes) {
            let _ = container.volumes();
            let _ = container.warnings();
        }
    });
}

#[test]
fn btrfs_image() {
    let inputs = inputs_with(&[&seed_btrfs()]);
    exercise("btrfs", &inputs, |bytes| {
        if let Ok(btrfs) = Btrfs::parse(bytes) {
            let _ = btrfs.superblock_info();
            let _ = btrfs.entries();
        }
    });
}

#[test]
fn xfs_volume() {
    let inputs = inputs_with(&[&seed_xfs()]);
    exercise("xfs", &inputs, |bytes| {
        if let Ok(xfs) = Xfs::parse(bytes) {
            let _ = xfs.superblock_info();
            let _ = xfs.entries();
        }
    });
}

#[test]
fn iso9660_volume() {
    let inputs = inputs_with(&[&seed_iso9660()]);
    exercise("iso9660", &inputs, |bytes| {
        if let Ok(iso) = Iso9660::parse(bytes) {
            let _ = iso.entries();
            let _ = iso.volume();
        }
    });
}

// ---------------------------------------------------------------------------
// Windows and application formats
// ---------------------------------------------------------------------------

#[test]
fn registry_hive() {
    let inputs = inputs_with(&[&seed_registry()]);
    exercise("registry", &inputs, |bytes| {
        if let Ok(hive) = RegistryHive::parse(bytes) {
            let _ = hive.checksum_ok();
            let _ = hive.hbins.len();
            let _ = hive.find_key("\\");
        }
    });
}

#[test]
fn windows_shortcut() {
    let inputs = inputs_with(&[&seed_lnk()]);
    exercise("lnk", &inputs, |bytes| {
        if let Ok(link) = ShellLink::parse(bytes) {
            let _ = link.name();
            let _ = link.relative_path();
            let _ = link.working_dir();
            let _ = link.extra_data.len();
        }
    });
}

#[test]
fn evtx_log() {
    let inputs = inputs_with(&[&seed_evtx()]);
    exercise("evtx", &inputs, |bytes| {
        if let Ok(evtx) = Evtx::parse(bytes) {
            let _ = evtx.header();
            let _ = evtx.records();
            let _ = evtx.warnings();
        }
    });
}

#[test]
fn prefetch_file() {
    let inputs = inputs_with(&[&seed_prefetch()]);
    exercise("prefetch", &inputs, |bytes| {
        if let Ok(prefetch) = Prefetch::parse(bytes) {
            let _ = prefetch.version();
            let _ = prefetch.referenced_files();
            let _ = prefetch.volumes();
            let _ = prefetch.last_run_times();
        }
    });
}

#[test]
fn zip_archive() {
    let inputs = inputs_with(&[&seed_zip()]);
    exercise("zip", &inputs, |bytes| {
        if let Ok(archive) = ZipArchive::parse(bytes) {
            let _ = archive.entries();
            let _ = archive.comment();
        }
    });
}

#[test]
fn pdf_document() {
    let inputs = inputs_with(&[&seed_pdf()]);
    exercise("pdf", &inputs, |bytes| {
        if let Ok(pdf) = Pdf::parse(bytes) {
            let _ = pdf.objects();
            let _ = pdf.trailer();
            let _ = pdf.embedded_files();
            let _ = pdf.page_count();
        }
    });
}

#[test]
fn sqlite_database() {
    let inputs = inputs_with(&[&seed_sqlite()]);
    exercise("sqlite", &inputs, |bytes| {
        if let Ok(db) = Sqlite::parse(bytes) {
            let _ = db.header();
            let _ = db.tables();
            let _ = db.freelist();
        }
    });
}

#[test]
fn ole_compound_file() {
    let inputs = inputs_with(&[&seed_ole()]);
    exercise("ole", &inputs, |bytes| {
        if let Ok(file) = CompoundFile::parse(bytes) {
            let _ = file.paths();
            let _ = file.metadata();
            let _ = file.stream("Root Entry");
        }
    });
}

#[test]
fn tar_archive() {
    let inputs = inputs_with(&[&seed_tar()]);
    exercise("tar", &inputs, |bytes| {
        if let Ok(archive) = Archive::parse(bytes) {
            let _ = archive.kind();
            for entry in archive.entries() {
                let _ = archive.read(entry);
            }
        }
    });
}

#[test]
fn pe_image() {
    let inputs = inputs_with(&[&seed_pe()]);
    exercise("pe", &inputs, |bytes| {
        if let Ok(pe) = Pe::parse(bytes) {
            let _ = pe.machine_name();
            let _ = pe.sections();
            let _ = pe.data_directories();
        }
    });
}

#[test]
fn elf_object() {
    let inputs = inputs_with(&[&seed_elf()]);
    exercise("elf", &inputs, |bytes| {
        if let Ok(elf) = Elf::parse(bytes) {
            let _ = elf.file_type();
        }
    });
}

#[test]
fn luks_header() {
    let inputs = inputs_with(&[&seed_luks1()]);
    exercise("luks", &inputs, |bytes| {
        if let Ok(volume) = LuksVolume::open(bytes) {
            let _ = volume.version();
            let _ = volume.cipher();
            let _ = volume.key_slots();
        }
    });
}

// ---------------------------------------------------------------------------
// Containers and recovery
// ---------------------------------------------------------------------------

#[test]
fn image_container() {
    let inputs = standard_inputs();
    exercise("image", &inputs, |bytes| {
        if let Ok(mut image) = Image::open_bytes(bytes.to_vec()) {
            let _ = image.len();
            let _ = image.format();
            let _ = image.read_all(1 << 20);
        }
    });
}

#[test]
fn whole_image_analysis() {
    let inputs = inputs_with(&[&seed_mbr()]);
    exercise("analysis", &inputs, |bytes| {
        let analysis = analysis::analyze(bytes, 512, true);
        let _ = analysis.to_text();
    });
}

#[test]
fn forensic_carving() {
    let inputs = standard_inputs();
    exercise("forensics", &inputs, |bytes| {
        let carved = forensics::carve(bytes);
        for file in &carved {
            let _ = forensics::extract(bytes, file);
        }
    });
}

#[test]
fn inspector_rows() {
    exercise("inspector", &standard_inputs(), |bytes| {
        let _ = inspector::inspect(bytes);
    });
}

// ---------------------------------------------------------------------------
// Byte utilities
// ---------------------------------------------------------------------------

#[test]
fn checksum_algorithms() {
    exercise("checksums", &standard_inputs(), |bytes| {
        let _ = checksums::checksums(bytes);
        let _ = checksums::crc16(bytes);
        let _ = checksums::adler32(bytes);
    });
}

#[test]
fn binary_compare() {
    let other = seed_mbr();
    exercise("compare", &standard_inputs(), |bytes| {
        let _ = compare::compare(bytes, &other);
        let _ = compare::compare(bytes, bytes);
    });
}

#[test]
fn encryption_detection() {
    let luks = seed_luks1();
    let inputs = inputs_with(&[&luks]);
    exercise("encryption", &inputs, |bytes| {
        let _ = encryption::detect(bytes);
    });
}

#[test]
fn inflate_streams() {
    let zlib = seed_zlib();
    let gzip = seed_gzip();
    let inputs = inputs_with(&[&zlib, &gzip]);
    exercise("inflate", &inputs, |bytes| {
        let _ = inflate::inflate(bytes);
        let _ = inflate::inflate_with_limit(bytes, 1 << 20);
        let _ = inflate::zlib_decompress(bytes);
        let _ = inflate::gzip_decompress(bytes);
        let _ = inflate::gunzip_members(bytes);
    });
}

#[test]
fn search_patterns() {
    let hex = Pattern::from_hex("41 42 00").expect("valid hex pattern");
    let wildcard = Pattern::from_hex("41 ?? 00").expect("valid wildcard pattern");
    let text = Pattern::from_text("AB", TextEncoding::Utf16Le, true);
    let empty = Pattern::from_text("", TextEncoding::Utf8, false);
    exercise("search", &standard_inputs(), |bytes| {
        let _ = search::find_all(bytes, &hex);
        let _ = search::find_all(bytes, &wildcard);
        let _ = search::find_all(bytes, &text);
        let _ = search::find_all(bytes, &empty);
        let _ = search::find(bytes, &hex, 0, SearchOptions::default());
        let _ = search::find(
            bytes,
            &hex,
            bytes.len(),
            SearchOptions {
                backward: true,
                wrap: true,
            },
        );
    });
    // Damaged hex pattern sources are rejected, never fatal.
    for source in text_matrix("41 42 ?? 0A FF") {
        let _ = Pattern::from_hex(&source);
    }
}

#[test]
fn text_encodings() {
    let inputs = standard_inputs();
    for encoding in TextEncoding::ALL {
        exercise("encoding", &inputs, |bytes| {
            let _ = encoding.decode(bytes);
            let _ = encoding.decode_text(bytes);
            let _ = encoding.display_column(bytes);
        });
    }
    for source in text_matrix("41 42 0A ff") {
        let _ = encoding::parse_hex(&source);
        let _ = encoding::parse_hex_pattern(&source);
        let _ = encoding::base64_decode(&source);
        let _ = encoding::url_decode(&source);
    }
    for bytes in [&[][..], &[0xFF, 0xFE][..], &[0x80][..], &[0; 64][..]] {
        let _ = encoding::base64_encode(bytes);
    }
}

// ---------------------------------------------------------------------------
// Text-driven template languages
// ---------------------------------------------------------------------------

#[test]
fn structure_template_language() {
    let valid = "u8 a\nu16le b\nchar[4] tag\nhex[2] magic\n@0 pad 1\nu8 z";
    let data_inputs = small_data_inputs();
    let sources = text_matrix(valid);
    exercise_text("template", &sources, |source| {
        if let Ok(template) = Template::parse(source) {
            for data in &data_inputs {
                let _ = template.evaluate(data);
            }
        }
    });
}

#[test]
fn winhex_template_language() {
    let valid = "template \"mini\"\nbegin\n    byte \"first\"\n    uint16 \"second\"\n    char[4] \"tag\"\nend\n";
    let data_inputs = small_data_inputs();
    let sources = text_matrix(valid);
    exercise_text("winhex_template", &sources, |source| {
        if let Ok(template) = WinHexTemplate::parse(source) {
            for data in &data_inputs {
                let _ = template.evaluate(data);
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Text importers
// ---------------------------------------------------------------------------

#[test]
fn hash_set_imports() {
    let valid = "SHA-1,MD5,CRC32,FileName,FileSize\n\
                 DA39A3EE5E6B4B0D3255BFEF95601890AFD80709,\
                 D41D8CD98F00B204E9800998ECF8427E,00000000,empty,0\n";
    let sources = text_matrix(valid);
    exercise_text("hashset", &sources, |source| {
        let mut set = KnownFiles::new();
        let _ = set.import_nsrl_csv(source, 10_000);
        let _ = set.import_plain_text(source, Algorithm::Sha256);
        let _ = set.stats();
    });
}

// ---------------------------------------------------------------------------
// Later parsers (property lists, metadata containers, RAID, LVM, SquashFS,
// UDF, Windows artefacts)
// ---------------------------------------------------------------------------

/// XML property list.
fn seed_plist() -> Vec<u8> {
    b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>a</key>\
      <string>b</string></dict></plist>"
        .to_vec()
}

/// Little-endian TIFF with one IFD holding a single inline ASCII tag.
fn seed_exif() -> Vec<u8> {
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"II*\0");
    tiff.extend_from_slice(&8u32.to_le_bytes());
    tiff.extend_from_slice(&1u16.to_le_bytes()); // one entry
    tiff.extend_from_slice(&0x0110u16.to_le_bytes()); // Model
    tiff.extend_from_slice(&2u16.to_le_bytes()); // ASCII
    tiff.extend_from_slice(&4u32.to_le_bytes()); // count
    tiff.extend_from_slice(b"abc\0");
    tiff.extend_from_slice(&0u32.to_le_bytes()); // no next IFD
    tiff
}

/// Thin 64-bit Mach-O header with no load commands.
fn seed_macho() -> Vec<u8> {
    let mut macho = vec![0u8; 32];
    u32le(&mut macho, 0, 0xFEED_FACF);
    u32le(&mut macho, 4, 0x0100_0007); // x86-64
    u32le(&mut macho, 8, 3);
    u32le(&mut macho, 12, 2); // MH_EXECUTE
    macho
}

/// One $J record: a file-create event for "a.txt".
fn seed_usn() -> Vec<u8> {
    let name: Vec<u8> = "a.txt"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let record_len = 60 + name.len();
    let mut record = vec![0u8; (record_len + 7) & !7];
    u32le(&mut record, 0, record_len as u32);
    u16le(&mut record, 4, 2); // major version
    u16le(&mut record, 6, 0); // minor version
    u64le(&mut record, 8, 0x0001_0000_0000_0005); // file reference
    u64le(&mut record, 16, 0x0001_0000_0000_0005); // parent reference
    u64le(&mut record, 24, 1); // USN
    u64le(&mut record, 32, 1_700_000_000_000_000_000); // timestamp
    u32le(&mut record, 40, 0x100); // FILE_CREATE
    u32le(&mut record, 52, 0x20); // archive attribute
    u16le(&mut record, 56, name.len() as u16);
    u16le(&mut record, 58, 60);
    put(&mut record, 60, &name);
    record
}

/// `$I` metadata of a version 2 recycle-bin item.
fn seed_recycle() -> Vec<u8> {
    let path: Vec<u8> = "C:\\tmp\\a.txt"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let mut item = vec![0u8; 28 + path.len()];
    u64le(&mut item, 0, 2); // version
    u64le(&mut item, 8, 10); // original size
    u64le(&mut item, 16, 1_700_000_000); // deletion time
    u32le(&mut item, 24, (path.len() / 2) as u32);
    put(&mut item, 28, &path);
    item
}

/// A small EML message.
fn seed_eml() -> Vec<u8> {
    b"From: a@example.com\r\nTo: b@example.com\r\nSubject: hi\r\n\
      Date: Mon, 1 Jan 2024 00:00:00 +0000\r\n\r\nhello\r\n"
        .to_vec()
}

/// UDF volume recognition sequence at sector 16.
fn seed_udf() -> Vec<u8> {
    let mut image = vec![0u8; 32 * 2048];
    for (sector, id) in [(16usize, b"BEA01"), (17, b"NSR02"), (18, b"TEA01")] {
        put(&mut image, sector * 2048 + 1, id);
    }
    image
}

/// md/RAID version 1.2 superblock at 4 KiB.
fn seed_raid() -> Vec<u8> {
    let mut image = vec![0u8; 8192];
    let at = 4096;
    u32le(&mut image, at, 0xA92B_4EFC);
    u32le(&mut image, at + 4, 1); // major version
    put(&mut image, at + 16, &[0x55; 16]); // set uuid
    put(&mut image, at + 32, b"hexcraft");
    u32le(&mut image, at + 72, 0); // RAID level
    u32le(&mut image, at + 88, 128); // chunk size in sectors
    u32le(&mut image, at + 92, 1); // RAID disks
    u64le(&mut image, at + 144, 8); // superblock offset in sectors
    put(&mut image, at + 168, &[0x66; 16]); // device uuid
    u64le(&mut image, at + 200, 1); // events
    u32le(&mut image, at + 220, 1); // max devices
    u16le(&mut image, at + 256, 0); // role of device 0
    image
}

/// LVM2 label at sector 1 (the metadata area is left empty).
fn seed_lvm() -> Vec<u8> {
    let mut image = vec![0u8; 8192];
    let label = 512;
    put(&mut image, label, b"LABELONE");
    u64le(&mut image, label + 8, 1); // sector
    u32le(&mut image, label + 20, 4096); // metadata offset
    put(&mut image, label + 24, b"LVM2 001");
    put(
        &mut image,
        label + 32,
        b"abcdefgh-ijkl-mnop-qrst-uvwx12345678",
    );
    // The label checksum covers the sector from the fixed offset field on.
    let crc = crc32(&image[label + 20..label + 512]);
    u32le(&mut image, label + 16, crc);
    image
}

/// SquashFS 4.0 superblock with empty tables.
fn seed_squashfs() -> Vec<u8> {
    let mut image = vec![0u8; 8192];
    u32le(&mut image, 0, 0x7371_7368); // hsqs
    u32le(&mut image, 4, 1); // inodes
    u32le(&mut image, 12, 4096); // block size
    u16le(&mut image, 20, 1); // gzip
    u16le(&mut image, 22, 12); // block log
    u16le(&mut image, 26, 1); // no ids
    u16le(&mut image, 28, 4); // major
    u16le(&mut image, 30, 0); // minor
    u64le(&mut image, 32, 1); // root inode
    u64le(&mut image, 40, 96); // bytes used
    u64le(&mut image, 48, 96); // id table
    u64le(&mut image, 56, u64::MAX); // no xattrs
    u64le(&mut image, 64, 96); // inode table
    u64le(&mut image, 72, 96); // directory table
    u64le(&mut image, 80, u64::MAX); // no fragments
    u64le(&mut image, 88, u64::MAX); // no export table
    image
}

/// Minimal PNG: signature, one IHDR chunk with a 1x1 grayscale image, and IEND.
fn seed_png() -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1A\n".to_vec();
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&1u32.to_be_bytes()); // width
    png.extend_from_slice(&1u32.to_be_bytes()); // height
    png.extend_from_slice(&[8, 0, 0, 0, 0]); // 8-bit grayscale
    png.extend_from_slice(&0u32.to_be_bytes()); // CRC
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&0u32.to_be_bytes());
    png
}

/// LDM private region: PRIVHEAD, TOCBLOCK and a VMDB with no VBLK records.
fn seed_ldm() -> Vec<u8> {
    const SECTOR: usize = 512;
    let mut image = vec![0u8; 0x880];
    let privhead = 0x200;
    put(&mut image, privhead, b"PRIVHEAD");
    u16be(&mut image, privhead + 0x0C, 2); // major version
    u16be(&mut image, privhead + 0x0E, 12); // minor version
    put(&mut image, privhead + 0xF0, b"HexCraft");
    u32be(&mut image, privhead + 0x10F, SECTOR as u32);
    u64be(&mut image, privhead + 0x11B, 8); // public start sector
    u64be(&mut image, privhead + 0x123, 0); // public size
    u64be(&mut image, privhead + 0x12B, 0); // private start sector
    u64be(&mut image, privhead + 0x133, 0); // private size: rest of image
    let toc = 0x400;
    put(&mut image, toc, b"TOCBLOCK");
    put(&mut image, toc + 0x24, b"config");
    u64be(&mut image, toc + 0x24 + 0x0A, 3); // config at sector 3
    u64be(&mut image, toc + 0x24 + 0x12, 1); // one sector
    let vmdb = 3 * SECTOR;
    put(&mut image, vmdb, b"VMDB");
    u32be(&mut image, vmdb + 0x04, 0); // last sequence
    u32be(&mut image, vmdb + 0x08, 128); // VBLK size
    u32be(&mut image, vmdb + 0x0C, 0x200); // first VBLK offset
    image
}

/// One $LogFile restart page with no clients and no record pages.
fn seed_logfile() -> Vec<u8> {
    const PAGE: usize = 4096;
    const SECTOR: usize = 512;
    let mut page = vec![0u8; PAGE];
    put(&mut page, 0, b"RSTR");
    u16le(&mut page, 0x04, 0x20); // update sequence array offset
    u16le(&mut page, 0x06, (PAGE / SECTOR + 1) as u16);
    u32le(&mut page, 0x10, PAGE as u32); // system page size
    u32le(&mut page, 0x14, PAGE as u32); // log page size
    u16le(&mut page, 0x18, 0x40); // restart area offset
    u16le(&mut page, 0x1A, 1); // minor version
    u16le(&mut page, 0x1C, 1); // major version
    let area = 0x40;
    u64le(&mut page, area, 0x1000); // current LSN
    u16le(&mut page, area + 0x08, 0); // no clients
    u16le(&mut page, area + 0x0A, 0xFFFF); // client free list
    u16le(&mut page, area + 0x0C, 0xFFFF); // client in-use list
    u16le(&mut page, area + 0x0E, 0x0002); // cleanly dismounted
    u32le(&mut page, area + 0x10, 0x40); // sequence number bits
    u16le(&mut page, area + 0x14, 0x30); // restart area length
    u16le(&mut page, area + 0x16, 0x30); // client array offset
    u64le(&mut page, area + 0x18, PAGE as u64); // file size
    u32le(&mut page, area + 0x20, 0); // last LSN data length
    u16le(&mut page, area + 0x24, 0x30); // log record header length
    u16le(&mut page, area + 0x26, 0x40); // log page data offset
    u32le(&mut page, area + 0x28, 1); // revision
    let usn = 0x0001u16;
    u16le(&mut page, 0x20, usn);
    for sector in 1..=PAGE / SECTOR {
        let trailer = sector * SECTOR - 2;
        let saved = u16::from_le_bytes([page[trailer], page[trailer + 1]]);
        u16le(&mut page, 0x20 + sector * 2, saved);
        u16le(&mut page, trailer, usn);
    }
    page
}

#[test]
fn property_lists() {
    let inputs = inputs_with(&[&seed_plist()]);
    exercise("plist", &inputs, |bytes| {
        if let Ok(plist) = Plist::parse(bytes) {
            let _ = plist.format();
        }
    });
}

#[test]
fn exif_metadata() {
    let inputs = inputs_with(&[&seed_exif()]);
    exercise("exif", &inputs, |bytes| {
        let _ = Exif::parse(bytes);
    });
}

#[test]
fn macho_object() {
    let inputs = inputs_with(&[&seed_macho()]);
    exercise("macho", &inputs, |bytes| {
        let _ = MachO::parse(bytes);
    });
}

#[test]
fn usn_journal() {
    let inputs = inputs_with(&[&seed_usn()]);
    exercise("usn", &inputs, |bytes| {
        let journal = UsnJournal::parse(bytes);
        let _ = journal.records();
        let _ = journal.warnings();
    });
}

#[test]
fn recycle_bin_item() {
    let inputs = inputs_with(&[&seed_recycle()]);
    exercise("recycle", &inputs, |bytes| {
        let _ = RecycleItem::parse(bytes, Some(bytes));
    });
}

#[test]
fn email_mailbox() {
    let inputs = inputs_with(&[&seed_eml()]);
    exercise("email", &inputs, |bytes| {
        let _ = Mailbox::parse(bytes);
    });
}

#[test]
fn jump_list() {
    // A jump list is an OLE compound file; the OLE seed drives the container
    // path and the missing jump-list streams are the damaged case.
    let ole = seed_ole();
    let inputs = inputs_with(&[&ole]);
    exercise("jumplist", &inputs, |bytes| {
        let _ = JumpList::parse(bytes);
    });
}

#[test]
fn udf_volume() {
    let inputs = inputs_with(&[&seed_udf()]);
    exercise("udf", &inputs, |bytes| {
        for sector in [512usize, 2048] {
            if let Ok(udf) = Udf::parse(bytes, sector) {
                let _ = udf.entries();
            }
        }
    });
}

#[test]
fn md_raid_superblock() {
    let inputs = inputs_with(&[&seed_raid()]);
    exercise("raid", &inputs, |bytes| {
        if let Some(superblock) = MdSuperblock::parse(bytes) {
            let _ = superblock.level();
            let _ = superblock.raid_disks();
            let _ = superblock.set_name();
        }
    });
}

#[test]
fn lvm_physical_volume() {
    let inputs = inputs_with(&[&seed_lvm()]);
    exercise("lvm", &inputs, |bytes| {
        let _ = Lvm::parse(bytes);
    });
}

#[test]
fn squashfs_volume() {
    let inputs = inputs_with(&[&seed_squashfs()]);
    exercise("squashfs", &inputs, |bytes| {
        if let Ok(squashfs) = Squashfs::parse(bytes) {
            let _ = squashfs.entries();
        }
    });
}

#[test]
fn ldm_database() {
    let inputs = inputs_with(&[&seed_ldm()]);
    exercise("ldm", &inputs, |bytes| {
        for sector in [512usize, 4096] {
            if let Ok(ldm) = Ldm::parse(bytes, sector) {
                let _ = ldm.private_header();
                let _ = ldm.disks();
                let _ = ldm.partitions();
                let _ = ldm.components();
                let _ = ldm.volumes();
            }
        }
    });
}

#[test]
fn logfile_journal() {
    let inputs = inputs_with(&[&seed_logfile()]);
    exercise("logfile", &inputs, |bytes| {
        if let Ok(logfile) = LogFile::parse(bytes) {
            let _ = logfile.restart_page();
            let _ = logfile.restart_area();
            let _ = logfile.clients();
            let _ = logfile.pages();
            let _ = logfile.records();
            let _ = logfile.operations();
            let _ = logfile.journal_operations();
            let _ = logfile.warnings();
        }
    });
}

#[test]
fn file_type_identification() {
    let png = seed_png();
    let zip = seed_zip();
    let inputs = inputs_with(&[&png, &zip]);
    exercise("filetype", &inputs, |bytes| {
        let _ = identify(bytes);
        let _ = is_text(bytes);
    });
}

#[test]
fn media_metadata() {
    let inputs = inputs_with(&[&seed_png()]);
    exercise("media", &inputs, |bytes| {
        if let Ok(media) = Media::parse(bytes) {
            let _ = media.info();
            let _ = media.summary();
        }
        let _ = Media::kind_of(bytes);
    });
}

#[test]
fn stegano_detection() {
    let inputs = inputs_with(&[&seed_png()]);
    exercise("stegano", &inputs, |bytes| {
        let _ = stegano::analyze(bytes);
        let _ = stegano::payload_lsb(bytes);
    });
}

#[test]
fn signature_patterns() {
    let sources = text_matrix("4D 5A @0");
    exercise_text("signatures", &sources, |pattern| {
        let _ = Signature::parse("test", "bin", "test", pattern);
    });
}

mod format_panic_safety {
    use hexcraft::fsevents::FsEventsLog;
    use hexcraft::jumplist::JumpList;
    use hexcraft::lnk::ShellLink;
    use hexcraft::pcap::{parse_dns, parse_tls_client_hello};
    use hexcraft::pdf::Pdf;
    use hexcraft::plist::Plist;
    use hexcraft::prefetch::Prefetch;
    use hexcraft::rar::Rar;
    use hexcraft::tar::Archive as TarArchive;
    use hexcraft::zip::ZipArchive;

    fn assert_no_panic<T, E: std::fmt::Debug>(
        name: &str,
        data: &[u8],
        f: impl Fn(&[u8]) -> Result<T, E>,
    ) {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(data)));
        if let Err(payload) = r {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "non-string panic".to_string()
            };
            panic!("{name} panicked on len={}: {msg}", data.len());
        }
    }

    fn assert_no_panic_opt<T>(name: &str, data: &[u8], f: impl Fn(&[u8]) -> Option<T>) {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(data)));
        if let Err(payload) = r {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "non-string panic".to_string()
            };
            panic!("{name} panicked on len={}: {msg}", data.len());
        }
    }

    fn truncation_cases(data: &[u8]) -> Vec<Vec<u8>> {
        let mut cases = Vec::new();
        cases.push(Vec::new());
        cases.push(vec![0u8]);
        for &i in &[
            1usize, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256,
        ] {
            if i < data.len() {
                cases.push(data[..i].to_vec());
            }
        }
        // Flip some bytes
        let mut flipped = data.to_vec();
        for i in (0..flipped.len()).step_by(3) {
            flipped[i] ^= 0xFF;
        }
        cases.push(flipped);
        // All zeros
        cases.push(vec![0u8; data.len().min(512)]);
        // All 0xFF
        cases.push(vec![0xFFu8; data.len().min(512)]);
        cases
    }

    #[test]
    fn truncation_zip_no_panic() {
        // Minimal local file header + data
        let mut data = Vec::new();
        data.extend_from_slice(&0x04034b50u32.to_le_bytes());
        data.extend_from_slice(&20u16.to_le_bytes()); // version
        data.extend_from_slice(&0u16.to_le_bytes()); // flags
        data.extend_from_slice(&0u16.to_le_bytes()); // method stored
        data.extend_from_slice(&0u16.to_le_bytes()); // mod time
        data.extend_from_slice(&0u16.to_le_bytes()); // mod date
        data.extend_from_slice(&0u32.to_le_bytes()); // crc
        data.extend_from_slice(&5u32.to_le_bytes()); // csize
        data.extend_from_slice(&5u32.to_le_bytes()); // usize
        data.extend_from_slice(&4u16.to_le_bytes()); // name len
        data.extend_from_slice(&0u16.to_le_bytes()); // extra len
        data.extend_from_slice(b"test");
        data.extend_from_slice(b"hello");
        // central dir
        let cd_off = data.len() as u32;
        data.extend_from_slice(&0x02014b50u32.to_le_bytes());
        data.extend_from_slice(&20u16.to_le_bytes()); // ver made
        data.extend_from_slice(&20u16.to_le_bytes()); // ver needed
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&5u32.to_le_bytes());
        data.extend_from_slice(&5u32.to_le_bytes());
        data.extend_from_slice(&4u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(b"test");
        let cd_len = (data.len() as u32) - cd_off;
        data.extend_from_slice(&0x06054b50u32.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&cd_len.to_le_bytes());
        data.extend_from_slice(&cd_off.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());

        for case in truncation_cases(&data) {
            assert_no_panic("zip", &case, ZipArchive::parse);
        }
        // corruption
        for i in 0..data.len() {
            let mut c = data.clone();
            c[i] ^= 0xFF;
            let _ = ZipArchive::parse(&c);
        }
    }

    #[test]
    fn truncation_tar_no_panic() {
        // Minimal tar header (ustar) + content
        let mut block = [0u8; 512];
        let name = b"hello.txt\0";
        block[..name.len()].copy_from_slice(name);
        // mode
        block[100..107].copy_from_slice(b"0000644");
        block[107] = 0;
        // uid/gid
        block[108..115].copy_from_slice(b"0000000");
        block[115] = 0;
        block[116..123].copy_from_slice(b"0000000");
        block[123] = 0;
        // size 5
        block[124..135].copy_from_slice(b"00000000005");
        // mtime
        block[136..147].copy_from_slice(b"00000000000");
        // typeflag
        block[156] = b'0';
        // magic
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        // checksum: compute
        for i in 148..156 {
            block[i] = b' ';
        }
        let sum: u32 = block.iter().map(|&b| b as u32).sum();
        let chk = format!("{:06o}\0 ", sum);
        block[148..156].copy_from_slice(chk.as_bytes());

        let mut data = Vec::new();
        data.extend_from_slice(&block);
        data.extend_from_slice(b"hello");
        data.extend_from_slice(&[0u8; 507]); // pad to 512
        // end of archive
        data.extend_from_slice(&[0u8; 1024]);

        for case in truncation_cases(&data) {
            assert_no_panic("tar", &case, TarArchive::parse);
        }
    }

    #[test]
    fn truncation_rar_no_panic() {
        // RAR5 signature + minimal header block
        let mut data = Vec::new();
        data.extend_from_slice(b"Rar!\x1A\x07\x01\x00");
        // archive header block: crc32(4) + size(vint) + type(vint) + flags(vint)
        // We'll just use a plausible-ish small block
        let mut block = Vec::new();
        block.push(0x01); // size vint (1 byte)
        block.push(0x01); // type vint (main header)
        block.push(0x00); // flags vint
        // crc32 over block
        let crc = crc32fast::hash(&block);
        data.extend_from_slice(&crc.to_le_bytes());
        data.extend_from_slice(&block);
        for case in truncation_cases(&data) {
            assert_no_panic("rar", &case, Rar::parse);
        }
        // also random-ish junk starting with signature
        let mut junk = b"Rar!\x1A\x07\x01\x00".to_vec();
        junk.extend_from_slice(&[0xFF; 64]);
        assert_no_panic("rar-junk", &junk, Rar::parse);
    }

    #[test]
    fn truncation_pdf_no_panic() {
        let mut data = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_vec();
        data.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        data.extend_from_slice(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
        );
        data.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
        data.extend_from_slice(b"trailer\n<< /Root 1 0 R /Size 4 >>\nstartxref\n0\n%%EOF\n");
        for case in truncation_cases(&data) {
            assert_no_panic("pdf", &case, Pdf::parse);
        }
    }

    #[test]
    fn truncation_plist_no_panic() {
        // binary plist
        let mut bplist = b"bplist00".to_vec();
        // one int object: 0x10 (int, 1 byte) 0x2A
        bplist.push(0x10);
        bplist.push(0x2A);
        // pad to offset table
        while bplist.len() < 16 {
            bplist.push(0);
        }
        // offset table at 16
        bplist.push(8); // offset of object
        // trailer (32 bytes)
        let mut trailer = [0u8; 32];
        trailer[6] = 1; // offset size
        trailer[7] = 1; // ref size
        trailer[8..16].copy_from_slice(&1u64.to_be_bytes()); // num objects
        trailer[16..24].copy_from_slice(&0u64.to_be_bytes()); // top object
        trailer[24..32].copy_from_slice(&16u64.to_be_bytes()); // table offset
        bplist.extend_from_slice(&trailer);
        for case in truncation_cases(&bplist) {
            assert_no_panic("bplist", &case, Plist::parse);
        }

        // xml plist
        let xml = b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>A</key><string>B</string></dict></plist>";
        for case in truncation_cases(xml) {
            assert_no_panic("xmlplist", &case, Plist::parse);
        }
    }

    #[test]
    fn truncation_fsevents_no_panic() {
        // A minimal DLS v1 page: "1SLD" + unknown(4) + size(8) + record
        let mut page = Vec::new();
        page.extend_from_slice(b"1SLD");
        page.extend_from_slice(&[0u8; 4]);
        // size will be filled
        let record = b"/Users/test\0";
        let mut rec = Vec::new();
        rec.extend_from_slice(record);
        rec.extend_from_slice(&1u64.to_le_bytes()); // event id
        rec.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // flags (Created)
        let size = (12 + rec.len()) as u64;
        page.extend_from_slice(&size.to_le_bytes());
        page.extend_from_slice(&rec);

        for case in truncation_cases(&page) {
            assert_no_panic("fsevents", &case, FsEventsLog::parse);
        }

        // 2SLD and 3SLD variants
        for (sig, tail) in [(b"2SLD".as_slice(), 20usize), (b"3SLD".as_slice(), 24usize)] {
            let mut p = Vec::new();
            p.extend_from_slice(sig);
            p.extend_from_slice(&[0u8; 4]);
            let mut r = Vec::new();
            r.extend_from_slice(b"/a\0");
            r.extend_from_slice(&vec![0u8; tail]);
            let sz = (12 + r.len()) as u64;
            p.extend_from_slice(&sz.to_le_bytes());
            p.extend_from_slice(&r);
            for case in truncation_cases(&p) {
                assert_no_panic("fsevents-ver", &case, FsEventsLog::parse);
            }
        }
    }

    #[test]
    fn truncation_prefetch_no_panic() {
        // Minimal-ish SCCA header (version 30)
        let mut data = vec![0u8; 256];
        data[0..4].copy_from_slice(&30u32.to_le_bytes()); // version
        data[4..8].copy_from_slice(b"SCCA");
        // file size
        data[12..16].copy_from_slice(&(256u32).to_le_bytes());
        // executable name (UTF-16LE) "TEST.EXE"
        let name = "TEST.EXE";
        for (i, u) in name.encode_utf16().enumerate() {
            let off = 16 + i * 2;
            if off + 2 <= 16 + 60 {
                data[off..off + 2].copy_from_slice(&u.to_le_bytes());
            }
        }
        data[76..80].copy_from_slice(&0x12345678u32.to_le_bytes()); // hash
        // file info offsets (all zero-ish but within)
        // metrics offset
        data[84..88].copy_from_slice(&84u32.to_le_bytes());
        // metrics count 0
        data[88..92].copy_from_slice(&0u32.to_le_bytes());
        // trace chains offset
        data[92..96].copy_from_slice(&0u32.to_le_bytes());
        data[96..100].copy_from_slice(&0u32.to_le_bytes());
        // filename strings offset/size
        data[100..104].copy_from_slice(&0u32.to_le_bytes());
        data[104..108].copy_from_slice(&0u32.to_le_bytes());
        // volumes offset/count/size
        data[108..112].copy_from_slice(&0u32.to_le_bytes());
        data[112..116].copy_from_slice(&0u32.to_le_bytes());
        data[116..120].copy_from_slice(&0u32.to_le_bytes());
        // last run time
        // run count
        data[124..128].copy_from_slice(&0u32.to_le_bytes());

        for case in truncation_cases(&data) {
            assert_no_panic("prefetch", &case, Prefetch::parse);
        }
        // MAM compressed signature
        let mut mam = b"MAM\x04".to_vec();
        mam.extend_from_slice(&100u32.to_le_bytes()); // uncompressed size
        mam.extend_from_slice(&[0u8; 32]);
        for case in truncation_cases(&mam) {
            assert_no_panic("prefetch-mam", &case, Prefetch::parse);
        }
    }

    #[test]
    fn truncation_lnk_no_panic() {
        // Minimal LNK: header size 0x4C, CLSID, flags 0, rest zeros
        let mut data = vec![0u8; 0x4C];
        data[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        data[4..20].copy_from_slice(&hexcraft::lnk::LINK_CLSID);
        // flags: 0 (no idlist, no linkinfo, no strings)
        // show command
        data[0x44..0x48].copy_from_slice(&1u32.to_le_bytes());
        // terminal block not required if no extra data and remaining == 0? parse_extra_data checks.
        // add terminal
        data.extend_from_slice(&0u32.to_le_bytes());
        for case in truncation_cases(&data) {
            assert_no_panic("lnk", &case, ShellLink::parse);
        }
    }

    #[test]
    fn truncation_jumplist_no_panic() {
        // Custom destinations: magic + version + count
        let mut data = Vec::new();
        data.extend_from_slice(&[0xAB, 0xCD, 0xEF, 0x12, 0x34]);
        data.extend_from_slice(&1u32.to_le_bytes()); // version
        data.extend_from_slice(&0u32.to_le_bytes()); // count
        for case in truncation_cases(&data) {
            assert_no_panic("jumplist-custom", &case, JumpList::parse);
        }

        // Automatic destinations - OLE signature will be routed to OLE parser
        let mut ole = vec![0u8; 512];
        ole[0..8].copy_from_slice(&hexcraft::ole::SIGNATURE);
        for case in truncation_cases(&ole) {
            assert_no_panic("jumplist-auto", &case, JumpList::parse);
        }
    }

    #[test]
    fn truncation_dns_tls_no_panic() {
        let dns = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        for case in truncation_cases(&dns) {
            assert_no_panic_opt("dns", &case, parse_dns);
        }
        let tls = vec![22, 3, 1, 0, 50, 1, 0, 0, 46, 3, 3];
        for case in truncation_cases(&tls) {
            assert_no_panic_opt("tls", &case, parse_tls_client_hello);
        }
    }

    use hexcraft::browser::BrowserDb;
    use hexcraft::evtx::parse_evt;
    use hexcraft::legacy::{parse_index_dat, parse_info2, parse_job, parse_nk2, parse_utmp};
    use hexcraft::ole::CompoundFile;
    use hexcraft::recycle::RecycleItem;
    use hexcraft::thumbcache::Thumbcache;
    use hexcraft::wmi::{WmiLimits, WmiRepository};

    #[test]
    fn truncation_legacy_no_panic() {
        for case in truncation_cases(b"INFO2\x00") {
            assert_no_panic("info2", &case, parse_info2);
            assert_no_panic("utmp", &case, parse_utmp);
            assert_no_panic("indexdat", &case, parse_index_dat);
            assert_no_panic("nk2", &case, parse_nk2);
            assert_no_panic("job", &case, parse_job);
        }
    }

    #[test]
    fn truncation_recycle_no_panic() {
        // v1
        let mut v1 = vec![0u8; 24];
        v1[0..8].copy_from_slice(&1u64.to_le_bytes());
        v1[8..16].copy_from_slice(&123u64.to_le_bytes());
        v1[16..24].copy_from_slice(&0u64.to_le_bytes());
        v1.extend_from_slice(&[b'A', 0, b':', 0, 0, 0]);
        for case in truncation_cases(&v1) {
            assert_no_panic("recycle-v1", &case, RecycleItem::parse_metadata);
        }
        // v2
        let mut v2 = vec![0u8; 24];
        v2[0..8].copy_from_slice(&2u64.to_le_bytes());
        v2.extend_from_slice(&3u32.to_le_bytes()); // 3 chars
        v2.extend_from_slice(&[b'A', 0, b':', 0, 0, 0]);
        for case in truncation_cases(&v2) {
            assert_no_panic("recycle-v2", &case, RecycleItem::parse_metadata);
        }
    }

    #[test]
    fn truncation_ole_no_panic() {
        let mut data = vec![0u8; 512];
        data[0..8].copy_from_slice(&hexcraft::ole::SIGNATURE);
        // minimal header fields
        data[0x18..0x1A].copy_from_slice(&0x3Eu16.to_le_bytes()); // minor
        data[0x1A..0x1C].copy_from_slice(&3u16.to_le_bytes()); // major
        data[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes()); // byte order
        data[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes()); // sector shift
        data[0x20..0x22].copy_from_slice(&6u16.to_le_bytes()); // mini sector shift
        for case in truncation_cases(&data) {
            assert_no_panic("ole", &case, CompoundFile::parse);
        }
    }

    #[test]
    fn truncation_wmi_evt_thumbcache_browser_no_panic() {
        for case in truncation_cases(b"0123456789abcdef") {
            assert_no_panic("wmi", &case, |b| {
                WmiRepository::parse_with_limits(b, WmiLimits::default())
            });
            assert_no_panic("evt", &case, parse_evt);
            assert_no_panic("thumbcache", &case, Thumbcache::parse);
            assert_no_panic("browser", &case, BrowserDb::parse_with_recovery);
        }
    }

    use hexcraft::email::{parse_mhtml, parse_mhtml_document, parse_tnef};

    #[test]
    fn truncation_email_no_panic() {
        let tnef = vec![0x78, 0x9f, 0x3e, 0x22, 0x01, 0x00];
        for case in truncation_cases(&tnef) {
            assert_no_panic("tnef", &case, parse_tnef);
        }
        let mhtml = b"MIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\nhi\r\n--b--\r\n";
        for case in truncation_cases(mhtml) {
            assert_no_panic("mhtml-doc", &case, parse_mhtml_document);
            assert_no_panic("mhtml", &case, parse_mhtml);
        }
    }
}

mod forensics_panic_safety {
    use hexcraft::aff4::{Aff4, is_aff4};
    use hexcraft::bookmarks::BookmarkSets;
    use hexcraft::disk::{parse_identify_hpa_dco, parse_identify_security};
    use hexcraft::ewf::Ewf;
    use hexcraft::image::Image;
    use hexcraft::partition;
    use hexcraft::slack::{self, AllocatedRange, SlackKind};
    use hexcraft::vss::{CatalogEntry, DiffArea, VolumeInfo, VssStore};

    #[test]
    fn partition_parsers_reject_truncated_and_zero_sector_input() {
        for size in [0usize, 1, 63, 64, 128, 255, 256, 511, 512] {
            let image = vec![0u8; size];
            let _ = partition::detect(&image, 0);
            let _ = partition::detect(&image, 512);
            let _ = partition::parse(&image, 0);
            let _ = partition::parse(&image, 512);
            let _ = partition::check_gpt(&image, 0);
            let _ = partition::check_gpt(&image, 512);
            let _ = partition::check_mbr(&image, 0);
            let _ = partition::check_mbr(&image, 512);
        }

        // Corrupted signatures / sizes.
        let mut mbr = vec![0u8; 512];
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        let table = partition::parse(&mbr, 512);
        assert!(table.partitions.is_empty());

        let mut gpt = vec![0u8; 1024];
        gpt[512..520].copy_from_slice(b"EFI PART");
        gpt[512 + 12..512 + 16].copy_from_slice(&92u32.to_le_bytes()); // header size
        gpt[512 + 24..512 + 32].copy_from_slice(&1u64.to_le_bytes()); // current LBA
        gpt[512 + 32..512 + 40].copy_from_slice(&1u64.to_le_bytes()); // backup LBA
        gpt[512 + 72..512 + 76].copy_from_slice(&128u32.to_le_bytes()); // entry count
        gpt[512 + 76..512 + 80].copy_from_slice(&128u32.to_le_bytes()); // entry size
        let _ = partition::parse(&gpt, 512);
        let _ = partition::check_gpt(&gpt, 512);
    }

    #[test]
    fn partition_scan_lost_handles_corrupt_input() {
        let image = vec![0xAA; 4096];
        let options = partition::ScanOptions {
            start: 0,
            end: Some(4096),
            alignment: 512,
            max_found: 16,
            skip: Vec::new(),
        };
        let found = partition::scan_lost_partitions(&image, 512, &options);
        // No panic; findings may be empty or spurious but must be bounded.
        assert!(found.len() <= 16);

        let empty: &[u8] = &[];
        let _ = partition::scan_lost_partitions(empty, 0, &options);
        let _ = partition::scan_lost_partitions(&image, 0, &options);
    }

    #[test]
    fn vss_parsers_reject_truncated_input() {
        let empty: &[u8] = &[];
        assert!(DiffArea::parse(empty, 0).is_err());
        assert!(VolumeInfo::parse(empty, 0).is_err());
        assert!(CatalogEntry::parse(empty).is_err());
        assert!(VssStore::parse(empty, 0).is_err());

        let short = vec![0u8; 16];
        assert!(DiffArea::parse(&short, 0).is_err());
        assert!(VolumeInfo::parse(&short, 0).is_err());
        assert!(CatalogEntry::parse(&short).is_err());
        assert!(VssStore::parse(&short, 0).is_err());

        // A plausible-but-truncated NTFS-ish buffer.
        let mut buf = vec![0u8; 512];
        buf[0..8].copy_from_slice(b"VSS_DIFF");
        let _ = DiffArea::parse(&buf, 0);
        let _ = VssStore::parse(&buf, 0);
        let _ = CatalogEntry::parse(&buf);
    }

    #[test]
    fn ewf_open_rejects_truncated_segments() {
        let err = Ewf::from_segments(Vec::new()).unwrap_err();
        let _ = err.to_string();

        for size in [0usize, 1, 7, 13, 64, 128] {
            let seg = vec![0u8; size];
            assert!(Ewf::from_segments(vec![seg.clone()]).is_err());
            let _ = Ewf::from_segments_damaged(vec![seg]);
        }

        // EVF signature but truncated.
        let mut evf = vec![0u8; 128];
        evf[0..8].copy_from_slice(b"EVF\x09\x0d\x0a\xff\x00");
        assert!(Ewf::from_segments(vec![evf.clone()]).is_err());
        let _ = Ewf::from_segments_damaged(vec![evf]);
    }

    #[test]
    fn aff4_detect_and_open_reject_corrupt_input() {
        assert!(!is_aff4(&[]));
        assert!(!is_aff4(&[0u8; 32]));
        assert!(!is_aff4(b"not a zip"));

        assert!(Aff4::open(b"PK\x03\x04garbage").is_err());

        // Truncated zip local header.
        let mut truncated = vec![0u8; 64];
        truncated[0..4].copy_from_slice(b"PK\x03\x04");
        assert!(!is_aff4(&truncated));
        assert!(Aff4::open(&truncated).is_err());
    }

    #[test]
    fn image_open_bytes_rejects_truncated_containers() {
        let cases: &[&[u8]] = &[
            &[],
            &[0u8; 1],
            &[0u8; 512],
            b"conectix",
            b"KDMV",
            b"VMDK",
            b"<<< Oracle VM VirtualBox Disk Image >>>\n",
            b"EFI PART",
        ];
        for bytes in cases {
            let _ = Image::open_bytes(bytes.to_vec());
        }

        // VHD footer cookie but truncated body.
        let mut vhd = vec![0u8; 1024];
        vhd[512..520].copy_from_slice(b"conectix");
        let _ = Image::open_bytes(vhd);

        // QCOW2 magic but truncated.
        let mut qcow = vec![0u8; 128];
        qcow[0..4].copy_from_slice(&[0x51, 0x46, 0x49, 0xFB]);
        qcow[4..8].copy_from_slice(&3u32.to_be_bytes());
        let _ = Image::open_bytes(qcow);
    }

    #[test]
    fn slack_collect_is_panic_safe_on_malformed_ranges() {
        let image = b"0123456789abcdef".to_vec();
        let allocations = vec![
            AllocatedRange::file(0..4, 2, "a"),
            AllocatedRange::file(2..8, 99, "b"), // overlapping / oversized
            AllocatedRange::file(100..200, 5, "c"), // outside image
            AllocatedRange::new(8..8),
        ];
        let items = slack::collect(&image, 0..image.len(), &allocations);
        assert!(items.iter().all(|item| item.offset <= image.len()));
        assert!(items.iter().all(|item| item.end() <= image.len()));

        let unalloc = slack::unallocated(0..16, &[2..4, 3..6, 20..30]);
        assert!(
            unalloc
                .iter()
                .all(|item| item.kind == SlackKind::Unallocated)
        );

        let runs = slack::text_runs(&image, 0..image.len());
        assert!(runs.iter().all(|r| r.item.end() <= image.len()));
    }

    #[test]
    fn bookmarks_parser_rejects_corrupt_input_without_panic() {
        let bad_inputs = [
            "",
            "not json",
            "{",
            "{\"version\":1,\"bookmarks\":[",
            "{\"version\":999,\"bookmarks\":[]}",
            // Truncated unicode escape / malformed strings.
            "{\"name\":\"\\u\"}",
            "{\"name\":\"\\u{",
            "{\"name\":\"\\u{41}\"}",
        ];
        for input in bad_inputs {
            let _ = BookmarkSets::from_text(input);
        }
    }

    #[test]
    fn disk_identify_parsers_reject_truncated_input() {
        assert!(parse_identify_hpa_dco(&[], None, None).is_none());
        assert!(parse_identify_hpa_dco(&[0u8; 8], None, None).is_none());
        assert!(parse_identify_security(&[]).is_none());
        assert!(parse_identify_security(&[0u8; 8]).is_none());

        let short = vec![0u8; 64];
        let _ = parse_identify_hpa_dco(&short, None, None);
        let _ = parse_identify_security(&short);

        let full = vec![0u8; 512];
        let _ = parse_identify_hpa_dco(&full, Some(100), Some(200));
        let _ = parse_identify_security(&full);
    }
}
