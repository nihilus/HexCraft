//! Tests for file type identification.

use hexcraft::filetype::{
    Category, Confidence, FileType, FindingKind, MAX_FINDINGS, Signature, describe_path, identify,
    is_text, is_text_extension, summarize,
};

// ---------------------------------------------------------------------------
// Assertions
// ---------------------------------------------------------------------------

fn assert_identifies(
    bytes: &[u8],
    description_prefix: &str,
    mime: &str,
    category: Category,
) -> FileType {
    let file_type = identify(bytes);
    assert!(
        file_type.description.starts_with(description_prefix),
        "description {:?} does not start with {description_prefix:?}",
        file_type.description
    );
    assert_eq!(file_type.mime, mime, "mime of {:?}", file_type.description);
    assert_eq!(
        file_type.category, category,
        "category of {:?}",
        file_type.description
    );
    assert!(
        !file_type.details.is_empty(),
        "no details for {:?}",
        file_type.description
    );
    file_type
}

fn detail<'a>(file_type: &'a FileType, label: &str) -> Option<&'a str> {
    file_type
        .details
        .iter()
        .find(|(key, _)| key == label)
        .map(|(_, value)| value.as_str())
}

// ---------------------------------------------------------------------------
// Little helpers for building samples
// ---------------------------------------------------------------------------

fn put_u16_le(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u16_be(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn put_u32_le(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u32_be(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn put_u64_le(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_u64_be(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

// ---------------------------------------------------------------------------
// Executable samples
// ---------------------------------------------------------------------------

fn elf64_executable(interpreter: &str) -> Vec<u8> {
    let mut bytes = vec![0u8; 64 + 56];
    bytes[..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    bytes[4] = 2; // ELFCLASS64
    bytes[5] = 1; // little-endian
    bytes[6] = 1;
    put_u16_le(&mut bytes, 16, 2); // ET_EXEC
    put_u16_le(&mut bytes, 18, 62); // EM_X86_64
    put_u32_le(&mut bytes, 20, 1);
    put_u64_le(&mut bytes, 32, 64); // e_phoff
    put_u16_le(&mut bytes, 52, 64); // e_ehsize
    put_u16_le(&mut bytes, 54, 56); // e_phentsize
    put_u16_le(&mut bytes, 56, 1); // e_phnum
    let interpreter_offset = bytes.len() as u64;
    put_u32_le(&mut bytes, 64, 3); // PT_INTERP
    put_u32_le(&mut bytes, 68, 4); // PF_R
    put_u64_le(&mut bytes, 72, interpreter_offset);
    put_u64_le(&mut bytes, 96, interpreter.len() as u64 + 1); // p_filesz
    put_u64_le(&mut bytes, 104, interpreter.len() as u64 + 1); // p_memsz
    put_u64_le(&mut bytes, 112, 1);
    bytes.extend_from_slice(interpreter.as_bytes());
    bytes.push(0);
    bytes
}

fn pe64_gui_executable() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x40];
    bytes[0] = b'M';
    bytes[1] = b'Z';
    put_u32_le(&mut bytes, 0x3C, 0x40);
    bytes.extend_from_slice(b"PE\0\0");
    let coff = bytes.len();
    bytes.extend_from_slice(&[0u8; 20]);
    put_u16_le(&mut bytes, coff, 0x8664); // AMD64
    put_u16_le(&mut bytes, coff + 16, 112); // optional header size
    let optional = bytes.len();
    bytes.extend_from_slice(&[0u8; 112]);
    put_u16_le(&mut bytes, optional, 0x20B); // PE32+
    put_u32_le(&mut bytes, optional + 32, 0x1000); // section alignment
    put_u32_le(&mut bytes, optional + 36, 0x200); // file alignment
    put_u16_le(&mut bytes, optional + 40, 6); // OS version
    put_u16_le(&mut bytes, optional + 48, 6); // subsystem version
    put_u32_le(&mut bytes, optional + 56, 0x4000); // size of image
    put_u32_le(&mut bytes, optional + 60, 0x200); // size of headers
    put_u16_le(&mut bytes, optional + 68, 2); // Windows GUI
    bytes
}

fn macho64_arm64_executable() -> Vec<u8> {
    let mut bytes = vec![0u8; 32];
    bytes[..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]); // MH_MAGIC_64, little-endian
    put_u32_le(&mut bytes, 4, 0x0100_000C); // CPU_TYPE_ARM64
    put_u32_le(&mut bytes, 12, 2); // MH_EXECUTE
    bytes
}

fn macho_fat(architectures: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let header_size = 8 + architectures.len() * 20;
    let mut bytes = vec![0u8; header_size];
    bytes[..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    put_u32_be(&mut bytes, 4, architectures.len() as u32);
    let mut payload = Vec::new();
    for (index, (cpu, slice)) in architectures.iter().enumerate() {
        let entry = 8 + index * 20;
        let offset = header_size + payload.len();
        put_u32_be(&mut bytes, entry, *cpu);
        put_u32_be(&mut bytes, entry + 4, 0);
        put_u32_be(&mut bytes, entry + 8, offset as u32);
        put_u32_be(&mut bytes, entry + 12, slice.len() as u32);
        put_u32_be(&mut bytes, entry + 16, 12);
        payload.extend_from_slice(slice);
    }
    bytes.extend_from_slice(&payload);
    bytes
}

fn java_class() -> Vec<u8> {
    let mut bytes = vec![0xCA, 0xFE, 0xBA, 0xBE];
    bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x34]); // minor 0, major 52
    bytes.extend_from_slice(&[0x00, 0x10, 0x0A, 0x00]);
    bytes
}

// ---------------------------------------------------------------------------
// Document samples
// ---------------------------------------------------------------------------

fn pdf_sample() -> Vec<u8> {
    b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
        .to_vec()
}

fn zip_sample(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let local_offset = bytes.len() as u32;
        bytes.extend_from_slice(b"PK\x03\x04");
        bytes.extend_from_slice(&20u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes()); // flags
        bytes.extend_from_slice(&0u16.to_le_bytes()); // stored
        bytes.extend_from_slice(&0u16.to_le_bytes()); // time
        bytes.extend_from_slice(&0u16.to_le_bytes()); // date
        bytes.extend_from_slice(&0u32.to_le_bytes()); // crc
        bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes()); // extra
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&0u16.to_le_bytes()); // stored
        central.extend_from_slice(&0u16.to_le_bytes()); // time
        central.extend_from_slice(&0u16.to_le_bytes()); // date
        central.extend_from_slice(&0u32.to_le_bytes()); // crc
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
        central.extend_from_slice(&0u32.to_le_bytes()); // external attributes
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let directory_offset = bytes.len() as u32;
    let directory_size = central.len() as u32;
    bytes.extend_from_slice(&central);
    bytes.extend_from_slice(b"PK\x05\x06");
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&directory_size.to_le_bytes());
    bytes.extend_from_slice(&directory_offset.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

fn ole_word_document() -> Vec<u8> {
    const SECTOR: usize = 512;
    let mut bytes = vec![0u8; SECTOR + 10 * SECTOR];
    bytes[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    put_u16_le(&mut bytes, 0x18, 0x3E); // minor version
    put_u16_le(&mut bytes, 0x1A, 3); // major version
    put_u16_le(&mut bytes, 0x1C, 0xFFFE); // byte order
    put_u16_le(&mut bytes, 0x1E, 9); // sector shift
    put_u16_le(&mut bytes, 0x20, 6); // mini sector shift
    put_u32_le(&mut bytes, 0x2C, 1); // FAT sectors
    put_u32_le(&mut bytes, 0x30, 1); // first directory sector
    put_u32_le(&mut bytes, 0x38, 4096); // mini stream cutoff
    put_u32_le(&mut bytes, 0x3C, 0xFFFF_FFFE); // first mini FAT
    put_u32_le(&mut bytes, 0x44, 0xFFFF_FFFE); // first DIFAT
    for index in 0..109 {
        put_u32_le(&mut bytes, 0x4C + index * 4, 0xFFFF_FFFF);
    }
    put_u32_le(&mut bytes, 0x4C, 0); // the FAT lives in sector 0

    // FAT: sector 0 is the FAT, sector 1 the directory, 2..9 the Word stream.
    put_u32_le(&mut bytes, SECTOR, 0xFFFF_FFFD);
    put_u32_le(&mut bytes, SECTOR + 4, 0xFFFF_FFFE);
    for sector in 2u32..9 {
        put_u32_le(&mut bytes, SECTOR + 4 * sector as usize, sector + 1);
    }
    put_u32_le(&mut bytes, SECTOR + 4 * 9, 0xFFFF_FFFE);
    for index in 10..SECTOR / 4 {
        put_u32_le(&mut bytes, SECTOR + index * 4, 0xFFFF_FFFF);
    }

    // Directory: the root storage and its WordDocument stream.
    let directory = 2 * SECTOR;
    let root_name: Vec<u16> = "Root Entry".encode_utf16().chain([0]).collect();
    for (index, unit) in root_name.iter().enumerate() {
        put_u16_le(&mut bytes, directory + index * 2, *unit);
    }
    put_u16_le(&mut bytes, directory + 0x40, (root_name.len() * 2) as u16);
    bytes[directory + 0x42] = 5; // root storage
    bytes[directory + 0x43] = 1;
    put_u32_le(&mut bytes, directory + 0x44, 0xFFFF_FFFF);
    put_u32_le(&mut bytes, directory + 0x48, 0xFFFF_FFFF);
    put_u32_le(&mut bytes, directory + 0x4C, 1); // child
    put_u32_le(&mut bytes, directory + 0x74, 0xFFFF_FFFE);
    put_u64_le(&mut bytes, directory + 0x78, 0);

    let word = directory + 128;
    let word_name: Vec<u16> = "WordDocument".encode_utf16().chain([0]).collect();
    for (index, unit) in word_name.iter().enumerate() {
        put_u16_le(&mut bytes, word + index * 2, *unit);
    }
    put_u16_le(&mut bytes, word + 0x40, (word_name.len() * 2) as u16);
    bytes[word + 0x42] = 2; // stream
    bytes[word + 0x43] = 1;
    put_u32_le(&mut bytes, word + 0x44, 0xFFFF_FFFF);
    put_u32_le(&mut bytes, word + 0x48, 0xFFFF_FFFF);
    put_u32_le(&mut bytes, word + 0x4C, 0xFFFF_FFFF);
    put_u32_le(&mut bytes, word + 0x74, 2); // first sector
    put_u64_le(&mut bytes, word + 0x78, 4096);

    for sector in 2..10usize {
        let offset = (sector + 1) * SECTOR;
        bytes[offset..offset + 8].copy_from_slice(b"WORDDATA");
    }
    bytes
}

// ---------------------------------------------------------------------------
// Archive samples
// ---------------------------------------------------------------------------

fn gzip_sample(name: &str) -> Vec<u8> {
    let mut bytes = vec![0x1F, 0x8B, 0x08, 0x08, 0, 0, 0, 0, 0, 0xFF];
    bytes.extend_from_slice(name.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(&[0x03, 0x00, 0x00, 0x00, 0x00, 0x00]);
    bytes
}

fn tar_sample(name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    let size = format!("{:011o}", data.len());
    header[124..135].copy_from_slice(size.as_bytes());
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[148..156].copy_from_slice(b"        ");
    let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
    let checksum = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(checksum.as_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(data);
    bytes.resize(bytes.len() + (512 - data.len() % 512) % 512 + 1024, 0);
    bytes
}

// ---------------------------------------------------------------------------
// Media samples
// ---------------------------------------------------------------------------

fn png_sample() -> Vec<u8> {
    let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    bytes.extend_from_slice(&[0, 0, 0, 13]);
    bytes.extend_from_slice(b"IHDR");
    bytes.extend_from_slice(&1u32.to_be_bytes()); // width
    bytes.extend_from_slice(&1u32.to_be_bytes()); // height
    bytes.extend_from_slice(&[8, 6, 0, 0, 0]); // depth, RGBA, compression, filter, interlace
    bytes.extend_from_slice(&[0, 0, 0, 0]); // fake CRC
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    bytes.extend_from_slice(b"IEND");
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    bytes
}

fn jpeg_sample() -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xD8];
    bytes.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
    bytes.extend_from_slice(b"JFIF\0");
    bytes.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
    bytes.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 0x08]);
    bytes.extend_from_slice(&16u16.to_be_bytes()); // height
    bytes.extend_from_slice(&32u16.to_be_bytes()); // width
    bytes.push(3); // components
    bytes.extend_from_slice(&[1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    bytes.extend_from_slice(&[0xFF, 0xD9]);
    bytes
}

fn gif_sample() -> Vec<u8> {
    let mut bytes = b"GIF89a".to_vec();
    bytes.extend_from_slice(&10u16.to_le_bytes());
    bytes.extend_from_slice(&20u16.to_le_bytes());
    bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x3B]);
    bytes
}

fn wav_sample() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"RIFF");
    bytes.extend_from_slice(&36u32.to_le_bytes());
    bytes.extend_from_slice(b"WAVE");
    bytes.extend_from_slice(b"fmt ");
    bytes.extend_from_slice(&16u32.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes()); // PCM
    bytes.extend_from_slice(&2u16.to_le_bytes()); // stereo
    bytes.extend_from_slice(&44_100u32.to_le_bytes());
    bytes.extend_from_slice(&176_400u32.to_le_bytes());
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&16u16.to_le_bytes());
    bytes.extend_from_slice(b"data");
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes
}

fn mp4_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 24];
    put_u32_be(&mut bytes, 0, 24);
    bytes[4..8].copy_from_slice(b"ftyp");
    bytes[8..12].copy_from_slice(b"isom");
    put_u32_be(&mut bytes, 12, 0x200);
    bytes[16..20].copy_from_slice(b"isom");
    bytes
}

// ---------------------------------------------------------------------------
// Artifact samples
// ---------------------------------------------------------------------------

fn sqlite_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 4096];
    bytes[..16].copy_from_slice(b"SQLite format 3\0");
    put_u16_be(&mut bytes, 16, 4096); // page size
    bytes[18] = 1; // write version
    bytes[19] = 1; // read version
    bytes[21] = 64;
    bytes[22] = 32;
    bytes[23] = 32;
    put_u32_be(&mut bytes, 24, 1); // change counter
    put_u32_be(&mut bytes, 28, 1); // page count
    put_u32_be(&mut bytes, 40, 1); // schema cookie
    put_u32_be(&mut bytes, 44, 4); // schema format
    put_u32_be(&mut bytes, 56, 1); // UTF-8
    put_u32_be(&mut bytes, 96, 3_039_002); // library version
    bytes[100] = 0x0D; // leaf table b-tree page
    bytes
}

fn evtx_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 4096];
    bytes[..8].copy_from_slice(b"ElfFile\0");
    put_u16_le(&mut bytes, 0x24, 1); // minor version
    put_u16_le(&mut bytes, 0x26, 3); // major version
    put_u16_le(&mut bytes, 0x28, 4096); // header block size
    put_u16_le(&mut bytes, 0x2A, 1); // chunks
    bytes
}

fn registry_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 4096];
    bytes[..4].copy_from_slice(b"regf");
    put_u32_le(&mut bytes, 4, 7); // sequence
    put_u32_le(&mut bytes, 20, 1); // major
    put_u32_le(&mut bytes, 24, 5); // minor
    put_u32_le(&mut bytes, 36, 0x20); // root cell
    put_u32_le(&mut bytes, 40, 4096); // hive bins size
    let name: Vec<u16> = "NTUSER.DAT".encode_utf16().chain([0]).collect();
    for (index, unit) in name.iter().enumerate() {
        put_u16_le(&mut bytes, 48 + index * 2, *unit);
    }
    bytes
}

fn lnk_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 76];
    bytes[..4].copy_from_slice(&[0x4C, 0x00, 0x00, 0x00]);
    bytes[4..20].copy_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ]);
    put_u32_le(&mut bytes, 20, 0); // no optional structures
    put_u32_le(&mut bytes, 60, 1); // show normal
    bytes
}

fn prefetch_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 256];
    put_u32_le(&mut bytes, 0, 30); // Windows 10
    bytes[4..8].copy_from_slice(b"SCCA");
    let size = bytes.len() as u32;
    put_u32_le(&mut bytes, 12, size);
    let name: Vec<u16> = "NOTEPAD.EXE".encode_utf16().chain([0]).collect();
    for (index, unit) in name.iter().enumerate() {
        put_u16_le(&mut bytes, 16 + index * 2, *unit);
    }
    bytes
}

fn pst_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    bytes[..4].copy_from_slice(b"!BDN");
    put_u16_le(&mut bytes, 8, 0x4D53); // "SM"
    put_u16_le(&mut bytes, 10, 0x17); // Unicode
    bytes
}

// ---------------------------------------------------------------------------
// Filesystem samples
// ---------------------------------------------------------------------------

fn ntfs_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    bytes[..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    bytes[3..11].copy_from_slice(b"NTFS    ");
    put_u16_le(&mut bytes, 11, 512);
    bytes[13] = 8; // sectors per cluster
    put_u64_le(&mut bytes, 40, 2048); // total sectors
    put_u64_le(&mut bytes, 48, 4); // MFT cluster
    put_u64_le(&mut bytes, 72, 0x1234_5678_9ABC_DEF0);
    bytes[510..512].copy_from_slice(&[0x55, 0xAA]);
    bytes
}

fn fat32_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    bytes[..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    bytes[3..11].copy_from_slice(b"MSWIN4.1");
    put_u16_le(&mut bytes, 11, 512);
    bytes[13] = 1; // sectors per cluster
    put_u16_le(&mut bytes, 14, 32); // reserved
    bytes[16] = 2; // FATs
    bytes[21] = 0xF8; // media
    put_u32_le(&mut bytes, 32, 70_000); // total sectors
    put_u32_le(&mut bytes, 36, 512); // sectors per FAT
    bytes[71..78].copy_from_slice(b"TESTVOL");
    bytes[82..90].copy_from_slice(b"FAT32   ");
    bytes[510..512].copy_from_slice(&[0x55, 0xAA]);
    bytes
}

fn ext4_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 4096];
    let superblock = 1024;
    put_u32_le(&mut bytes, superblock, 64); // inodes
    put_u32_le(&mut bytes, superblock + 4, 256); // blocks
    put_u32_le(&mut bytes, superblock + 24, 2); // log block size: 4096
    put_u16_le(&mut bytes, superblock + 56, 0xEF53);
    put_u32_le(&mut bytes, superblock + 76, 1); // revision
    put_u32_le(&mut bytes, superblock + 96, 0x40); // extents: ext4
    for index in 104..120 {
        bytes[superblock + index] = 0x11;
    }
    bytes[superblock + 120..superblock + 128].copy_from_slice(b"TESTVOL\0");
    bytes
}

fn hfsplus_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 2048];
    bytes[1024..1026].copy_from_slice(b"H+");
    put_u32_be(&mut bytes, 1024 + 40, 4096);
    put_u32_be(&mut bytes, 1024 + 44, 1024);
    put_u32_be(&mut bytes, 1024 + 48, 512);
    bytes
}

fn apfs_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 4096];
    bytes[32..36].copy_from_slice(b"NXSB");
    put_u32_le(&mut bytes, 36, 4096);
    put_u64_le(&mut bytes, 40, 1024);
    bytes
}

fn btrfs_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x10100];
    bytes[0x10020..0x10030].copy_from_slice(&[0x22; 16]);
    put_u64_le(&mut bytes, 0x10070, 16 * 1024 * 1024);
    bytes[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
    put_u32_le(&mut bytes, 0x10090, 4096);
    bytes
}

fn xfs_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    bytes[..4].copy_from_slice(b"XFSB");
    put_u32_be(&mut bytes, 4, 4096);
    put_u64_be(&mut bytes, 8, 1024);
    put_u32_be(&mut bytes, 88, 1);
    bytes
}

fn iso9660_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x8000 + 18 * 2048];
    let pvd = 0x8000;
    bytes[pvd] = 1;
    bytes[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
    bytes[pvd + 6] = 1;
    bytes[pvd + 40..pvd + 48].copy_from_slice(b"TEST_ISO");
    put_u32_le(&mut bytes, pvd + 80, 18);
    put_u16_le(&mut bytes, pvd + 128, 2048);
    bytes[pvd + 88..pvd + 91].copy_from_slice(b"%/E");
    let terminator = 0x8000 + 17 * 2048;
    bytes[terminator] = 255;
    bytes[terminator + 1..terminator + 6].copy_from_slice(b"CD001");
    bytes
}

// ---------------------------------------------------------------------------
// Disk image samples
// ---------------------------------------------------------------------------

fn qcow2_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 72];
    bytes[..4].copy_from_slice(b"QFI\xFB");
    put_u32_be(&mut bytes, 4, 3); // version
    put_u32_be(&mut bytes, 20, 16); // cluster bits
    put_u64_be(&mut bytes, 24, 8 * 1024 * 1024); // virtual size
    bytes
}

fn vhd_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 1024 + 512];
    let footer = 1024;
    bytes[footer..footer + 8].copy_from_slice(b"conectix");
    put_u64_be(&mut bytes, footer + 48, 8 * 1024 * 1024);
    put_u32_be(&mut bytes, footer + 60, 2); // fixed
    bytes
}

fn vmdk_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    bytes[..4].copy_from_slice(b"KDMV");
    put_u32_le(&mut bytes, 4, 1);
    put_u64_le(&mut bytes, 12, 2048);
    bytes
}

fn e01_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    bytes[..8].copy_from_slice(&[0x45, 0x56, 0x46, 0x09, 0x0D, 0x0A, 0xFF, 0x00]);
    bytes[8] = 1; // fields start
    put_u16_le(&mut bytes, 9, 1); // segment
    put_u16_le(&mut bytes, 11, 0); // fields end
    bytes
}

fn mbr_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 1024];
    bytes[0] = 0xFA;
    let entry = 446;
    bytes[entry + 4] = 0x07; // NTFS
    put_u32_le(&mut bytes, entry + 8, 1); // start LBA
    put_u32_le(&mut bytes, entry + 12, 1); // sectors
    bytes[510..512].copy_from_slice(&[0x55, 0xAA]);
    bytes[512 + 3..512 + 11].copy_from_slice(b"NTFS    ");
    bytes
}

// ---------------------------------------------------------------------------
// Encryption samples
// ---------------------------------------------------------------------------

fn luks1_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 4096];
    bytes[..6].copy_from_slice(b"LUKS\xBA\xBE");
    put_u16_be(&mut bytes, 6, 1);
    bytes[8..11].copy_from_slice(b"aes");
    bytes[40..51].copy_from_slice(b"xts-plain64");
    bytes[72..78].copy_from_slice(b"sha256");
    put_u32_be(&mut bytes, 104, 4096); // payload offset in sectors
    put_u32_be(&mut bytes, 108, 32); // key bytes
    bytes
}

fn bitlocker_sample() -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    bytes[3..11].copy_from_slice(b"-FVE-FS-");
    put_u16_le(&mut bytes, 11, 512);
    bytes[13] = 8;
    bytes[510..512].copy_from_slice(&[0x55, 0xAA]);
    bytes
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn elf_executable_with_interpreter() {
    let interpreter = "/lib64/ld-linux-x86-64.so.2";
    let file_type = assert_identifies(
        &elf64_executable(interpreter),
        "ELF 64-bit LSB executable, x86-64, dynamically linked, interpreter",
        "application/x-elf",
        Category::Executable,
    );
    assert_eq!(file_type.extension.as_deref(), Some("elf"));
    assert_eq!(detail(&file_type, "interpreter"), Some(interpreter));
    assert_eq!(file_type.confidence, Confidence::High);
    assert!(file_type.description.contains(interpreter));
}

#[test]
fn pe_executable() {
    let file_type = assert_identifies(
        &pe64_gui_executable(),
        "PE32+ executable (GUI) x86-64, for MS Windows",
        "application/vnd.microsoft.portable-executable",
        Category::Executable,
    );
    assert_eq!(file_type.extension.as_deref(), Some("exe"));
    assert_eq!(detail(&file_type, "machine"), Some("x64"));
}

#[test]
fn macho_executables() {
    let thin = assert_identifies(
        &macho64_arm64_executable(),
        "Mach-O 64-bit executable arm64",
        "application/x-mach-binary",
        Category::Executable,
    );
    assert_eq!(detail(&thin, "cpu"), Some("ARM64"));

    let fat = macho_fat(&[
        (0x0100_0007, macho64_arm64_executable()),
        (0x0100_000C, macho64_arm64_executable()),
    ]);
    let file_type = assert_identifies(
        &fat,
        "Mach-O universal binary with 2 architectures",
        "application/x-mach-binary",
        Category::Executable,
    );
    assert!(detail(&file_type, "architecture 0").is_some());
    assert!(detail(&file_type, "architecture 1").is_some());
}

#[test]
fn java_class_is_not_a_fat_macho() {
    let file_type = assert_identifies(
        &java_class(),
        "Java class data, version 52.0",
        "application/java-vm",
        Category::Executable,
    );
    assert_eq!(detail(&file_type, "major version"), Some("52"));
}

#[test]
fn documents() {
    let pdf = assert_identifies(
        &pdf_sample(),
        "PDF document, version 1.7",
        "application/pdf",
        Category::Document,
    );
    assert_eq!(detail(&pdf, "version"), Some("1.7"));

    let ooxml = zip_sample(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", b"<w:document/>"),
    ]);
    let word = assert_identifies(
        &ooxml,
        "Microsoft Word 2007+ document",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Category::Document,
    );
    assert_eq!(word.extension.as_deref(), Some("docx"));
    assert_eq!(detail(&word, "marker"), Some("word/document.xml"));

    let ole = assert_identifies(
        &ole_word_document(),
        "Microsoft Word 97-2003 document",
        "application/msword",
        Category::Document,
    );
    assert_eq!(detail(&ole, "stream"), Some("WordDocument"));

    assert_identifies(
        b"{\\rtf1\\ansi hello}",
        "Rich Text Format data, version 1",
        "application/rtf",
        Category::Document,
    );
    assert_identifies(
        b"<!DOCTYPE html>\n<html><body>hi</body></html>\n",
        "HTML document",
        "text/html",
        Category::Document,
    );
    assert_identifies(
        b"<?xml version=\"1.0\"?>\n<root/>\n",
        "XML document",
        "text/xml",
        Category::Document,
    );
    assert_identifies(
        b"{\"name\": \"hexcraft\", \"version\": 1}\n",
        "JSON text data",
        "application/json",
        Category::Document,
    );
}

#[test]
fn excel_and_powerpoint_ooxml() {
    assert_identifies(
        &zip_sample(&[("xl/workbook.xml", b"<workbook/>")]),
        "Microsoft Excel 2007+ spreadsheet",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Category::Document,
    );
    assert_identifies(
        &zip_sample(&[("ppt/presentation.xml", b"<p:presentation/>")]),
        "Microsoft PowerPoint 2007+ presentation",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        Category::Document,
    );
}

#[test]
fn archives() {
    let zip = assert_identifies(
        &zip_sample(&[("one.txt", b"one"), ("two.txt", b"two")]),
        "ZIP archive data, 2 entries",
        "application/zip",
        Category::Archive,
    );
    assert_eq!(detail(&zip, "entries"), Some("2"));
    assert_eq!(zip.extension.as_deref(), Some("zip"));

    let gzip = assert_identifies(
        &gzip_sample("hello.txt"),
        "gzip compressed data, deflate",
        "application/gzip",
        Category::Archive,
    );
    assert!(gzip.description.contains("hello.txt"));

    assert_identifies(
        &tar_sample("file.txt", b"contents"),
        "POSIX tar archive",
        "application/x-tar",
        Category::Archive,
    );
    assert_identifies(
        b"BZh9 with some payload",
        "bzip2 compressed data, block size = 900k",
        "application/x-bzip2",
        Category::Archive,
    );
    assert_identifies(
        &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00, 0x04],
        "XZ compressed data",
        "application/x-xz",
        Category::Archive,
    );
    assert_identifies(
        &[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00],
        "Zstandard compressed data",
        "application/zstd",
        Category::Archive,
    );
    assert_identifies(
        &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04],
        "7-zip archive data, version 0.4",
        "application/x-7z-compressed",
        Category::Archive,
    );
    assert_identifies(
        b"Rar!\x1A\x07\x00 payload",
        "RAR archive data",
        "application/vnd.rar",
        Category::Archive,
    );
}

#[test]
fn zip_based_packages() {
    assert_identifies(
        &zip_sample(&[("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")]),
        "Java archive data (JAR)",
        "application/java-archive",
        Category::Archive,
    );
    assert_identifies(
        &zip_sample(&[("AndroidManifest.xml", b"<manifest/>")]),
        "Android package (APK)",
        "application/vnd.android.package-archive",
        Category::Archive,
    );
    let epub = zip_sample(&[
        ("mimetype", b"application/epub+zip"),
        ("META-INF/container.xml", b"<container/>"),
    ]);
    assert_identifies(
        &epub,
        "EPUB document",
        "application/epub+zip",
        Category::Document,
    );
}

#[test]
fn media() {
    let png = assert_identifies(
        &png_sample(),
        "PNG image data, 1 x 1, 8-bit/color RGBA, non-interlaced",
        "image/png",
        Category::Image,
    );
    assert_eq!(detail(&png, "dimensions"), Some("1 x 1"));

    assert_identifies(
        &jpeg_sample(),
        "JPEG image data, JFIF standard, 32 x 16, 8-bit, 3 components",
        "image/jpeg",
        Category::Image,
    );
    assert_identifies(
        &gif_sample(),
        "GIF image data, version 89a, 10 x 20",
        "image/gif",
        Category::Image,
    );
    let wav = assert_identifies(
        &wav_sample(),
        "RIFF (little-endian) data, WAVE audio",
        "audio/x-wav",
        Category::Audio,
    );
    assert_eq!(detail(&wav, "sample rate"), Some("44100"));
    assert_identifies(
        &mp4_sample(),
        "ISO Media, MP4 media",
        "video/mp4",
        Category::Video,
    );
}

#[test]
fn windows_artifacts() {
    let sqlite = assert_identifies(
        &sqlite_sample(),
        "SQLite 3.x database",
        "application/vnd.sqlite3",
        Category::Database,
    );
    assert_eq!(detail(&sqlite, "page size"), Some("4096"));
    assert_eq!(detail(&sqlite, "text encoding"), Some("UTF-8"));

    let evtx = assert_identifies(
        &evtx_sample(),
        "Microsoft Event Log file (EVTX), version 3.1",
        "application/x-evtx",
        Category::WindowsArtifact,
    );
    assert_eq!(detail(&evtx, "chunks"), Some("1"));

    let registry = assert_identifies(
        &registry_sample(),
        "Microsoft Windows registry hive, version 1.5",
        "application/x-windows-registry",
        Category::WindowsArtifact,
    );
    assert_eq!(detail(&registry, "hive file"), Some("NTUSER.DAT"));

    let lnk = assert_identifies(
        &lnk_sample(),
        "MS Windows shortcut",
        "application/x-ms-shortcut",
        Category::WindowsArtifact,
    );
    assert_eq!(lnk.extension.as_deref(), Some("lnk"));

    let prefetch = assert_identifies(
        &prefetch_sample(),
        "MS Windows Prefetch File (version 30)",
        "application/x-ms-prefetch",
        Category::WindowsArtifact,
    );
    assert_eq!(detail(&prefetch, "version"), Some("30"));

    assert_identifies(
        &pst_sample(),
        "Microsoft Outlook Personal Storage File (PST), Unicode",
        "application/vnd.ms-outlook",
        Category::WindowsArtifact,
    );
}

#[test]
fn filesystems() {
    let ntfs = assert_identifies(
        &ntfs_sample(),
        "NTFS filesystem",
        "application/x-ntfs",
        Category::Filesystem,
    );
    assert_eq!(detail(&ntfs, "sector size"), Some("512"));
    assert_eq!(detail(&ntfs, "cluster size"), Some("4096"));

    assert_identifies(
        &fat32_sample(),
        "FAT32 filesystem",
        "application/x-fat",
        Category::Filesystem,
    );
    assert_identifies(
        &ext4_sample(),
        "ext4 filesystem",
        "application/x-ext4",
        Category::Filesystem,
    );
    let hfs = assert_identifies(
        &hfsplus_sample(),
        "HFS+ filesystem",
        "application/x-hfsplus",
        Category::Filesystem,
    );
    assert_eq!(detail(&hfs, "block size"), Some("4096"));
    assert_identifies(
        &apfs_sample(),
        "Apple APFS container",
        "application/x-apfs",
        Category::Filesystem,
    );
    assert_identifies(
        &btrfs_sample(),
        "Btrfs filesystem",
        "application/x-btrfs",
        Category::Filesystem,
    );
    assert_identifies(
        &xfs_sample(),
        "XFS filesystem",
        "application/x-xfs",
        Category::Filesystem,
    );
    let iso = assert_identifies(
        &iso9660_sample(),
        "ISO 9660 CD-ROM filesystem data 'TEST_ISO' (Joliet)",
        "application/x-iso9660-image",
        Category::Filesystem,
    );
    assert_eq!(detail(&iso, "volume"), Some("TEST_ISO"));
}

#[test]
fn disk_images() {
    let qcow2 = assert_identifies(
        &qcow2_sample(),
        "QEMU QCOW Image (v3)",
        "application/x-qemu-disk",
        Category::DiskImage,
    );
    assert_eq!(detail(&qcow2, "version"), Some("3"));

    let vhd = assert_identifies(
        &vhd_sample(),
        "Microsoft Virtual PC hard disk image (VHD, fixed)",
        "application/x-vhd",
        Category::DiskImage,
    );
    assert_eq!(detail(&vhd, "disk type"), Some("fixed"));

    assert_identifies(
        &vmdk_sample(),
        "VMware Virtual Disk (VMDK), sparse extent",
        "application/x-vmdk",
        Category::DiskImage,
    );
    assert_identifies(
        &e01_sample(),
        "Expert Witness Compression Format (E01)",
        "application/x-ewf",
        Category::DiskImage,
    );
    let mbr = assert_identifies(
        &mbr_sample(),
        "DOS/MBR boot sector",
        "application/x-raw-disk-image",
        Category::DiskImage,
    );
    assert!(
        mbr.details
            .iter()
            .any(|(key, value)| key.starts_with("partition") && value.contains("NTFS"))
    );
}

#[test]
fn encrypted_volumes() {
    let luks = assert_identifies(
        &luks1_sample(),
        "LUKS encrypted volume (version 1)",
        "application/x-luks",
        Category::Encrypted,
    );
    assert_eq!(detail(&luks, "cipher"), Some("aes"));
    assert_eq!(detail(&luks, "mode"), Some("xts-plain64"));

    assert_identifies(
        &bitlocker_sample(),
        "BitLocker encrypted volume",
        "application/x-bitlocker",
        Category::Encrypted,
    );
}

#[test]
fn text_encodings() {
    let ascii = assert_identifies(b"hello world\n", "ASCII text", "text/plain", Category::Text);
    assert_eq!(detail(&ascii, "charset"), Some("us-ascii"));

    let utf8 = assert_identifies(
        "Grüße, 世界\n".as_bytes(),
        "UTF-8 Unicode text",
        "text/plain",
        Category::Text,
    );
    assert_eq!(detail(&utf8, "charset"), Some("utf-8"));

    let mut utf16le = vec![0xFF, 0xFE];
    for unit in "hello\n".encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    assert_identifies(
        &utf16le,
        "Unicode text, UTF-16, little-endian",
        "text/plain",
        Category::Text,
    );

    let mut utf16be = vec![0xFE, 0xFF];
    for unit in "hello\n".encode_utf16() {
        utf16be.extend_from_slice(&unit.to_be_bytes());
    }
    assert_identifies(
        &utf16be,
        "Unicode text, UTF-16, big-endian",
        "text/plain",
        Category::Text,
    );

    assert_identifies(
        b"caf\xe9 au lait\n",
        "ISO-8859 text",
        "text/plain",
        Category::Text,
    );
}

#[test]
fn script_shebang() {
    let file_type = assert_identifies(
        b"#!/bin/bash\necho hi\n",
        "Bourne-Again shell script, ASCII text executable",
        "text/x-shellscript",
        Category::Text,
    );
    assert_eq!(detail(&file_type, "interpreter"), Some("/bin/bash"));

    assert_identifies(
        b"#!/usr/bin/env python3\nprint('hi')\n",
        "Python script, ASCII text executable",
        "text/x-python",
        Category::Text,
    );
}

#[test]
fn empty_file() {
    let file_type = assert_identifies(&[], "empty", "inode/x-empty", Category::Data);
    assert_eq!(detail(&file_type, "size"), Some("0"));
}

#[test]
fn random_data_falls_back_to_data() {
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let random: Vec<u8> = (0..4096)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect();
    let file_type = assert_identifies(&random, "data", "application/octet-stream", Category::Data);
    assert_eq!(file_type.confidence, Confidence::Low);
    assert!(detail(&file_type, "entropy").is_some());
    assert!(detail(&file_type, "first bytes").is_some());
}

#[test]
fn is_text_agrees_with_identification() {
    assert!(is_text(b""));
    assert!(is_text(b"plain ascii\n"));
    assert!(is_text("héllo\n".as_bytes()));
    let mut utf16 = vec![0xFF, 0xFE];
    for unit in "hi".encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    assert!(is_text(&utf16));
    assert!(!is_text(&png_sample()));
    assert!(!is_text(&pdf_sample()));
    assert!(!is_text(&elf64_executable("/lib/ld.so")));
    assert!(!is_text(&[0u8; 64]));
}

#[test]
fn path_extension_never_overrides_content() {
    assert!(describe_path(&pdf_sample(), "report.docx").starts_with("PDF document"));
    assert!(describe_path(&pdf_sample(), "report.png").starts_with("PDF document"));
    assert!(describe_path(&png_sample(), "image.txt").starts_with("PNG image data"));
    assert!(describe_path(&ole_word_document(), "sheet.xls").starts_with("Microsoft Word 97-2003"));
    assert_eq!(describe_path(b"hello world\n", "photo.jpg"), "ASCII text");
}

#[test]
fn path_extension_refines_only_when_content_agrees() {
    let csv = b"name,size\nfoo,1\nbar,2\n";
    assert!(describe_path(csv, "table.csv").starts_with("CSV text"));
    assert_eq!(describe_path(csv, "table.txt"), "ASCII text");
    assert_eq!(
        describe_path(b"just some words\n", "notes.csv"),
        "ASCII text"
    );
}

#[test]
fn hostile_prefixes_never_panic() {
    let samples = [
        elf64_executable("/lib64/ld-linux-x86-64.so.2"),
        pe64_gui_executable(),
        macho_fat(&[(0x0100_0007, macho64_arm64_executable())]),
        java_class(),
        pdf_sample(),
        zip_sample(&[("word/document.xml", b"<w:document/>")]),
        png_sample(),
        jpeg_sample(),
        sqlite_sample(),
        gzip_sample("x"),
    ];
    for sample in &samples {
        for length in 0..=sample.len() {
            let prefix = &sample[..length];
            let _ = identify(prefix);
            let _ = is_text(prefix);
            let _ = describe_path(prefix, "sample.bin");
        }
    }
}

#[test]
fn magic_only_prefixes_are_answered() {
    for magic in [
        b"\x7FELF".as_slice(),
        b"MZ",
        b"%PDF-",
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"\x1F\x8B",
        b"BZh",
        b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
        b"SQLite format 3\0",
        b"regf",
        b"ElfFile\0",
        b"QFI\xFB",
        b"LUKS\xBA\xBE",
    ] {
        let file_type = identify(magic);
        assert!(!file_type.description.is_empty());
        assert!(!file_type.mime.is_empty());
    }
}

// ---------------------------------------------------------------------------
// Summary and anomaly detection
// ---------------------------------------------------------------------------

fn pseudo_random(len: usize) -> Vec<u8> {
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

#[test]
fn summary_flags_extension_mismatches() {
    let mismatched = summarize(&pdf_sample(), "report.png");
    assert!(
        mismatched
            .findings
            .iter()
            .any(|finding| finding.kind == FindingKind::ExtensionMismatch),
        "{:?}",
        mismatched.findings
    );
    let matching = summarize(&pdf_sample(), "report.pdf");
    assert!(
        !matching
            .findings
            .iter()
            .any(|finding| finding.kind == FindingKind::ExtensionMismatch)
    );
    // A generic name makes no claim about the content.
    let generic = summarize(&pdf_sample(), "report.dat");
    assert!(
        !generic
            .findings
            .iter()
            .any(|finding| finding.kind == FindingKind::ExtensionMismatch)
    );
    // An alias of the same type is accepted.
    let jpeg = summarize(&jpeg_sample(), "photo.jpeg");
    assert!(
        !jpeg
            .findings
            .iter()
            .any(|finding| finding.kind == FindingKind::ExtensionMismatch),
        "{:?}",
        jpeg.findings
    );
}

#[test]
fn summary_accepts_text_under_text_names() {
    for name in [
        "notes.txt",
        "notes.md",
        "notes.csv",
        "notes.json",
        "notes.log",
    ] {
        let summary = summarize(b"plain ascii text\nsecond line\n", name);
        assert!(
            !summary
                .findings
                .iter()
                .any(|finding| finding.kind == FindingKind::ExtensionMismatch),
            "{name}: {:?}",
            summary.findings
        );
    }
    // A leading dot names a hidden file, not an extension.
    assert!(
        summarize(b"plain ascii text\n", ".bashrc")
            .findings
            .is_empty()
    );
}

#[test]
fn summary_flags_polyglot_files() {
    let mut bytes = png_sample();
    let offset = bytes.len();
    bytes.extend_from_slice(&zip_sample(&[("payload.txt", b"hello")]));
    let summary = summarize(&bytes, "image.png");
    let polyglot: Vec<_> = summary
        .findings
        .iter()
        .filter(|finding| finding.kind == FindingKind::Polyglot)
        .collect();
    assert!(!polyglot.is_empty(), "{:?}", summary.findings);
    assert_eq!(polyglot[0].offset, offset, "{:?}", summary.findings);
    assert!(polyglot[0].detail.contains("PNG"), "{}", polyglot[0].detail);

    // One ordinary image is not a polyglot.
    let plain = summarize(&png_sample(), "image.png");
    assert!(
        !plain
            .findings
            .iter()
            .any(|finding| finding.kind == FindingKind::Polyglot),
        "{:?}",
        plain.findings
    );
}

#[test]
fn summary_flags_entropy_under_text_extension() {
    let random = pseudo_random(64 * 1024);
    let text_name = summarize(&random, "notes.txt");
    assert!(
        text_name
            .findings
            .iter()
            .any(|finding| finding.kind == FindingKind::EntropyContradiction),
        "{:?}",
        text_name.findings
    );
    let binary_name = summarize(&random, "notes.bin");
    assert!(
        !binary_name
            .findings
            .iter()
            .any(|finding| finding.kind == FindingKind::EntropyContradiction),
        "{:?}",
        binary_name.findings
    );
}

#[test]
fn summary_findings_become_events() {
    let summary = summarize(&pdf_sample(), "report.png");
    assert!(!summary.findings.is_empty());
    let events = summary.events(1_700_000_000, "evidence.E01");
    assert_eq!(events.len(), summary.findings.len());
    for event in &events {
        assert_eq!(event.timestamp, 1_700_000_000);
        assert_eq!(event.subject, "evidence.E01");
        assert!(
            event.detail.contains("extension mismatch"),
            "{}",
            event.detail
        );
        assert!(event.detail.contains("0x0"), "{}", event.detail);
    }
}

#[test]
fn summary_is_bounded_on_hostile_input() {
    let samples = [
        pdf_sample(),
        png_sample(),
        jpeg_sample(),
        zip_sample(&[("a.txt", b"a")]),
        gzip_sample("x"),
    ];
    for sample in &samples {
        for length in [0, 1, 2, 3, 4, 8, 16, 32, 64, sample.len() / 2, sample.len()] {
            let bytes = &sample[..length.min(sample.len())];
            for name in [
                "sample",
                "sample.txt",
                "sample.png",
                ".hidden",
                "sample.tar.gz",
            ] {
                let summary = summarize(bytes, name);
                assert!(summary.findings.len() <= MAX_FINDINGS);
            }
        }
    }
}

#[test]
fn text_extensions_are_recognised() {
    assert!(is_text_extension("txt"));
    assert!(is_text_extension(".CSV"));
    assert!(is_text_extension("json"));
    assert!(!is_text_extension("png"));
    assert!(!is_text_extension(""));
}

// ---------------------------------------------------------------------------
// Magic signatures and type matching
// ---------------------------------------------------------------------------

#[test]
fn signatures_match_at_their_offset() {
    let png = Signature::prefix([0x89, b'P', b'N', b'G']).unwrap();
    assert_eq!(png.offset(), 0);
    assert_eq!(png.pattern(), &[0x89, b'P', b'N', b'G']);
    assert!(png.matches(&png_sample()));
    assert!(!png.matches(b"PN"));

    let ntfs = Signature::at(3, b"NTFS    ").unwrap();
    assert!(ntfs.matches(&ntfs_sample()));
    assert!(!ntfs.matches(b"NTFS"));
    assert!(!ntfs.matches(&[]));
}

#[test]
fn signature_construction_is_bounded() {
    assert!(Signature::at(0, b"").is_none());
    assert!(Signature::at(0, vec![0u8; Signature::MAX_BYTES]).is_some());
    assert!(Signature::at(0, vec![0u8; Signature::MAX_BYTES + 1]).is_none());

    // An offset beyond the input, or one that would overflow, is a miss.
    let deep = Signature::at(usize::MAX, b"x").unwrap();
    assert!(!deep.matches(b"x"));
    let past_end = Signature::at(8, b"x").unwrap();
    assert!(!past_end.matches(b"12345678"));
}

#[test]
fn file_type_matches_mime_and_extension() {
    let png = identify(&png_sample());
    assert!(png.has_mime("image/png"));
    assert!(png.has_mime("IMAGE/PNG"));
    assert!(!png.has_mime("image/jpeg"));
    assert!(png.has_extension("png"));
    assert!(png.has_extension(".PNG"));
    assert!(!png.has_extension("jpg"));

    let text = identify(b"plain text\n");
    assert!(text.has_mime("text/plain"));
    assert!(text.has_extension("txt"));
    assert!(!text.has_extension(""));
}
