//! Tests for the Mach-O parser.
//!
//! The main fixture is a hand-built 64-bit Mach-O image with one segment and
//! two sections, a symbol table with two entries, a dylib, a UUID, an entry
//! point and a code signature holding a CodeDirectory and XML entitlements.
//! Every field is written at a fixed offset, so a parser change that shifts a
//! field shows up as a failed assertion.

use hexcraft::macho::{
    BuildTool, CodeDirectory, CodeSignatureOutcome, DyldCache, DyldCacheError, DyldSubcacheKind,
    LoadCommand, MAX_DYLD_IMAGES, MAX_DYLD_MAPPINGS, MAX_EXTRACTED_IMAGE_BYTES, MAX_OBJC_METHODS,
    MAX_SWIFT_FIELDS, MachHeader, MachO, MachOError, Section, SignatureBlob, Symbol, ThinMachO,
    demangle_swift,
};
use sha2::{Digest, Sha256};

const HEADER_SIZE: usize = 32;
const TEXT_OFFSET: usize = 0x300;
const CSTRING_OFFSET: usize = 0x340;
const STRTAB_OFFSET: usize = 0x360;
const SYMTAB_OFFSET: usize = 0x370;
const SIGNATURE_OFFSET: usize = 0x390;
const FILE_SIZE: usize = 0x500;

const SEGMENT_VMADDR: u64 = 0x1_0000_0000;
const SEGMENT_FILE_SIZE: u64 = 0x400;
const TEXT_ADDR: u64 = 0x1_0000_0F00;
const CSTRING_ADDR: u64 = 0x1_0000_0F40;
const ENTRY_OFFSET: u64 = 0x300;
const STACK_SIZE: u64 = 0x10_0000;
const DYLIB_TIMESTAMP: u32 = 0x5F5E_1000;
const DYLIB_CURRENT: u32 = 0x0001_0203;
const DYLIB_COMPAT: u32 = 0x0001_0000;

const DYLIB_NAME: &[u8] = b"/usr/lib/libSystem.B.dylib\0";
const RPATH: &[u8] = b"@executable_path/../Frameworks\0";
const DYLINKER: &[u8] = b"/usr/lib/dyld\0";
const BUILD_MINOS: u32 = 0x000D_0000;
const BUILD_SDK: u32 = 0x000E_0100;
const BUILD_TOOL_VERSION: u32 = 0x0001_0203;
const VERSION_MIN: u32 = 0x000A_0F00;
const VERSION_MIN_SDK: u32 = 0x000B_0000;
const CRYPTOFF: u32 = 0x300;
const CRYPT_SIZE: u32 = 0x40;
const NOTE_OWNER: &[u8] = b"__hexcraft";
const NOTE_OFFSET: u64 = 0x300;
const NOTE_SIZE: u64 = 0x20;
const ENTITLEMENTS: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>";

const SEGMENT_CMDSIZE: usize = 72 + 2 * 80;
const SYMTAB_CMDSIZE: usize = 24;
const DYLIB_CMDSIZE: usize = 56;
const UUID_CMDSIZE: usize = 24;
const MAIN_CMDSIZE: usize = 24;
const CODE_SIGNATURE_CMDSIZE: usize = 16;
const RPATH_CMDSIZE: usize = 48;
const BUILD_VERSION_CMDSIZE: usize = 32;
const VERSION_MIN_CMDSIZE: usize = 16;
const DYLINKER_CMDSIZE: usize = 32;
const ENCRYPTION_CMDSIZE: usize = 24;
const DYLD_INFO_CMDSIZE: usize = 48;
const NOTE_CMDSIZE: usize = 40;
const DYSYMTAB_CMDSIZE: usize = 80;
const NCMDS: usize = 14;
const SIZEOFCMDS: usize = SEGMENT_CMDSIZE
    + SYMTAB_CMDSIZE
    + DYLIB_CMDSIZE
    + UUID_CMDSIZE
    + MAIN_CMDSIZE
    + CODE_SIGNATURE_CMDSIZE
    + RPATH_CMDSIZE
    + BUILD_VERSION_CMDSIZE
    + VERSION_MIN_CMDSIZE
    + DYLINKER_CMDSIZE
    + ENCRYPTION_CMDSIZE
    + DYLD_INFO_CMDSIZE
    + NOTE_CMDSIZE
    + DYSYMTAB_CMDSIZE;
const STRING_TABLE: &[u8] = b"\0_main\0_helper\0";

fn uuid() -> [u8; 16] {
    let mut value = [0u8; 16];
    for (index, byte) in value.iter_mut().enumerate() {
        *byte = (index + 1) as u8;
    }
    value
}

fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

fn put_bytes(data: &mut [u8], offset: usize, bytes: &[u8]) {
    data[offset..offset + bytes.len()].copy_from_slice(bytes);
}

fn put_u16_le(data: &mut [u8], offset: usize, value: u16) {
    data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32_le(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64_le(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(data: &mut [u8], offset: usize, value: u32, big_endian: bool) {
    let bytes = if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    };
    data[offset..offset + 4].copy_from_slice(&bytes);
}

fn put_u64(data: &mut [u8], offset: usize, value: u64, big_endian: bool) {
    let bytes = if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    };
    data[offset..offset + 8].copy_from_slice(&bytes);
}

fn put_be_u32(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

/// A minimal SuperBlob with a CodeDirectory and XML entitlements.
fn build_signature() -> Vec<u8> {
    let identifier = b"com.example.hexcraft\0";
    let team = b"TEAMID\0";
    let cd_header = 52;
    let cd_length = cd_header + identifier.len() + team.len();
    let mut cd = vec![0u8; cd_length];
    put_be_u32(&mut cd, 0, SignatureBlob::MAGIC_CODE_DIRECTORY);
    put_be_u32(&mut cd, 4, cd_length as u32);
    put_be_u32(&mut cd, 8, 0x20200);
    put_be_u32(&mut cd, 12, 0);
    put_be_u32(&mut cd, 16, cd_length as u32);
    put_be_u32(&mut cd, 20, cd_header as u32);
    put_be_u32(&mut cd, 24, 1);
    put_be_u32(&mut cd, 28, 0);
    put_be_u32(&mut cd, 32, TEXT_OFFSET as u32);
    cd[36] = 20;
    cd[37] = 1;
    cd[38] = 0;
    cd[39] = 12;
    put_be_u32(&mut cd, 40, 0);
    put_be_u32(&mut cd, 44, 0);
    put_be_u32(&mut cd, 48, (cd_header + identifier.len()) as u32);
    put_bytes(&mut cd, cd_header, identifier);
    put_bytes(&mut cd, cd_header + identifier.len(), team);

    let mut entitlements = vec![0u8; 8 + ENTITLEMENTS.len() + 1];
    put_be_u32(
        &mut entitlements,
        0,
        SignatureBlob::MAGIC_EMBEDDED_ENTITLEMENTS,
    );
    let entitlements_len = entitlements.len() as u32;
    put_be_u32(&mut entitlements, 4, entitlements_len);
    put_bytes(&mut entitlements, 8, ENTITLEMENTS.as_bytes());

    let blob_start = 12 + 2 * 8;
    let mut out = vec![0u8; blob_start + cd.len() + entitlements.len()];
    put_be_u32(&mut out, 0, SignatureBlob::MAGIC_EMBEDDED_SIGNATURE);
    let out_len = out.len() as u32;
    put_be_u32(&mut out, 4, out_len);
    put_be_u32(&mut out, 8, 2);
    put_be_u32(&mut out, 12, SignatureBlob::SLOT_CODE_DIRECTORY);
    put_be_u32(&mut out, 16, blob_start as u32);
    put_be_u32(&mut out, 20, SignatureBlob::SLOT_ENTITLEMENTS);
    put_be_u32(&mut out, 24, (blob_start + cd.len()) as u32);
    put_bytes(&mut out, blob_start, &cd);
    put_bytes(&mut out, blob_start + cd.len(), &entitlements);
    out
}

/// The rich 64-bit little-endian fixture.
fn build_thin64() -> Vec<u8> {
    let signature = build_signature();
    let mut data = vec![0u8; FILE_SIZE];

    // Header.
    put_u32_le(&mut data, 0, MachHeader::MH_MAGIC_64);
    put_u32_le(&mut data, 4, MachHeader::CPU_TYPE_X86_64);
    put_u32_le(&mut data, 8, MachHeader::CPU_SUBTYPE_X86_64_ALL);
    put_u32_le(&mut data, 12, MachHeader::MH_EXECUTE);
    put_u32_le(&mut data, 16, NCMDS as u32);
    put_u32_le(&mut data, 20, SIZEOFCMDS as u32);
    put_u32_le(
        &mut data,
        24,
        MachHeader::MH_NOUNDEFS
            | MachHeader::MH_DYLDLINK
            | MachHeader::MH_TWOLEVEL
            | MachHeader::MH_PIE,
    );
    put_u32_le(&mut data, 28, 0);

    // LC_SEGMENT_64 with two sections.
    let o = HEADER_SIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_SEGMENT_64);
    put_u32_le(&mut data, o + 4, SEGMENT_CMDSIZE as u32);
    put_bytes(&mut data, o + 8, b"__TEXT");
    put_u64_le(&mut data, o + 24, SEGMENT_VMADDR);
    put_u64_le(&mut data, o + 32, 0x1000);
    put_u64_le(&mut data, o + 40, 0);
    put_u64_le(&mut data, o + 48, SEGMENT_FILE_SIZE);
    put_u32_le(&mut data, o + 56, 7);
    put_u32_le(&mut data, o + 60, 5);
    put_u32_le(&mut data, o + 64, 2);
    put_u32_le(&mut data, o + 68, 0);

    let text = o + 72;
    put_bytes(&mut data, text, b"__text");
    put_bytes(&mut data, text + 16, b"__TEXT");
    put_u64_le(&mut data, text + 32, TEXT_ADDR);
    put_u64_le(&mut data, text + 40, 0x40);
    put_u32_le(&mut data, text + 48, TEXT_OFFSET as u32);
    put_u32_le(&mut data, text + 52, 4);
    put_u32_le(
        &mut data,
        text + 64,
        Section::S_ATTR_PURE_INSTRUCTIONS | Section::S_ATTR_SOME_INSTRUCTIONS,
    );

    let cstring = text + 80;
    put_bytes(&mut data, cstring, b"__cstring");
    put_bytes(&mut data, cstring + 16, b"__TEXT");
    put_u64_le(&mut data, cstring + 32, CSTRING_ADDR);
    put_u64_le(&mut data, cstring + 40, 0x20);
    put_u32_le(&mut data, cstring + 48, CSTRING_OFFSET as u32);
    put_u32_le(&mut data, cstring + 64, Section::S_CSTRING_LITERALS);

    // LC_SYMTAB.
    let o = o + SEGMENT_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_SYMTAB);
    put_u32_le(&mut data, o + 4, SYMTAB_CMDSIZE as u32);
    put_u32_le(&mut data, o + 8, SYMTAB_OFFSET as u32);
    put_u32_le(&mut data, o + 12, 2);
    put_u32_le(&mut data, o + 16, STRTAB_OFFSET as u32);
    put_u32_le(&mut data, o + 20, STRING_TABLE.len() as u32);

    // LC_LOAD_DYLIB.
    let o = o + SYMTAB_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_LOAD_DYLIB);
    put_u32_le(&mut data, o + 4, DYLIB_CMDSIZE as u32);
    put_u32_le(&mut data, o + 8, 24);
    put_u32_le(&mut data, o + 12, DYLIB_TIMESTAMP);
    put_u32_le(&mut data, o + 16, DYLIB_CURRENT);
    put_u32_le(&mut data, o + 20, DYLIB_COMPAT);
    put_bytes(&mut data, o + 24, DYLIB_NAME);

    // LC_UUID.
    let o = o + DYLIB_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_UUID);
    put_u32_le(&mut data, o + 4, UUID_CMDSIZE as u32);
    put_bytes(&mut data, o + 8, &uuid());

    // LC_MAIN.
    let o = o + UUID_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_MAIN);
    put_u32_le(&mut data, o + 4, MAIN_CMDSIZE as u32);
    put_u64_le(&mut data, o + 8, ENTRY_OFFSET);
    put_u64_le(&mut data, o + 16, STACK_SIZE);

    // LC_CODE_SIGNATURE.
    let o = o + MAIN_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_CODE_SIGNATURE);
    put_u32_le(&mut data, o + 4, CODE_SIGNATURE_CMDSIZE as u32);
    put_u32_le(&mut data, o + 8, SIGNATURE_OFFSET as u32);
    put_u32_le(&mut data, o + 12, signature.len() as u32);
    put_bytes(&mut data, SIGNATURE_OFFSET, &signature);

    // LC_RPATH.
    let o = o + CODE_SIGNATURE_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_RPATH);
    put_u32_le(&mut data, o + 4, RPATH_CMDSIZE as u32);
    put_u32_le(&mut data, o + 8, 12);
    put_bytes(&mut data, o + 12, RPATH);

    // LC_BUILD_VERSION with one tool entry.
    let o = o + RPATH_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_BUILD_VERSION);
    put_u32_le(&mut data, o + 4, BUILD_VERSION_CMDSIZE as u32);
    put_u32_le(&mut data, o + 8, 1); // macOS
    put_u32_le(&mut data, o + 12, BUILD_MINOS);
    put_u32_le(&mut data, o + 16, BUILD_SDK);
    put_u32_le(&mut data, o + 20, 1);
    put_u32_le(&mut data, o + 24, 3); // ld
    put_u32_le(&mut data, o + 28, BUILD_TOOL_VERSION);

    // LC_VERSION_MIN_MACOSX.
    let o = o + BUILD_VERSION_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_VERSION_MIN_MACOSX);
    put_u32_le(&mut data, o + 4, VERSION_MIN_CMDSIZE as u32);
    put_u32_le(&mut data, o + 8, VERSION_MIN);
    put_u32_le(&mut data, o + 12, VERSION_MIN_SDK);

    // LC_LOAD_DYLINKER.
    let o = o + VERSION_MIN_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_LOAD_DYLINKER);
    put_u32_le(&mut data, o + 4, DYLINKER_CMDSIZE as u32);
    put_u32_le(&mut data, o + 8, 12);
    put_bytes(&mut data, o + 12, DYLINKER);

    // LC_ENCRYPTION_INFO_64.
    let o = o + DYLINKER_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_ENCRYPTION_INFO_64);
    put_u32_le(&mut data, o + 4, ENCRYPTION_CMDSIZE as u32);
    put_u32_le(&mut data, o + 8, CRYPTOFF);
    put_u32_le(&mut data, o + 12, CRYPT_SIZE);
    put_u32_le(&mut data, o + 16, 1);
    put_u32_le(&mut data, o + 20, 0);

    // LC_DYLD_INFO_ONLY.
    let o = o + ENCRYPTION_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_DYLD_INFO_ONLY);
    put_u32_le(&mut data, o + 4, DYLD_INFO_CMDSIZE as u32);
    put_u32_le(&mut data, o + 8, TEXT_OFFSET as u32);
    put_u32_le(&mut data, o + 12, 0x10);
    put_u32_le(&mut data, o + 40, CSTRING_OFFSET as u32);
    put_u32_le(&mut data, o + 44, 0x10);

    // LC_NOTE.
    let o = o + DYLD_INFO_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_NOTE);
    put_u32_le(&mut data, o + 4, NOTE_CMDSIZE as u32);
    put_bytes(&mut data, o + 8, NOTE_OWNER);
    put_u64_le(&mut data, o + 24, NOTE_OFFSET);
    put_u64_le(&mut data, o + 32, NOTE_SIZE);

    // LC_DYSYMTAB.
    let o = o + NOTE_CMDSIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_DYSYMTAB);
    put_u32_le(&mut data, o + 4, DYSYMTAB_CMDSIZE as u32);
    put_u32_le(&mut data, o + 8, 0); // ilocalsym
    put_u32_le(&mut data, o + 12, 0); // nlocalsym
    put_u32_le(&mut data, o + 16, 0); // iextdefsym
    put_u32_le(&mut data, o + 20, 1); // nextdefsym
    put_u32_le(&mut data, o + 24, 1); // iundefsym
    put_u32_le(&mut data, o + 28, 1); // nundefsym

    // Section contents.
    data[TEXT_OFFSET..TEXT_OFFSET + 0x40].fill(0x90);
    put_bytes(&mut data, CSTRING_OFFSET, b"hello\0");

    // Symbol names and the two nlist_64 entries.
    put_bytes(&mut data, STRTAB_OFFSET, STRING_TABLE);
    let s = SYMTAB_OFFSET;
    put_u32_le(&mut data, s, 1);
    data[s + 4] = Symbol::N_SECT | Symbol::N_EXT;
    data[s + 5] = 1;
    put_u16_le(&mut data, s + 6, 0x0010);
    put_u64_le(&mut data, s + 8, TEXT_ADDR);

    let s = SYMTAB_OFFSET + 16;
    put_u32_le(&mut data, s, 7);
    data[s + 4] = Symbol::N_UNDF | Symbol::N_EXT;
    data[s + 5] = 0;
    put_u16_le(&mut data, s + 6, 0x0100);
    put_u64_le(&mut data, s + 8, 0);

    data
}

/// A header-only thin image, used for endianness and fat tests.
fn build_minimal_thin(
    is_64: bool,
    big_endian: bool,
    cputype: u32,
    cpusubtype: u32,
    filetype: u32,
) -> Vec<u8> {
    let header_size = if is_64 { 32 } else { 28 };
    let mut data = vec![0u8; header_size];
    let magic = if is_64 {
        MachHeader::MH_MAGIC_64
    } else {
        MachHeader::MH_MAGIC
    };
    put_u32(&mut data, 0, magic, big_endian);
    put_u32(&mut data, 4, cputype, big_endian);
    put_u32(&mut data, 8, cpusubtype, big_endian);
    put_u32(&mut data, 12, filetype, big_endian);
    put_u32(&mut data, 16, 0, big_endian);
    put_u32(&mut data, 20, 0, big_endian);
    put_u32(&mut data, 24, MachHeader::MH_PIE, big_endian);
    if is_64 {
        put_u32(&mut data, 28, 0, big_endian);
    }
    data
}

/// A fat container around the given `(cputype, cpusubtype, image)` entries.
fn build_fat(arches: &[(u32, u32, Vec<u8>)], fat_64: bool, big_endian: bool) -> Vec<u8> {
    let entry_size = if fat_64 { 32 } else { 20 };
    let header_size = 8 + arches.len() * entry_size;
    let mut offsets = Vec::with_capacity(arches.len());
    let mut cursor = align_up(header_size, 0x1000);
    for (_, _, slice) in arches {
        offsets.push(cursor);
        cursor = align_up(cursor + slice.len(), 0x1000);
    }
    let mut data = vec![0u8; cursor];
    let magic = if fat_64 {
        MachO::FAT_MAGIC_64
    } else {
        MachO::FAT_MAGIC
    };
    put_u32(&mut data, 0, magic, big_endian);
    put_u32(&mut data, 4, arches.len() as u32, big_endian);
    for (index, (cputype, cpusubtype, slice)) in arches.iter().enumerate() {
        let o = 8 + index * entry_size;
        put_u32(&mut data, o, *cputype, big_endian);
        put_u32(&mut data, o + 4, *cpusubtype, big_endian);
        if fat_64 {
            put_u64(&mut data, o + 8, offsets[index] as u64, big_endian);
            put_u64(&mut data, o + 16, slice.len() as u64, big_endian);
            put_u32(&mut data, o + 24, 12, big_endian);
            put_u32(&mut data, o + 28, 0x1234_5678, big_endian);
        } else {
            put_u32(&mut data, o + 8, offsets[index] as u32, big_endian);
            put_u32(&mut data, o + 12, slice.len() as u32, big_endian);
            put_u32(&mut data, o + 16, 12, big_endian);
        }
        put_bytes(&mut data, offsets[index], slice);
    }
    data
}

#[test]
fn thin64_header() {
    let data = build_thin64();
    let macho = MachO::parse(&data).unwrap();
    assert!(!macho.is_fat());
    assert!(!macho.is_fat_64());
    assert_eq!(macho.slices().len(), 1);
    assert_eq!(macho.slices()[0].offset, 0);
    assert_eq!(macho.slices()[0].size, FILE_SIZE as u64);

    let thin = macho.thin(0).unwrap();
    assert!(macho.thin(1).is_none());
    assert!(thin.is_64());
    assert!(!thin.is_big_endian());
    assert_eq!(thin.header().magic, MachHeader::MH_MAGIC_64);
    assert_eq!(thin.cpu_type(), MachHeader::CPU_TYPE_X86_64);
    assert_eq!(thin.cpu_subtype(), MachHeader::CPU_SUBTYPE_X86_64_ALL);
    assert_eq!(thin.cpu_name(), "x86_64");
    assert_eq!(thin.cpu_subtype_name(), "all");
    assert_eq!(thin.file_type(), MachHeader::MH_EXECUTE);
    assert_eq!(thin.file_type_name(), "EXECUTE");
    assert_eq!(thin.header().ncmds, NCMDS as u32);
    assert_eq!(thin.header().sizeofcmds, SIZEOFCMDS as u32);
    assert_eq!(thin.commands().len(), NCMDS);
    assert!(thin.has_flag(MachHeader::MH_PIE));
    assert!(thin.has_flag(MachHeader::MH_DYLDLINK));
    assert!(thin.has_flag(MachHeader::MH_TWOLEVEL));
    assert!(!thin.has_flag(MachHeader::MH_BINDATLOAD));
    let names = thin.flag_names();
    assert!(names.contains(&"PIE"));
    assert!(names.contains(&"DYLDLINK"));
    assert!(names.contains(&"TWOLEVEL"));
    assert!(!names.contains(&"BINDATLOAD"));

    let commands = thin.commands();
    assert_eq!(commands[0].cmd, LoadCommand::LC_SEGMENT_64);
    assert_eq!(commands[0].cmdsize, SEGMENT_CMDSIZE as u32);
    assert_eq!(commands[0].offset, HEADER_SIZE);
    assert_eq!(commands[0].name(), "LC_SEGMENT_64");
    assert_eq!(commands[4].cmd, LoadCommand::LC_MAIN);
    assert_eq!(commands[5].cmd, LoadCommand::LC_CODE_SIGNATURE);
    assert_eq!(commands[6].cmd, LoadCommand::LC_RPATH);
    assert_eq!(commands[7].cmd, LoadCommand::LC_BUILD_VERSION);
    assert_eq!(commands[8].cmd, LoadCommand::LC_VERSION_MIN_MACOSX);
    assert_eq!(commands[9].cmd, LoadCommand::LC_LOAD_DYLINKER);
    assert_eq!(commands[10].cmd, LoadCommand::LC_ENCRYPTION_INFO_64);
    assert_eq!(commands[11].cmd, LoadCommand::LC_DYLD_INFO_ONLY);
    assert_eq!(commands[12].cmd, LoadCommand::LC_NOTE);
    assert_eq!(commands[13].cmd, LoadCommand::LC_DYSYMTAB);
    assert_eq!(commands[13].name(), "LC_DYSYMTAB");
}

#[test]
fn segments_and_sections() {
    let data = build_thin64();
    let macho = MachO::parse(&data).unwrap();
    let thin = macho.thin(0).unwrap();

    let segments = thin.segments();
    assert_eq!(segments.len(), 1);
    let segment = &segments[0];
    assert_eq!(segment.segname, "__TEXT");
    assert_eq!(segment.vmaddr, SEGMENT_VMADDR);
    assert_eq!(segment.vmsize, 0x1000);
    assert_eq!(segment.fileoff, 0);
    assert_eq!(segment.filesize, SEGMENT_FILE_SIZE);
    assert_eq!(segment.maxprot, 7);
    assert_eq!(segment.initprot, 5);
    assert_eq!(segment.nsects, 2);
    assert!(segment.is_readable());
    assert!(!segment.is_writable());
    assert!(segment.is_executable());
    assert_eq!(segment.file_range(), Some(0..SEGMENT_FILE_SIZE as usize));
    assert_eq!(thin.segment("__TEXT"), Some(segment));
    assert_eq!(thin.segment("__DATA"), None);

    let sections = thin.sections();
    assert_eq!(sections.len(), 2);
    let text = &sections[0];
    assert_eq!(text.sectname, "__text");
    assert_eq!(text.segname, "__TEXT");
    assert_eq!(text.addr, TEXT_ADDR);
    assert_eq!(text.size, 0x40);
    assert_eq!(text.offset, TEXT_OFFSET as u32);
    assert_eq!(text.align, 4);
    assert_eq!(text.reloff, 0);
    assert_eq!(text.nreloc, 0);
    assert_eq!(text.reserved3, 0);
    assert!(text.is_code());
    assert!(!text.is_zerofill());
    assert_eq!(text.file_range(), Some(TEXT_OFFSET..TEXT_OFFSET + 0x40));

    let cstring = &sections[1];
    assert_eq!(cstring.sectname, "__cstring");
    assert_eq!(cstring.addr, CSTRING_ADDR);
    assert_eq!(cstring.size, 0x20);
    assert_eq!(cstring.offset, CSTRING_OFFSET as u32);
    assert!(cstring.is_cstring());
    assert!(!cstring.is_code());
}

#[test]
fn dylib_uuid_and_entry_point() {
    let data = build_thin64();
    let macho = MachO::parse(&data).unwrap();
    let thin = macho.thin(0).unwrap();

    let dylibs = thin.dylibs();
    assert_eq!(dylibs.len(), 1);
    let dylib = &dylibs[0];
    assert_eq!(dylib.cmd, LoadCommand::LC_LOAD_DYLIB);
    assert_eq!(dylib.name, "/usr/lib/libSystem.B.dylib");
    assert_eq!(dylib.timestamp, DYLIB_TIMESTAMP);
    assert_eq!(dylib.current_version_string(), "1.2.3");
    assert_eq!(dylib.compatibility_version_string(), "1.0.0");
    assert!(!dylib.is_id());

    assert_eq!(thin.uuid(), Some(uuid()));
    assert_eq!(
        thin.uuid_string().as_deref(),
        Some("01020304-0506-0708-090A-0B0C0D0E0F10")
    );

    assert_eq!(thin.entry_point(), Some(ENTRY_OFFSET));
    let main = thin.main_entry().unwrap();
    assert_eq!(main.entryoff, ENTRY_OFFSET);
    assert_eq!(main.stacksize, STACK_SIZE);
}

#[test]
fn symbols_are_parsed() {
    let data = build_thin64();
    let macho = MachO::parse(&data).unwrap();
    let thin = macho.thin(0).unwrap();

    let symtab = thin.symtab().unwrap();
    assert_eq!(symtab.symoff, SYMTAB_OFFSET as u32);
    assert_eq!(symtab.nsyms, 2);
    assert_eq!(symtab.stroff, STRTAB_OFFSET as u32);
    assert_eq!(symtab.strsize, STRING_TABLE.len() as u32);
    assert!(thin.dysymtab().is_some());

    let symbols = thin.symbols();
    assert_eq!(symbols.len(), 2);
    let main = &symbols[0];
    assert_eq!(main.name, "_main");
    assert_eq!(main.n_strx, 1);
    assert_eq!(main.n_type, 0x0F);
    assert_eq!(main.n_sect, 1);
    assert_eq!(main.n_desc, 0x0010);
    assert_eq!(main.n_value, TEXT_ADDR);
    assert!(main.is_external());
    assert!(!main.is_debug());
    assert!(!main.is_undefined());
    assert_eq!(main.type_name(), "N_SECT");

    let helper = &symbols[1];
    assert_eq!(helper.name, "_helper");
    assert_eq!(helper.n_strx, 7);
    assert_eq!(helper.n_type, 0x01);
    assert_eq!(helper.n_sect, 0);
    assert_eq!(helper.n_desc, 0x0100);
    assert_eq!(helper.n_value, 0);
    assert!(helper.is_external());
    assert!(helper.is_undefined());
    assert_eq!(helper.type_name(), "N_UNDF");
}

#[test]
fn code_signature_and_entitlements() {
    let data = build_thin64();
    let macho = MachO::parse(&data).unwrap();
    let thin = macho.thin(0).unwrap();

    let signature = thin.code_signature().unwrap();
    assert_eq!(signature.length as usize, build_signature().len());
    assert_eq!(signature.blobs.len(), 2);
    assert_eq!(signature.blobs[0].slot, SignatureBlob::SLOT_CODE_DIRECTORY);
    assert_eq!(
        signature.blobs[0].magic,
        SignatureBlob::MAGIC_CODE_DIRECTORY
    );
    assert_eq!(signature.blobs[1].slot, SignatureBlob::SLOT_ENTITLEMENTS);
    assert_eq!(
        signature.blobs[1].magic,
        SignatureBlob::MAGIC_EMBEDDED_ENTITLEMENTS
    );
    assert!(signature.has_blob(SignatureBlob::SLOT_CODE_DIRECTORY));
    assert!(signature.has_blob(SignatureBlob::SLOT_ENTITLEMENTS));
    assert!(!signature.has_blob(SignatureBlob::SLOT_INFO));
    assert_eq!(signature.blob(SignatureBlob::SLOT_INFO), None);
    assert_eq!(
        signature
            .blob(SignatureBlob::SLOT_ENTITLEMENTS)
            .unwrap()
            .magic,
        SignatureBlob::MAGIC_EMBEDDED_ENTITLEMENTS
    );
    assert!(!signature.is_adhoc());

    assert_eq!(signature.code_directories.len(), 1);
    let directory: &CodeDirectory = signature.code_directory().unwrap();
    assert_eq!(directory.version, 0x20200);
    assert_eq!(directory.identifier, "com.example.hexcraft");
    assert_eq!(directory.team_id.as_deref(), Some("TEAMID"));
    assert_eq!(directory.hash_type, 1);
    assert_eq!(directory.hash_type_name(), "SHA-1");
    assert_eq!(directory.hash_size, 20);
    assert_eq!(directory.page_size, 4096);
    assert_eq!(directory.code_limit, TEXT_OFFSET as u32);
    assert_eq!(directory.n_special_slots, 1);
    assert_eq!(directory.n_code_slots, 0);
    assert!(!directory.is_adhoc());
    assert!(!directory.has_runtime());

    assert_eq!(thin.entitlements(), Some(ENTITLEMENTS));
    assert!(thin.entitlements().unwrap().contains("app-sandbox"));
}

#[test]
fn rpaths_versions_and_extra_commands() {
    let data = build_thin64();
    let macho = MachO::parse(&data).unwrap();
    let thin = macho.thin(0).unwrap();

    assert_eq!(thin.rpaths().len(), 1);
    assert_eq!(thin.rpaths()[0], "@executable_path/../Frameworks");
    assert_eq!(thin.dylinker(), Some("/usr/lib/dyld"));
    assert_eq!(thin.platform_name(), Some("macOS"));
    assert_eq!(thin.minimum_os_version().as_deref(), Some("13.0.0"));

    let build = &thin.build_versions()[0];
    assert_eq!(build.platform, 1);
    assert_eq!(build.platform_name(), "macOS");
    assert_eq!(build.minos_string(), "13.0.0");
    assert_eq!(build.sdk_string(), "14.1.0");
    assert_eq!(build.tools.len(), 1);
    assert_eq!(build.tools[0].tool, BuildTool::TOOL_LD);
    assert_eq!(build.tools[0].tool_name(), "ld");
    assert_eq!(build.tools[0].version_string(), "1.2.3");

    let version_min = &thin.version_mins()[0];
    assert_eq!(version_min.cmd, LoadCommand::LC_VERSION_MIN_MACOSX);
    assert_eq!(version_min.platform_name(), "macOS");
    assert_eq!(version_min.version_string(), "10.15.0");
    assert_eq!(version_min.sdk_string(), "11.0.0");

    let encryption = thin.encryption_info().unwrap();
    assert_eq!(encryption.cryptoff, CRYPTOFF);
    assert_eq!(encryption.cryptsize, CRYPT_SIZE);
    assert!(encryption.is_encrypted());

    let dyld = thin.dyld_info().unwrap();
    assert_eq!(dyld.rebase_off, TEXT_OFFSET as u32);
    assert_eq!(dyld.rebase_size, 0x10);
    assert_eq!(dyld.export_off, CSTRING_OFFSET as u32);
    assert_eq!(dyld.export_size, 0x10);

    let note = &thin.notes()[0];
    assert_eq!(note.data_owner, "__hexcraft");
    assert_eq!(note.offset, NOTE_OFFSET);
    assert_eq!(note.size, NOTE_SIZE);

    let dysymtab = thin.dysymtab().unwrap();
    assert_eq!(dysymtab.ilocalsym, 0);
    assert_eq!(dysymtab.nlocalsym, 0);
    assert_eq!(dysymtab.nextdefsym, 1);
    assert_eq!(dysymtab.iundefsym, 1);
    assert_eq!(dysymtab.nundefsym, 1);
}

/// A one-segment, one-section 64-bit image whose section starts at 0x200.
fn build_section_image(flags: u32, size: usize) -> Vec<u8> {
    let mut data = vec![0u8; 0x300];
    put_u32_le(&mut data, 0, MachHeader::MH_MAGIC_64);
    put_u32_le(&mut data, 4, MachHeader::CPU_TYPE_X86_64);
    put_u32_le(&mut data, 8, MachHeader::CPU_SUBTYPE_X86_64_ALL);
    put_u32_le(&mut data, 12, MachHeader::MH_OBJECT);
    put_u32_le(&mut data, 16, 1);
    put_u32_le(&mut data, 20, 152);
    let o = HEADER_SIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_SEGMENT_64);
    put_u32_le(&mut data, o + 4, 152);
    put_bytes(&mut data, o + 8, b"__TEXT");
    put_u64_le(&mut data, o + 24, 0x1000);
    put_u64_le(&mut data, o + 32, 0x1000);
    put_u64_le(&mut data, o + 40, 0);
    put_u64_le(&mut data, o + 48, 0x300);
    put_u32_le(&mut data, o + 56, 7);
    put_u32_le(&mut data, o + 60, 5);
    put_u32_le(&mut data, o + 64, 1);
    let section = o + 72;
    put_bytes(&mut data, section, b"__data");
    put_bytes(&mut data, section + 16, b"__TEXT");
    put_u64_le(&mut data, section + 32, 0x1000);
    put_u64_le(&mut data, section + 40, size as u64);
    put_u32_le(&mut data, section + 48, 0x200);
    put_u32_le(&mut data, section + 64, flags);
    for (index, byte) in data[0x200..0x200 + size].iter_mut().enumerate() {
        *byte = (index * 37) as u8;
    }
    data
}

#[test]
fn section_entropy_hints() {
    let data = build_thin64();
    let macho = MachO::parse(&data).unwrap();
    let thin = macho.thin(0).unwrap();
    let hints = thin.section_entropy_hints();
    assert_eq!(hints.len(), 2);
    assert_eq!(hints[0].section_index, 0);
    assert_eq!(hints[0].sectname, "__text");
    assert_eq!(hints[0].segname, "__TEXT");
    assert!(hints[0].executable);
    assert!(!hints[0].zerofill);
    assert_eq!(hints[0].entropy, 0.0);
    assert_eq!(hints[1].sectname, "__cstring");
    assert!(!hints[1].executable);
    assert!(!hints[1].is_high_entropy());

    // 256 distinct bytes give the maximum entropy.
    let data = build_section_image(0, 256);
    let macho = MachO::parse(&data).unwrap();
    let hint = &macho.thin(0).unwrap().section_entropy_hints()[0];
    assert!((hint.entropy - 8.0).abs() < 1e-9);
    assert!(hint.is_high_entropy());
    assert!(hint.looks_compressed_or_encrypted());

    // A zerofill section reads no file data and cannot be hinted as packed.
    let data = build_section_image(Section::S_ZEROFILL, 256);
    let macho = MachO::parse(&data).unwrap();
    let hint = &macho.thin(0).unwrap().section_entropy_hints()[0];
    assert!(hint.zerofill);
    assert_eq!(hint.entropy, 0.0);
    assert!(!hint.looks_compressed_or_encrypted());
}

#[test]
fn big_endian_load_command() {
    let mut data = build_minimal_thin(
        false,
        true,
        MachHeader::CPU_TYPE_POWERPC,
        0,
        MachHeader::MH_OBJECT,
    );
    let header_size = 28;
    let command_size = 24;
    data.resize(header_size + command_size, 0);
    put_u32(&mut data, header_size, LoadCommand::LC_UUID, true);
    put_u32(&mut data, header_size + 4, command_size as u32, true);
    put_bytes(&mut data, header_size + 8, &uuid());
    put_u32(&mut data, 16, 1, true);
    put_u32(&mut data, 20, command_size as u32, true);

    let macho = MachO::parse(&data).unwrap();
    let thin = macho.thin(0).unwrap();
    assert!(thin.is_big_endian());
    assert_eq!(thin.commands().len(), 1);
    assert_eq!(thin.uuid(), Some(uuid()));
    assert_eq!(thin.commands()[0].name(), "LC_UUID");
}

#[test]
fn fat_binary_with_two_slices() {
    let slice64 = build_thin64();
    let slice32 = build_minimal_thin(
        false,
        false,
        MachHeader::CPU_TYPE_ARM,
        MachHeader::CPU_SUBTYPE_ARM_V7,
        MachHeader::MH_DYLIB,
    );
    let data = build_fat(
        &[
            (MachHeader::CPU_TYPE_X86_64, 3, slice64.clone()),
            (MachHeader::CPU_TYPE_ARM, 9, slice32.clone()),
        ],
        false,
        true,
    );
    let macho = MachO::parse(&data).unwrap();
    assert!(macho.is_fat());
    assert!(!macho.is_fat_64());
    let slices = macho.slices();
    assert_eq!(slices.len(), 2);
    assert_eq!(macho.architecture_names(), ["x86_64", "ARM"]);

    assert_eq!(slices[0].cputype, MachHeader::CPU_TYPE_X86_64);
    assert_eq!(slices[0].cpusubtype, 3);
    assert_eq!(slices[0].offset, 0x1000);
    assert_eq!(slices[0].size, slice64.len() as u64);
    assert_eq!(slices[0].align, 12);
    assert_eq!(slices[0].reserved, 0);
    assert_eq!(slices[0].cpu_name(), "x86_64");
    assert!(slices[0].is_64());

    assert_eq!(slices[1].cputype, MachHeader::CPU_TYPE_ARM);
    assert_eq!(slices[1].offset, 0x2000);
    assert_eq!(slices[1].size, slice32.len() as u64);
    assert_eq!(slices[1].cpu_name(), "ARM");
    assert!(!slices[1].is_64());

    let first = macho.thin(0).unwrap();
    assert_eq!(first.cpu_name(), "x86_64");
    assert_eq!(first.entry_point(), Some(ENTRY_OFFSET));
    assert_eq!(first.entitlements(), Some(ENTITLEMENTS));

    let second = macho.thin(1).unwrap();
    assert_eq!(second.cpu_name(), "ARM");
    assert_eq!(second.cpu_subtype_name(), "armv7");
    assert_eq!(second.file_type_name(), "DYLIB");
    assert!(second.commands().is_empty());
    assert!(macho.thin(2).is_none());
}

#[test]
fn thin_magics_in_both_byte_orders() {
    let cases = [
        (false, false, MachHeader::CPU_TYPE_ARM, "ARM"),
        (false, true, MachHeader::CPU_TYPE_POWERPC, "PowerPC"),
        (true, false, MachHeader::CPU_TYPE_X86_64, "x86_64"),
        (true, true, MachHeader::CPU_TYPE_POWERPC64, "PowerPC64"),
    ];
    for (is_64, big_endian, cputype, name) in cases {
        let data = build_minimal_thin(is_64, big_endian, cputype, 0, MachHeader::MH_OBJECT);
        let macho = MachO::parse(&data).unwrap();
        let thin = macho.thin(0).unwrap();
        assert_eq!(thin.is_64(), is_64, "is_64 for {name}");
        assert_eq!(thin.is_big_endian(), big_endian, "endianness for {name}");
        assert_eq!(thin.cpu_name(), name);
        assert_eq!(
            thin.header().magic,
            if is_64 {
                MachHeader::MH_MAGIC_64
            } else {
                MachHeader::MH_MAGIC
            }
        );
        assert!(thin.commands().is_empty());
    }
}

#[test]
fn fat_magics_in_both_byte_orders() {
    let slice = build_minimal_thin(
        false,
        false,
        MachHeader::CPU_TYPE_ARM,
        0,
        MachHeader::MH_OBJECT,
    );
    for (fat_64, big_endian) in [(false, true), (false, false), (true, true), (true, false)] {
        let data = build_fat(
            &[(MachHeader::CPU_TYPE_ARM, 0, slice.clone())],
            fat_64,
            big_endian,
        );
        let macho = MachO::parse(&data).unwrap();
        assert!(macho.is_fat());
        assert_eq!(macho.is_fat_64(), fat_64);
        assert_eq!(macho.slices().len(), 1);
        assert_eq!(macho.slices()[0].offset, 0x1000);
        assert_eq!(
            macho.slices()[0].reserved,
            if fat_64 { 0x1234_5678 } else { 0 }
        );
        assert_eq!(macho.thin(0).unwrap().cpu_name(), "ARM");
    }
}

#[test]
fn rejects_bad_magic() {
    assert_eq!(
        MachO::parse(b"NOTM").unwrap_err(),
        MachOError::BadMagic(u32::from_be_bytes(*b"NOTM"))
    );
    assert!(matches!(
        MachO::parse(b""),
        Err(MachOError::Truncated { .. })
    ));
    assert!(matches!(
        MachO::parse(b"\xFE\xED"),
        Err(MachOError::Truncated { .. })
    ));
}

#[test]
fn rejects_zero_cmdsize() {
    let mut data = build_thin64();
    put_u32_le(&mut data, HEADER_SIZE + 4, 0);
    match MachO::parse(&data) {
        Err(MachOError::BadLoadCommand { index, reason }) => {
            assert_eq!(index, 0);
            assert!(reason.contains("cmdsize"));
        }
        other => panic!("expected a bad first load command, got {other:?}"),
    }
}

#[test]
fn rejects_command_beyond_sizeofcmds() {
    let mut data = build_thin64();
    put_u32_le(&mut data, HEADER_SIZE + 4, SIZEOFCMDS as u32 + 8);
    match MachO::parse(&data) {
        Err(MachOError::BadLoadCommand { index, reason }) => {
            assert_eq!(index, 0);
            assert!(reason.contains("sizeofcmds"));
        }
        other => panic!("expected a command beyond sizeofcmds, got {other:?}"),
    }
}

#[test]
fn rejects_misaligned_cmdsize() {
    let mut data = build_thin64();
    put_u32_le(&mut data, HEADER_SIZE + 4, 20);
    match MachO::parse(&data) {
        Err(MachOError::BadLoadCommand { index, reason }) => {
            assert_eq!(index, 0);
            assert!(reason.contains("aligned"));
        }
        other => panic!("expected an unaligned command, got {other:?}"),
    }
}

#[test]
fn rejects_truncated_input() {
    let data = build_thin64();
    assert!(matches!(
        MachO::parse(&data[..20]),
        Err(MachOError::Truncated { .. })
    ));
    assert!(matches!(
        MachO::parse(&data[..HEADER_SIZE + 8]),
        Err(MachOError::Truncated { .. })
    ));
    // A header that claims more load commands than the file holds.
    let mut short = data[..HEADER_SIZE + 16].to_vec();
    put_u32_le(&mut short, 20, SIZEOFCMDS as u32);
    assert!(matches!(
        MachO::parse(&short),
        Err(MachOError::Truncated { .. })
    ));
}

#[test]
fn rejects_fat_slice_out_of_bounds() {
    let slice = build_minimal_thin(
        false,
        false,
        MachHeader::CPU_TYPE_ARM,
        0,
        MachHeader::MH_OBJECT,
    );
    let mut data = build_fat(&[(MachHeader::CPU_TYPE_ARM, 0, slice)], false, true);
    // fat_arch[0].offset, at 8 + 8.
    put_u32(&mut data, 16, 0xFFFF_F000, true);
    assert_eq!(
        MachO::parse(&data).unwrap_err(),
        MachOError::FatArchBeyondFile(0)
    );
}

#[test]
fn rejects_symbol_table_beyond_file() {
    let mut data = build_thin64();
    // LC_SYMTAB is the second command, after the segment.
    let symtab = HEADER_SIZE + SEGMENT_CMDSIZE;
    put_u32_le(&mut data, symtab + 8, (FILE_SIZE - 8) as u32);
    assert_eq!(
        MachO::parse(&data).unwrap_err(),
        MachOError::SymbolTableBeyondFile
    );
}

// ---------------------------------------------------------------------------
// dyld shared cache
// ---------------------------------------------------------------------------

const DYD_MAPPING_OFFSET: usize = 0x200;
const DYD_SLIDE_TABLE_OFFSET: usize = 0x300;
const DYD_SLIDE_INFO_OFFSET: usize = 0x400;
const DYD_IMAGES_OFFSET: usize = 0x800;
const DYD_PATH_OFFSET: usize = 0x900;
const DYD_TEXT_INFO_OFFSET: usize = 0xA00;
const DYD_SUBCACHE_OFFSET: usize = 0xB00;
const DYD_IMAGE1_OFFSET: usize = 0x1000;
const DYD_IMAGE2_OFFSET: usize = 0x3000;
const DYD_LINKEDIT_OFFSET: usize = 0x5000;
const DYD_LOCAL_SYMBOLS_OFFSET: usize = 0x10000;
const DYD_LOCAL_SYMBOLS_SIZE: usize = 0x220;
const DYD_SIGNATURE_OFFSET: usize = 0x10800;
const DYD_FILE_SIZE: usize = 0x11000;

const DYD_BASE: u64 = 0x1_8000_0000;
const DYD_IMAGE1_ADDRESS: u64 = DYD_BASE + 0x1000;
const DYD_IMAGE2_ADDRESS: u64 = DYD_BASE + 0x3000;
const DYD_IMAGE1_DATA_ADDRESS: u64 = DYD_BASE + 0x2000;
const DYD_IMAGE1_LINKEDIT_ADDRESS: u64 = DYD_BASE + 0x5000;
const DYD_IMAGE1_PATH: &str = "/usr/lib/libfirst.dylib";
const DYD_IMAGE2_PATH: &str = "/usr/lib/libsecond.dylib";
const DYD_IMAGE1_MOD_TIME: u64 = 0x1122_3344_5566_7788;
const DYD_IMAGE1_INODE: u64 = 42;
const DYD_IMAGE1_SYMOFF: u32 = 0x5100;
const DYD_IMAGE1_STROFF: u32 = 0x5200;
const DYD_IMAGE1_SIGOFF: u32 = 0x5300;
const DYD_IMAGE1_REBASE_OFF: u32 = 0x5480;
const DYD_IMAGE1_EXPORT_OFF: u32 = 0x5490;
const DYD_IMAGE1_ENTRY: u64 = 0x1400;

fn uuid_pattern(start: u8) -> [u8; 16] {
    let mut value = [0u8; 16];
    for (index, byte) in value.iter_mut().enumerate() {
        *byte = start.wrapping_add(index as u8);
    }
    value
}

fn write_dyld_image1(data: &mut [u8]) {
    let o = DYD_IMAGE1_OFFSET;
    put_u32_le(data, o, MachHeader::MH_MAGIC_64);
    put_u32_le(data, o + 4, MachHeader::CPU_TYPE_ARM64);
    put_u32_le(data, o + 8, MachHeader::CPU_SUBTYPE_ARM64E);
    put_u32_le(data, o + 12, MachHeader::MH_DYLIB);
    put_u32_le(data, o + 16, 7);
    let sizeofcmds = 152 + 152 + 72 + 24 + 16 + 48 + 24;
    put_u32_le(data, o + 20, sizeofcmds);
    put_u32_le(
        data,
        o + 24,
        MachHeader::MH_DYLDLINK | MachHeader::MH_DYLIB_IN_CACHE,
    );
    put_u32_le(data, o + 28, 0);

    let mut command = o + 32;

    // __TEXT with one section.
    put_u32_le(data, command, LoadCommand::LC_SEGMENT_64);
    put_u32_le(data, command + 4, 152);
    put_bytes(data, command + 8, b"__TEXT");
    put_u64_le(data, command + 24, DYD_IMAGE1_ADDRESS);
    put_u64_le(data, command + 32, 0x1000);
    put_u64_le(data, command + 40, DYD_IMAGE1_OFFSET as u64);
    put_u64_le(data, command + 48, 0x1000);
    put_u32_le(data, command + 56, 7);
    put_u32_le(data, command + 60, 5);
    put_u32_le(data, command + 64, 1);
    put_u32_le(data, command + 68, 0);
    let section = command + 72;
    put_bytes(data, section, b"__text");
    put_bytes(data, section + 16, b"__TEXT");
    put_u64_le(data, section + 32, DYD_IMAGE1_ADDRESS + 0x300);
    put_u64_le(data, section + 40, 0x40);
    put_u32_le(data, section + 48, (DYD_IMAGE1_OFFSET + 0x300) as u32);
    put_u32_le(data, section + 52, 2);
    put_u32_le(data, section + 64, Section::S_ATTR_PURE_INSTRUCTIONS);
    command += 152;

    // __DATA with one section.
    put_u32_le(data, command, LoadCommand::LC_SEGMENT_64);
    put_u32_le(data, command + 4, 152);
    put_bytes(data, command + 8, b"__DATA");
    put_u64_le(data, command + 24, DYD_IMAGE1_DATA_ADDRESS);
    put_u64_le(data, command + 32, 0x1000);
    put_u64_le(data, command + 40, 0x2000);
    put_u64_le(data, command + 48, 0x1000);
    put_u32_le(data, command + 56, 3);
    put_u32_le(data, command + 60, 3);
    put_u32_le(data, command + 64, 1);
    put_u32_le(data, command + 68, 0);
    let section = command + 72;
    put_bytes(data, section, b"__data");
    put_bytes(data, section + 16, b"__DATA");
    put_u64_le(data, section + 32, DYD_IMAGE1_DATA_ADDRESS);
    put_u64_le(data, section + 40, 0x20);
    put_u32_le(data, section + 48, 0x2000);
    put_u32_le(data, section + 52, 2);
    command += 152;

    // __LINKEDIT.
    put_u32_le(data, command, LoadCommand::LC_SEGMENT_64);
    put_u32_le(data, command + 4, 72);
    put_bytes(data, command + 8, b"__LINKEDIT");
    put_u64_le(data, command + 24, DYD_IMAGE1_LINKEDIT_ADDRESS);
    put_u64_le(data, command + 32, 0x2000);
    put_u64_le(data, command + 40, DYD_LINKEDIT_OFFSET as u64);
    put_u64_le(data, command + 48, 0x2000);
    put_u32_le(data, command + 56, 1);
    put_u32_le(data, command + 60, 1);
    command += 72;

    // LC_SYMTAB.
    put_u32_le(data, command, LoadCommand::LC_SYMTAB);
    put_u32_le(data, command + 4, 24);
    put_u32_le(data, command + 8, DYD_IMAGE1_SYMOFF);
    put_u32_le(data, command + 12, 1);
    put_u32_le(data, command + 16, DYD_IMAGE1_STROFF);
    put_u32_le(data, command + 20, 0x20);
    command += 24;

    // LC_CODE_SIGNATURE.
    put_u32_le(data, command, LoadCommand::LC_CODE_SIGNATURE);
    put_u32_le(data, command + 4, 16);
    put_u32_le(data, command + 8, DYD_IMAGE1_SIGOFF);
    put_u32_le(data, command + 12, build_signature().len() as u32);
    command += 16;

    // LC_DYLD_INFO_ONLY.
    put_u32_le(data, command, LoadCommand::LC_DYLD_INFO_ONLY);
    put_u32_le(data, command + 4, 48);
    put_u32_le(data, command + 8, DYD_IMAGE1_REBASE_OFF);
    put_u32_le(data, command + 12, 0x10);
    put_u32_le(data, command + 40, DYD_IMAGE1_EXPORT_OFF);
    put_u32_le(data, command + 44, 0x10);
    command += 48;

    // LC_MAIN.
    put_u32_le(data, command, LoadCommand::LC_MAIN);
    put_u32_le(data, command + 4, 24);
    put_u64_le(data, command + 8, DYD_IMAGE1_ENTRY);
    put_u64_le(data, command + 16, 0x1_0000);

    // Section contents.
    data[DYD_IMAGE1_OFFSET + 0x300..DYD_IMAGE1_OFFSET + 0x340].fill(0x90);
    data[0x2000..0x2020].fill(0x5A);

    // Linkedit data: symbol table, string pool, signature, dyld info.
    put_u32_le(data, DYD_IMAGE1_SYMOFF as usize, 1);
    data[DYD_IMAGE1_SYMOFF as usize + 4] = Symbol::N_SECT;
    data[DYD_IMAGE1_SYMOFF as usize + 5] = 1;
    put_u16_le(data, DYD_IMAGE1_SYMOFF as usize + 6, 0);
    put_u64_le(
        data,
        DYD_IMAGE1_SYMOFF as usize + 8,
        DYD_IMAGE1_ADDRESS + 0x300,
    );
    put_bytes(data, DYD_IMAGE1_STROFF as usize, b"\0_image_symbol\0");
    let signature = build_signature();
    put_bytes(data, DYD_IMAGE1_SIGOFF as usize, &signature);
    put_bytes(data, DYD_IMAGE1_REBASE_OFF as usize, &[0x11; 0x10]);
    put_bytes(data, DYD_IMAGE1_EXPORT_OFF as usize, &[0x22; 0x10]);
}

fn write_dyld_image2(data: &mut [u8]) {
    let o = DYD_IMAGE2_OFFSET;
    put_u32_le(data, o, MachHeader::MH_MAGIC_64);
    put_u32_le(data, o + 4, MachHeader::CPU_TYPE_ARM64);
    put_u32_le(data, o + 8, MachHeader::CPU_SUBTYPE_ARM64E);
    put_u32_le(data, o + 12, MachHeader::MH_DYLIB);
    put_u32_le(data, o + 16, 1);
    put_u32_le(data, o + 20, 72);
    put_u32_le(
        data,
        o + 24,
        MachHeader::MH_DYLDLINK | MachHeader::MH_DYLIB_IN_CACHE,
    );
    put_u32_le(data, o + 28, 0);
    put_u32_le(data, o + 32, LoadCommand::LC_SEGMENT_64);
    put_u32_le(data, o + 36, 72);
    put_bytes(data, o + 40, b"__TEXT");
    put_u64_le(data, o + 56, DYD_IMAGE2_ADDRESS);
    put_u64_le(data, o + 64, 0x1000);
    put_u64_le(data, o + 72, DYD_IMAGE2_OFFSET as u64);
    put_u64_le(data, o + 80, 0x1000);
    put_u32_le(data, o + 88, 7);
    put_u32_le(data, o + 92, 5);
}

/// A synthetic cache: two images, mappings and slide info, text info, a
/// subcache entry and a local symbols chunk.
fn build_dyld_cache() -> Vec<u8> {
    let signature = build_signature();
    let mut data = vec![0u8; DYD_FILE_SIZE];
    put_bytes(&mut data, 0, b"dyld_v1   arm64e");

    put_u32_le(&mut data, 0x10, DYD_MAPPING_OFFSET as u32);
    put_u32_le(&mut data, 0x14, 2);
    put_u64_le(&mut data, 0x20, DYD_BASE);
    put_u64_le(&mut data, 0x28, DYD_SIGNATURE_OFFSET as u64);
    put_u64_le(&mut data, 0x30, signature.len() as u64);
    put_u64_le(&mut data, 0x48, DYD_LOCAL_SYMBOLS_OFFSET as u64);
    put_u64_le(&mut data, 0x50, DYD_LOCAL_SYMBOLS_SIZE as u64);
    put_bytes(&mut data, 0x58, &uuid_pattern(0xA0));
    put_u64_le(&mut data, 0x68, 2);
    put_u64_le(&mut data, 0x88, DYD_TEXT_INFO_OFFSET as u64);
    put_u64_le(&mut data, 0x90, 2);
    put_u32_le(&mut data, 0xD8, 2);
    put_u32_le(&mut data, 0xDC, 1 | (1 << 11));
    put_u64_le(&mut data, 0xE0, DYD_BASE);
    put_u64_le(&mut data, 0xE8, 0x8000);
    put_u64_le(&mut data, 0xF0, 0x1_0000);
    put_u32_le(&mut data, 0x138, DYD_SLIDE_TABLE_OFFSET as u32);
    put_u32_le(&mut data, 0x13C, 2);
    put_u32_le(&mut data, 0x16C, 0x000D_0000);
    put_u32_le(&mut data, 0x188, DYD_SUBCACHE_OFFSET as u32);
    put_u32_le(&mut data, 0x18C, 1);
    put_bytes(&mut data, 0x190, &uuid_pattern(0xB0));
    put_u32_le(&mut data, 0x1C0, DYD_IMAGES_OFFSET as u32);
    put_u32_le(&mut data, 0x1C4, 2);
    put_u32_le(&mut data, 0x1C8, 1);

    // Mapping info.
    put_u64_le(&mut data, DYD_MAPPING_OFFSET, DYD_BASE);
    put_u64_le(&mut data, DYD_MAPPING_OFFSET + 8, 0x4000);
    put_u64_le(&mut data, DYD_MAPPING_OFFSET + 16, 0);
    put_u32_le(&mut data, DYD_MAPPING_OFFSET + 24, 7);
    put_u32_le(&mut data, DYD_MAPPING_OFFSET + 28, 5);
    let second = DYD_MAPPING_OFFSET + 32;
    put_u64_le(&mut data, second, DYD_BASE + 0x4000);
    put_u64_le(&mut data, second + 8, 0x4000);
    put_u64_le(&mut data, second + 16, 0x4000);
    put_u32_le(&mut data, second + 24, 3);
    put_u32_le(&mut data, second + 28, 3);

    // Mapping and slide info.
    let first = DYD_SLIDE_TABLE_OFFSET;
    put_u64_le(&mut data, first, DYD_BASE);
    put_u64_le(&mut data, first + 8, 0x4000);
    put_u64_le(&mut data, first + 16, 0);
    put_u32_le(&mut data, first + 48, 7);
    put_u32_le(&mut data, first + 52, 5);
    let second = DYD_SLIDE_TABLE_OFFSET + 56;
    put_u64_le(&mut data, second, DYD_BASE + 0x4000);
    put_u64_le(&mut data, second + 8, 0x4000);
    put_u64_le(&mut data, second + 16, 0x4000);
    put_u64_le(&mut data, second + 24, DYD_SLIDE_INFO_OFFSET as u64);
    put_u64_le(&mut data, second + 32, 0x40);
    put_u64_le(&mut data, second + 40, 2);
    put_u32_le(&mut data, second + 48, 3);
    put_u32_le(&mut data, second + 52, 3);

    // Slide info version 2.
    let slide = DYD_SLIDE_INFO_OFFSET;
    put_u32_le(&mut data, slide, 2);
    put_u32_le(&mut data, slide + 4, 0x1000);
    put_u32_le(&mut data, slide + 8, 0x28);
    put_u32_le(&mut data, slide + 12, 4);
    put_u32_le(&mut data, slide + 16, 0x30);
    put_u32_le(&mut data, slide + 20, 2);
    put_u64_le(&mut data, slide + 24, 0xFFFF_0000);
    put_u64_le(&mut data, slide + 32, DYD_BASE);

    // Image info.
    let image = DYD_IMAGES_OFFSET;
    put_u64_le(&mut data, image, DYD_IMAGE1_ADDRESS);
    put_u64_le(&mut data, image + 8, DYD_IMAGE1_MOD_TIME);
    put_u64_le(&mut data, image + 16, DYD_IMAGE1_INODE);
    put_u32_le(&mut data, image + 24, DYD_PATH_OFFSET as u32);
    put_u32_le(&mut data, image + 28, 0);
    let image = DYD_IMAGES_OFFSET + 32;
    put_u64_le(&mut data, image, DYD_IMAGE2_ADDRESS);
    put_u64_le(&mut data, image + 8, 0);
    put_u64_le(&mut data, image + 16, 43);
    put_u32_le(
        &mut data,
        image + 24,
        (DYD_PATH_OFFSET + DYD_IMAGE1_PATH.len() + 1) as u32,
    );
    put_u32_le(&mut data, image + 28, 0);
    put_bytes(&mut data, DYD_PATH_OFFSET, DYD_IMAGE1_PATH.as_bytes());
    put_bytes(
        &mut data,
        DYD_PATH_OFFSET + DYD_IMAGE1_PATH.len() + 1,
        DYD_IMAGE2_PATH.as_bytes(),
    );

    // Image text info.
    let text = DYD_TEXT_INFO_OFFSET;
    put_bytes(&mut data, text, &uuid_pattern(0xC0));
    put_u64_le(&mut data, text + 16, DYD_IMAGE1_ADDRESS);
    put_u32_le(&mut data, text + 24, 0x1000);
    put_u32_le(&mut data, text + 28, DYD_PATH_OFFSET as u32);
    let text = DYD_TEXT_INFO_OFFSET + 32;
    put_bytes(&mut data, text, &uuid_pattern(0xD0));
    put_u64_le(&mut data, text + 16, DYD_IMAGE2_ADDRESS);
    put_u32_le(&mut data, text + 24, 0x1000);
    put_u32_le(
        &mut data,
        text + 28,
        (DYD_PATH_OFFSET + DYD_IMAGE1_PATH.len() + 1) as u32,
    );

    // Subcache entry.
    let subcache = DYD_SUBCACHE_OFFSET;
    put_bytes(&mut data, subcache, &uuid_pattern(0xE0));
    put_u64_le(&mut data, subcache + 16, 0x8000);
    put_bytes(&mut data, subcache + 24, b".symbols");

    write_dyld_image1(&mut data);
    write_dyld_image2(&mut data);

    // Local symbols: one 64-bit entry for image 1.
    let local = DYD_LOCAL_SYMBOLS_OFFSET;
    put_u32_le(&mut data, local, 0x100);
    put_u32_le(&mut data, local + 4, 1);
    put_u32_le(&mut data, local + 8, 0x200);
    put_u32_le(&mut data, local + 12, 0x20);
    put_u32_le(&mut data, local + 16, 0x18);
    put_u32_le(&mut data, local + 20, 1);
    put_u64_le(&mut data, local + 0x18, DYD_IMAGE1_ADDRESS - DYD_BASE);
    put_u32_le(&mut data, local + 0x20, 0);
    put_u32_le(&mut data, local + 0x24, 1);
    put_u32_le(&mut data, local + 0x100, 1);
    data[local + 0x104] = Symbol::N_SECT;
    data[local + 0x105] = 1;
    put_u64_le(&mut data, local + 0x108, DYD_IMAGE1_ADDRESS + 0x100);
    put_bytes(&mut data, local + 0x200, b"\0_cache_local\0");

    put_bytes(&mut data, DYD_SIGNATURE_OFFSET, &signature);
    data
}

/// A symbols subcache on its own: a header and a local symbols chunk.
fn build_dyld_symbols_cache() -> Vec<u8> {
    let mut data = vec![0u8; 0x400];
    put_bytes(&mut data, 0, b"dyld_v1   arm64e");
    put_u32_le(&mut data, 0x10, 0x200);
    put_u32_le(&mut data, 0x14, 0);
    put_u64_le(&mut data, 0x48, 0x200);
    put_u64_le(&mut data, 0x50, 0x200);
    put_u32_le(&mut data, 0x200, 0x40);
    put_u32_le(&mut data, 0x204, 1);
    put_u32_le(&mut data, 0x208, 0x50);
    put_u32_le(&mut data, 0x20C, 0x20);
    put_u32_le(&mut data, 0x210, 0x18);
    put_u32_le(&mut data, 0x214, 1);
    put_u64_le(&mut data, 0x218, 0x1000);
    put_u32_le(&mut data, 0x220, 0);
    put_u32_le(&mut data, 0x224, 1);
    put_u32_le(&mut data, 0x240, 1);
    data[0x244] = Symbol::N_SECT;
    data[0x245] = 1;
    put_u64_le(&mut data, 0x248, 0x1_8000_0100);
    put_bytes(&mut data, 0x250, b"\0_subcache_local\0");
    data
}

#[test]
fn dyld_cache_header_and_mappings() {
    let data = build_dyld_cache();
    let cache = DyldCache::parse(&data).unwrap();
    assert_eq!(cache.architecture(), "arm64e");
    assert!(cache.is_arm64e());
    assert_eq!(cache.magic(), *b"dyld_v1   arm64e");

    let header = cache.header();
    assert_eq!(header.mapping_offset, DYD_MAPPING_OFFSET as u32);
    assert_eq!(header.mapping_count, 2);
    assert_eq!(header.images_offset, DYD_IMAGES_OFFSET as u32);
    assert_eq!(header.images_count, 2);
    assert_eq!(header.images_offset_old, 0);
    assert_eq!(header.images_count_old, 0);
    assert_eq!(header.platform, 2);
    assert_eq!(cache.platform(), 2);
    assert_eq!(cache.platform_name(), "iOS");
    assert_eq!(header.uuid, uuid_pattern(0xA0));
    assert_eq!(cache.uuid(), uuid_pattern(0xA0));
    assert_eq!(cache.uuid_string(), "A0A1A2A3-A4A5-A6A7-A8A9-AAABACADAEAF");
    assert_eq!(header.cache_type, 2);
    assert_eq!(header.format_version, 1);
    assert!(header.built_from_chained_fixups);
    assert!(!header.simulator);
    assert!(!header.dylibs_expected_on_disk);
    assert_eq!(header.shared_region_start, DYD_BASE);
    assert_eq!(header.shared_region_size, 0x8000);
    assert_eq!(header.max_slide, 0x1_0000);
    assert_eq!(header.mapping_with_slide_count, 2);
    assert_eq!(header.sub_cache_array_count, 1);
    assert!(header.has_symbol_file());
    assert_eq!(cache.base_address(), Some(DYD_BASE));

    let mappings = cache.mappings();
    assert_eq!(mappings.len(), 2);
    assert_eq!(mappings[0].address, DYD_BASE);
    assert_eq!(mappings[0].size, 0x4000);
    assert_eq!(mappings[0].file_offset, 0);
    assert_eq!(mappings[0].max_protection, 7);
    assert_eq!(mappings[0].init_protection, 5);
    assert!(mappings[0].is_executable());
    assert!(!mappings[0].is_writable());
    assert!(mappings[0].contains_address(DYD_BASE + 0x100));
    assert!(!mappings[0].contains_address(DYD_BASE + 0x4000));
    assert_eq!(mappings[0].file_range(), Some(0..0x4000));
    assert_eq!(mappings[1].file_offset, 0x4000);
    assert_eq!(mappings[1].slide_info_offset, DYD_SLIDE_INFO_OFFSET as u64);
    assert_eq!(mappings[1].slide_info_size, 0x40);
    assert_eq!(mappings[1].flags, 2);

    let slide = cache.slide_info().unwrap();
    assert_eq!(slide.version, 2);
    assert_eq!(slide.page_size, 0x1000);
    assert_eq!(slide.page_starts_count, 4);
    assert_eq!(slide.page_extras_count, 2);
    assert_eq!(slide.delta_mask, 0xFFFF_0000);
    assert_eq!(slide.delta_shift, 14);
    assert_eq!(slide.value_add, DYD_BASE);
    assert!(!slide.is_authenticated());
    assert_eq!(slide.file_offset, DYD_SLIDE_INFO_OFFSET as u64);

    assert_eq!(
        cache.address_to_file_offset(DYD_BASE + 0x1000),
        Some(0x1000)
    );
    assert_eq!(
        cache.address_to_file_offset(DYD_BASE + 0x4000),
        Some(0x4000)
    );
    assert_eq!(cache.address_to_file_offset(DYD_BASE + 0x8000), None);
    assert_eq!(
        cache.file_offset_to_address(0x4000),
        Some(DYD_BASE + 0x4000)
    );
    assert_eq!(cache.file_offset_to_address(0x8000), None);
}

#[test]
fn dyld_cache_images_and_text_info() {
    let data = build_dyld_cache();
    let cache = DyldCache::parse(&data).unwrap();
    let images = cache.images();
    assert_eq!(images.len(), 2);
    assert_eq!(images[0].address, DYD_IMAGE1_ADDRESS);
    assert_eq!(images[0].mod_time, DYD_IMAGE1_MOD_TIME);
    assert_eq!(images[0].inode, DYD_IMAGE1_INODE);
    assert_eq!(images[0].path_offset, DYD_PATH_OFFSET as u32);
    assert_eq!(images[0].pad, 0);
    assert_eq!(images[0].path, DYD_IMAGE1_PATH);
    assert_eq!(images[1].address, DYD_IMAGE2_ADDRESS);
    assert_eq!(images[1].path, DYD_IMAGE2_PATH);

    let image = cache.image(DYD_IMAGE1_PATH).unwrap();
    assert_eq!(image.address, DYD_IMAGE1_ADDRESS);
    assert_eq!(
        cache.image_by_address(DYD_IMAGE2_ADDRESS).unwrap().path,
        DYD_IMAGE2_PATH
    );
    assert_eq!(cache.image_index(DYD_IMAGE2_PATH), Some(1));
    assert!(cache.image("/usr/lib/missing.dylib").is_none());
    assert_eq!(
        cache.image_file_offset(DYD_IMAGE1_PATH),
        Some(DYD_IMAGE1_OFFSET as u64)
    );
    assert_eq!(cache.image_vm_offset(DYD_IMAGE1_PATH), Some(0x1000));

    let texts = cache.image_texts();
    assert_eq!(texts.len(), 2);
    assert_eq!(texts[0].load_address, DYD_IMAGE1_ADDRESS);
    assert_eq!(texts[0].text_segment_size, 0x1000);
    assert_eq!(texts[0].path, DYD_IMAGE1_PATH);
    assert_eq!(texts[0].uuid, uuid_pattern(0xC0));
    assert_eq!(
        texts[0].uuid_string(),
        "C0C1C2C3-C4C5-C6C7-C8C9-CACBCCCDCECF"
    );
    assert_eq!(
        cache.text_info(DYD_IMAGE2_PATH).unwrap().load_address,
        DYD_IMAGE2_ADDRESS
    );

    assert_eq!(cache.subcaches().len(), 1);
    let symbols = cache.symbols_subcache().unwrap();
    assert_eq!(symbols.uuid, uuid_pattern(0xE0));
    assert_eq!(symbols.vm_offset, 0x8000);
    assert_eq!(symbols.file_suffix, ".symbols");
    assert_eq!(symbols.kind(), DyldSubcacheKind::Symbols);
    assert!(symbols.is_symbols());
    assert_eq!(
        symbols.uuid_string(),
        "E0E1E2E3-E4E5-E6E7-E8E9-EAEBECEDEEEF"
    );
}

#[test]
fn dyld_cache_image_segments() {
    let data = build_dyld_cache();
    let cache = DyldCache::parse(&data).unwrap();
    let segments = cache.image_segments(DYD_IMAGE1_PATH).unwrap();
    assert_eq!(segments.segments.len(), 3);

    let text = segments.text().unwrap();
    assert_eq!(text.segname, "__TEXT");
    assert_eq!(text.vmaddr, DYD_IMAGE1_ADDRESS);
    assert_eq!(text.vmsize, 0x1000);
    assert_eq!(text.file_offset, DYD_IMAGE1_OFFSET as u64);
    assert_eq!(text.file_size, 0x1000);
    assert_eq!(text.init_protection, 5);
    assert_eq!(
        text.file_range(),
        Some(DYD_IMAGE1_OFFSET..DYD_IMAGE1_OFFSET + 0x1000)
    );

    let data_segment = segments.data().unwrap();
    assert_eq!(data_segment.vmaddr, DYD_IMAGE1_DATA_ADDRESS);
    assert_eq!(data_segment.file_offset, 0x2000);

    let linkedit = segments.linkedit().unwrap();
    assert_eq!(linkedit.vmaddr, DYD_IMAGE1_LINKEDIT_ADDRESS);
    assert_eq!(linkedit.file_offset, DYD_LINKEDIT_OFFSET as u64);
    assert_eq!(
        linkedit.file_range(),
        Some(DYD_LINKEDIT_OFFSET..DYD_LINKEDIT_OFFSET + 0x2000)
    );
    assert!(cache.image_segments("/usr/lib/missing.dylib").is_none());
}

#[test]
fn dyld_cache_code_signatures() {
    let data = build_dyld_cache();
    let cache = DyldCache::parse(&data).unwrap();
    assert_eq!(
        cache.code_signature_range(),
        Some(DYD_SIGNATURE_OFFSET..DYD_SIGNATURE_OFFSET + build_signature().len())
    );
    assert_eq!(
        cache.code_signature().unwrap().len(),
        build_signature().len()
    );
    let signature = cache.code_signature_superblob().unwrap();
    assert_eq!(signature.blobs.len(), 2);
    assert!(signature.has_blob(SignatureBlob::SLOT_CODE_DIRECTORY));

    let image = cache.image_code_signature(DYD_IMAGE1_PATH).unwrap();
    assert_eq!(image.data_offset, DYD_IMAGE1_SIGOFF);
    assert_eq!(image.data_size, build_signature().len() as u32);
    assert!(image.in_cache);
    assert!(cache.has_code_signature(DYD_IMAGE1_PATH));
    assert!(!cache.has_code_signature(DYD_IMAGE2_PATH));
    assert!(cache.image_code_signature(DYD_IMAGE2_PATH).is_none());
}

#[test]
fn dyld_cache_local_symbols() {
    let data = build_dyld_cache();
    let cache = DyldCache::parse(&data).unwrap();
    let local = cache.local_symbols().unwrap();
    assert_eq!(local.info.nlist_count, 1);
    assert_eq!(local.info.entries_count, 1);
    assert!(local.entries_are_64());
    assert_eq!(local.nlist_entry_size(), 16);
    assert_eq!(local.entries[0].dylib_offset, 0x1000);
    assert_eq!(local.entries[0].nlist_start_index, 0);
    assert_eq!(local.entries[0].nlist_count, 1);
    assert_eq!(local.entry_for_dylib_offset(0x1000).unwrap().nlist_count, 1);
    assert!(local.entry_for_dylib_offset(0x2000).is_none());

    let symbols = cache.image_symbols(DYD_IMAGE1_PATH);
    assert_eq!(symbols.len(), 1);
    assert_eq!(symbols[0].name, "_cache_local");
    assert_eq!(symbols[0].n_value, DYD_IMAGE1_ADDRESS + 0x100);
    assert!(cache.image_symbols(DYD_IMAGE2_PATH).is_empty());
}

#[test]
fn dyld_cache_symbols_subcache_is_parsed_separately() {
    let main_data = build_dyld_cache();
    let main = DyldCache::parse(&main_data).unwrap();
    let symbols_data = build_dyld_symbols_cache();
    let symbols = DyldCache::parse(&symbols_data).unwrap();
    assert!(symbols.images().is_empty());
    assert!(symbols.local_symbols().unwrap().entries_are_64());
    assert_eq!(
        symbols.local_symbols().unwrap().entries[0].dylib_offset,
        0x1000
    );

    let found = main.symbols_for_image_in(&symbols, DYD_IMAGE1_PATH);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "_subcache_local");
    assert!(
        main.symbols_for_image_in(&symbols, DYD_IMAGE2_PATH)
            .is_empty()
    );
}

#[test]
fn dyld_cache_extracts_an_image() {
    let data = build_dyld_cache();
    let cache = DyldCache::parse(&data).unwrap();
    let extracted = cache.extract_image(DYD_IMAGE1_PATH).unwrap();
    assert_eq!(extracted.path, DYD_IMAGE1_PATH);
    assert_eq!(extracted.address, DYD_IMAGE1_ADDRESS);
    assert_eq!(extracted.base_address, DYD_IMAGE1_ADDRESS);
    assert_eq!(extracted.bytes.len(), 0x6000);
    assert!(!extracted.notes.iter().any(|note| note.contains("dropped")));
    assert!(
        extracted
            .notes
            .iter()
            .any(|note| note.contains("opcodes are not rebased"))
    );

    let thin = ThinMachO::parse(&extracted.bytes).unwrap();
    assert!(!thin.has_flag(MachHeader::MH_DYLIB_IN_CACHE));
    assert!(thin.has_flag(MachHeader::MH_DYLDLINK));

    let text = thin.segment("__TEXT").unwrap();
    assert_eq!(text.vmaddr, 0);
    assert_eq!(text.fileoff, 0);
    assert_eq!(text.filesize, 0x1000);
    let data_segment = thin.segment("__DATA").unwrap();
    assert_eq!(data_segment.vmaddr, 0x1000);
    assert_eq!(data_segment.fileoff, 0x1000);
    let linkedit = thin.segment("__LINKEDIT").unwrap();
    assert_eq!(linkedit.vmaddr, 0x4000);
    assert_eq!(linkedit.fileoff, 0x4000);
    assert_eq!(linkedit.filesize, 0x2000);

    let sections = thin.sections();
    assert_eq!(sections[0].addr, 0x300);
    assert_eq!(sections[0].offset, 0x300);
    assert_eq!(sections[1].addr, 0x1000);
    assert_eq!(sections[1].offset, 0x1000);

    let symtab = thin.symtab().unwrap();
    assert_eq!(symtab.symoff, 0x4100);
    assert_eq!(symtab.stroff, 0x4200);
    let symbols = thin.symbols();
    assert_eq!(symbols.len(), 1);
    assert_eq!(symbols[0].name, "_image_symbol");
    assert_eq!(symbols[0].n_value, 0x300);

    assert_eq!(thin.entry_point(), Some(0x400));
    let signature = thin.code_signature().unwrap();
    assert_eq!(signature.blobs.len(), 2);

    let same = cache.extract(DYD_IMAGE1_PATH).unwrap();
    assert_eq!(same, extracted.bytes);
    assert!(cache.extract("/usr/lib/missing.dylib").is_none());

    let second = cache.extract_image(DYD_IMAGE2_PATH).unwrap();
    assert_eq!(second.bytes.len(), 0x1000);
    assert!(second.is_complete());
    assert!(ThinMachO::parse(&second.bytes).is_ok());
}

#[test]
fn dyld_cache_rejects_bad_input() {
    assert!(matches!(
        DyldCache::parse(b""),
        Err(DyldCacheError::Truncated { .. })
    ));
    assert!(matches!(
        DyldCache::parse(b"dyld_v1"),
        Err(DyldCacheError::Truncated { .. })
    ));
    let mut magic = [0u8; 16];
    magic[..8].copy_from_slice(b"NOTACACH");
    assert!(matches!(
        DyldCache::parse(&magic),
        Err(DyldCacheError::BadMagic(_))
    ));

    let data = build_dyld_cache();
    for len in [0, 1, 15, 16, 0x18, 0x20, 0x100, 0x200, 0x240, 0x800, 0x1000] {
        assert!(
            DyldCache::parse(&data[..len]).is_err(),
            "length {len} should not parse"
        );
    }
    // No truncation may panic, whether it parses or not.
    for len in (0..data.len()).step_by(997) {
        let _ = DyldCache::parse(&data[..len]);
    }
}

#[test]
fn dyld_cache_rejects_excessive_counts_and_ranges() {
    let mut data = build_dyld_cache();
    put_u32_le(&mut data, 0x14, (MAX_DYLD_MAPPINGS + 1) as u32);
    assert!(matches!(
        DyldCache::parse(&data),
        Err(DyldCacheError::TooManyEntries { .. })
    ));

    let mut data = build_dyld_cache();
    put_u32_le(&mut data, 0x1C4, (MAX_DYLD_IMAGES + 1) as u32);
    assert!(matches!(
        DyldCache::parse(&data),
        Err(DyldCacheError::TooManyEntries { .. })
    ));

    let mut data = build_dyld_cache();
    put_u32_le(&mut data, 0x10, (DYD_FILE_SIZE - 8) as u32);
    assert!(matches!(
        DyldCache::parse(&data),
        Err(DyldCacheError::MappingTableBeyondFile)
    ));

    let mut data = build_dyld_cache();
    put_u64_le(&mut data, DYD_MAPPING_OFFSET + 16, DYD_FILE_SIZE as u64 + 1);
    assert!(matches!(
        DyldCache::parse(&data),
        Err(DyldCacheError::MappingBeyondFile(0))
    ));

    let mut data = build_dyld_cache();
    put_u32_le(&mut data, 0x1C0, (DYD_FILE_SIZE - 8) as u32);
    assert!(matches!(
        DyldCache::parse(&data),
        Err(DyldCacheError::ImageTableBeyondFile)
    ));

    let mut data = build_dyld_cache();
    data[DYD_FILE_SIZE - 1] = b'A';
    put_u32_le(
        &mut data,
        DYD_IMAGES_OFFSET + 24,
        (DYD_FILE_SIZE - 1) as u32,
    );
    assert!(matches!(
        DyldCache::parse(&data),
        Err(DyldCacheError::BadImagePath(0))
    ));
}

#[test]
fn dyld_cache_extraction_is_capped_and_needs_mappings() {
    let mut data = build_dyld_cache();
    // __TEXT vmsize of image 1: command at image + 32, vmsize at command + 32.
    put_u64_le(
        &mut data,
        DYD_IMAGE1_OFFSET + 32 + 32,
        MAX_EXTRACTED_IMAGE_BYTES + 0x1000,
    );
    let cache = DyldCache::parse(&data).unwrap();
    assert!(cache.extract(DYD_IMAGE1_PATH).is_none());
    assert!(matches!(
        cache.try_extract_image(DYD_IMAGE1_PATH),
        Err(DyldCacheError::ExtractionTooLarge { .. })
    ));
    assert!(cache.extract(DYD_IMAGE2_PATH).is_some());

    let mut data = build_dyld_cache();
    put_u64_le(&mut data, DYD_IMAGES_OFFSET, DYD_BASE + 0x10000);
    let cache = DyldCache::parse(&data).unwrap();
    assert_eq!(cache.image_file_offset(DYD_IMAGE1_PATH), None);
    assert!(cache.image_segments(DYD_IMAGE1_PATH).is_none());
    assert!(cache.extract(DYD_IMAGE1_PATH).is_none());
    assert!(matches!(
        cache.try_extract_image(DYD_IMAGE1_PATH),
        Err(DyldCacheError::ImageHeader { .. })
    ));
}

#[test]
fn dyld_cache_old_header_and_32bit_symbols() {
    let mut data = vec![0u8; 0x200];
    put_bytes(&mut data, 0, b"dyld_v1  armv7");
    put_u32_le(&mut data, 0x10, 0x100);
    put_u32_le(&mut data, 0x14, 1);
    put_u32_le(&mut data, 0x18, 0x120);
    put_u32_le(&mut data, 0x1C, 1);
    put_u64_le(&mut data, 0x48, 0x180);
    put_u64_le(&mut data, 0x50, 0x80);

    // One mapping covering the image.
    put_u64_le(&mut data, 0x100, 0x1000);
    put_u64_le(&mut data, 0x108, 0x1000);
    put_u64_le(&mut data, 0x110, 0);
    put_u32_le(&mut data, 0x118, 7);
    put_u32_le(&mut data, 0x11C, 5);

    // One image, whose header is at file offset 0.
    put_u64_le(&mut data, 0x120, 0x1000);
    put_u64_le(&mut data, 0x128, 1);
    put_u64_le(&mut data, 0x130, 2);
    put_u32_le(&mut data, 0x138, 0x160);
    put_u32_le(&mut data, 0x13C, 0);
    put_bytes(&mut data, 0x160, b"/usr/lib/libold.dylib\0");

    // Local symbols with 12-byte entries and 32-bit nlists.
    put_u32_le(&mut data, 0x180, 0x40);
    put_u32_le(&mut data, 0x184, 1);
    put_u32_le(&mut data, 0x188, 0x50);
    put_u32_le(&mut data, 0x18C, 0x10);
    put_u32_le(&mut data, 0x190, 0x18);
    put_u32_le(&mut data, 0x194, 1);
    put_u32_le(&mut data, 0x198, 0);
    put_u32_le(&mut data, 0x19C, 0);
    put_u32_le(&mut data, 0x1A0, 1);
    put_u32_le(&mut data, 0x1C0, 1);
    data[0x1C4] = Symbol::N_SECT;
    data[0x1C5] = 1;
    put_u16_le(&mut data, 0x1C6, 0);
    put_u32_le(&mut data, 0x1C8, 0x1100);
    put_bytes(&mut data, 0x1D0, b"\0_old_local\0");

    let cache = DyldCache::parse(&data).unwrap();
    assert_eq!(cache.architecture(), "armv7");
    assert!(!cache.is_arm64e());
    assert_eq!(cache.header().images_offset, 0x120);
    assert_eq!(cache.header().images_count, 1);
    assert_eq!(cache.images()[0].path, "/usr/lib/libold.dylib");
    assert_eq!(cache.image_file_offset("/usr/lib/libold.dylib"), Some(0));

    let local = cache.local_symbols().unwrap();
    assert!(!local.entries_are_64());
    assert_eq!(local.nlist_entry_size(), 12);
    assert_eq!(local.entries[0].dylib_offset, 0);
    let symbols = cache.image_symbols("/usr/lib/libold.dylib");
    assert_eq!(symbols.len(), 1);
    assert_eq!(symbols[0].name, "_old_local");
    assert_eq!(symbols[0].n_value, 0x1100);
}

// ---------------------------------------------------------------------------
// Objective-C and Swift metadata
// ---------------------------------------------------------------------------

const METADATA_FILE_SIZE: usize = 0x1800;
const METADATA_SECTIONS: &[(&str, usize, usize)] = &[
    ("__objc_classname", 0x400, 0x20),
    ("__objc_methname", 0x420, 0x20),
    ("__objc_methtype", 0x440, 0x10),
    ("__objc_classlist", 0x500, 8),
    ("__objc_catlist", 0x508, 8),
    ("__objc_protolist", 0x510, 8),
    ("__objc_selrefs", 0x518, 16),
    ("__swift5_types", 0xC00, 8),
    ("__swift5_fieldmd", 0xD80, 0x60),
    ("__swift5_proto", 0xC20, 4),
    ("__swift5_mpenum", 0xC40, 4),
];

/// The VM address of a file offset: the fixture is one segment at offset 0.
fn metadata_vm(offset: usize) -> u64 {
    SEGMENT_VMADDR + offset as u64
}

fn put_metadata_pointer(data: &mut [u8], offset: usize, target: usize) {
    put_u64_le(data, offset, metadata_vm(target));
}

fn put_relative(data: &mut [u8], offset: usize, target: usize) {
    put_u32_le(data, offset, target.wrapping_sub(offset) as u32);
}

/// A 64-bit image carrying one ObjC class (with a superclass, methods, an
/// ivar, a property and a protocol), a category, a protocol and the Swift
/// types, field, conformance and multi-payload enum descriptors.
fn build_metadata_image() -> Vec<u8> {
    let mut data = vec![0u8; METADATA_FILE_SIZE];
    let commands_size = 72 + METADATA_SECTIONS.len() * 80;
    put_u32_le(&mut data, 0, MachHeader::MH_MAGIC_64);
    put_u32_le(&mut data, 4, MachHeader::CPU_TYPE_ARM64);
    put_u32_le(&mut data, 8, MachHeader::CPU_SUBTYPE_ARM64_ALL);
    put_u32_le(&mut data, 12, MachHeader::MH_DYLIB);
    put_u32_le(&mut data, 16, 1);
    put_u32_le(&mut data, 20, commands_size as u32);
    put_u32_le(&mut data, 28, 0);

    let o = HEADER_SIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_SEGMENT_64);
    put_u32_le(&mut data, o + 4, commands_size as u32);
    put_bytes(&mut data, o + 8, b"__TEXT");
    put_u64_le(&mut data, o + 24, SEGMENT_VMADDR);
    put_u64_le(&mut data, o + 32, 0x2000);
    put_u64_le(&mut data, o + 40, 0);
    put_u64_le(&mut data, o + 48, METADATA_FILE_SIZE as u64);
    put_u32_le(&mut data, o + 56, 7);
    put_u32_le(&mut data, o + 60, 5);
    put_u32_le(&mut data, o + 64, METADATA_SECTIONS.len() as u32);
    for (index, (name, offset, size)) in METADATA_SECTIONS.iter().enumerate() {
        let section = o + 72 + index * 80;
        put_bytes(&mut data, section, name.as_bytes());
        put_bytes(&mut data, section + 16, b"__TEXT");
        put_u64_le(&mut data, section + 32, metadata_vm(*offset));
        put_u64_le(&mut data, section + 40, *size as u64);
        put_u32_le(&mut data, section + 48, *offset as u32);
    }

    // Name and type strings.
    put_bytes(&mut data, 0x400, b"Person\0");
    put_bytes(&mut data, 0x408, b"NSObject\0");
    put_bytes(&mut data, 0x420, b"sayHello\0");
    put_bytes(&mut data, 0x42A, b"greeting\0");
    put_bytes(&mut data, 0x440, b"v16@0:8\0");
    put_bytes(&mut data, 0x448, b"@16@0:8\0");
    put_bytes(&mut data, 0x460, b"name\0");
    put_bytes(&mut data, 0x466, b"T@\"NSString\",&,N,V_name\0");
    put_bytes(&mut data, 0x480, b"_age\0");
    put_bytes(&mut data, 0x486, b"i\0");
    put_bytes(&mut data, 0x490, b"Greeter\0");
    put_bytes(&mut data, 0x4A0, b"Extras\0");
    put_u32_le(&mut data, 0x4B0, 8);

    // Pointer lists.
    put_metadata_pointer(&mut data, 0x500, 0x600);
    put_metadata_pointer(&mut data, 0x508, 0x980);
    put_metadata_pointer(&mut data, 0x510, 0xA00);
    put_metadata_pointer(&mut data, 0x518, 0x420);
    put_metadata_pointer(&mut data, 0x520, 0x42A);

    // Person class and its read-only data.
    put_metadata_pointer(&mut data, 0x608, 0x700);
    put_metadata_pointer(&mut data, 0x620, 0x800);
    put_metadata_pointer(&mut data, 0x720, 0x780);
    let ro = 0x780;
    put_metadata_pointer(&mut data, ro + 24, 0x408);
    let ro = 0x800;
    put_u32_le(&mut data, ro + 4, 8);
    put_u32_le(&mut data, ro + 8, 16);
    put_metadata_pointer(&mut data, ro + 24, 0x400);
    put_metadata_pointer(&mut data, ro + 32, 0x880);
    put_metadata_pointer(&mut data, ro + 40, 0x8C0);
    put_metadata_pointer(&mut data, ro + 48, 0x8E0);
    put_metadata_pointer(&mut data, ro + 64, 0x940);

    // Method list: sayHello and greeting.
    put_u32_le(&mut data, 0x880, 24);
    put_u32_le(&mut data, 0x884, 2);
    put_metadata_pointer(&mut data, 0x888, 0x420);
    put_metadata_pointer(&mut data, 0x890, 0x440);
    put_metadata_pointer(&mut data, 0x8A0, 0x42A);
    put_metadata_pointer(&mut data, 0x8A8, 0x448);

    // Protocol list adopted by the class.
    put_u64_le(&mut data, 0x8C0, 1);
    put_metadata_pointer(&mut data, 0x8C8, 0xA00);

    // Ivar list.
    put_u32_le(&mut data, 0x8E0, 32);
    put_u32_le(&mut data, 0x8E4, 1);
    put_metadata_pointer(&mut data, 0x8E8, 0x4B0);
    put_metadata_pointer(&mut data, 0x8F0, 0x480);
    put_metadata_pointer(&mut data, 0x8F8, 0x486);
    put_u32_le(&mut data, 0x900, 2);
    put_u32_le(&mut data, 0x904, 4);

    // Property list.
    put_u32_le(&mut data, 0x940, 16);
    put_u32_le(&mut data, 0x944, 1);
    put_metadata_pointer(&mut data, 0x948, 0x460);
    put_metadata_pointer(&mut data, 0x950, 0x466);

    // Category on Person.
    put_metadata_pointer(&mut data, 0x980, 0x4A0);
    put_metadata_pointer(&mut data, 0x988, 0x600);
    put_metadata_pointer(&mut data, 0x990, 0x9C0);
    put_metadata_pointer(&mut data, 0x9A8, 0x940);
    put_u32_le(&mut data, 0x9C0, 24);
    put_u32_le(&mut data, 0x9C4, 1);
    put_metadata_pointer(&mut data, 0x9C8, 0x420);
    put_metadata_pointer(&mut data, 0x9D0, 0x440);

    // Greeter protocol.
    put_metadata_pointer(&mut data, 0xA08, 0x490);
    put_metadata_pointer(&mut data, 0xA18, 0xA80);
    put_metadata_pointer(&mut data, 0xA38, 0x940);
    put_u32_le(&mut data, 0xA40, 96);
    put_u32_le(&mut data, 0xA80, 24);
    put_u32_le(&mut data, 0xA84, 1);
    put_metadata_pointer(&mut data, 0xA88, 0x42A);
    put_metadata_pointer(&mut data, 0xA90, 0x448);

    // Optional class methods of the protocol, in the small (relative) form.
    put_metadata_pointer(&mut data, 0xA30, 0xAC0);
    put_u32_le(&mut data, 0xAC0, 0x8000_0000 | 12);
    put_u32_le(&mut data, 0xAC4, 1);
    put_relative(&mut data, 0xAC8, 0x420);
    put_relative(&mut data, 0xACC, 0x440);

    // Swift: type list entries point at the type descriptors.
    put_relative(&mut data, 0xC00, 0xC80);
    put_relative(&mut data, 0xC04, 0xD00);
    put_relative(&mut data, 0xC20, 0xDE0);
    put_relative(&mut data, 0xC40, 0xE80);

    // Struct main.Foo with fields x: Int and name: String.
    put_u32_le(&mut data, 0xC80, 17);
    put_relative(&mut data, 0xC88, 0xE00);
    put_relative(&mut data, 0xC90, 0xD80);
    // Enum main.Bar with one indirect field.
    put_u32_le(&mut data, 0xD00, 18);
    put_relative(&mut data, 0xD08, 0xE10);
    put_relative(&mut data, 0xD10, 0xDC0);

    // Field descriptor of Foo.
    put_relative(&mut data, 0xD80, 0xE00);
    put_u16_le(&mut data, 0xD88, 0);
    put_u16_le(&mut data, 0xD8A, 12);
    put_u32_le(&mut data, 0xD8C, 2);
    put_relative(&mut data, 0xD94, 0xE20);
    put_relative(&mut data, 0xD98, 0xE24);
    put_u32_le(&mut data, 0xD9C, 2);
    put_relative(&mut data, 0xDA0, 0xE28);
    put_relative(&mut data, 0xDA4, 0xE30);

    // Field descriptor of Bar.
    put_relative(&mut data, 0xDC0, 0xE10);
    put_u16_le(&mut data, 0xDC8, 2);
    put_u16_le(&mut data, 0xDCA, 12);
    put_u32_le(&mut data, 0xDCC, 1);
    put_u32_le(&mut data, 0xDD0, 1);
    put_relative(&mut data, 0xDD4, 0xE00);
    put_relative(&mut data, 0xDD8, 0xE38);

    // Bar: P conformance.
    put_relative(&mut data, 0xDE0, 0xE60);
    put_relative(&mut data, 0xDE4, 0xD00);
    // Protocol descriptor main.P.
    put_u32_le(&mut data, 0xE60, 3);
    put_relative(&mut data, 0xE68, 0xE40);
    // Multi-payload enum descriptor: low bit marks the name pointer.
    put_u32_le(&mut data, 0xE80, (0xE50u32.wrapping_sub(0xE80)) | 1);
    put_u32_le(&mut data, 0xE84, 8);

    // Mangled names.
    put_bytes(&mut data, 0xE00, b"4main3FooV\0");
    put_bytes(&mut data, 0xE10, b"4main3BarO\0");
    put_bytes(&mut data, 0xE20, b"Si\0");
    put_bytes(&mut data, 0xE24, b"x\0");
    put_bytes(&mut data, 0xE28, b"SS\0");
    put_bytes(&mut data, 0xE30, b"name\0");
    put_bytes(&mut data, 0xE38, b"value\0");
    put_bytes(&mut data, 0xE40, b"4main1P\0");
    put_bytes(&mut data, 0xE50, b"4main5MultiO\0");

    data
}

#[test]
fn objc_class_metadata() {
    let data = build_metadata_image();
    let macho = MachO::parse(&data).unwrap();
    let metadata = macho.thin(0).unwrap().objc_metadata();
    assert!(!metadata.is_empty());
    assert_eq!(metadata.classes.len(), 1);

    let class = &metadata.classes[0];
    assert_eq!(class.name, "Person");
    assert_eq!(class.superclass, "NSObject");
    assert_eq!(class.protocols, ["Greeter"]);

    assert_eq!(class.methods.len(), 2);
    assert_eq!(class.methods[0].name, "sayHello");
    assert_eq!(class.methods[0].types, "v16@0:8");
    assert!(!class.methods[0].class_method);
    assert_eq!(class.methods[1].name, "greeting");
    assert_eq!(class.methods[1].types, "@16@0:8");
    assert_eq!(class.method("greeting").unwrap().types, "@16@0:8");
    assert!(class.method("missing").is_none());

    assert_eq!(class.ivars.len(), 1);
    assert_eq!(class.ivars[0].name, "_age");
    assert_eq!(class.ivars[0].type_encoding, "i");
    assert_eq!(class.ivars[0].offset, Some(8));

    assert_eq!(class.properties.len(), 1);
    assert_eq!(class.properties[0].name, "name");
    assert_eq!(class.properties[0].attributes, "T@\"NSString\",&,N,V_name");

    assert_eq!(metadata.class("Person").unwrap().name, "Person");
    assert!(metadata.class("Missing").is_none());
}

#[test]
fn objc_categories_protocols_and_selectors() {
    let data = build_metadata_image();
    let macho = MachO::parse(&data).unwrap();
    let metadata = macho.thin(0).unwrap().objc_metadata();

    assert_eq!(metadata.selectors, ["sayHello", "greeting"]);

    assert_eq!(metadata.categories.len(), 1);
    let category = &metadata.categories[0];
    assert_eq!(category.name, "Extras");
    assert_eq!(category.class_name, "Person");
    assert_eq!(category.methods.len(), 1);
    assert_eq!(category.methods[0].name, "sayHello");
    assert_eq!(category.properties.len(), 1);
    assert!(category.protocols.is_empty());

    assert_eq!(metadata.protocols.len(), 1);
    let protocol = &metadata.protocols[0];
    assert_eq!(protocol.name, "Greeter");
    assert_eq!(protocol.methods.len(), 2);
    assert_eq!(protocol.methods[0].name, "greeting");
    assert!(!protocol.methods[0].class_method);
    // The second one comes from the small (relative pointer) method list.
    assert_eq!(protocol.methods[1].name, "sayHello");
    assert_eq!(protocol.methods[1].types, "v16@0:8");
    assert!(protocol.methods[1].class_method);
    assert_eq!(protocol.properties.len(), 1);
    assert!(protocol.protocols.is_empty());
}

#[test]
fn swift_types_and_fields() {
    let data = build_metadata_image();
    let macho = MachO::parse(&data).unwrap();
    let metadata = macho.thin(0).unwrap().swift_metadata();
    assert!(!metadata.is_empty());
    assert_eq!(metadata.types.len(), 2);

    let foo = &metadata.types[0];
    assert_eq!(foo.name, "main.Foo");
    assert_eq!(foo.fields.len(), 2);
    assert_eq!(foo.fields[0].name, "x");
    assert_eq!(foo.fields[0].mangled_type, "Si");
    assert_eq!(foo.fields[0].type_name, "Swift.Int");
    assert_eq!(foo.fields[0].offset, 16);
    assert_eq!(foo.fields[1].name, "name");
    assert_eq!(foo.fields[1].type_name, "Swift.String");
    assert_eq!(foo.fields[1].offset, 28);
    assert_eq!(foo.field("name").unwrap().offset, 28);
    assert!(foo.field("missing").is_none());

    let bar = metadata.type_named("main.Bar").unwrap();
    assert_eq!(bar.fields.len(), 1);
    assert_eq!(bar.fields[0].name, "value");
    assert_eq!(bar.fields[0].type_name, "main.Foo");
    assert_eq!(bar.fields[0].offset, 16);
}

#[test]
fn swift_conformances_and_multi_payload_enums() {
    let data = build_metadata_image();
    let macho = MachO::parse(&data).unwrap();
    let metadata = macho.thin(0).unwrap().swift_metadata();

    assert_eq!(metadata.conformances.len(), 1);
    assert_eq!(metadata.conformances[0].protocol_name, "main.P");
    assert_eq!(metadata.conformances[0].type_name, "main.Bar");
    assert_eq!(metadata.multi_payload_enums, ["main.Multi"]);
}

#[test]
fn swift_demangler_handles_common_forms() {
    assert_eq!(
        demangle_swift("_$s8HexCraft9HexReaderV"),
        "HexCraft.HexReader"
    );
    assert_eq!(
        demangle_swift("$s8HexCraft9HexReaderV"),
        "HexCraft.HexReader"
    );
    assert_eq!(
        demangle_swift("_T08HexCraft9HexReaderV"),
        "HexCraft.HexReader"
    );
    assert_eq!(
        demangle_swift("_$s8HexCraft9HexReaderV4readyyF"),
        "HexCraft.HexReader.read() -> ()"
    );
    assert_eq!(
        demangle_swift("_$s8HexCraft3foo1xSi_ySiF"),
        "HexCraft.foo(x: Swift.Int, _: ()) -> Swift.Int"
    );
    assert_eq!(
        demangle_swift("_$s8HexCraft5PointV1xSivg"),
        "HexCraft.Point.x.getter : Swift.Int"
    );
    assert_eq!(
        demangle_swift("_$s8HexCraft5PointVN"),
        "HexCraft.Point (type metadata)"
    );
    assert_eq!(demangle_swift("_TtC8HexCraft5Shape"), "HexCraft.Shape");
    assert_eq!(demangle_swift("_TtV8HexCraft5Point"), "HexCraft.Point");
    assert_eq!(demangle_swift("_$sSo8NSObjectC"), "ObjectiveC.NSObject");

    // Unknown or unsupported forms come back verbatim.
    for symbol in ["", "_$s", "_$sXyZ", "plain_c_symbol", "_TQ"] {
        assert_eq!(demangle_swift(symbol), symbol, "symbol {symbol:?}");
    }
}

#[test]
fn metadata_parsers_survive_hostile_input() {
    // Out-of-range pointers in every list.
    let mut data = build_metadata_image();
    put_u64_le(&mut data, 0x500, 0xDEAD_BEEF_0000);
    put_u64_le(&mut data, 0x508, 0);
    put_u64_le(&mut data, 0x510, u64::MAX);
    put_u64_le(&mut data, 0x518, 0xFFFF_FFFF_FFFF);
    put_u64_le(&mut data, 0x520, 0xFFFF_FFFF_FFFF);
    let macho = MachO::parse(&data).unwrap();
    let thin = macho.thin(0).unwrap();
    let objc = thin.objc_metadata();
    assert!(objc.classes.is_empty());
    assert!(objc.categories.is_empty());
    assert!(objc.protocols.is_empty());
    assert!(objc.selectors.is_empty());

    // Huge counts are capped and unreadable entries are skipped.
    let mut data = build_metadata_image();
    put_u32_le(&mut data, 0x884, u32::MAX);
    put_u32_le(&mut data, 0xD8C, u32::MAX);
    let macho = MachO::parse(&data).unwrap();
    let thin = macho.thin(0).unwrap();
    assert!(thin.objc_metadata().classes[0].methods.len() <= MAX_OBJC_METHODS);
    assert!(thin.swift_metadata().types[0].fields.len() <= MAX_SWIFT_FIELDS);

    // A string without a terminator in the bounded window is dropped.
    let mut data = build_metadata_image();
    data[0x1000..].fill(b'A');
    put_metadata_pointer(&mut data, 0x800 + 24, 0x1000);
    let macho = MachO::parse(&data).unwrap();
    assert_eq!(macho.thin(0).unwrap().objc_metadata().classes[0].name, "");

    // Self-relative and overflowing offsets must terminate.
    let mut data = build_metadata_image();
    put_u32_le(&mut data, 0xC90, 0);
    put_u32_le(&mut data, 0xD80, i32::MAX as u32);
    put_u32_le(&mut data, 0xC00, i32::MIN as u32);
    let macho = MachO::parse(&data).unwrap();
    let thin = macho.thin(0).unwrap();
    assert!(thin.swift_metadata().types.len() <= 2);
    let _ = thin.objc_metadata();

    // Truncations never panic.
    let data = build_metadata_image();
    for len in (0..data.len()).step_by(313) {
        if let Ok(macho) = MachO::parse(&data[..len]) {
            if let Some(thin) = macho.thin(0) {
                let _ = thin.objc_metadata();
                let _ = thin.swift_metadata();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Code signature verification fixtures
// ---------------------------------------------------------------------------
//
// Synthetic only: no real signed Mach-O was available for this work, so
// the CodeDirectory below is hand-built (SHA-256, 256-byte pages over an
// executable range of 0x400 bytes at file offset 0x200) and the CMS
// blobs are self-signed with keys that exist only in the scratch
// directory used to generate them. Certificate chain trust is therefore
// not exercised; only the signature over the CodeDirectory is.

const SIGNED_TEXT_OFFSET: usize = 0x200;
const SIGNED_TEXT_SIZE: usize = 0x400;
const SIGNED_PAGE_SIZE: usize = 256;
const SIGNED_N_PAGES: usize = SIGNED_TEXT_SIZE / SIGNED_PAGE_SIZE;
const SIGNED_SIGNATURE_OFFSET: usize = SIGNED_TEXT_OFFSET + SIGNED_TEXT_SIZE;
const SIGNED_IDENTIFIER: &[u8] = b"com.example.hexcraft-signed\0";
const SIGNED_TEAM: &[u8] = b"TEAMID1234\0";
const SIGNED_REQUIREMENT_PAYLOAD: &[u8] = b"hexcraft signed fixture requirement";
const SIGNED_CD_FIXED_SIZE: usize = 88;

fn signed_text() -> Vec<u8> {
    (0..SIGNED_TEXT_SIZE)
        .map(|index| (((index * 37 + 11) & 0xFF) as u8) ^ ((index >> 8) as u8))
        .collect()
}

fn signed_requirements_blob() -> Vec<u8> {
    let mut blob = vec![0u8; 8 + SIGNED_REQUIREMENT_PAYLOAD.len()];
    put_be_u32(&mut blob, 0, SignatureBlob::MAGIC_REQUIREMENTS);
    let blob_len = blob.len() as u32;
    put_be_u32(&mut blob, 4, blob_len);
    put_bytes(&mut blob, 8, SIGNED_REQUIREMENT_PAYLOAD);
    blob
}

fn signed_entitlements_blob() -> Vec<u8> {
    let mut blob = vec![0u8; 8 + ENTITLEMENTS.len()];
    put_be_u32(&mut blob, 0, SignatureBlob::MAGIC_EMBEDDED_ENTITLEMENTS);
    let blob_len = blob.len() as u32;
    put_be_u32(&mut blob, 4, blob_len);
    put_bytes(&mut blob, 8, ENTITLEMENTS.as_bytes());
    blob
}

fn signed_code_directory() -> Vec<u8> {
    let text = signed_text();
    let requirements = signed_requirements_blob();
    let entitlements = signed_entitlements_blob();
    let strings_end = SIGNED_CD_FIXED_SIZE + SIGNED_IDENTIFIER.len() + SIGNED_TEAM.len();
    let hash_size = 32usize;
    let hash_offset = strings_end + 5 * hash_size;
    let cd_length = hash_offset + SIGNED_N_PAGES * hash_size;
    let mut cd = vec![0u8; cd_length];
    put_be_u32(&mut cd, 0, SignatureBlob::MAGIC_CODE_DIRECTORY);
    put_be_u32(&mut cd, 4, cd_length as u32);
    put_be_u32(&mut cd, 8, 0x20400);
    put_be_u32(&mut cd, 12, 0);
    put_be_u32(&mut cd, 16, hash_offset as u32);
    put_be_u32(&mut cd, 20, SIGNED_CD_FIXED_SIZE as u32);
    put_be_u32(&mut cd, 24, 5);
    put_be_u32(&mut cd, 28, SIGNED_N_PAGES as u32);
    put_be_u32(&mut cd, 32, SIGNED_SIGNATURE_OFFSET as u32);
    cd[36] = hash_size as u8;
    cd[37] = 2;
    cd[38] = 0;
    cd[39] = 8;
    put_be_u32(
        &mut cd,
        48,
        (SIGNED_CD_FIXED_SIZE + SIGNED_IDENTIFIER.len()) as u32,
    );
    put_u64(&mut cd, 64, SIGNED_TEXT_OFFSET as u64, true);
    put_u64(&mut cd, 72, SIGNED_TEXT_SIZE as u64, true);
    put_u64(&mut cd, 80, 1, true);
    put_bytes(&mut cd, SIGNED_CD_FIXED_SIZE, SIGNED_IDENTIFIER);
    put_bytes(
        &mut cd,
        SIGNED_CD_FIXED_SIZE + SIGNED_IDENTIFIER.len(),
        SIGNED_TEAM,
    );
    let requirements_hash = Sha256::digest(&requirements);
    let requirements_slot = hash_offset - 2 * hash_size;
    cd[requirements_slot..requirements_slot + hash_size].copy_from_slice(&requirements_hash);
    let entitlements_hash = Sha256::digest(&entitlements);
    let entitlements_slot = hash_offset - 5 * hash_size;
    cd[entitlements_slot..entitlements_slot + hash_size].copy_from_slice(&entitlements_hash);
    for page in 0..SIGNED_N_PAGES {
        let start = page * SIGNED_PAGE_SIZE;
        let hash = Sha256::digest(&text[start..start + SIGNED_PAGE_SIZE]);
        let slot = hash_offset + page * hash_size;
        cd[slot..slot + hash_size].copy_from_slice(&hash);
    }
    cd
}

fn signed_superblob(cms_der: &[u8]) -> Vec<u8> {
    let cd = signed_code_directory();
    let requirements = signed_requirements_blob();
    let entitlements = signed_entitlements_blob();
    let mut cms_blob = vec![0u8; 8 + cms_der.len()];
    put_be_u32(&mut cms_blob, 0, SignatureBlob::MAGIC_BLOB_WRAPPER);
    let cms_len = cms_blob.len() as u32;
    put_be_u32(&mut cms_blob, 4, cms_len);
    put_bytes(&mut cms_blob, 8, cms_der);
    let blobs: [(u32, &[u8]); 4] = [
        (SignatureBlob::SLOT_CODE_DIRECTORY, &cd),
        (SignatureBlob::SLOT_REQUIREMENTS, &requirements),
        (SignatureBlob::SLOT_ENTITLEMENTS, &entitlements),
        (SignatureBlob::SLOT_SIGNATURE, &cms_blob),
    ];
    let index_end = 12 + blobs.len() * 8;
    let total: usize = index_end + blobs.iter().map(|(_, blob)| blob.len()).sum::<usize>();
    let mut out = vec![0u8; total];
    put_be_u32(&mut out, 0, SignatureBlob::MAGIC_EMBEDDED_SIGNATURE);
    put_be_u32(&mut out, 4, total as u32);
    put_be_u32(&mut out, 8, blobs.len() as u32);
    let mut offset = index_end;
    for (index, (slot, blob)) in blobs.iter().enumerate() {
        put_be_u32(&mut out, 12 + index * 8, *slot);
        put_be_u32(&mut out, 16 + index * 8, offset as u32);
        put_bytes(&mut out, offset, blob);
        offset += blob.len();
    }
    out
}

fn build_signed_thin(cms_der: &[u8]) -> Vec<u8> {
    let superblob = signed_superblob(cms_der);
    let mut data = vec![0u8; SIGNED_SIGNATURE_OFFSET + superblob.len()];
    put_u32_le(&mut data, 0, MachHeader::MH_MAGIC_64);
    put_u32_le(&mut data, 4, MachHeader::CPU_TYPE_X86_64);
    put_u32_le(&mut data, 8, MachHeader::CPU_SUBTYPE_X86_64_ALL);
    put_u32_le(&mut data, 12, MachHeader::MH_EXECUTE);
    put_u32_le(&mut data, 16, 2);
    put_u32_le(&mut data, 20, 88);
    put_u32_le(
        &mut data,
        24,
        MachHeader::MH_PIE | MachHeader::MH_DYLDLINK | MachHeader::MH_TWOLEVEL,
    );
    let o = HEADER_SIZE;
    put_u32_le(&mut data, o, LoadCommand::LC_SEGMENT_64);
    put_u32_le(&mut data, o + 4, 72);
    put_bytes(&mut data, o + 8, b"__TEXT");
    put_u64_le(&mut data, o + 24, 0x1_0000_0000);
    put_u64_le(&mut data, o + 32, 0x1000);
    put_u64_le(&mut data, o + 40, SIGNED_TEXT_OFFSET as u64);
    put_u64_le(&mut data, o + 48, SIGNED_TEXT_SIZE as u64);
    put_u32_le(&mut data, o + 56, 7);
    put_u32_le(&mut data, o + 60, 5);
    let o = o + 72;
    put_u32_le(&mut data, o, LoadCommand::LC_CODE_SIGNATURE);
    put_u32_le(&mut data, o + 4, CODE_SIGNATURE_CMDSIZE as u32);
    put_u32_le(&mut data, o + 8, SIGNED_SIGNATURE_OFFSET as u32);
    put_u32_le(&mut data, o + 12, superblob.len() as u32);
    put_bytes(&mut data, SIGNED_TEXT_OFFSET, &signed_text());
    put_bytes(&mut data, SIGNED_SIGNATURE_OFFSET, &superblob);
    data
}

fn unhex(text: &str) -> Vec<u8> {
    let clean: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    clean
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// CMS SignedData over the synthetic CodeDirectory above:
/// `openssl cms -sign -md sha256 -nodetach` with a self-signed RSA-2048
/// certificate (`CN=HexCraft Test Signer`), generated at development
/// time in a scratch directory; the key is not in the repository.
const CMS_SHA256_DER: &str = "3082074D06092A864886F70D010702A082073E3082073A020101310D300B0609
608648016503040201308201B206092A864886F70D010701A08201A30482019F
FADE0C020000019F00020400000000000000011F000000580000000500000004
0000060020020008000000000000000000000074000000000000000000000000
000000000000020000000000000004000000000000000001636F6D2E6578616D
706C652E68657863726166742D7369676E6564005445414D494431323334002B
EF891F6BF1CE6AFB554D14CD8A405A156289D95DBAE6FC0F79992EB02A2E3C00
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000091
5DE318C2BA105FFA559C90C6A4B18CCAE8B12D80D90A0078FAE5E6EF86270B00
000000000000000000000000000000000000000000000000000000000000003E
F33734DAAE0E353F132FF5F3241D8F86BA81F851C0B9685149F079C16EB45BB8
FD666ECBA67F32320FE1E46865BB37E19DBAF9AF0ACEA296B5645CAB4DE32DF3
898B1DAF89B419783A3CA1AE246995D7F29AE29713A7F2D46E6156E4D015F414
552E9590E1CD66249CB46B53D4CC3402970E99EA2D953DEABBBBB85395AD7BA0
8203233082031F30820207A00302010202145DA6C94EA4A486D3AAAFFB01B1EA
62A79FF05451300D06092A864886F70D01010B0500301F311D301B0603550403
0C1448657843726166742054657374205369676E6572301E170D323631323237
3130343334375A170D3336313232343130343334375A301F311D301B06035504
030C1448657843726166742054657374205369676E657230820122300D06092A
864886F70D01010105000382010F003082010A0282010100C0919D8312B57F04
CFE6FF0AD07BCA0D9268856F3858795CC1EF9B0E5746695EF56ECDC28614EF61
F6507D720FA6E86647EF4842EF19720654ED9CB91019C4DBE1F701FE15BE7498
A2FE425A7EA0A47850C874CEDB0EE1A99FD63FD551485378BF13B379759CDC84
4219CB356E34A68B830EA469C7BAF56194F8F8696A3F889C29AD7F6FBA832AFB
01DDF72EC43D459445911DBCC5809D6AF7C23A40A885A4751862F8627BB3B554
A8BE9BB7EDB7DFD4781FC69F1FED9BC195136E98BF95D8CAC7BE8F84D911DBED
416F2CAC9EA07B70956B4FBA2FCC4FF63143028434D8DD2C6ABAEDA0D785B82E
B51EAAA78090398F7BAF586F657CFFA6E3D0CE1A3F0CB93F0203010001A35330
51301D0603551D0E0416041460D421CDA276196DA6CF1418FA88172285594429
301F0603551D2304183016801460D421CDA276196DA6CF1418FA881722855944
29300F0603551D130101FF040530030101FF300D06092A864886F70D01010B05
000382010100B65EFE6B3CFE3600044CA752E9226C55649D40308E9B2C54FC8E
AFFE2BB9561009B91E305EAB8BD33CA3004951AA9D0621CE4B7ADD8DF84FEE5C
8128C668636DACA728072969A5FA2AAA8E7B04DC4BB6DB4D1ABBB32D52A25AB5
D1B6A3741F56CB6F61D482FBC0018FDD0F1EB520096696630916130B3A9627E0
E9D1BC56BA1616A5DA0B748387D17928CD8590979ECF0FBB631A4D493A0632EF
542B40581EFC8806009B05359DD99B7FE0DBB255855174DC283B703F7581A05D
78AC8DA7EA440F621CB7C520A84A8352950E5361EC9F188D8B785652F4BBAA4F
13D93C844F5390B239150CA756F89715EEE8745F96002BD6AC9EECE182FEA1DB
291672BADBF531820247308202430201013037301F311D301B06035504030C14
48657843726166742054657374205369676E657202145DA6C94EA4A486D3AAAF
FB01B1EA62A79FF05451300B0609608648016503040201A081E4301806092A86
4886F70D010903310B06092A864886F70D010701301C06092A864886F70D0109
05310F170D3236313232373130343334395A302F06092A864886F70D01090431
220420B08B71B300EF75431C419F4CDDF90EF3B4A14564B7BF12E13D3C04F4DF
54BE90307906092A864886F70D01090F316C306A300B06096086480165030401
2A300B0609608648016503040116300B0609608648016503040102300A06082A
864886F70D0307300E06082A864886F70D030202020080300D06082A864886F7
0D0302020140300706052B0E030207300D06082A864886F70D0302020128300D
06092A864886F70D010101050004820100734D8171ABBCCDAE090356D5146712
C6EBD6EC9934711547EBEAE07BBAC23DAF0CB483D106852ABEB6A8F7CB102009
E81F7B22AB75A3608EDE145B354C49B9E53F6749C0A50C3774270B05369FC76E
FF1B5253C813E7BBA5AD81D8875031AE469170F95377B8990FB3A070D9D4C877
C7D45210F03918B72AE16B04418DE55BEED72F953BE5C146EBCC4DD2BB75CC08
0CDF3584F24631B822EB1F8502D6CC184E7D353086DABC35F0AF2290712F2812
D8BC5982BA9E8A48DB9685001017B2F229191E59573FC670EF6DC2BC7BFF78A9
02467FC6BD53CD238A0595DFA29B97356641B2063AEF97E066CF376A38B2A7B8
C3401132F01AAA9779E493210E5EA75F54";

/// Detached CMS SignedData over the same CodeDirectory:
/// `openssl cms -sign -md sha512` (detached by default) with the same
/// self-signed certificate as [`CMS_SHA256_DER`].
const CMS_SHA512_DER: &str = "308205C506092A864886F70D010702A08205B6308205B2020101310D300B0609
608648016503040203300B06092A864886F70D010701A08203233082031F3082
0207A00302010202145DA6C94EA4A486D3AAAFFB01B1EA62A79FF05451300D06
092A864886F70D01010B0500301F311D301B06035504030C1448657843726166
742054657374205369676E6572301E170D3236313232373130343334375A170D
3336313232343130343334375A301F311D301B06035504030C14486578437261
66742054657374205369676E657230820122300D06092A864886F70D01010105
000382010F003082010A0282010100C0919D8312B57F04CFE6FF0AD07BCA0D92
68856F3858795CC1EF9B0E5746695EF56ECDC28614EF61F6507D720FA6E86647
EF4842EF19720654ED9CB91019C4DBE1F701FE15BE7498A2FE425A7EA0A47850
C874CEDB0EE1A99FD63FD551485378BF13B379759CDC844219CB356E34A68B83
0EA469C7BAF56194F8F8696A3F889C29AD7F6FBA832AFB01DDF72EC43D459445
911DBCC5809D6AF7C23A40A885A4751862F8627BB3B554A8BE9BB7EDB7DFD478
1FC69F1FED9BC195136E98BF95D8CAC7BE8F84D911DBED416F2CAC9EA07B7095
6B4FBA2FCC4FF63143028434D8DD2C6ABAEDA0D785B82EB51EAAA78090398F7B
AF586F657CFFA6E3D0CE1A3F0CB93F0203010001A3533051301D0603551D0E04
16041460D421CDA276196DA6CF1418FA88172285594429301F0603551D230418
3016801460D421CDA276196DA6CF1418FA88172285594429300F0603551D1301
01FF040530030101FF300D06092A864886F70D01010B05000382010100B65EFE
6B3CFE3600044CA752E9226C55649D40308E9B2C54FC8EAFFE2BB9561009B91E
305EAB8BD33CA3004951AA9D0621CE4B7ADD8DF84FEE5C8128C668636DACA728
072969A5FA2AAA8E7B04DC4BB6DB4D1ABBB32D52A25AB5D1B6A3741F56CB6F61
D482FBC0018FDD0F1EB520096696630916130B3A9627E0E9D1BC56BA1616A5DA
0B748387D17928CD8590979ECF0FBB631A4D493A0632EF542B40581EFC880600
9B05359DD99B7FE0DBB255855174DC283B703F7581A05D78AC8DA7EA440F621C
B7C520A84A8352950E5361EC9F188D8B785652F4BBAA4F13D93C844F5390B239
150CA756F89715EEE8745F96002BD6AC9EECE182FEA1DB291672BADBF5318202
68308202640201013037301F311D301B06035504030C14486578437261667420
54657374205369676E657202145DA6C94EA4A486D3AAAFFB01B1EA62A79FF054
51300B0609608648016503040203A0820104301806092A864886F70D01090331
0B06092A864886F70D010701301C06092A864886F70D010905310F170D323631
3232373130343334395A304F06092A864886F70D0109043142044022CEB2208A
17C2819A5FB234529A69F3948A4414CFFB697FEAD955157093D8948E38A45CF3
AAFBEDBB6393396D8320624B568E4BF95E6F00E3C5241BCC4F1EA3307906092A
864886F70D01090F316C306A300B060960864801650304012A300B0609608648
016503040116300B0609608648016503040102300A06082A864886F70D030730
0E06082A864886F70D030202020080300D06082A864886F70D03020201403007
06052B0E030207300D06082A864886F70D0302020128300D06092A864886F70D
010101050004820100BE014EF8F361E8F2138DF66E657B58F8386ADC2CEB1AB4
0B8D9C611110D06F56A9CA4FE81810E452DBDB687A2E38B808363F7F0411C9D7
76C25A956380BE6CFBE759EB0DFE1EAFB4F55A246D32009065DFB12E64B2E10B
4D2EA0CAEAC179399C6C86BD7FE3E55E8F45716A6556F7559CB0573E8A5F0754
8D4A42EC43C7CB7CAEA159666EBF84E8703649B51BCFF2ED4FEB4850BEC38FA9
D52CE2D18D16B83C822B39EF1969503C8B686CED51340BAB76B29405863FAD0E
8D71D92F8EDC31518D3CC282695C366BF999FAC8CDCB9DC1C8BA6589ECF2EEB6
DA73F14B38212375F057866906105351644F07F6821F437B8DB1D5E90BAD05E6
B6461F66B220312C7E";

/// Detached CMS SignedData by a different self-signed signer
/// (`CN=HexCraft Wrong Signer`) over different bytes (the synthetic
/// CodeDirectory with one byte flipped), not over this fixture's
/// CodeDirectory.
const CMS_WRONG_SIGNER_DER: &str =
    "308205A706092A864886F70D010702A082059830820594020101310D300B0609
608648016503040201300B06092A864886F70D010701A0820325308203213082
0209A00302010202146D0A039BEC61E9CD9D56C886DDF4A22C140960C5300D06
092A864886F70D01010B05003020311E301C06035504030C1548657843726166
742057726F6E67205369676E6572301E170D3236313232373130343334395A17
0D3336313232343130343334395A3020311E301C06035504030C154865784372
6166742057726F6E67205369676E657230820122300D06092A864886F70D0101
0105000382010F003082010A0282010100AF8C9F4FD31E9C47AA740B69919A73
5F8220B83749979122C47355619F759D695D13881903197F69265DB5891E3BC4
16B54E9D34DC8B08EC641F4D1D05E62D8CE01133EB3C7B6FE8DAD590DAA141CC
61CE1661A73082CF84502649D30ABFC08B255DACAC9131DC62BDF3B1FAA79629
6425F1BE986F72F1E834795CE2BE9A91E9BF3F78E3897C0731495B8013056DA4
0FC319450DFF4A9115B829A1AC7B8BCD4D48F49238D61291AF57C5F84B2C4C53
49B59B685CE7F7275D8833AF1E97CBABC3C999AD6D04689C33F98B8C882C0001
6F5B1BBE7155585A60FB6F5D6A747F3DDA7C0C849FCEE370B3879074F1F64C8A
C292552737FF6CB0D6A0F292A2AB10AC7B0203010001A3533051301D0603551D
0E041604149DD310AE93CDC06BDC5F2BE1009498BC4F0CF141301F0603551D23
0418301680149DD310AE93CDC06BDC5F2BE1009498BC4F0CF141300F0603551D
130101FF040530030101FF300D06092A864886F70D01010B0500038201010055
DC9BC2EEE561C34C5A3E09C5107F021839FD0F730040BA0C16361772A43BE1ED
CED163179D4451C821A0DD82CA739F57774328EB14D9F292573974DFAD7D014A
A15B65BD959A917915E8CD259E42A520A32066FEA48AB283AC04B985E12C009D
FC4668FAB6F93F5E19C750234D557F7F710B95B31C5AE3BAB9136BC63837A769
7D1E7F56C441D635B5F9F7BCDEAB53CD7328A0C18FE856F74943A0A7629BA806
B52903CF39BF098FDE61F707CA972287BAFD67626E7518B206A50A81EADCB98A
0FB49E497370160C46D9D487DC1561A75DE9C3B44DCCFF1D1CDEFDD89A1BB5E7
70AC6AAC965FD4D7009A6A321D5039E5CC87FF73058EFDA361B94A5E710E8031
8202483082024402010130383020311E301C06035504030C1548657843726166
742057726F6E67205369676E657202146D0A039BEC61E9CD9D56C886DDF4A22C
140960C5300B0609608648016503040201A081E4301806092A864886F70D0109
03310B06092A864886F70D010701301C06092A864886F70D010905310F170D32
36313232373130343334395A302F06092A864886F70D010904312204209EDAE7
9A15221D3E227D92C68098650BE0AC8A8DA0275C9A51AEEF35C8C8A32A307906
092A864886F70D01090F316C306A300B060960864801650304012A300B060960
8648016503040116300B0609608648016503040102300A06082A864886F70D03
07300E06082A864886F70D030202020080300D06082A864886F70D0302020140
300706052B0E030207300D06082A864886F70D0302020128300D06092A864886
F70D010101050004820100AECCA37282000F0DA883F68CADFE99DBB159064851
B23A8DA63D2E211E55630313ACCB1195EA08B4195402EE73BE9C09BA09B87F12
1199209358A59A88ECBC0320C7BADC50A61AEC80A888086CE787EE6FC8C868F2
B81C1834706567A6E6B0D49DBBD13C5DBB67EEA3ABC0A9A4119D907D249EC204
CF2083A547485E02EE263551F42E5E85FDAAAC316E350D42C18FED54C83A0229
7473E11D13B0B86C0738B6A91502D5A791CC452489D5CC308F881378EE5D3181
F563E92A2ACF9D6B6D6103BEC59E65C252F9673C820F00F3111CEB937EFC9B9E
D904DE3A73FDA1F41088F5B4827B77C2637339146F5052151E14F98631648895
37E9C0E68741A47429A304";

#[test]
fn signed_sha256_encapsulated_verifies() {
    let data = build_signed_thin(&unhex(CMS_SHA256_DER));
    let macho = MachO::parse(&data).unwrap();
    let report = macho.verify_code_signature();
    assert_eq!(report.outcome, CodeSignatureOutcome::Valid);
    assert!(report.is_valid());
    assert_eq!(
        report.identifier.as_deref(),
        Some("com.example.hexcraft-signed")
    );
    assert_eq!(report.hash_type, 2);
    assert_eq!(report.code_pages_checked, SIGNED_N_PAGES);
    assert_eq!(report.special_slots_checked, 2);
    assert_eq!(report.signers_checked, 1);
    assert_eq!(macho.thin(0).unwrap().verify_code_signature(), report);
}

#[test]
fn signed_sha512_detached_verifies() {
    let data = build_signed_thin(&unhex(CMS_SHA512_DER));
    let macho = MachO::parse(&data).unwrap();
    let report = macho.verify_code_signature();
    assert_eq!(report.outcome, CodeSignatureOutcome::Valid);
    assert_eq!(report.code_pages_checked, SIGNED_N_PAGES);
    assert_eq!(report.special_slots_checked, 2);
    assert_eq!(report.signers_checked, 1);
}

#[test]
fn signed_fat_image_verifies() {
    let slice = build_signed_thin(&unhex(CMS_SHA256_DER));
    let data = build_fat(
        &[
            (MachHeader::CPU_TYPE_X86_64, 3, slice.clone()),
            (MachHeader::CPU_TYPE_X86_64, 3, slice),
        ],
        false,
        true,
    );
    let macho = MachO::parse(&data).unwrap();
    let report = macho.verify_code_signature();
    assert_eq!(report.outcome, CodeSignatureOutcome::Valid);
    assert_eq!(report.code_pages_checked, 2 * SIGNED_N_PAGES);
    assert_eq!(report.special_slots_checked, 4);
    assert_eq!(report.signers_checked, 2);
}

#[test]
fn unsigned_image_is_reported_unsigned() {
    let data = build_minimal_thin(
        true,
        false,
        MachHeader::CPU_TYPE_X86_64,
        MachHeader::CPU_SUBTYPE_X86_64_ALL,
        MachHeader::MH_EXECUTE,
    );
    let macho = MachO::parse(&data).unwrap();
    let report = macho.verify_code_signature();
    assert_eq!(report.outcome, CodeSignatureOutcome::Unsigned);
    assert!(report.outcome.is_unsigned());
    assert_eq!(report.identifier, None);
    assert_eq!(report.code_pages_checked, 0);
}

#[test]
fn flipped_code_page_byte_is_page_hash_mismatch() {
    let mut data = build_signed_thin(&unhex(CMS_SHA256_DER));
    data[SIGNED_TEXT_OFFSET + 2 * SIGNED_PAGE_SIZE + 10] ^= 0xFF;
    let macho = MachO::parse(&data).unwrap();
    let report = macho.verify_code_signature();
    assert_eq!(
        report.outcome,
        CodeSignatureOutcome::HashMismatchPage { page: 2 }
    );
    assert_eq!(report.code_pages_checked, 3);
}

#[test]
fn flipped_requirements_byte_is_special_slot_hash_mismatch() {
    let mut data = build_signed_thin(&unhex(CMS_SHA256_DER));
    let at = data
        .windows(SIGNED_REQUIREMENT_PAYLOAD.len())
        .position(|window| window == SIGNED_REQUIREMENT_PAYLOAD)
        .unwrap();
    data[at] ^= 0xFF;
    let macho = MachO::parse(&data).unwrap();
    let report = macho.verify_code_signature();
    assert_eq!(
        report.outcome,
        CodeSignatureOutcome::HashMismatchSpecialSlot { slot: 2 }
    );
    assert_eq!(report.code_pages_checked, SIGNED_N_PAGES);
    assert_eq!(report.special_slots_checked, 1);
}

#[test]
fn wrong_signer_cms_is_signature_invalid() {
    let data = build_signed_thin(&unhex(CMS_WRONG_SIGNER_DER));
    let macho = MachO::parse(&data).unwrap();
    let report = macho.verify_code_signature();
    assert!(
        matches!(
            report.outcome,
            CodeSignatureOutcome::SignatureInvalid { .. }
        ),
        "expected SignatureInvalid, got {:?}",
        report.outcome
    );
    assert_eq!(report.code_pages_checked, SIGNED_N_PAGES);
    assert_eq!(report.signers_checked, 0);
}

#[test]
fn inconsistent_code_directory_is_unsupported() {
    // The hand-built fixture of build_thin64 declares no code slots for
    // its code_limit, which verification cannot check as signed.
    let data = build_thin64();
    let macho = MachO::parse(&data).unwrap();
    let report = macho.verify_code_signature();
    assert!(
        matches!(report.outcome, CodeSignatureOutcome::Unsupported { .. }),
        "expected Unsupported, got {:?}",
        report.outcome
    );
}
