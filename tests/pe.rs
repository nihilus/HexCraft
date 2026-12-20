//! Tests for the Windows PE/COFF parser.
//!
//! The fixture is a hand-built PE image with two sections (`.text` and
//! `.rdata`), an import table for two DLLs, an export table, a resource tree
//! with version info, a CodeView debug entry, a certificate and an overlay.
//! Every field is written at a fixed offset, so a parser change that shifts a
//! field shows up as a failed assertion.

use hexcraft::checksums::Algorithm;
use hexcraft::pe::{
    AuthenticodeOutcome, CoffObject, DataDirectory, DebugEntry, DosCom, DotnetError,
    ExecutableKind, LeEntryKind, LeImage, LePageKind, NeImage, NeResourceName, PackerConfidence,
    PackerHintKind, PackerKind, Pe, PeError, ResourceName, W3Image, detect_executable,
};

const PE_OFFSET: usize = 0x80;
const OPTIONAL_OFFSET: usize = PE_OFFSET + 24;
const OPTIONAL_SIZE_32: usize = 224;
const OPTIONAL_SIZE_64: usize = 240;
const HEADERS_SIZE: usize = 0x200;
const TEXT_RVA: u32 = 0x1000;
const TEXT_RAW: usize = 0x200;
const TEXT_SIZE: u32 = 0x200;
const RDATA_RVA: u32 = 0x2000;
const RDATA_RAW: usize = 0x400;
const RDATA_SIZE: u32 = 0x400;
const TIMESTAMP: u32 = 0x5F5E_1000;
const DOS_STUB_TEXT: &[u8] = b"This program cannot be run in DOS mode.\r\r\n$";
const CERTIFICATE: [u8; 16] = [
    0x10, 0x00, 0x00, 0x00, // dwLength
    0x00, 0x02, // wRevision
    0x02, 0x00, // wCertificateType
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11,
];
const OVERLAY_TAIL: &[u8] = b"OVERLAY!";

fn overlay() -> Vec<u8> {
    let mut out = CERTIFICATE.to_vec();
    out.extend_from_slice(OVERLAY_TAIL);
    out
}

fn put_u16(data: &mut [u8], offset: usize, value: u16) {
    data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_bytes(data: &mut [u8], offset: usize, bytes: &[u8]) {
    data[offset..offset + bytes.len()].copy_from_slice(bytes);
}

/// The standard PE checksum, used to patch the fixture.
fn pe_checksum(data: &[u8], checksum_offset: usize) -> u32 {
    let zeroed = |index: usize| (checksum_offset..checksum_offset + 4).contains(&index);
    let mut sum: u64 = 0;
    let mut index = 0;
    while index + 1 < data.len() {
        let low = if zeroed(index) { 0 } else { data[index] };
        let high = if zeroed(index + 1) {
            0
        } else {
            data[index + 1]
        };
        sum += u64::from(u16::from_le_bytes([low, high]));
        sum = (sum & 0xFFFF) + (sum >> 16);
        index += 2;
    }
    if index < data.len() {
        sum += u64::from(if zeroed(index) { 0 } else { data[index] });
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    (sum as u32 & 0xFFFF).wrapping_add(data.len() as u32)
}

/// Build the fixture, PE32 or PE32+.
fn build(pe32_plus: bool) -> Vec<u8> {
    let optional_size = if pe32_plus {
        OPTIONAL_SIZE_64
    } else {
        OPTIONAL_SIZE_32
    };
    let section_offset = OPTIONAL_OFFSET + optional_size;
    let overlay = overlay();
    let mut data = vec![0u8; RDATA_RAW + RDATA_SIZE as usize + overlay.len()];

    // DOS header and stub.
    put_bytes(&mut data, 0, b"MZ");
    put_u32(&mut data, 0x3C, PE_OFFSET as u32);
    put_bytes(&mut data, 0x40, DOS_STUB_TEXT);

    // PE signature and COFF header.
    put_bytes(&mut data, PE_OFFSET, b"PE\0\0");
    let coff = PE_OFFSET + 4;
    put_u16(&mut data, coff, if pe32_plus { 0x8664 } else { 0x014C });
    put_u16(&mut data, coff + 2, 2);
    put_u32(&mut data, coff + 4, TIMESTAMP);
    put_u32(&mut data, coff + 8, 0);
    put_u32(&mut data, coff + 12, 0);
    put_u16(&mut data, coff + 16, optional_size as u16);
    put_u16(
        &mut data,
        coff + 18,
        if pe32_plus { 0x2022 } else { 0x0102 },
    );

    // Optional header.
    let o = OPTIONAL_OFFSET;
    put_u16(&mut data, o, if pe32_plus { 0x20B } else { 0x10B });
    data[o + 2] = 14;
    data[o + 3] = 0;
    put_u32(&mut data, o + 4, TEXT_SIZE);
    put_u32(&mut data, o + 8, RDATA_SIZE);
    put_u32(&mut data, o + 12, 0);
    put_u32(&mut data, o + 16, TEXT_RVA);
    put_u32(&mut data, o + 20, TEXT_RVA);
    if pe32_plus {
        put_u64(&mut data, o + 24, 0x1_4000_0000);
    } else {
        put_u32(&mut data, o + 24, RDATA_RVA);
        put_u32(&mut data, o + 28, 0x0040_0000);
    }
    put_u32(&mut data, o + 32, 0x1000);
    put_u32(&mut data, o + 36, 0x200);
    put_u16(&mut data, o + 40, 6);
    put_u16(&mut data, o + 42, 1);
    put_u16(&mut data, o + 44, 0);
    put_u16(&mut data, o + 46, 0);
    put_u16(&mut data, o + 48, 6);
    put_u16(&mut data, o + 50, 1);
    put_u32(&mut data, o + 52, 0);
    put_u32(&mut data, o + 56, 0x3000);
    put_u32(&mut data, o + 60, HEADERS_SIZE as u32);
    // Checksum at o + 64 is patched below.
    put_u16(&mut data, o + 68, if pe32_plus { 2 } else { 3 });
    put_u16(&mut data, o + 70, if pe32_plus { 0x4160 } else { 0x4140 });
    if pe32_plus {
        put_u64(&mut data, o + 72, 0x20_0000);
        put_u64(&mut data, o + 80, 0x2000);
        put_u64(&mut data, o + 88, 0x30_0000);
        put_u64(&mut data, o + 96, 0x3000);
        put_u32(&mut data, o + 104, 0);
        put_u32(&mut data, o + 108, 16);
    } else {
        put_u32(&mut data, o + 72, 0x10_0000);
        put_u32(&mut data, o + 76, 0x1000);
        put_u32(&mut data, o + 80, 0x10_0000);
        put_u32(&mut data, o + 84, 0x1000);
        put_u32(&mut data, o + 88, 0);
        put_u32(&mut data, o + 92, 16);
    }

    // Data directories.
    let dirs = o + if pe32_plus { 112 } else { 96 };
    put_u32(&mut data, dirs + DataDirectory::EXPORT * 8, 0x2180);
    put_u32(&mut data, dirs + DataDirectory::EXPORT * 8 + 4, 0x100);
    put_u32(&mut data, dirs + DataDirectory::IMPORT * 8, 0x2000);
    put_u32(&mut data, dirs + DataDirectory::IMPORT * 8 + 4, 60);
    put_u32(&mut data, dirs + DataDirectory::RESOURCE * 8, 0x2280);
    put_u32(&mut data, dirs + DataDirectory::RESOURCE * 8 + 4, 0x80);
    put_u32(&mut data, dirs + DataDirectory::SECURITY * 8, 0x800);
    put_u32(&mut data, dirs + DataDirectory::SECURITY * 8 + 4, 0x10);
    put_u32(&mut data, dirs + DataDirectory::DEBUG * 8, 0x2200);
    put_u32(&mut data, dirs + DataDirectory::DEBUG * 8 + 4, 28);

    // Section table.
    let text = section_offset;
    put_bytes(&mut data, text, b".text");
    put_u32(&mut data, text + 8, 0x1A0);
    put_u32(&mut data, text + 12, TEXT_RVA);
    put_u32(&mut data, text + 16, TEXT_SIZE);
    put_u32(&mut data, text + 20, TEXT_RAW as u32);
    put_u32(&mut data, text + 36, 0x6000_0020);
    let rdata = section_offset + 40;
    put_bytes(&mut data, rdata, b".rdata");
    put_u32(&mut data, rdata + 8, RDATA_SIZE);
    put_u32(&mut data, rdata + 12, RDATA_RVA);
    put_u32(&mut data, rdata + 16, RDATA_SIZE);
    put_u32(&mut data, rdata + 20, RDATA_RAW as u32);
    put_u32(&mut data, rdata + 36, 0x4000_0040);

    // .text: uniform padding, so its entropy is exactly zero.
    data[TEXT_RAW..TEXT_RAW + TEXT_SIZE as usize].fill(0x90);

    // .rdata, at file offset RDATA_RAW; RVAs below are RDATA_RVA + offset.
    let r = RDATA_RAW;

    // Import descriptors: KERNEL32.dll then USER32.dll, then the terminator.
    put_u32(&mut data, r, 0x20C0);
    put_u32(&mut data, r + 4, 0x1111_1111);
    put_u32(&mut data, r + 12, 0x2080);
    put_u32(&mut data, r + 16, 0x20E0);
    put_u32(&mut data, r + 20, 0x2100);
    put_u32(&mut data, r + 24, 0x2222_2222);
    put_u32(&mut data, r + 32, 0x2090);
    put_u32(&mut data, r + 36, 0x2110);

    // Thunks and matching IAT slots.
    if pe32_plus {
        put_u64(&mut data, r + 0xC0, 0x2120);
        put_u64(&mut data, r + 0xC8, 0x8000_0000_0000_0005);
        put_u64(&mut data, r + 0xE0, 0x2120);
        put_u64(&mut data, r + 0xE8, 0x8000_0000_0000_0005);
        put_u64(&mut data, r + 0x100, 0x2130);
        put_u64(&mut data, r + 0x110, 0x2130);
    } else {
        put_u32(&mut data, r + 0xC0, 0x2120);
        put_u32(&mut data, r + 0xC4, 0x8000_0005);
        put_u32(&mut data, r + 0xE0, 0x2120);
        put_u32(&mut data, r + 0xE4, 0x8000_0005);
        put_u32(&mut data, r + 0x100, 0x2130);
        put_u32(&mut data, r + 0x110, 0x2130);
    }

    // Hint/name entries.
    put_u16(&mut data, r + 0x120, 0x1234);
    put_bytes(&mut data, r + 0x122, b"CreateFileA\0");
    put_u16(&mut data, r + 0x130, 0x0007);
    put_bytes(&mut data, r + 0x132, b"MessageBoxA\0");

    // Import DLL names.
    put_bytes(&mut data, r + 0x80, b"KERNEL32.dll\0");
    put_bytes(&mut data, r + 0x90, b"USER32.dll\0");

    // Export directory and its tables.
    let export = r + 0x180;
    put_u32(&mut data, export + 4, 0x3333_3333);
    put_u32(&mut data, export + 12, 0x2170);
    put_u32(&mut data, export + 16, 1);
    put_u32(&mut data, export + 20, 2);
    put_u32(&mut data, export + 24, 2);
    put_u32(&mut data, export + 28, 0x21A8);
    put_u32(&mut data, export + 32, 0x21B0);
    put_u32(&mut data, export + 36, 0x21B8);
    put_u32(&mut data, r + 0x1A8, TEXT_RVA);
    put_u32(&mut data, r + 0x1AC, 0x21E0);
    put_u32(&mut data, r + 0x1B0, 0x21C0);
    put_u32(&mut data, r + 0x1B4, 0x21C6);
    put_u16(&mut data, r + 0x1B8, 0);
    put_u16(&mut data, r + 0x1BA, 1);
    put_bytes(&mut data, r + 0x1C0, b"FuncA\0");
    put_bytes(&mut data, r + 0x1C6, b"FuncB\0");
    put_bytes(&mut data, r + 0x1E0, b"KERNEL32.CreateFileA\0");
    put_bytes(&mut data, r + 0x170, b"test.dll\0");

    // Debug directory entry with a CodeView record.
    let debug = r + 0x200;
    let codeview = r + 0x220;
    put_u32(&mut data, debug + 4, 0x4444_4444);
    put_u32(&mut data, debug + 12, DebugEntry::TYPE_CODEVIEW);
    put_u32(&mut data, debug + 16, 41);
    put_u32(&mut data, debug + 20, 0x2220);
    put_u32(&mut data, debug + 24, 0x620);
    put_bytes(&mut data, codeview, b"RSDS");
    for index in 0..16 {
        data[codeview + 4 + index] = (index + 1) as u8;
    }
    put_u32(&mut data, codeview + 20, 42);
    put_bytes(&mut data, codeview + 24, b"C:\\build\\app.pdb\0");

    // Resource tree: type 16 (version) / name 1 / language 0x409.
    let root = r + 0x280;
    put_u16(&mut data, root + 14, 1);
    put_u32(&mut data, root + 16, 16);
    put_u32(&mut data, root + 20, 0x8000_0018);
    put_u16(&mut data, root + 0x18 + 14, 1);
    put_u32(&mut data, root + 0x28, 1);
    put_u32(&mut data, root + 0x2C, 0x8000_0030);
    put_u16(&mut data, root + 0x30 + 14, 1);
    put_u32(&mut data, root + 0x40, 0x409);
    put_u32(&mut data, root + 0x44, 0x48);
    put_u32(&mut data, root + 0x48, 0x22E0);
    put_u32(&mut data, root + 0x4C, 52);
    put_u32(&mut data, root + 0x50, 1200);

    // VS_FIXEDFILEINFO in the version resource data.
    let version = r + 0x2E0;
    put_u32(&mut data, version, 0xFEEF_04BD);
    put_u32(&mut data, version + 4, 0x0001_0000);
    put_u32(&mut data, version + 8, 0x0001_0002);
    put_u32(&mut data, version + 12, 0x0003_0004);
    put_u32(&mut data, version + 16, 0x0005_0006);
    put_u32(&mut data, version + 20, 0x0007_0008);
    put_u32(&mut data, version + 24, 0x0000_003F);
    put_u32(&mut data, version + 28, 0);
    put_u32(&mut data, version + 32, 0x0004_0004);
    put_u32(&mut data, version + 36, 1);

    // Overlay: the certificate table followed by appended data.
    put_bytes(&mut data, RDATA_RAW + RDATA_SIZE as usize, &overlay);

    // Patch the checksum last, over the final image.
    let checksum_offset = OPTIONAL_OFFSET + 64;
    let checksum = pe_checksum(&data, checksum_offset);
    put_u32(&mut data, checksum_offset, checksum);
    data
}

#[test]
fn pe32_headers() {
    let data = build(false);
    let pe = Pe::parse(&data).unwrap();
    assert_eq!(pe.machine(), 0x014C);
    assert_eq!(pe.machine_name(), "x86");
    assert!(!pe.is_64bit());
    assert!(!pe.is_dll());
    assert!(pe.is_executable());
    assert_eq!(pe.timestamp(), TIMESTAMP);
    assert_eq!(pe.subsystem(), 3);
    assert_eq!(pe.subsystem_name(), "Windows console");
    assert_eq!(pe.entry_point(), TEXT_RVA);
    assert_eq!(pe.entry_point_offset(), Some(TEXT_RAW));
    assert_eq!(pe.image_base(), 0x0040_0000);
    assert_eq!(pe.dos_stub().len(), PE_OFFSET - 0x40);
    assert!(pe.dos_stub().starts_with(DOS_STUB_TEXT));

    let coff = pe.coff_header();
    assert_eq!(coff.number_of_sections, 2);
    assert_eq!(coff.symbol_table_pointer, 0);
    assert_eq!(coff.number_of_symbols, 0);
    assert_eq!(coff.optional_header_size, OPTIONAL_SIZE_32 as u16);
    assert!(coff.is_32bit_machine());

    let optional = pe.optional_header();
    assert_eq!(optional.magic, 0x10B);
    assert_eq!(optional.major_linker_version, 14);
    assert_eq!(optional.minor_linker_version, 0);
    assert_eq!(optional.size_of_code, TEXT_SIZE);
    assert_eq!(optional.size_of_initialized_data, RDATA_SIZE);
    assert_eq!(optional.base_of_code, TEXT_RVA);
    assert_eq!(optional.base_of_data, Some(RDATA_RVA));
    assert_eq!(optional.section_alignment, 0x1000);
    assert_eq!(optional.file_alignment, 0x200);
    assert_eq!(optional.major_operating_system_version, 6);
    assert_eq!(optional.minor_operating_system_version, 1);
    assert_eq!(optional.major_subsystem_version, 6);
    assert_eq!(optional.minor_subsystem_version, 1);
    assert_eq!(optional.size_of_image, 0x3000);
    assert_eq!(optional.size_of_headers, HEADERS_SIZE as u32);
    assert_eq!(optional.size_of_stack_reserve, 0x10_0000);
    assert_eq!(optional.size_of_heap_commit, 0x1000);
    assert_eq!(optional.number_of_rva_and_sizes, 16);
    assert!(optional.has_aslr());
    assert!(optional.has_dep());
    assert!(optional.has_cfg());
    assert!(!optional.has_high_entropy_va());

    assert_eq!(pe.checksum(), pe_checksum(&data, OPTIONAL_OFFSET + 64));
    assert!(pe.verify_checksum());
    assert_eq!(pe.computed_checksum(), pe.checksum());
}

#[test]
fn pe32_plus_headers() {
    let data = build(true);
    let pe = Pe::parse(&data).unwrap();
    assert_eq!(pe.machine(), 0x8664);
    assert_eq!(pe.machine_name(), "x64");
    assert!(pe.is_64bit());
    assert!(pe.is_dll());
    assert!(pe.is_executable());
    assert_eq!(pe.subsystem(), 2);
    assert_eq!(pe.subsystem_name(), "Windows GUI");
    assert_eq!(pe.image_base(), 0x1_4000_0000);

    let optional = pe.optional_header();
    assert_eq!(optional.magic, 0x20B);
    assert_eq!(optional.base_of_data, None);
    assert_eq!(optional.size_of_stack_reserve, 0x20_0000);
    assert_eq!(optional.size_of_stack_commit, 0x2000);
    assert_eq!(optional.size_of_heap_reserve, 0x30_0000);
    assert_eq!(optional.size_of_heap_commit, 0x3000);
    assert!(optional.has_aslr());
    assert!(optional.has_dep());
    assert!(optional.has_cfg());
    assert!(optional.has_high_entropy_va());
    assert!(pe.verify_checksum());
}

#[test]
fn sections_and_rva_mapping() {
    let data = build(false);
    let pe = Pe::parse(&data).unwrap();
    let sections = pe.sections();
    assert_eq!(sections.len(), 2);

    let text = &sections[0];
    assert_eq!(text.name, ".text");
    assert_eq!(text.virtual_address, TEXT_RVA);
    assert_eq!(text.virtual_size, 0x1A0);
    assert_eq!(text.size_of_raw_data, TEXT_SIZE);
    assert_eq!(text.pointer_to_raw_data, TEXT_RAW as u32);
    assert!(text.is_code());
    assert!(text.is_executable());
    assert!(!text.is_writable());
    assert_eq!(text.entropy, 0.0);
    assert!(text.contains_rva(0x1000));
    assert!(text.contains_rva(0x11FF));
    assert!(!text.contains_rva(0x1200));

    let rdata = &sections[1];
    assert_eq!(rdata.name, ".rdata");
    assert!(!rdata.is_code());
    assert!(!rdata.is_executable());
    assert!(!rdata.is_writable());
    assert!(rdata.entropy > 0.0);
    assert_eq!(rdata.raw_end(), Some(RDATA_RAW + RDATA_SIZE as usize));

    // Headers map one to one.
    assert_eq!(pe.rva_to_offset(0), Some(0));
    assert_eq!(pe.rva_to_offset(0x80), Some(0x80));
    assert_eq!(pe.rva_to_offset(0x1FF), Some(0x1FF));
    // Sections map through their raw pointer.
    assert_eq!(pe.rva_to_offset(TEXT_RVA), Some(TEXT_RAW));
    assert_eq!(pe.rva_to_offset(TEXT_RVA + 0x1FF), Some(TEXT_RAW + 0x1FF));
    assert_eq!(pe.rva_to_offset(RDATA_RVA), Some(RDATA_RAW));
    assert_eq!(pe.rva_to_offset(RDATA_RVA + 0x3FF), Some(RDATA_RAW + 0x3FF));
    // Beyond the raw data of the last section, and beyond every section.
    assert_eq!(pe.rva_to_offset(RDATA_RVA + 0x400), None);
    assert_eq!(pe.rva_to_offset(0x3000), None);
    assert_eq!(
        pe.section_for_rva(0x2100).map(|s| s.name.as_str()),
        Some(".rdata")
    );
}

#[test]
fn imports_are_parsed() {
    let data = build(false);
    let pe = Pe::parse(&data).unwrap();
    let imports = pe.imports();
    assert_eq!(imports.len(), 2);
    assert!(pe.delay_imports().is_empty());

    let kernel = &imports[0];
    assert_eq!(kernel.name, "KERNEL32.dll");
    assert_eq!(kernel.original_first_thunk, 0x20C0);
    assert_eq!(kernel.timestamp, 0x1111_1111);
    assert_eq!(kernel.forwarder_chain, 0);
    assert_eq!(kernel.first_thunk, 0x20E0);
    assert_eq!(kernel.functions.len(), 2);

    let create_file = &kernel.functions[0];
    assert_eq!(create_file.name.as_deref(), Some("CreateFileA"));
    assert_eq!(create_file.ordinal, None);
    assert_eq!(create_file.hint, Some(0x1234));
    assert_eq!(create_file.thunk_rva, 0x20C0);
    assert_eq!(create_file.iat_rva, 0x20E0);

    let ordinal = &kernel.functions[1];
    assert_eq!(ordinal.name, None);
    assert_eq!(ordinal.ordinal, Some(5));
    assert_eq!(ordinal.hint, None);
    assert_eq!(ordinal.thunk_rva, 0x20C4);
    assert_eq!(ordinal.iat_rva, 0x20E4);

    let user = &imports[1];
    assert_eq!(user.name, "USER32.dll");
    assert_eq!(user.original_first_thunk, 0x2100);
    assert_eq!(user.timestamp, 0x2222_2222);
    assert_eq!(user.first_thunk, 0x2110);
    assert_eq!(user.functions.len(), 1);
    assert_eq!(user.functions[0].name.as_deref(), Some("MessageBoxA"));
    assert_eq!(user.functions[0].hint, Some(7));
}

#[test]
fn pe32_plus_imports() {
    let data = build(true);
    let pe = Pe::parse(&data).unwrap();
    let imports = pe.imports();
    assert_eq!(imports.len(), 2);
    assert_eq!(imports[0].functions[0].name.as_deref(), Some("CreateFileA"));
    assert_eq!(imports[0].functions[1].ordinal, Some(5));
    assert_eq!(imports[0].functions[1].thunk_rva, 0x20C8);
    assert_eq!(imports[0].functions[1].iat_rva, 0x20E8);
}

#[test]
fn exports_are_parsed() {
    let data = build(false);
    let pe = Pe::parse(&data).unwrap();
    assert_eq!(pe.export_name(), Some("test.dll"));
    let exports = pe.exports();
    assert_eq!(exports.len(), 2);

    assert_eq!(exports[0].name.as_deref(), Some("FuncA"));
    assert_eq!(exports[0].ordinal, 1);
    assert_eq!(exports[0].rva, TEXT_RVA);
    assert_eq!(exports[0].forwarded_to, None);

    assert_eq!(exports[1].name.as_deref(), Some("FuncB"));
    assert_eq!(exports[1].ordinal, 2);
    assert_eq!(exports[1].rva, 0x21E0);
    assert_eq!(
        exports[1].forwarded_to.as_deref(),
        Some("KERNEL32.CreateFileA")
    );
}

#[test]
fn resources_and_version_info() {
    let data = build(false);
    let pe = Pe::parse(&data).unwrap();
    let resources = pe.resources();
    assert_eq!(resources.len(), 1);
    let entry = &resources[0];
    assert_eq!(entry.type_id, ResourceName::Id(16));
    assert_eq!(entry.name_id, ResourceName::Id(1));
    assert_eq!(entry.language_id, ResourceName::Id(0x409));
    assert_eq!(entry.data_rva, 0x22E0);
    assert_eq!(entry.size, 52);
    assert_eq!(entry.code_page, 1200);
    assert_eq!(entry.offset, Some(0x6E0));

    let version = pe.version_info().unwrap();
    assert_eq!(version.file_version(), "1.2.3.4");
    assert_eq!(version.product_version(), "5.6.7.8");
    assert_eq!(version.file_flags_mask, 0x3F);
    assert_eq!(version.file_os, 0x0004_0004);
    assert_eq!(version.file_type, 1);
}

#[test]
fn debug_entries_and_codeview() {
    let data = build(false);
    let pe = Pe::parse(&data).unwrap();
    let entries = pe.debug_entries();
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry.characteristics, 0);
    assert_eq!(entry.timestamp, 0x4444_4444);
    assert_eq!(entry.major_version, 0);
    assert_eq!(entry.minor_version, 0);
    assert_eq!(entry.debug_type, DebugEntry::TYPE_CODEVIEW);
    assert_eq!(entry.size_of_data, 41);
    assert_eq!(entry.address_of_raw_data, 0x2220);
    assert_eq!(entry.pointer_to_raw_data, 0x620);

    let codeview = entry.codeview.as_ref().unwrap();
    assert_eq!(codeview.signature, 0x5344_5352);
    assert_eq!(codeview.age, 42);
    assert_eq!(codeview.timestamp, None);
    assert_eq!(codeview.pdb_path, r"C:\build\app.pdb");
    assert_eq!(
        codeview.guid_string().as_deref(),
        Some("04030201-0605-0807-090A-0B0C0D0E0F10")
    );
    assert_eq!(
        codeview.guid,
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
    );
}

#[test]
fn overlay_and_certificate() {
    let data = build(false);
    let pe = Pe::parse(&data).unwrap();
    let expected = overlay();
    let overlay = pe.overlay().unwrap();
    assert_eq!(overlay.len(), expected.len());
    assert_eq!(overlay, expected.as_slice());
    assert_eq!(&overlay[CERTIFICATE.len()..], OVERLAY_TAIL);

    let certificate = pe.certificate().unwrap();
    assert_eq!(certificate, CERTIFICATE);
    assert_eq!(
        pe.data_directory(DataDirectory::SECURITY),
        Some(DataDirectory {
            virtual_address: 0x800,
            size: 0x10,
        })
    );
    assert_eq!(
        pe.data_directory(DataDirectory::IMPORT),
        Some(DataDirectory {
            virtual_address: 0x2000,
            size: 60,
        })
    );
    assert_eq!(
        pe.data_directory(DataDirectory::TLS),
        Some(DataDirectory::default())
    );
    assert_eq!(pe.data_directory(16), None);
    assert_eq!(pe.data_directories().len(), 16);
}

#[test]
fn rejects_bad_dos_signature() {
    let mut data = build(false);
    data[0] = b'X';
    assert_eq!(Pe::parse(&data).unwrap_err(), PeError::BadDosSignature);
}

#[test]
fn rejects_bad_pe_signature() {
    let mut data = build(false);
    data[PE_OFFSET] = b'X';
    assert_eq!(Pe::parse(&data).unwrap_err(), PeError::BadPeSignature);
}

#[test]
fn rejects_unsupported_optional_magic() {
    let mut data = build(false);
    put_u16(&mut data, OPTIONAL_OFFSET, 0x107);
    assert_eq!(
        Pe::parse(&data).unwrap_err(),
        PeError::UnsupportedOptionalHeaderMagic(0x107)
    );
}

#[test]
fn rejects_section_beyond_file() {
    let data = build(false);
    // Cut inside .rdata: .text still fits, .rdata's raw data does not.
    match Pe::parse(&data[..0x500]) {
        Err(PeError::SectionBeyondFile(index)) => assert_eq!(index, 1),
        other => panic!("expected SectionBeyondFile(1), got {other:?}"),
    }
}

#[test]
fn rejects_truncated_imports() {
    let mut data = build(false);
    // Point the first DLL's name-thunk table at the last four bytes of
    // .rdata, make that entry an ordinal, and cut the file so the next
    // entry cannot be read.
    put_u32(&mut data, RDATA_RAW, 0x23FC);
    put_u32(&mut data, RDATA_RAW + 0x3FC, 0x8000_0005);
    data.truncate(RDATA_RAW + RDATA_SIZE as usize);
    match Pe::parse(&data) {
        Err(PeError::Truncated { context, .. }) => assert_eq!(context, "import thunks"),
        other => panic!("expected a truncated thunk table, got {other:?}"),
    }
}

#[test]
fn rejects_short_input() {
    assert!(matches!(Pe::parse(b"MZ"), Err(PeError::Truncated { .. })));
    assert!(matches!(Pe::parse(b""), Err(PeError::BadDosSignature)));
}

// ------------------------------------------------- extended structures

/// Offset of one data directory entry in the optional header.
fn data_directory_offset(pe32_plus: bool, index: usize) -> usize {
    OPTIONAL_OFFSET + if pe32_plus { 112 } else { 96 } + index * 8
}

#[test]
fn delay_imports_are_parsed() {
    let mut data = build(false);
    // A delay import descriptor at .rdata+0x340 (RVA 0x2340), followed by the
    // zero terminator, the DLL name, the INT and IAT arrays and a hint/name.
    let descriptor = RDATA_RAW + 0x340;
    put_u32(&mut data, descriptor, 1); // grAttrs: RVAs, not VAs
    put_u32(&mut data, descriptor + 4, 0x2380); // szName
    put_u32(&mut data, descriptor + 16, 0x23A0); // pIAT
    put_u32(&mut data, descriptor + 20, 0x2390); // pINT
    put_u32(&mut data, descriptor + 28, 0x5555_5555); // dwTimeStamp
    put_bytes(&mut data, RDATA_RAW + 0x380, b"DELAY.dll\0");
    put_u32(&mut data, RDATA_RAW + 0x390, 0x23B0);
    put_u32(&mut data, RDATA_RAW + 0x394, 0x8000_0009);
    put_u32(&mut data, RDATA_RAW + 0x398, 0);
    put_u32(&mut data, RDATA_RAW + 0x3A0, 0x23B0);
    put_u32(&mut data, RDATA_RAW + 0x3A4, 0x8000_0009);
    put_u32(&mut data, RDATA_RAW + 0x3A8, 0);
    put_u16(&mut data, RDATA_RAW + 0x3B0, 3);
    put_bytes(&mut data, RDATA_RAW + 0x3B2, b"DelayFunc\0");
    let directory = data_directory_offset(false, DataDirectory::DELAY_IMPORT);
    put_u32(&mut data, directory, 0x2340);
    put_u32(&mut data, directory + 4, 64);

    let pe = Pe::parse(&data).unwrap();
    assert_eq!(pe.delay_imports().len(), 1);
    let delay = &pe.delay_imports()[0];
    assert_eq!(delay.name, "DELAY.dll");
    assert_eq!(delay.original_first_thunk, 0x2390);
    assert_eq!(delay.first_thunk, 0x23A0);
    assert_eq!(delay.timestamp, 0x5555_5555);
    assert_eq!(delay.functions.len(), 2);
    assert_eq!(delay.functions[0].name.as_deref(), Some("DelayFunc"));
    assert_eq!(delay.functions[0].hint, Some(3));
    assert_eq!(delay.functions[0].iat_rva, 0x23A0);
    assert_eq!(delay.functions[1].ordinal, Some(9));
    assert_eq!(delay.functions[1].iat_rva, 0x23A4);

    // With attributes 0 the descriptor fields are virtual addresses.
    let mut vas = data.clone();
    put_u32(&mut vas, descriptor, 0);
    put_u32(&mut vas, descriptor + 4, 0x0040_0000 + 0x2380);
    put_u32(&mut vas, descriptor + 16, 0x0040_0000 + 0x23A0);
    put_u32(&mut vas, descriptor + 20, 0x0040_0000 + 0x2390);
    let pe = Pe::parse(&vas).unwrap();
    assert_eq!(pe.delay_imports()[0].name, "DELAY.dll");
    assert_eq!(pe.delay_imports()[0].functions.len(), 2);
}

#[test]
fn tls_callbacks_are_parsed() {
    for pe32_plus in [false, true] {
        let mut data = build(pe32_plus);
        let header = if pe32_plus { 40 } else { 24 };
        let array = RDATA_RAW + if pe32_plus { 0x368 } else { 0x360 };
        let array_rva = if pe32_plus { 0x2368 } else { 0x2360 };
        let directory = data_directory_offset(pe32_plus, DataDirectory::TLS);
        put_u32(&mut data, directory, 0x2340);
        put_u32(&mut data, directory + 4, header as u32);

        let tls = RDATA_RAW + 0x340;
        let base = if pe32_plus {
            0x1_4000_0000u64
        } else {
            0x0040_0000
        };
        if pe32_plus {
            put_u64(&mut data, tls, base + 0x1000);
            put_u64(&mut data, tls + 8, base + 0x1010);
            put_u64(&mut data, tls + 16, base + 0x2000);
            put_u64(&mut data, tls + 24, base + array_rva as u64);
            put_u32(&mut data, tls + 32, 0x20);
            put_u32(&mut data, tls + 36, 0x00A0_0000);
            put_u64(&mut data, array, base + 0x1000);
            put_u64(&mut data, array + 8, base + 0x1010);
            put_u64(&mut data, array + 16, 0);
        } else {
            put_u32(&mut data, tls, 0x0040_1000);
            put_u32(&mut data, tls + 4, 0x0040_1010);
            put_u32(&mut data, tls + 8, 0x0040_2000);
            put_u32(&mut data, tls + 12, 0x0040_0000 + array_rva);
            put_u32(&mut data, tls + 16, 0x20);
            put_u32(&mut data, tls + 20, 0x00A0_0000);
            put_u32(&mut data, array, 0x0040_1000);
            put_u32(&mut data, array + 4, 0x0040_1010);
            put_u32(&mut data, array + 8, 0);
        }

        let pe = Pe::parse(&data).unwrap();
        let tls = pe.tls().unwrap();
        assert_eq!(tls.start_address_of_raw_data, base + 0x1000);
        assert_eq!(tls.end_address_of_raw_data, base + 0x1010);
        assert_eq!(tls.address_of_index, base + 0x2000);
        assert_eq!(tls.address_of_callbacks, base + array_rva as u64);
        assert_eq!(tls.size_of_zero_fill, 0x20);
        assert_eq!(tls.characteristics, 0x00A0_0000);
        assert_eq!(tls.callbacks, [0x1000, 0x1010]);
        assert_eq!(pe.tls_callbacks(), [0x1000, 0x1010]);
    }

    // The plain fixture has no TLS directory.
    let plain = build(false);
    let pe = Pe::parse(&plain).unwrap();
    assert!(pe.tls().is_none());
    assert!(pe.tls_callbacks().is_empty());
}

#[test]
fn tls_errors_are_typed() {
    // A TLS directory RVA that does not map into the file.
    let mut data = build(false);
    let directory = data_directory_offset(false, DataDirectory::TLS);
    put_u32(&mut data, directory, 0x3000);
    put_u32(&mut data, directory + 4, 24);
    match Pe::parse(&data) {
        Err(PeError::InvalidRva { context, rva }) => {
            assert_eq!(context, "TLS directory");
            assert_eq!(rva, 0x3000);
        }
        other => panic!("expected an invalid TLS directory, got {other:?}"),
    }

    // A callback address below the image base, one entry past the section.
    let mut data = build(false);
    put_u32(&mut data, directory, 0x2340);
    put_u32(&mut data, directory + 4, 24);
    let tls = RDATA_RAW + 0x340;
    put_u32(&mut data, tls + 12, 0x0040_0000 + 0x23FC);
    put_u32(&mut data, RDATA_RAW + 0x3FC, 0x0040_1000);
    put_u32(&mut data, RDATA_RAW + 0x400, 0x0000_0010);
    match Pe::parse(&data) {
        Err(PeError::BadTable { context, reason }) => {
            assert_eq!(context, "TLS callback");
            assert_eq!(reason, "address below the image base");
        }
        other => panic!("expected a bad TLS callback, got {other:?}"),
    }
}

#[test]
fn clr_header_is_detected() {
    let mut data = build(false);
    let directory = data_directory_offset(false, DataDirectory::CLR_RUNTIME);
    put_u32(&mut data, directory, 0x2340);
    put_u32(&mut data, directory + 4, 72);
    let clr = RDATA_RAW + 0x340;
    put_u32(&mut data, clr, 72);
    put_u16(&mut data, clr + 4, 2);
    put_u16(&mut data, clr + 6, 5);
    put_u32(&mut data, clr + 8, 0x3000); // metadata RVA
    put_u32(&mut data, clr + 12, 0x100); // metadata size
    put_u32(
        &mut data,
        clr + 16,
        hexcraft::pe::ClrHeader::FLAG_IL_ONLY | hexcraft::pe::ClrHeader::FLAG_32BIT_REQUIRED,
    );
    put_u32(&mut data, clr + 20, 0x0600_0001); // entry point token
    put_u32(&mut data, clr + 32, 0x2500); // strong name signature RVA
    put_u32(&mut data, clr + 36, 0x80);

    let pe = Pe::parse(&data).unwrap();
    assert!(pe.is_dotnet());
    let header = pe.clr_header().unwrap();
    assert_eq!(header.cb, 72);
    assert_eq!(header.major_runtime_version, 2);
    assert_eq!(header.minor_runtime_version, 5);
    assert_eq!(header.metadata.virtual_address, 0x3000);
    assert_eq!(header.metadata.size, 0x100);
    assert_eq!(header.entry_point, 0x0600_0001);
    assert_eq!(header.strong_name_signature.virtual_address, 0x2500);
    assert!(header.is_il_only());
    assert!(header.is_32bit_required());
    assert!(!header.is_32bit_preferred());
    assert!(!header.is_strong_name_signed());
    assert!(!header.has_native_entry_point());
    assert_eq!(header.flag_names(), ["IL_ONLY", "32BIT_REQUIRED"]);

    // A header that claims to be smaller than itself is rejected.
    let mut bad = data.clone();
    put_u32(&mut bad, clr, 4);
    match Pe::parse(&bad) {
        Err(PeError::BadTable { context, .. }) => assert_eq!(context, "CLR runtime header"),
        other => panic!("expected a bad CLR header, got {other:?}"),
    }
}

// ------------------------------------------------------------ .NET metadata

fn add_heap_string(strings: &mut Vec<u8>, text: &str) -> u32 {
    let index = strings.len() as u32;
    strings.extend_from_slice(text.as_bytes());
    strings.push(0);
    index
}

fn add_heap_blob(blobs: &mut Vec<u8>, data: &[u8]) -> u32 {
    let index = blobs.len() as u32;
    assert!(data.len() < 0x80);
    blobs.push(data.len() as u8);
    blobs.extend_from_slice(data);
    index
}

fn pad4(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}

fn index16(table: &mut Vec<u8>, value: u32) {
    table.extend_from_slice(&(value as u16).to_le_bytes());
}

/// Append a `.clr` section holding the CLR header, `metadata` and
/// `resources`, and point the CLR runtime directory at it.
fn build_managed(metadata: &[u8], resources: &[u8]) -> Vec<u8> {
    let mut data = build(false);
    let raw = (data.len() + 0x1FF) & !0x1FF;
    let metadata_offset = 72usize;
    let resources_offset = metadata_offset + metadata.len();
    let section_size = resources_offset + resources.len();
    let raw_size = (section_size + 0x1FF) & !0x1FF;
    data.resize(raw + raw_size, 0);

    // Third section: .clr at RVA 0x3000.
    let third = OPTIONAL_OFFSET + OPTIONAL_SIZE_32 + 80;
    put_bytes(&mut data, third, b".clr");
    put_u32(&mut data, third + 8, section_size as u32);
    put_u32(&mut data, third + 12, 0x3000);
    put_u32(&mut data, third + 16, raw_size as u32);
    put_u32(&mut data, third + 20, raw as u32);
    put_u32(&mut data, third + 36, 0x4000_0040);
    put_u16(&mut data, PE_OFFSET + 4 + 2, 3);

    // CLR runtime header, then the metadata and the CLR resources.
    put_u32(&mut data, raw, 72);
    put_u16(&mut data, raw + 4, 2);
    put_u16(&mut data, raw + 6, 5);
    put_u32(&mut data, raw + 8, 0x3000 + metadata_offset as u32);
    put_u32(&mut data, raw + 12, metadata.len() as u32);
    put_u32(&mut data, raw + 16, 1); // IL_ONLY
    put_u32(&mut data, raw + 24, 0x3000 + resources_offset as u32);
    put_u32(&mut data, raw + 28, resources.len() as u32);
    put_bytes(&mut data, raw + metadata_offset, metadata);
    put_bytes(&mut data, raw + resources_offset, resources);

    let directory = data_directory_offset(false, DataDirectory::CLR_RUNTIME);
    put_u32(&mut data, directory, 0x3000);
    put_u32(&mut data, directory + 4, 72);
    data
}

/// A metadata root with one stream of every named kind and a #~ stream with
/// Module, TypeRef, TypeDef, Field, MethodDef, Param, MemberRef, Assembly,
/// AssemblyRef, File and ManifestResource rows.
fn build_dotnet_metadata() -> (Vec<u8>, Vec<u8>) {
    let mut strings = vec![0u8];
    let module_name = add_heap_string(&mut strings, "Test.dll");
    let object_name = add_heap_string(&mut strings, "Object");
    let string_name = add_heap_string(&mut strings, "String");
    let system = add_heap_string(&mut strings, "System");
    let module_type = add_heap_string(&mut strings, "<Module>");
    let program = add_heap_string(&mut strings, "Program");
    let demo = add_heap_string(&mut strings, "Demo");
    let count = add_heap_string(&mut strings, "count");
    let main = add_heap_string(&mut strings, "Main");
    let args = add_heap_string(&mut strings, "args");
    let to_string = add_heap_string(&mut strings, "ToString");
    let test = add_heap_string(&mut strings, "Test");
    let mscorlib = add_heap_string(&mut strings, "mscorlib");
    let other = add_heap_string(&mut strings, "other.dll");
    let embedded = add_heap_string(&mut strings, "embedded.bin");
    let res = add_heap_string(&mut strings, "res.txt");

    let mut blobs = vec![0u8];
    let field_signature = add_heap_blob(&mut blobs, &[0x06, 0x08]);
    let method_signature = add_heap_blob(&mut blobs, &[0x20, 0x01, 0x01, 0x0E]);
    let member_signature = add_heap_blob(&mut blobs, &[0x20, 0x00, 0x0E]);
    let token = add_heap_blob(
        &mut blobs,
        &[0xB7, 0x7A, 0x5C, 0x56, 0x19, 0x34, 0xE0, 0x89],
    );

    let mut guid = vec![0u8];
    guid.extend((0..16).map(|index| index as u8 + 1));

    let valid: u64 = [0u64, 1, 2, 4, 6, 8, 0x0A, 0x20, 0x23, 0x26, 0x28]
        .iter()
        .fold(0, |mask, table| mask | (1u64 << *table));
    let mut table = Vec::new();
    table.extend_from_slice(&0u32.to_le_bytes());
    table.extend_from_slice(&[2, 0, 0, 1]);
    table.extend_from_slice(&valid.to_le_bytes());
    table.extend_from_slice(&0u64.to_le_bytes());
    for rows in [1u32, 2, 2, 1, 1, 1, 1, 1, 1, 1, 2] {
        table.extend_from_slice(&rows.to_le_bytes());
    }

    // Module.
    index16(&mut table, 0);
    index16(&mut table, module_name);
    index16(&mut table, 1);
    index16(&mut table, 0);
    index16(&mut table, 0);
    // TypeRef: System.Object and System.String, both from the assembly.
    for name in [object_name, string_name] {
        index16(&mut table, 6); // AssemblyRef 1
        index16(&mut table, name);
        index16(&mut table, system);
    }
    // TypeDef: <Module>, then Demo.Program : System.Object.
    table.extend_from_slice(&0u32.to_le_bytes());
    index16(&mut table, module_type);
    index16(&mut table, 0);
    index16(&mut table, 0);
    index16(&mut table, 1);
    index16(&mut table, 1);
    table.extend_from_slice(&0u32.to_le_bytes());
    index16(&mut table, program);
    index16(&mut table, demo);
    index16(&mut table, 5); // TypeRef 1
    index16(&mut table, 1);
    index16(&mut table, 1);
    // Field.
    index16(&mut table, 0x21);
    index16(&mut table, count);
    index16(&mut table, field_signature);
    // MethodDef.
    table.extend_from_slice(&0u32.to_le_bytes());
    index16(&mut table, 0);
    index16(&mut table, 0x16);
    index16(&mut table, main);
    index16(&mut table, method_signature);
    index16(&mut table, 1);
    // Param.
    index16(&mut table, 0);
    index16(&mut table, 1);
    index16(&mut table, args);
    // MemberRef: System.String.ToString.
    index16(&mut table, 9); // TypeRef 1
    index16(&mut table, to_string);
    index16(&mut table, member_signature);
    // Assembly.
    table.extend_from_slice(&0x8004u32.to_le_bytes());
    for part in [1u16, 2, 3, 4] {
        table.extend_from_slice(&part.to_le_bytes());
    }
    table.extend_from_slice(&0u32.to_le_bytes());
    index16(&mut table, 0); // public key
    index16(&mut table, test);
    index16(&mut table, 0); // culture
    // AssemblyRef.
    for part in [4u16, 0, 0, 0] {
        table.extend_from_slice(&part.to_le_bytes());
    }
    table.extend_from_slice(&0u32.to_le_bytes());
    index16(&mut table, token);
    index16(&mut table, mscorlib);
    index16(&mut table, 0); // culture
    index16(&mut table, 0); // hash
    // File.
    table.extend_from_slice(&0u32.to_le_bytes());
    index16(&mut table, other);
    index16(&mut table, 0);
    // ManifestResource: one embedded, one in the referenced assembly.
    table.extend_from_slice(&0u32.to_le_bytes());
    table.extend_from_slice(&1u32.to_le_bytes());
    index16(&mut table, embedded);
    index16(&mut table, 0);
    table.extend_from_slice(&0x20u32.to_le_bytes());
    table.extend_from_slice(&1u32.to_le_bytes());
    index16(&mut table, res);
    index16(&mut table, 5); // AssemblyRef 1

    let streams: Vec<(&str, Vec<u8>)> = vec![
        ("#~", table),
        ("#Strings", strings),
        ("#US", vec![0]),
        ("#GUID", guid),
        ("#Blob", blobs),
        ("#Schema", b"<schema/>".to_vec()),
    ];
    let mut root = Vec::new();
    root.extend_from_slice(&0x424A_5342u32.to_le_bytes());
    root.extend_from_slice(&1u16.to_le_bytes());
    root.extend_from_slice(&1u16.to_le_bytes());
    root.extend_from_slice(&0u32.to_le_bytes());
    root.extend_from_slice(&12u32.to_le_bytes());
    root.extend_from_slice(b"v4.0.30319\0\0");
    root.extend_from_slice(&0u16.to_le_bytes());
    root.extend_from_slice(&(streams.len() as u16).to_le_bytes());
    let mut header = root.len();
    let header_size: usize = streams
        .iter()
        .map(|(name, _)| 8 + ((name.len() + 1 + 3) & !3))
        .sum();
    root.resize(root.len() + header_size, 0);
    for (name, bytes) in &streams {
        pad4(&mut root);
        let offset = root.len() as u32;
        put_u32(&mut root, header, offset);
        put_u32(&mut root, header + 4, bytes.len() as u32);
        put_bytes(&mut root, header + 8, name.as_bytes());
        header += 8 + ((name.len() + 1 + 3) & !3);
        root.extend_from_slice(bytes);
    }
    (root, b"RESOURCE-DATA".to_vec())
}

/// The offset of the #~ stream inside the metadata root.
fn table_stream_offset(metadata: &[u8]) -> usize {
    let name = metadata
        .windows(3)
        .position(|window| window == b"#~\0")
        .unwrap();
    u32::from_le_bytes(metadata[name - 8..name - 4].try_into().unwrap()) as usize
}

#[test]
fn dotnet_metadata_is_parsed() {
    let (metadata, resources) = build_dotnet_metadata();
    let data = build_managed(&metadata, &resources);
    let pe = Pe::parse(&data).unwrap();
    assert!(pe.is_dotnet());
    let dotnet = pe.dotnet_metadata().unwrap();
    assert_eq!(dotnet.version, "v4.0.30319");
    let streams: Vec<&str> = dotnet
        .streams
        .iter()
        .map(|stream| stream.name.as_str())
        .collect();
    assert_eq!(
        streams,
        ["#~", "#Strings", "#US", "#GUID", "#Blob", "#Schema"]
    );
    assert!(dotnet.streams.iter().all(|stream| stream.size > 0));

    let assembly = dotnet.assembly.unwrap();
    assert_eq!(assembly.name, "Test");
    assert_eq!(assembly.version, "1.2.3.4");
    assert_eq!(assembly.culture, "");
    assert_eq!(assembly.flags, 0);

    assert_eq!(dotnet.references.len(), 1);
    let reference = &dotnet.references[0];
    assert_eq!(reference.name, "mscorlib");
    assert_eq!(reference.version, "4.0.0.0");
    assert_eq!(reference.culture, "");
    assert_eq!(
        reference.public_key_token.as_deref(),
        Some(&[0xB7, 0x7A, 0x5C, 0x56, 0x19, 0x34, 0xE0, 0x89][..])
    );

    assert_eq!(dotnet.types.len(), 2);
    let module = &dotnet.types[0];
    assert_eq!(module.name, "<Module>");
    assert_eq!(module.namespace, "");
    assert_eq!(module.base_type, None);
    assert!(module.methods.is_empty());
    assert!(module.fields.is_empty());
    let program = &dotnet.types[1];
    assert_eq!(program.namespace, "Demo");
    assert_eq!(program.name, "Program");
    assert_eq!(program.base_type.as_deref(), Some("System.Object"));
    assert_eq!(program.methods.len(), 1);
    assert_eq!(program.methods[0].name, "Main");
    assert_eq!(program.methods[0].signature, "void (System.String)");
    assert_eq!(program.fields.len(), 1);
    assert_eq!(program.fields[0].name, "count");
    assert_eq!(program.fields[0].signature, "System.Int32");

    assert_eq!(dotnet.resources.len(), 2);
    assert_eq!(dotnet.resources[0].name, "embedded.bin");
    assert!(dotnet.resources[0].embedded);
    assert_eq!(dotnet.resources[0].implementation, None);
    assert_eq!(dotnet.resources[1].name, "res.txt");
    assert!(!dotnet.resources[1].embedded);
    assert_eq!(dotnet.resources[1].offset, 0x20);
    assert_eq!(
        dotnet.resources[1].implementation.as_deref(),
        Some("mscorlib")
    );
}

#[test]
fn dotnet_metadata_rejects_hostile_input() {
    let data = build(false);
    let pe = Pe::parse(&data).unwrap();
    assert_eq!(pe.dotnet_metadata(), None);
    assert_eq!(
        pe.try_dotnet_metadata().unwrap_err(),
        DotnetError::NotManaged
    );

    let (metadata, resources) = build_dotnet_metadata();

    // A wrong root signature is a typed error.
    let mut bad = metadata.clone();
    bad[0] ^= 0xFF;
    let data = build_managed(&bad, &resources);
    let pe = Pe::parse(&data).unwrap();
    assert_eq!(
        pe.try_dotnet_metadata().unwrap_err(),
        DotnetError::BadSignature
    );

    // A table row count above the cap.
    let mut huge = metadata.clone();
    let tables = table_stream_offset(&huge);
    huge[tables + 24..tables + 28].copy_from_slice(&u32::MAX.to_le_bytes());
    let data = build_managed(&huge, &resources);
    let pe = Pe::parse(&data).unwrap();
    assert!(matches!(
        pe.try_dotnet_metadata(),
        Err(DotnetError::TooManyEntries { .. })
    ));

    // A string index past the heap.
    let mut bad_index = metadata.clone();
    let tables = table_stream_offset(&bad_index);
    let module_row = tables + 24 + 11 * 4;
    bad_index[module_row + 2..module_row + 4].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let data = build_managed(&bad_index, &resources);
    let pe = Pe::parse(&data).unwrap();
    assert!(matches!(
        pe.try_dotnet_metadata(),
        Err(DotnetError::InvalidHeapIndex { heap: "#Strings" })
    ));

    // Every truncation and mutation either parses or returns None.
    for length in (0..metadata.len()).step_by(5) {
        let data = build_managed(&metadata[..length], &resources);
        let pe = Pe::parse(&data).unwrap();
        let _ = pe.dotnet_metadata();
    }
    for index in (0..metadata.len()).step_by(7) {
        let mut mutated = metadata.clone();
        mutated[index] ^= 0xFF;
        let data = build_managed(&mutated, &resources);
        let pe = Pe::parse(&data).unwrap();
        let _ = pe.dotnet_metadata();
    }
}

#[test]
fn resource_names_are_decoded() {
    let mut data = build(false);
    let root = RDATA_RAW + 0x280;
    // Make the resource type a string instead of the numeric id 16.
    put_u32(&mut data, root + 16, 0x8000_0100);
    put_u16(&mut data, root + 0x100, 6);
    for (index, unit) in "MYTYPE".encode_utf16().enumerate() {
        put_u16(&mut data, root + 0x102 + index * 2, unit);
    }
    let pe = Pe::parse(&data).unwrap();
    let entry = &pe.resources()[0];
    assert_eq!(entry.type_id, ResourceName::Name("MYTYPE".to_string()));
    assert_eq!(entry.name_id, ResourceName::Id(1));
    assert_eq!(entry.language_id, ResourceName::Id(0x409));
    assert!(pe.version_info().is_none());
    assert!(pe.version_details().is_none());
}

// ---------------------------------------------------- version information

fn utf16(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Pad a node body so that the next member starts on a 4-byte boundary,
/// counting the 6-byte node header.
fn pad_node(body: &mut Vec<u8>) {
    while !(6 + body.len()).is_multiple_of(4) {
        body.push(0);
    }
}

fn version_node(key: &str, value_type: u16, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let mut body = utf16(key);
    body.extend_from_slice(&[0, 0]);
    pad_node(&mut body);
    body.extend_from_slice(value);
    pad_node(&mut body);
    for child in children {
        body.extend_from_slice(child);
    }
    let value_length = if value_type == 1 {
        value.len() / 2
    } else {
        value.len()
    };
    let mut out = Vec::new();
    out.extend_from_slice(&((6 + body.len()) as u16).to_le_bytes());
    out.extend_from_slice(&(value_length as u16).to_le_bytes());
    out.extend_from_slice(&value_type.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn version_string_node(key: &str, text: &str) -> Vec<u8> {
    let mut value = utf16(text);
    value.extend_from_slice(&[0, 0]);
    version_node(key, 1, &value, &[])
}

fn build_version_resource() -> Vec<u8> {
    let mut fixed = vec![0u8; 52];
    put_u32(&mut fixed, 0, 0xFEEF_04BD);
    put_u32(&mut fixed, 4, 0x0001_0000);
    put_u32(&mut fixed, 8, 0x0001_0002);
    put_u32(&mut fixed, 12, 0x0003_0004);
    put_u32(&mut fixed, 16, 0x0005_0006);
    put_u32(&mut fixed, 20, 0x0007_0008);
    put_u32(&mut fixed, 24, 0x0000_003F);
    put_u32(&mut fixed, 32, 0x0004_0004);
    put_u32(&mut fixed, 36, 1);

    let table = version_node(
        "040904B0",
        1,
        &[],
        &[version_string_node("CompanyName", "HexCraft")],
    );
    let string_file_info = version_node("StringFileInfo", 1, &[], &[table]);
    let translation = version_node("Translation", 0, &[0x09, 0x04, 0xB0, 0x04], &[]);
    let var_file_info = version_node("VarFileInfo", 1, &[], &[translation]);
    version_node(
        "VS_VERSION_INFO",
        0,
        &fixed,
        &[string_file_info, var_file_info],
    )
}

#[test]
fn version_details_are_parsed() {
    let mut data = build(false);
    let resource = build_version_resource();
    assert!(resource.len() <= 288);
    put_bytes(&mut data, RDATA_RAW + 0x2E0, &resource);
    // The resource data entry's size field.
    put_u32(&mut data, RDATA_RAW + 0x280 + 0x4C, resource.len() as u32);

    let pe = Pe::parse(&data).unwrap();
    let details = pe.version_details().unwrap();
    assert_eq!(details.fixed, pe.version_info());
    assert_eq!(details.fixed.unwrap().file_version(), "1.2.3.4");
    assert_eq!(details.strings.len(), 1);
    assert_eq!(details.get("CompanyName"), Some("HexCraft"));
    assert_eq!(details.get("companyname"), Some("HexCraft"));
    assert_eq!(details.get("Missing"), None);
    assert_eq!(details.translations, [(0x409, 0x4B0)]);

    // Truncating the resource makes the details unavailable, not a panic.
    let mut truncated = data.clone();
    put_u32(&mut truncated, RDATA_RAW + 0x280 + 0x4C, 8);
    let pe = Pe::parse(&truncated).unwrap();
    assert!(pe.version_details().is_none());
}

// ---------------------------------------------------------- Authenticode

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = content.len();
    if length < 0x80 {
        out.push(length as u8);
    } else if length <= 0xFF {
        out.push(0x81);
        out.push(length as u8);
    } else {
        out.push(0x82);
        out.push((length >> 8) as u8);
        out.push(length as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    der(0x31, &parts.concat())
}

fn der_oid(oid: &str) -> Vec<u8> {
    let parts: Vec<u64> = oid.split('.').map(|part| part.parse().unwrap()).collect();
    let mut content = vec![(parts[0] * 40 + parts[1]) as u8];
    for &part in &parts[2..] {
        let mut encoded = vec![(part & 0x7F) as u8];
        let mut value = part >> 7;
        while value > 0 {
            encoded.push(((value & 0x7F) as u8) | 0x80);
            value >>= 7;
        }
        encoded.reverse();
        content.extend_from_slice(&encoded);
    }
    der(0x06, &content)
}

fn der_utf8(text: &str) -> Vec<u8> {
    der(0x0C, text.as_bytes())
}

fn der_int(value: u8) -> Vec<u8> {
    der(0x02, &[value])
}

fn der_octets(bytes: &[u8]) -> Vec<u8> {
    der(0x04, bytes)
}

/// A minimal Authenticode PKCS#7 SignedData.
fn build_pkcs7() -> Vec<u8> {
    let subject = der_seq(&[der_set(&[der_seq(&[
        der_oid("2.5.4.3"),
        der_utf8("HexCraft Test"),
    ])])]);
    let issuer = der_seq(&[der_set(&[der_seq(&[
        der_oid("2.5.4.10"),
        der_utf8("HexCraft CA"),
    ])])]);
    let serial = der_int(0x2A);
    let signature_algorithm = der_seq(&[der_oid("1.2.840.113549.1.1.11")]);
    let tbs = der_seq(&[
        der(0xA0, &der_int(2)),
        serial.clone(),
        signature_algorithm.clone(),
        issuer.clone(),
        der_seq(&[]), // validity, not read
        subject,
        der_seq(&[]), // subject public key info, not read
    ]);
    let certificate = der_seq(&[tbs, signature_algorithm, der(0x03, &[0x00, 0xAA])]);

    let sha256 = der_seq(&[der_oid("2.16.840.1.101.3.4.2.1")]);
    let rsa = der_seq(&[der_oid("1.2.840.113549.1.1.1")]);
    let signer = der_seq(&[
        der_int(1),
        der_seq(&[issuer, serial]),
        sha256.clone(),
        rsa,
        der_octets(&[0xDE, 0xAD]),
    ]);

    let spc_digest = der_seq(&[sha256.clone(), der_octets(&[0x11, 0x22, 0x33, 0x44])]);
    let spc_indirect = der_seq(&[der_seq(&[der_oid("1.3.6.1.4.1.311.2.1.15")]), spc_digest]);
    let encapsulated = der_seq(&[der_oid("1.3.6.1.4.1.311.2.1.4"), der(0xA0, &spc_indirect)]);
    let signed_data = der_seq(&[
        der_int(1),
        der_set(&[sha256]),
        encapsulated,
        der(0xA0, &certificate),
        der_set(&[signer]),
    ]);
    der_seq(&[der_oid("1.2.840.113549.1.7.2"), der(0xA0, &signed_data)])
}

/// Install a WIN_CERTIFICATE carrying `payload` in the overlay and point the
/// security directory at it.
fn install_certificate(data: &mut Vec<u8>, payload: &[u8]) {
    install_certificates(data, &[payload]);
}

#[test]
fn authenticode_signature_summary() {
    let mut data = build(false);
    install_certificate(&mut data, &build_pkcs7());

    let pe = Pe::parse(&data).unwrap();
    let authenticode = pe.authenticode().unwrap();
    assert!(authenticode.is_signed());
    assert!(pe.is_authenticode_signed());
    assert_eq!(authenticode.certificates.len(), 1);
    let win = &authenticode.certificates[0];
    assert_eq!(win.revision, 0x0200);
    assert_eq!(win.revision_name(), "2.0");
    assert_eq!(win.certificate_type, 0x0002);
    assert_eq!(win.type_name(), "PKCS#7 SignedData");
    assert_eq!(win.offset, RDATA_RAW + RDATA_SIZE as usize);

    let signed_data = authenticode.signed_data.as_ref().unwrap();
    assert_eq!(
        signed_data.encapsulated_content_type.as_deref(),
        Some("SPC_INDIRECT_DATA")
    );
    assert_eq!(signed_data.digest_algorithms, ["SHA-256"]);
    assert_eq!(
        signed_data.image_digest_algorithm.as_deref(),
        Some("SHA-256")
    );
    assert_eq!(signed_data.digest_hex().as_deref(), Some("11223344"));
    assert_eq!(authenticode.digest_hex().as_deref(), Some("11223344"));

    assert_eq!(signed_data.certificates.len(), 1);
    let certificate = signed_data.certificate().unwrap();
    assert_eq!(certificate.subject, "CN=HexCraft Test");
    assert_eq!(certificate.issuer, "O=HexCraft CA");
    assert_eq!(certificate.serial, [0x2A]);

    let signer = signed_data.signer().unwrap();
    assert_eq!(signer.issuer.as_deref(), Some("O=HexCraft CA"));
    assert_eq!(signer.serial.as_deref(), Some(&[0x2A][..]));
    assert_eq!(signer.subject_key_identifier, None);
    assert_eq!(signer.digest_algorithm.as_deref(), Some("SHA-256"));
    assert_eq!(signer.signature_algorithm.as_deref(), Some("RSA"));
    assert_eq!(
        authenticode.signer().unwrap().digest_algorithm.as_deref(),
        Some("SHA-256")
    );

    // A malformed PKCS#7 blob keeps the certificate table entry but has no
    // signed data.
    let payload = RDATA_RAW + RDATA_SIZE as usize + 8;
    let mut broken = data.clone();
    broken[payload] = 0xFF;
    let pe = Pe::parse(&broken).unwrap();
    let authenticode = pe.authenticode().unwrap();
    assert_eq!(authenticode.certificates.len(), 1);
    assert!(authenticode.signed_data.is_none());
    assert!(!authenticode.is_signed());
    assert!(!pe.is_authenticode_signed());
}

// -------------------------------------------- Authenticode verification

/// A 512-bit RSA key, used only by the Authenticode verification tests.
const TEST_RSA_MODULUS: &str = concat!(
    "bd7ee1bbe9996bdd7526f106fd286a7a2c36fb53718918abf2a27779f28c033e",
    "405f86875e6a6853c3979b0cf2577e3f900cc43b461d5032e880ba7b63e1a1c3",
);
const TEST_RSA_EXPONENT: &[u8] = &[0x01, 0x00, 0x01];
const TEST_RSA_PRIVATE_EXPONENT: &str = concat!(
    "1965f83b8783d8c14602822bbda2bd22c2ea5ba543826c9c1f59474a41082326",
    "e9cafc0cc54790c5fa46eeccc0057b667f2a07505d956666949055889ab42381",
);

fn hex_bytes(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

/// Big-endian bytes as little-endian u64 limbs, for the test-side RSA signer.
fn test_limbs(bytes: &[u8]) -> Vec<u64> {
    let mut limbs = Vec::new();
    for chunk in bytes.rchunks(8) {
        let mut value = 0u64;
        for &byte in chunk {
            value = (value << 8) | u64::from(byte);
        }
        limbs.push(value);
    }
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
    limbs
}

fn test_bytes(limbs: &[u64], length: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    for limb in limbs.iter().rev() {
        bytes.extend_from_slice(&limb.to_be_bytes());
    }
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let bytes = &bytes[first..];
    assert!(bytes.len() <= length);
    let mut padded = vec![0u8; length - bytes.len()];
    padded.extend_from_slice(bytes);
    padded
}

fn test_compare(left: &[u64], right: &[u64]) -> std::cmp::Ordering {
    let trim = |limbs: &[u64]| {
        let mut trimmed = limbs.to_vec();
        while trimmed.last() == Some(&0) {
            trimmed.pop();
        }
        trimmed
    };
    let left = trim(left);
    let right = trim(right);
    left.len()
        .cmp(&right.len())
        .then_with(|| left.iter().rev().cmp(right.iter().rev()))
}

fn test_sub(left: &mut [u64], right: &[u64]) {
    let mut borrow = 0u64;
    for (index, limb) in left.iter_mut().enumerate() {
        let rhs = right.get(index).copied().unwrap_or(0);
        let (difference, first) = limb.overflowing_sub(rhs);
        let (difference, second) = difference.overflowing_sub(borrow);
        *limb = difference;
        borrow = u64::from(first) + u64::from(second);
    }
    assert_eq!(borrow, 0);
}

fn test_mul(left: &[u64], right: &[u64]) -> Vec<u64> {
    let mut product = vec![0u64; left.len() + right.len()];
    for (index, &x) in left.iter().enumerate() {
        let mut carry = 0u128;
        for (position, &y) in right.iter().enumerate() {
            let value = product[index + position] as u128 + (x as u128) * (y as u128) + carry;
            product[index + position] = value as u64;
            carry = value >> 64;
        }
        let mut position = index + right.len();
        while carry != 0 {
            if position == product.len() {
                product.push(0);
            }
            let value = product[position] as u128 + carry;
            product[position] = value as u64;
            carry = value >> 64;
            position += 1;
        }
    }
    product
}

fn test_mod(value: &[u64], modulus: &[u64]) -> Vec<u64> {
    let mut remainder = vec![0u64; modulus.len() + 1];
    let mut padded_modulus = modulus.to_vec();
    padded_modulus.push(0);
    for bit in (0..value.len() * 64).rev() {
        let mut carry = (value[bit / 64] >> (bit % 64)) & 1;
        for limb in remainder.iter_mut() {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        if test_compare(&remainder, &padded_modulus) != std::cmp::Ordering::Less {
            test_sub(&mut remainder, &padded_modulus);
        }
    }
    remainder.truncate(modulus.len());
    remainder
}

fn test_pow(base: &[u64], exponent: &[u64], modulus: &[u64]) -> Vec<u64> {
    let mut result = vec![0u64; modulus.len()];
    result[0] = 1;
    let base = test_mod(base, modulus);
    for bit in (0..exponent.len() * 64).rev() {
        result = test_mod(&test_mul(&result, &result), modulus);
        if (exponent[bit / 64] >> (bit % 64)) & 1 == 1 {
            result = test_mod(&test_mul(&result, &base), modulus);
        }
    }
    result
}

/// PKCS#1 v1.5 padding of a DigestInfo to the modulus length.
fn emsa_pkcs1_v15(digest_info: &[u8], modulus_len: usize) -> Vec<u8> {
    assert!(modulus_len >= digest_info.len() + 11);
    let mut encoded = vec![0x00, 0x01];
    encoded.extend(vec![0xFF; modulus_len - digest_info.len() - 3]);
    encoded.push(0x00);
    encoded.extend_from_slice(digest_info);
    encoded
}

fn rsa_sign(modulus: &[u8], exponent: &[u8], message: &[u8]) -> Vec<u8> {
    let modulus_limbs = test_limbs(modulus);
    let exponent_limbs = test_limbs(exponent);
    let message_limbs = test_limbs(message);
    let signature = test_pow(&message_limbs, &exponent_limbs, &modulus_limbs);
    test_bytes(&signature, modulus.len())
}

fn der_int_bytes(value: &[u8]) -> Vec<u8> {
    let mut content = value.to_vec();
    if content.first().is_some_and(|byte| byte & 0x80 != 0) {
        content.insert(0, 0);
    }
    der(0x02, &content)
}

/// The SubjectPublicKeyInfo of the test RSA key.
fn test_spki() -> Vec<u8> {
    let key = der_seq(&[
        der_int_bytes(&hex_bytes(TEST_RSA_MODULUS)),
        der_int_bytes(TEST_RSA_EXPONENT),
    ]);
    let algorithm = der_seq(&[der_oid("1.2.840.113549.1.1.1"), der(0x05, &[])]);
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(&key);
    der_seq(&[algorithm, der(0x03, &bit_string)])
}

/// A certificate for the test key; returns it with its issuer and serial.
fn signing_certificate() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let subject = der_seq(&[der_set(&[der_seq(&[
        der_oid("2.5.4.3"),
        der_utf8("HexCraft Signer"),
    ])])]);
    let issuer = der_seq(&[der_set(&[der_seq(&[
        der_oid("2.5.4.10"),
        der_utf8("HexCraft CA"),
    ])])]);
    let serial = der_int(0x2A);
    let signature_algorithm = der_seq(&[der_oid("1.2.840.113549.1.1.11")]);
    let tbs = der_seq(&[
        der(0xA0, &der_int(2)),
        serial.clone(),
        signature_algorithm.clone(),
        issuer.clone(),
        der_seq(&[]), // validity, not read
        subject,
        test_spki(),
    ]);
    let certificate = der_seq(&[tbs, signature_algorithm, der(0x03, &[0x00, 0xAA])]);
    (certificate, issuer, serial)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signing {
    Valid,
    WrongSignature,
    WrongMessageDigest,
}

/// A PKCS#7 SignedData over `image_digest`, with a real RSA signature over
/// the signed attributes made with the test key.
fn build_signed_pkcs7(image_digest_oid: &str, image_digest: &[u8], signing: Signing) -> Vec<u8> {
    let (certificate, issuer, serial) = signing_certificate();
    let sha256 = der_seq(&[der_oid("2.16.840.1.101.3.4.2.1")]);
    let rsa = der_seq(&[der_oid("1.2.840.113549.1.1.1"), der(0x05, &[])]);
    let spc_digest = der_seq(&[
        der_seq(&[der_oid(image_digest_oid)]),
        der_octets(image_digest),
    ]);
    let spc_indirect = der_seq(&[der_seq(&[der_oid("1.3.6.1.4.1.311.2.1.15")]), spc_digest]);
    let content_digest = Algorithm::Sha256.raw(&spc_indirect);
    let message_digest = match signing {
        Signing::WrongMessageDigest => vec![0u8; content_digest.len()],
        _ => content_digest,
    };
    let attributes = [
        der_seq(&[
            der_oid("1.2.840.113549.1.9.3"),
            der_set(&[der_oid("1.3.6.1.4.1.311.2.1.4")]),
        ]),
        der_seq(&[
            der_oid("1.2.840.113549.1.9.4"),
            der_set(&[der_octets(&message_digest)]),
        ]),
    ]
    .concat();
    let attributes_digest = Algorithm::Sha256.raw(&der(0x31, &attributes));
    let digest_info = der_seq(&[
        der_seq(&[der_oid("2.16.840.1.101.3.4.2.1"), der(0x05, &[])]),
        der_octets(&attributes_digest),
    ]);
    let modulus = hex_bytes(TEST_RSA_MODULUS);
    let padded = emsa_pkcs1_v15(&digest_info, modulus.len());
    let mut signature = rsa_sign(&modulus, &hex_bytes(TEST_RSA_PRIVATE_EXPONENT), &padded);
    if signing == Signing::WrongSignature {
        let middle = signature.len() / 2;
        signature[middle] ^= 0x01;
    }
    let signer = der_seq(&[
        der_int(1),
        der_seq(&[issuer, serial]),
        sha256.clone(),
        der(0xA0, &attributes),
        rsa,
        der_octets(&signature),
    ]);
    let encapsulated = der_seq(&[der_oid("1.3.6.1.4.1.311.2.1.4"), der(0xA0, &spc_indirect)]);
    let signed_data = der_seq(&[
        der_int(1),
        der_set(&[sha256]),
        encapsulated,
        der(0xA0, &certificate),
        der_set(&[signer]),
    ]);
    der_seq(&[der_oid("1.2.840.113549.1.7.2"), der(0xA0, &signed_data)])
}

/// Install several WIN_CERTIFICATE entries in the overlay and point the
/// security directory at the table.
fn install_certificates(data: &mut Vec<u8>, payloads: &[&[u8]]) {
    let offset = RDATA_RAW + RDATA_SIZE as usize;
    let mut table = Vec::new();
    for payload in payloads {
        let length = 8 + payload.len();
        let padded = (length + 7) & !7;
        let start = table.len();
        table.resize(start + padded, 0);
        table[start..start + 4].copy_from_slice(&(length as u32).to_le_bytes());
        table[start + 4..start + 6].copy_from_slice(&0x0200u16.to_le_bytes());
        table[start + 6..start + 8].copy_from_slice(&0x0002u16.to_le_bytes());
        table[start + 8..start + length].copy_from_slice(payload);
    }
    data.resize(offset + table.len(), 0);
    data[offset..offset + table.len()].copy_from_slice(&table);
    let directory = data_directory_offset(false, DataDirectory::SECURITY);
    put_u32(data, directory, offset as u32);
    put_u32(data, directory + 4, table.len() as u32);
}

/// The image bytes the Authenticode digest covers, computed
/// independently by cutting the excluded ranges out of the image. For
/// the contiguous fixture this is the spec's header, sorted sections
/// and extra data with nothing in between.
fn authenticode_image_bytes(data: &[u8]) -> Vec<u8> {
    let checksum = OPTIONAL_OFFSET + 64;
    let entry = data_directory_offset(false, DataDirectory::SECURITY);
    let start = u32::from_le_bytes(data[entry..entry + 4].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(data[entry + 4..entry + 8].try_into().unwrap()) as usize;
    let mut excluded = [
        (checksum, checksum + 4),
        (entry, entry + 8),
        (start, start + size),
    ];
    excluded.sort_unstable();
    let mut image = Vec::new();
    let mut position = 0usize;
    for (range_start, range_end) in excluded {
        if range_start > position {
            image.extend_from_slice(&data[position..range_start]);
        }
        position = position.max(range_end);
    }
    image.extend_from_slice(&data[position..]);
    image
}

/// The Authenticode image digest under `algorithm`.
fn image_digest(data: &[u8], algorithm: Algorithm) -> Vec<u8> {
    algorithm.raw(&authenticode_image_bytes(data))
}

#[test]
fn authenticode_verification_without_pkcs7() {
    let data = build(false);
    let pe = Pe::parse(&data).unwrap();
    let verification = pe.authenticode_verification();
    assert!(!verification.signed);
    assert_eq!(verification.digest_algorithm, None);
    assert!(!verification.digest_matches);
    assert!(!verification.signature_valid);
    assert_eq!(verification.certificate_count, 1);
    assert_eq!(verification.signer, None);
    assert_eq!(verification.nested_count, 0);
}

#[test]
fn authenticode_verification_checks_digest_and_signature() {
    let mut data = build(false);
    // Install a certificate table first: its bytes are excluded from the
    // digest, so the digest is the same for the final signature.
    install_certificate(&mut data, &build_pkcs7());
    let digest = image_digest(&data, Algorithm::Sha256);
    install_certificate(
        &mut data,
        &build_signed_pkcs7("2.16.840.1.101.3.4.2.1", &digest, Signing::Valid),
    );

    let pe = Pe::parse(&data).unwrap();
    let verification = pe.authenticode_verification();
    assert!(verification.signed);
    assert_eq!(verification.digest_algorithm.as_deref(), Some("SHA-256"));
    assert!(verification.digest_matches);
    assert!(verification.signature_valid);
    assert_eq!(verification.certificate_count, 1);
    assert_eq!(verification.nested_count, 0);
    let signer = verification.signer.unwrap();
    assert_eq!(signer.subject, "CN=HexCraft Signer");
    assert_eq!(signer.issuer, "O=HexCraft CA");
    assert_eq!(signer.serial, [0x2A]);
    // The existing summary still reports the same signature.
    assert!(pe.authenticode().unwrap().is_signed());

    // A changed image byte breaks the digest but not the signature over the
    // attributes.
    let mut tampered = data.clone();
    tampered[TEXT_RAW] ^= 0xFF;
    let verification = Pe::parse(&tampered).unwrap().authenticode_verification();
    assert!(!verification.digest_matches);
    assert!(verification.signature_valid);

    // A corrupted RSA value fails the signature check while the digest
    // still matches.
    let mut wrong = build(false);
    install_certificate(&mut wrong, &build_pkcs7());
    let digest = image_digest(&wrong, Algorithm::Sha256);
    install_certificate(
        &mut wrong,
        &build_signed_pkcs7("2.16.840.1.101.3.4.2.1", &digest, Signing::WrongSignature),
    );
    let verification = Pe::parse(&wrong).unwrap().authenticode_verification();
    assert!(verification.digest_matches);
    assert!(!verification.signature_valid);

    // Attributes that do not carry the content digest fail even though the
    // RSA check passes.
    let mut misbound = build(false);
    install_certificate(&mut misbound, &build_pkcs7());
    let digest = image_digest(&misbound, Algorithm::Sha256);
    install_certificate(
        &mut misbound,
        &build_signed_pkcs7(
            "2.16.840.1.101.3.4.2.1",
            &digest,
            Signing::WrongMessageDigest,
        ),
    );
    let verification = Pe::parse(&misbound).unwrap().authenticode_verification();
    assert!(verification.digest_matches);
    assert!(!verification.signature_valid);
}

#[test]
fn authenticode_verification_hashes_with_the_named_algorithm() {
    for (oid, algorithm, name) in [
        ("1.2.840.113549.2.5", Algorithm::Md5, "MD5"),
        ("1.3.14.3.2.26", Algorithm::Sha1, "SHA-1"),
        ("2.16.840.1.101.3.4.2.1", Algorithm::Sha256, "SHA-256"),
        ("2.16.840.1.101.3.4.2.3", Algorithm::Sha512, "SHA-512"),
    ] {
        let mut data = build(false);
        install_certificate(&mut data, &build_pkcs7());
        let digest = image_digest(&data, algorithm);
        install_certificate(&mut data, &build_signed_pkcs7(oid, &digest, Signing::Valid));
        let verification = Pe::parse(&data).unwrap().authenticode_verification();
        assert_eq!(verification.digest_algorithm.as_deref(), Some(name));
        assert!(verification.digest_matches, "digest algorithm {name}");
        assert!(verification.signature_valid, "digest algorithm {name}");
    }

    // SHA-384 has no checksums::Algorithm entry; hash with sha2 directly.
    {
        use sha2::Digest as _;
        let mut data = build(false);
        install_certificate(&mut data, &build_pkcs7());
        let digest = sha2::Sha384::digest(authenticode_image_bytes(&data)).to_vec();
        install_certificate(
            &mut data,
            &build_signed_pkcs7("2.16.840.1.101.3.4.2.2", &digest, Signing::Valid),
        );
        let report = Pe::parse(&data).unwrap().verify_authenticode();
        assert_eq!(report.outcome, AuthenticodeOutcome::Valid);
        assert_eq!(
            report.verification.digest_algorithm.as_deref(),
            Some("SHA-384")
        );
        assert!(report.verification.digest_matches);
        assert!(report.verification.signature_valid);
    }
}

#[test]
fn authenticode_verification_counts_nested_signatures() {
    let mut data = build(false);
    install_certificate(&mut data, &build_pkcs7());
    let digest = image_digest(&data, Algorithm::Sha256);
    let primary = build_signed_pkcs7("2.16.840.1.101.3.4.2.1", &digest, Signing::Valid);
    let timestamp = build_pkcs7();
    install_certificates(&mut data, &[primary.as_slice(), timestamp.as_slice()]);
    let verification = Pe::parse(&data).unwrap().authenticode_verification();
    assert_eq!(verification.certificate_count, 2);
    assert_eq!(verification.nested_count, 1);
    assert!(verification.signed);
    assert!(verification.digest_matches);
    assert!(verification.signature_valid);
}

#[test]
fn authenticode_verification_survives_hostile_signatures() {
    // A WIN_CERTIFICATE length beyond the table is ignored.
    let mut data = build(false);
    let offset = RDATA_RAW + RDATA_SIZE as usize;
    data.resize(offset + 16, 0);
    put_u32(&mut data, offset, 0xFFFF_FFFF);
    put_u16(&mut data, offset + 4, 0x0200);
    put_u16(&mut data, offset + 6, 0x0002);
    let directory = data_directory_offset(false, DataDirectory::SECURITY);
    put_u32(&mut data, directory, offset as u32);
    put_u32(&mut data, directory + 4, 16);
    let verification = Pe::parse(&data).unwrap().authenticode_verification();
    assert_eq!(verification.certificate_count, 0);
    assert!(!verification.signed);

    // A truncated PKCS#7 blob fails the BER walk without panicking.
    let signed = build_signed_pkcs7("2.16.840.1.101.3.4.2.1", &[0u8; 32], Signing::Valid);
    let mut data = build(false);
    install_certificate(&mut data, &signed[..signed.len() / 2]);
    let verification = Pe::parse(&data).unwrap().authenticode_verification();
    assert!(!verification.signed);
    assert!(!verification.digest_matches);
    assert!(!verification.signature_valid);

    // A BER length far past the end of the blob is rejected as well.
    let mut data = build(false);
    let mut overrun = build_pkcs7();
    overrun[1] = 0x84;
    install_certificate(&mut data, &overrun);
    let verification = Pe::parse(&data).unwrap().authenticode_verification();
    assert!(!verification.signed);
}

/// A PKCS#7 with an ECDSA signer (prime256v1 certificate, dummy
/// signature bytes) over `image_digest`: the digest matches, but this
/// build has no ECDSA primitive.
fn build_ec_pkcs7(image_digest: &[u8]) -> Vec<u8> {
    let subject = der_seq(&[der_set(&[der_seq(&[
        der_oid("2.5.4.3"),
        der_utf8("HexCraft EC Signer"),
    ])])]);
    let issuer = der_seq(&[der_set(&[der_seq(&[
        der_oid("2.5.4.10"),
        der_utf8("HexCraft CA"),
    ])])]);
    let serial = der_int(0x2B);
    let mut point = vec![0x04];
    point.extend(vec![0x11; 64]);
    let mut bit_string = vec![0x00];
    bit_string.extend_from_slice(&point);
    let spki = der_seq(&[
        der_seq(&[der_oid("1.2.840.10045.2.1"), der_oid("1.2.840.10045.3.1.7")]),
        der(0x03, &bit_string),
    ]);
    let certificate_algorithm = der_seq(&[der_oid("1.2.840.113549.1.1.11")]);
    let tbs = der_seq(&[
        der(0xA0, &der_int(2)),
        serial.clone(),
        certificate_algorithm.clone(),
        issuer.clone(),
        der_seq(&[]),
        subject,
        spki,
    ]);
    let certificate = der_seq(&[tbs, certificate_algorithm, der(0x03, &[0x00, 0xAA])]);

    let sha256 = der_seq(&[der_oid("2.16.840.1.101.3.4.2.1")]);
    let spc_digest = der_seq(&[sha256.clone(), der_octets(image_digest)]);
    let spc_indirect = der_seq(&[der_seq(&[der_oid("1.3.6.1.4.1.311.2.1.15")]), spc_digest]);
    let content_digest = Algorithm::Sha256.raw(&spc_indirect);
    let attributes = [
        der_seq(&[
            der_oid("1.2.840.113549.1.9.3"),
            der_set(&[der_oid("1.3.6.1.4.1.311.2.1.4")]),
        ]),
        der_seq(&[
            der_oid("1.2.840.113549.1.9.4"),
            der_set(&[der_octets(&content_digest)]),
        ]),
    ]
    .concat();
    let signer = der_seq(&[
        der_int(1),
        der_seq(&[issuer, serial]),
        sha256.clone(),
        der(0xA0, &attributes),
        der_seq(&[der_oid("1.2.840.10045.4.3.2")]),
        der_octets(&[0u8; 64]),
    ]);
    let encapsulated = der_seq(&[der_oid("1.3.6.1.4.1.311.2.1.4"), der(0xA0, &spc_indirect)]);
    let signed_data = der_seq(&[
        der_int(1),
        der_set(&[sha256]),
        encapsulated,
        der(0xA0, &certificate),
        der_set(&[signer]),
    ]);
    der_seq(&[der_oid("1.2.840.113549.1.7.2"), der(0xA0, &signed_data)])
}

#[test]
fn verify_authenticode_typed_outcomes() {
    // A correctly signed image verifies as Valid.
    let mut data = build(false);
    install_certificate(&mut data, &build_pkcs7());
    let digest = image_digest(&data, Algorithm::Sha256);
    install_certificate(
        &mut data,
        &build_signed_pkcs7("2.16.840.1.101.3.4.2.1", &digest, Signing::Valid),
    );
    let report = Pe::parse(&data).unwrap().verify_authenticode();
    assert_eq!(report.outcome, AuthenticodeOutcome::Valid);
    assert!(report.is_valid());
    assert!(report.verification.signed);
    assert!(report.verification.digest_matches);
    assert!(report.verification.signature_valid);

    // A changed section byte: DigestMismatch, attributes still verify.
    let mut tampered = data.clone();
    tampered[TEXT_RAW] ^= 0xFF;
    let report = Pe::parse(&tampered).unwrap().verify_authenticode();
    assert_eq!(report.outcome, AuthenticodeOutcome::DigestMismatch);
    assert!(!report.verification.digest_matches);
    assert!(report.verification.signature_valid);

    // A corrupted RSA value, and attributes that do not carry the
    // content digest, are both SignatureInvalid with a matching digest.
    for signing in [Signing::WrongSignature, Signing::WrongMessageDigest] {
        let mut broken = build(false);
        install_certificate(&mut broken, &build_pkcs7());
        let digest = image_digest(&broken, Algorithm::Sha256);
        install_certificate(
            &mut broken,
            &build_signed_pkcs7("2.16.840.1.101.3.4.2.1", &digest, signing),
        );
        let report = Pe::parse(&broken).unwrap().verify_authenticode();
        assert_eq!(report.outcome, AuthenticodeOutcome::SignatureInvalid);
        assert!(report.verification.digest_matches);
        assert!(!report.verification.signature_valid);
    }

    // No security directory at all: NoSignature.
    let mut unsigned = build(false);
    let directory = data_directory_offset(false, DataDirectory::SECURITY);
    put_u32(&mut unsigned, directory, 0);
    put_u32(&mut unsigned, directory + 4, 0);
    let report = Pe::parse(&unsigned).unwrap().verify_authenticode();
    assert_eq!(report.outcome, AuthenticodeOutcome::NoSignature);
    assert!(!report.verification.signed);

    // An SPC digest algorithm outside MD5/SHA-1/SHA-2: Unsupported.
    let mut unknown = build(false);
    install_certificate(&mut unknown, &build_pkcs7());
    let digest = image_digest(&unknown, Algorithm::Sha256);
    install_certificate(
        &mut unknown,
        &build_signed_pkcs7("1.2.3.4.5", &digest, Signing::Valid),
    );
    let report = Pe::parse(&unknown).unwrap().verify_authenticode();
    assert_eq!(report.outcome, AuthenticodeOutcome::UnsupportedAlgorithm);
    assert_eq!(
        report.verification.digest_algorithm.as_deref(),
        Some("1.2.3.4.5")
    );

    // An ECDSA signer with a matching digest: Unsupported, no panic.
    let mut ec = build(false);
    install_certificate(&mut ec, &build_pkcs7());
    let digest = image_digest(&ec, Algorithm::Sha256);
    install_certificate(&mut ec, &build_ec_pkcs7(&digest));
    let report = Pe::parse(&ec).unwrap().verify_authenticode();
    assert_eq!(report.outcome, AuthenticodeOutcome::UnsupportedAlgorithm);
    assert!(report.verification.digest_matches);
    assert!(!report.verification.signature_valid);

    // A truncated PKCS#7 blob: Malformed, no panic.
    let signed = build_signed_pkcs7("2.16.840.1.101.3.4.2.1", &[0u8; 32], Signing::Valid);
    let mut truncated = build(false);
    install_certificate(&mut truncated, &signed[..signed.len() / 2]);
    let report = Pe::parse(&truncated).unwrap().verify_authenticode();
    assert_eq!(report.outcome, AuthenticodeOutcome::Malformed);
    assert!(!report.verification.signed);
}

/// A PKCS#7 SignedData generated outside this crate (2026-12-27, in a
/// scratch directory): an RSA-2048 key and self-signed certificate from
/// `openssl req -x509`, the SPC indirect data assembled in Python over
/// the SHA-256 Authenticode digest of [`openssl_fixture_pe`], and the
/// signed attributes signed with that key (PKCS#1 v1.5 with SHA-256).
/// The key was not retained; only the signature bytes are embedded.
const OPENSSL_PKCS7_HEX: &str = concat!(
    "308205b706092a864886f70d010702a08205a8308205a4020101310f300d0609",
    "60864801650304020105003059060a2b060104018237020104a04b3049301406",
    "0a2b06010401823702010fa0063004030200003031300d060960864801650304",
    "020105000420ab7015890b76c38a47fd461db2aa11fa3fbbc0dbb3b7cf09f5d6",
    "354abb874f45a082035f3082035b30820243a00302010202145434c08fdc0336",
    "9fcda97e94812d1c2c369c2fa4300d06092a864886f70d01010b0500303d3120",
    "301e06035504030c174865784372616674204f70656e53534c205369676e6572",
    "31193017060355040a0c1048657843726166742054657374204341301e170d32",
    "36313232373130343333345a170d3336313232343130343333345a303d312030",
    "1e06035504030c174865784372616674204f70656e53534c205369676e657231",
    "193017060355040a0c104865784372616674205465737420434130820122300d",
    "06092a864886f70d01010105000382010f003082010a0282010100d6bb9c5da7",
    "f580fd1d4b8acf240b92e78b37dd48fc94c8d0dcc6b8846c5206fae593a901f2",
    "6e8246d84c51e558ebc4d96cb2821919e368679c4e5f6a9f8f0ee3d87e8a9e4d",
    "0e7c0846794be820a9d51b991a48933c19e34c79174c9bdfe67a1f38f96bd051",
    "a0431f9a2191058c65c8a7230831eea09aa3ab30443036c88ec56a8e41b9562c",
    "bba9acd6eef172186c96835e0c1376283fcf5462adb9734f798c7dc2079e7a64",
    "81d91ad8a0ab8a7485a5bd3f2a2611e5a7402930b062eaa8212c55d8eec2ab12",
    "6d380669685ca6ae5052dcd55bdc99ea8042d900a6f7acba509bdcc32bf60772",
    "de57e9aeb266b4a111428188f4239a0fb0308b3efa5def2d20d42d0203010001",
    "a3533051301d0603551d0e04160414401eceadf896340b4be99f62313116f528",
    "17084e301f0603551d23041830168014401eceadf896340b4be99f62313116f5",
    "2817084e300f0603551d130101ff040530030101ff300d06092a864886f70d01",
    "010b0500038201010053e1f5edfbe0bf3c51f1db7d118952c9d2f97ba0ead394",
    "195166a893c9cf51ccf7a3e6578883200d1d039ef8dbdc9646790140e13fe5a8",
    "bdc90a24a268b10d3544487748eff0e333fb0e4ea1e99878f04a2d8c1741bf4b",
    "d7127d3d928164f8b5ba74364ecf576fda87e66935c2c189e811efefe8005a0a",
    "d0a7179d605894c1fbc083197c8cc91eb3a0d297a68b5ae47404dba244d12677",
    "81a4b751d9953f373bec0a95f21d862b6a52c965b0b2f1edaa1bd48b47f1489e",
    "e8f5972c2e68dcb80fb61ec3b3007f7184d17bb944edc6063f9c52c002505d6b",
    "aee46f3f7d5fcebb33170526c514a9bed7cbeaa06cb2ed21c791f930950eef39",
    "c1971d98799fdfaaa7318201ce308201ca0201013055303d3120301e06035504",
    "030c174865784372616674204f70656e53534c205369676e6572311930170603",
    "55040a0c104865784372616674205465737420434102145434c08fdc03369fcd",
    "a97e94812d1c2c369c2fa4300d06096086480165030402010500a04c30190609",
    "2a864886f70d010903310c060a2b060104018237020104302f06092a864886f7",
    "0d01090431220420dacf163875be9ff2df6337142c501b2382e3db80e71040b3",
    "e552f93cf243c335300d06092a864886f70d010101050004820100b40d31b9ec",
    "3a73d8bf7b92ef008ce0f6c9b38e0f32f4e1abfbd1e1425e3e3998fd5d537696",
    "1bb3673e8c9943813bbd6c3391941941e41434161c60728c52299bd6cf44324d",
    "147d224bf9cc709cc6ee354320645341e3b9e7793dcb04aecd2bf0304540802d",
    "a9d8f30e84bd8b1b8fa78f10e0c356fee93e345228f9dc59db5ee9afe0b02e78",
    "f7c1a7eac907f7a686697bb2e53b76812c9d31a951938bc59b4cc64709dd9646",
    "4c59eb931f9fa5fe4000f49968f0f8b91bf4bd3d030abc978e21955d65a552e5",
    "1c5f5cec945b7485988ee6526fb5958dacbc9b3a006c56d9d0aaa1e0b41824f6",
    "7f545e098e135b81f0ea4e1a223d1fd9fd0d1f4c9ba3e00517e0f7",
);

/// The unsigned PE the OpenSSL fixture was signed over: one `.text`
/// section at 0x200, an 8-byte overlay at 0x400, no checksum (the field
/// is excluded from the Authenticode digest) and no security directory.
/// Mirrors the scratch Python builder byte for byte.
fn openssl_fixture_pe() -> Vec<u8> {
    let mut data = vec![0u8; 0x408];
    put_bytes(&mut data, 0, b"MZ");
    put_u32(&mut data, 0x3C, PE_OFFSET as u32);
    put_bytes(&mut data, 0x40, DOS_STUB_TEXT);
    put_bytes(&mut data, PE_OFFSET, b"PE\0\0");
    let coff = PE_OFFSET + 4;
    put_u16(&mut data, coff, 0x014C);
    put_u16(&mut data, coff + 2, 1);
    put_u32(&mut data, coff + 4, TIMESTAMP);
    put_u16(&mut data, coff + 16, OPTIONAL_SIZE_32 as u16);
    put_u16(&mut data, coff + 18, 0x0102);

    let o = OPTIONAL_OFFSET;
    put_u16(&mut data, o, 0x10B);
    data[o + 2] = 14;
    put_u32(&mut data, o + 4, TEXT_SIZE);
    put_u32(&mut data, o + 16, TEXT_RVA);
    put_u32(&mut data, o + 20, TEXT_RVA);
    put_u32(&mut data, o + 24, RDATA_RVA);
    put_u32(&mut data, o + 28, 0x0040_0000);
    put_u32(&mut data, o + 32, 0x1000);
    put_u32(&mut data, o + 36, 0x200);
    put_u16(&mut data, o + 40, 6);
    put_u16(&mut data, o + 42, 1);
    put_u16(&mut data, o + 48, 6);
    put_u16(&mut data, o + 50, 1);
    put_u32(&mut data, o + 56, 0x2000);
    put_u32(&mut data, o + 60, HEADERS_SIZE as u32);
    put_u16(&mut data, o + 68, 3);
    put_u16(&mut data, o + 70, 0x4140);
    put_u32(&mut data, o + 72, 0x10_0000);
    put_u32(&mut data, o + 76, 0x1000);
    put_u32(&mut data, o + 80, 0x10_0000);
    put_u32(&mut data, o + 84, 0x1000);
    put_u32(&mut data, o + 92, 16);

    let section = OPTIONAL_OFFSET + OPTIONAL_SIZE_32;
    put_bytes(&mut data, section, b".text");
    put_u32(&mut data, section + 8, 0x1A0);
    put_u32(&mut data, section + 12, TEXT_RVA);
    put_u32(&mut data, section + 16, TEXT_SIZE);
    put_u32(&mut data, section + 20, TEXT_RAW as u32);
    put_u32(&mut data, section + 36, 0x6000_0020);
    for index in 0..TEXT_SIZE as usize {
        data[TEXT_RAW + index] = ((index * 7 + 1) & 0xFF) as u8;
    }
    put_bytes(&mut data, TEXT_RAW + TEXT_SIZE as usize, OVERLAY_TAIL);
    data
}

/// Append a WIN_CERTIFICATE carrying `payload` and point the security
/// directory at it.
fn install_openssl_signature(data: &mut Vec<u8>, payload: &[u8]) {
    let offset = data.len();
    let length = 8 + payload.len();
    let padded = (length + 7) & !7;
    data.resize(offset + padded, 0);
    put_u32(data, offset, length as u32);
    put_u16(data, offset + 4, 0x0200);
    put_u16(data, offset + 6, 0x0002);
    data[offset + 8..offset + length].copy_from_slice(payload);
    let directory = data_directory_offset(false, DataDirectory::SECURITY);
    put_u32(data, directory, offset as u32);
    put_u32(data, directory + 4, padded as u32);
}

#[test]
fn openssl_fixture_signature_verifies() {
    let pkcs7 = hex_bytes(OPENSSL_PKCS7_HEX);
    let mut data = openssl_fixture_pe();

    // Unsigned, the fixture has no signature.
    let report = Pe::parse(&data).unwrap().verify_authenticode();
    assert_eq!(report.outcome, AuthenticodeOutcome::NoSignature);

    install_openssl_signature(&mut data, &pkcs7);
    let pe = Pe::parse(&data).unwrap();
    assert_eq!(
        pe.authenticode().unwrap().digest_hex().as_deref(),
        Some("ab7015890b76c38a47fd461db2aa11fa3fbbc0dbb3b7cf09f5d6354abb874f45")
    );
    let report = pe.verify_authenticode();
    assert_eq!(report.outcome, AuthenticodeOutcome::Valid);
    assert!(report.verification.digest_matches);
    assert!(report.verification.signature_valid);
    let signer = report.verification.signer.as_ref().unwrap();
    assert_eq!(
        signer.subject,
        "CN=HexCraft OpenSSL Signer, O=HexCraft Test CA"
    );
    assert_eq!(
        signer.issuer,
        "CN=HexCraft OpenSSL Signer, O=HexCraft Test CA"
    );

    // A changed overlay byte (the extra-data region after the section)
    // breaks the digest but not the signature over the attributes.
    let mut tampered = data.clone();
    tampered[TEXT_RAW + TEXT_SIZE as usize] ^= 0xFF;
    let report = Pe::parse(&tampered).unwrap().verify_authenticode();
    assert_eq!(report.outcome, AuthenticodeOutcome::DigestMismatch);
    assert!(report.verification.signature_valid);

    // A changed section byte does the same.
    let mut tampered = data.clone();
    tampered[TEXT_RAW] ^= 0xFF;
    let report = Pe::parse(&tampered).unwrap().verify_authenticode();
    assert_eq!(report.outcome, AuthenticodeOutcome::DigestMismatch);
}

// ------------------------------------------------------------ Rich header

#[test]
fn rich_header_and_checksum() {
    let mut data = build(false);
    // The fixture's DOS stub has room for a Rich header at 0x40. The key is
    // the documented checksum: the DanS offset plus every byte before it
    // (without e_lfanew) rotated by its index, plus each entry's comp.id
    // rotated by its count.
    let dans = 0x40usize;
    let key = 0x2050_2F01u32;
    let comp_id = 0x0102_816Eu32;
    let count = 5u32;
    put_u32(&mut data, dans, 0x536E_6144 ^ key);
    for index in 0..3 {
        put_u32(&mut data, dans + 4 + index * 4, key);
    }
    put_u32(&mut data, dans + 16, comp_id ^ key);
    put_u32(&mut data, dans + 20, count ^ key);
    put_bytes(&mut data, dans + 24, b"Rich");
    put_u32(&mut data, dans + 28, key);

    let pe = Pe::parse(&data).unwrap();
    let rich = pe.rich_header().unwrap();
    assert_eq!(rich.offset, dans);
    assert_eq!(rich.key, key);
    assert_eq!(rich.computed_key, key);
    assert!(rich.checksum_valid());
    assert_eq!(rich.entries.len(), 1);
    assert_eq!(rich.entries[0].comp_id, comp_id);
    assert_eq!(rich.entries[0].count, count);
    assert_eq!(rich.entries[0].product_id(), 0x0102);
    assert_eq!(rich.entries[0].build_number(), 0x816E);

    // Editing the DOS header breaks the checksum but not the decoding.
    let mut edited = data.clone();
    edited[2] ^= 0xFF;
    let pe = Pe::parse(&edited).unwrap();
    let rich = pe.rich_header().unwrap();
    assert_eq!(rich.key, key);
    assert_ne!(rich.computed_key, key);
    assert!(!rich.checksum_valid());

    // A stub without the marker yields no Rich header.
    let plain = build(false);
    let pe = Pe::parse(&plain).unwrap();
    assert!(pe.rich_header().is_none());
}

// ----------------------------------------------------------- packer hints

#[test]
fn packer_hints_flag_modified_sections() {
    let mut data = build(false);
    // Rename .text to a UPX section, make it writable, fill it with uniform
    // random bytes and point the entry point outside every section.
    let text = OPTIONAL_OFFSET + OPTIONAL_SIZE_32;
    put_bytes(&mut data, text, b"UPX0\0\0\0\0");
    put_u32(&mut data, text + 36, 0xE000_0020);
    for (index, byte) in data[TEXT_RAW..TEXT_RAW + TEXT_SIZE as usize]
        .iter_mut()
        .enumerate()
    {
        *byte = (index * 37) as u8;
    }
    put_u32(&mut data, OPTIONAL_OFFSET + 16, 0x3000);

    let pe = Pe::parse(&data).unwrap();
    let kinds: Vec<PackerHintKind> = pe.packer_hints().iter().map(|hint| hint.kind).collect();
    assert!(kinds.contains(&PackerHintKind::HighEntropySection));
    assert!(kinds.contains(&PackerHintKind::WritableExecutableSection));
    assert!(kinds.contains(&PackerHintKind::PackerSectionName));
    assert!(kinds.contains(&PackerHintKind::EntryPointOutsideSections));
    assert!(kinds.contains(&PackerHintKind::Overlay));
    assert!(!kinds.contains(&PackerHintKind::NoImports));
    assert!(!kinds.contains(&PackerHintKind::DotNet));
    assert!(pe.is_probably_packed());

    let upx = pe
        .packer_hints()
        .iter()
        .find(|hint| hint.kind == PackerHintKind::PackerSectionName)
        .unwrap();
    assert_eq!(upx.section.as_deref(), Some("UPX0"));
    assert_eq!(upx.name(), "packer section name");
    assert_eq!(PackerHintKind::Overlay.name(), "overlay");

    // The pristine fixture carries only an overlay hint.
    let plain = build(false);
    let pe = Pe::parse(&plain).unwrap();
    assert!(!pe.is_probably_packed());
    assert!(
        pe.packer_hints()
            .iter()
            .any(|hint| hint.kind == PackerHintKind::Overlay)
    );
}

#[test]
fn truncated_and_mutated_inputs_never_panic() {
    let data = build(false);
    for length in 0..data.len() {
        let _ = Pe::parse(&data[..length]);
    }
    for offset in 0..data.len() {
        let mut copy = data.clone();
        copy[offset] ^= 0xFF;
        let _ = Pe::parse(&copy);
    }
}

// -------------------------------------------------------------- packers

#[test]
fn packer_signatures_are_identified() {
    let stub = 0x40;
    let markers: &[(&[u8], PackerKind, PackerConfidence)] = &[
        (
            b"PKLITE Copr. 1990-92 PKWARE Inc.",
            PackerKind::Pklite,
            PackerConfidence::High,
        ),
        (
            b"ASPack 2.12 -> Alexey Solodovnikov",
            PackerKind::Aspack,
            PackerConfidence::High,
        ),
        (b"LZEXE v0.91", PackerKind::Lzexe, PackerConfidence::High),
        (b"UPX!", PackerKind::Upx, PackerConfidence::High),
        (
            b"Microsoft EXEPACK",
            PackerKind::MicrosoftExeCompress,
            PackerConfidence::High,
        ),
        (b"LHA -lh5-", PackerKind::LhaSfx, PackerConfidence::Medium),
    ];
    for (marker, kind, confidence) in markers {
        let mut data = build(false);
        data[stub..stub + 64].fill(0);
        put_bytes(&mut data, stub, marker);
        let pe = Pe::parse(&data).unwrap();
        let packer = pe.packer().expect("a packer marker is present");
        assert_eq!(packer.kind, *kind, "marker {:?}", marker);
        assert_eq!(packer.confidence, *confidence, "marker {:?}", marker);
        assert_eq!(pe.packer_kind(), Some(*kind));
        assert_eq!(packer.name(), kind.name());
    }

    // LZEXE also stamps the DOS header reserved words.
    let mut data = build(false);
    put_bytes(&mut data, 0x1C, b"LZ91");
    let pe = Pe::parse(&data).unwrap();
    assert_eq!(pe.packer_kind(), Some(PackerKind::Lzexe));
    assert_eq!(pe.packer().unwrap().confidence, PackerConfidence::Medium);

    // Section names alone identify a packer.
    let mut data = build(false);
    put_bytes(
        &mut data,
        OPTIONAL_OFFSET + OPTIONAL_SIZE_32,
        b"UPX1\0\0\0\0",
    );
    let pe = Pe::parse(&data).unwrap();
    assert_eq!(pe.packer_kind(), Some(PackerKind::Upx));
    assert_eq!(pe.packer().unwrap().confidence, PackerConfidence::High);

    // A pristine image has no packer.
    let pristine = build(false);
    let pe = Pe::parse(&pristine).unwrap();
    assert!(pe.packer().is_none());
    assert_eq!(pe.packer_kind(), None);

    // No unpacker exists, so a packed image reports a typed error and a
    // pristine one returns its own bytes.
    let mut packed = build(false);
    packed[stub..stub + 64].fill(0);
    put_bytes(&mut packed, stub, b"PKLITE");
    let pe = Pe::parse(&packed).unwrap();
    assert!(matches!(
        pe.unpack(),
        Err(PeError::UnsupportedPacker(PackerKind::Pklite))
    ));
    let plain = build(false);
    let pe = Pe::parse(&plain).unwrap();
    assert_eq!(pe.unpack().unwrap(), plain);
}

// -------------------------------------------------- executable formats

/// An NE module with two segments, two entries, one import and one resource.
fn build_ne() -> Vec<u8> {
    let mut data = vec![0u8; 0x230];
    put_bytes(&mut data, 0, b"MZ");
    put_u32(&mut data, 0x3C, 0x40);
    let ne = 0x40;
    put_bytes(&mut data, ne, b"NE");
    data[ne + 2] = 5;
    data[ne + 3] = 0x10;
    put_u16(&mut data, ne + 4, 0x70); // entry table
    put_u16(&mut data, ne + 6, 16);
    put_u16(&mut data, ne + 12, 0x8001); // library, single data
    put_u16(&mut data, ne + 14, 1); // auto data segment
    put_u16(&mut data, ne + 16, 0x400);
    put_u16(&mut data, ne + 18, 0x2000);
    put_u16(&mut data, ne + 20, 0x0010); // entry IP
    put_u16(&mut data, ne + 22, 1); // entry CS
    put_u16(&mut data, ne + 24, 0x1000); // entry SP
    put_u16(&mut data, ne + 26, 2); // entry SS
    put_u16(&mut data, ne + 28, 2); // segments
    put_u16(&mut data, ne + 30, 1); // module references
    put_u16(&mut data, ne + 34, 0x40); // segment table
    put_u16(&mut data, ne + 36, 0x50); // resource table
    put_u16(&mut data, ne + 38, 0x80); // resident names
    put_u16(&mut data, ne + 40, 0xA0); // module reference table
    put_u16(&mut data, ne + 42, 0xA2); // imported names
    put_u32(&mut data, ne + 44, 0x100); // non-resident names
    put_u16(&mut data, ne + 50, 4); // alignment shift
    put_u16(&mut data, ne + 52, 1); // resource count
    data[ne + 54] = 2; // Windows
    data[ne + 62] = 0x0A; // expected version minor
    data[ne + 63] = 0x03; // expected version major

    // Segment table at 0x80.
    put_u16(&mut data, 0x80, 0x20);
    put_u16(&mut data, 0x82, 32);
    put_u16(&mut data, 0x84, 0);
    put_u16(&mut data, 0x86, 0x20);
    put_u16(&mut data, 0x88, 0x22);
    put_u16(&mut data, 0x8A, 16);
    put_u16(&mut data, 0x8C, 0x0041); // data, preload
    put_u16(&mut data, 0x8E, 0x10);

    // Resource table at 0x90: shift, one type, one name, terminator.
    put_u16(&mut data, 0x90, 4);
    put_u16(&mut data, 0x92, 0x800A); // RCDATA
    put_u16(&mut data, 0x94, 1);
    put_u16(&mut data, 0x9A, 0x20); // data offset (shifted)
    put_u16(&mut data, 0x9C, 2); // data length (shifted)
    put_u16(&mut data, 0x9E, 0x30); // flags
    put_u16(&mut data, 0xA0, 0x8001); // name id
    // The zero type entry at 0xA6 terminates the table.

    // Entry table at 0xB0.
    data[0xB0] = 2;
    data[0xB1] = 1;
    data[0xB2] = 0x03; // exported, global
    put_u16(&mut data, 0xB3, 0x0010);
    data[0xB5] = 0x01; // exported
    put_u16(&mut data, 0xB6, 0x0020);

    // Resident names at 0xC0.
    data[0xC0] = 5;
    put_bytes(&mut data, 0xC1, b"NEMOD");
    put_u16(&mut data, 0xC6, 1);
    data[0xC8] = 3;
    put_bytes(&mut data, 0xC9, b"API");
    put_u16(&mut data, 0xCC, 2);

    // Module reference table at 0xE0 and imported names at 0xE2.
    put_u16(&mut data, 0xE0, 0);
    data[0xE2] = 6;
    put_bytes(&mut data, 0xE3, b"KERNEL");

    // Non-resident names at 0x100.
    data[0x100] = 8;
    put_bytes(&mut data, 0x101, b"LONGNAME");
    put_u16(&mut data, 0x109, 1);

    // Segment data.
    data[0x200..0x220].fill(0x90);
    data[0x220..0x230].fill(0xAA);
    data
}

/// An LE module with two objects, two pages, one entry, two fixups and one
/// resource.
fn build_le() -> Vec<u8> {
    let mut data = vec![0u8; 0x700];
    put_bytes(&mut data, 0, b"MZ");
    put_u32(&mut data, 0x3C, 0x40);
    let le = 0x40;
    put_bytes(&mut data, le, b"LE");
    put_u16(&mut data, le + 8, 2); // 80386
    put_u16(&mut data, le + 10, 1); // OS/2
    put_u32(&mut data, le + 20, 2); // pages
    put_u32(&mut data, le + 24, 1); // start object
    put_u32(&mut data, le + 28, 0x1000); // EIP
    put_u32(&mut data, le + 32, 2); // stack object
    put_u32(&mut data, le + 36, 0x100); // ESP
    put_u32(&mut data, le + 40, 0x100); // page size
    put_u32(&mut data, le + 48, 0x16); // fixup size
    put_u32(&mut data, le + 64, 0x100); // object table
    put_u32(&mut data, le + 68, 2); // objects
    put_u32(&mut data, le + 72, 0x140); // page map
    put_u32(&mut data, le + 80, 0x150); // resource table
    put_u32(&mut data, le + 84, 1);
    put_u32(&mut data, le + 88, 0x170); // resident names
    put_u32(&mut data, le + 92, 0x160); // entry table
    put_u32(&mut data, le + 104, 0x1A0); // fixup page table
    put_u32(&mut data, le + 108, 0x1B0); // fixup record table
    put_u32(&mut data, le + 112, 0x180); // import modules
    put_u32(&mut data, le + 116, 1);
    put_u32(&mut data, le + 120, 0x190); // import procedures
    put_u32(&mut data, le + 128, 0x400); // data pages
    put_u32(&mut data, le + 136, 0x600); // non-resident names
    put_u32(&mut data, le + 140, 0x40);

    // Object table at 0x140.
    put_u32(&mut data, 0x140, 0x200);
    put_u32(&mut data, 0x144, 0x10000);
    put_u32(&mut data, 0x148, 0x0005); // readable, executable
    put_u32(&mut data, 0x14C, 1);
    put_u32(&mut data, 0x150, 1);
    put_u32(&mut data, 0x158, 0x100);
    put_u32(&mut data, 0x15C, 0x20000);
    put_u32(&mut data, 0x160, 0x0003); // readable, writable
    put_u32(&mut data, 0x164, 2);
    put_u32(&mut data, 0x168, 1);

    // Page map at 0x180: 24-bit big-endian page number plus flags.
    put_bytes(&mut data, 0x180, &[0, 0, 1, 0]);
    put_bytes(&mut data, 0x184, &[0, 0, 2, 1]);

    // Resource table at 0x190.
    put_u16(&mut data, 0x190, 5); // string
    put_u16(&mut data, 0x192, 7);
    put_u32(&mut data, 0x194, 0x40);
    put_u16(&mut data, 0x198, 2);
    put_u32(&mut data, 0x19A, 0x10);

    // Entry table at 0x1A0.
    data[0x1A0] = 1;
    data[0x1A1] = 1; // 16-bit entry
    put_u16(&mut data, 0x1A2, 1);
    data[0x1A4] = 0x03;
    put_u16(&mut data, 0x1A5, 0x0100);

    // Resident names at 0x1B0.
    data[0x1B0] = 5;
    put_bytes(&mut data, 0x1B1, b"LEMOD");
    put_u16(&mut data, 0x1B6, 1);

    // Import module and procedure names.
    data[0x1C0] = 6;
    put_bytes(&mut data, 0x1C1, b"KERNEL");
    data[0x1D0] = 11;
    put_bytes(&mut data, 0x1D1, b"ExitProcess");

    // Fixup page table at 0x1E0 and records at 0x1F0.
    put_u32(&mut data, 0x1E0, 0);
    put_u32(&mut data, 0x1E4, 0x10);
    put_u32(&mut data, 0x1E8, 0x16);
    data[0x1F0] = 0x07; // 32-bit offset source
    data[0x1F1] = 0x50; // internal target, 16-bit object, 32-bit offset
    put_u16(&mut data, 0x1F2, 0x0010);
    put_u16(&mut data, 0x1F4, 1);
    put_u32(&mut data, 0x1F6, 0x1000);
    data[0x200] = 0x00; // byte source
    data[0x201] = 0x81; // import ordinal, 8-bit ordinal
    put_u16(&mut data, 0x202, 0x0020);
    data[0x204] = 1; // module
    data[0x205] = 2; // ordinal

    data[0x400..0x600].fill(0xAA);
    data[0x600] = 4;
    put_bytes(&mut data, 0x601, b"NRES");
    put_u16(&mut data, 0x605, 5);
    data
}

/// An LX module with 8-byte page entries and a 32-bit entry.
fn build_lx() -> Vec<u8> {
    let mut data = vec![0u8; 0x500];
    put_bytes(&mut data, 0, b"MZ");
    put_u32(&mut data, 0x3C, 0x40);
    let lx = 0x40;
    put_bytes(&mut data, lx, b"LX");
    put_u16(&mut data, lx + 8, 2);
    put_u16(&mut data, lx + 10, 2); // Windows
    put_u32(&mut data, lx + 16, 0x08000); // library
    put_u32(&mut data, lx + 20, 2); // pages
    put_u32(&mut data, lx + 24, 1);
    put_u32(&mut data, lx + 28, 0x10);
    put_u32(&mut data, lx + 40, 0x100);
    put_u32(&mut data, lx + 64, 0x100); // object table
    put_u32(&mut data, lx + 68, 1);
    put_u32(&mut data, lx + 72, 0x140); // page map
    put_u32(&mut data, lx + 80, 0x170); // resource table
    put_u32(&mut data, lx + 84, 1);
    put_u32(&mut data, lx + 88, 0x160); // resident names
    put_u32(&mut data, lx + 92, 0x150); // entry table
    put_u32(&mut data, lx + 104, 0x180); // fixup page table
    put_u32(&mut data, lx + 108, 0x190); // fixup record table
    put_u32(&mut data, lx + 128, 0x300); // data pages

    // Object at 0x140.
    put_u32(&mut data, 0x140, 0x200);
    put_u32(&mut data, 0x144, 0x10000);
    put_u32(&mut data, 0x148, 0x0005);
    put_u32(&mut data, 0x14C, 1);
    put_u32(&mut data, 0x150, 2);

    // Page map at 0x180: offset, size, flags.
    put_u32(&mut data, 0x180, 0);
    put_u16(&mut data, 0x184, 0x100);
    put_u16(&mut data, 0x186, 0);
    put_u32(&mut data, 0x188, 0x100);
    put_u16(&mut data, 0x18C, 0x100);
    put_u16(&mut data, 0x18E, 3);

    // Entry table at 0x190: one 32-bit entry.
    data[0x190] = 1;
    data[0x191] = 3;
    put_u16(&mut data, 0x192, 1);
    data[0x194] = 0x03;
    put_u32(&mut data, 0x195, 0x2000);

    // Resident names at 0x1A0.
    data[0x1A0] = 5;
    put_bytes(&mut data, 0x1A1, b"LXMOD");
    put_u16(&mut data, 0x1A6, 1);

    // Resource at 0x1B0.
    put_u16(&mut data, 0x1B0, 1);
    put_u16(&mut data, 0x1B2, 2);
    put_u32(&mut data, 0x1B4, 8);
    put_u16(&mut data, 0x1B8, 1);
    put_u32(&mut data, 0x1BA, 0);
    data
}

/// A W3 container with one LE module.
fn build_w3() -> Vec<u8> {
    let mut data = vec![0u8; 0x100];
    put_bytes(&mut data, 0, b"MZ");
    put_u32(&mut data, 0x3C, 0x40);
    put_bytes(&mut data, 0x40, b"W3");
    put_u16(&mut data, 0x42, 0x0403); // VMM 4.3, minor in the low byte
    put_u16(&mut data, 0x44, 1); // one module
    put_bytes(&mut data, 0x50, b"VMM\0\0\0\0\0");
    put_u32(&mut data, 0x58, 0x1000);
    put_u32(&mut data, 0x5C, 0x2000);
    data
}

/// A COFF object with one long-named section and two symbols.
fn build_coff() -> Vec<u8> {
    let mut data = vec![0u8; 120];
    put_u16(&mut data, 0, 0x014C);
    put_u16(&mut data, 2, 1);
    put_u32(&mut data, 4, 0x1234_5678);
    put_u32(&mut data, 8, 60);
    put_u32(&mut data, 12, 2);
    put_u16(&mut data, 18, 0x0100);
    // Section header at 20.
    put_bytes(&mut data, 20, b"/4");
    put_u32(&mut data, 20 + 8, 4);
    put_u32(&mut data, 20 + 16, 4);
    put_u32(&mut data, 20 + 20, 116);
    put_u32(&mut data, 20 + 36, 0x6000_0020);
    // Symbols at 60: an inline name and a string-table name.
    put_bytes(&mut data, 60, b"main");
    put_u16(&mut data, 60 + 12, 1);
    put_u16(&mut data, 60 + 14, 0x20);
    data[60 + 16] = 2;
    put_u32(&mut data, 78 + 4, 4);
    put_u16(&mut data, 78 + 12, 1);
    put_u16(&mut data, 78 + 14, 0x20);
    data[78 + 16] = 2;
    // String table at 96.
    put_u32(&mut data, 96, 20);
    put_bytes(&mut data, 100, b".longsection");
    // Raw section data at 116.
    put_bytes(&mut data, 116, &[0xC3, 0x90, 0x90, 0x90]);
    data
}

/// A classic "Hello, World!" DOS COM program.
fn hello_com() -> Vec<u8> {
    let mut code = vec![
        0xBA, 0x0C, 0x01, // mov dx, 0x010C
        0xB4, 0x09, // mov ah, 0x09
        0xCD, 0x21, // int 0x21
        0xB8, 0x00, 0x4C, // mov ax, 0x4C00
        0xCD, 0x21, // int 0x21
    ];
    code.extend_from_slice(b"Hello, World!$");
    code
}

#[test]
fn executable_kinds_are_discriminated() {
    assert_eq!(detect_executable(&build(false)), Some(ExecutableKind::Pe));
    let mut mz = vec![0u8; 0x40];
    put_bytes(&mut mz, 0, b"MZ");
    assert_eq!(detect_executable(&mz), Some(ExecutableKind::DosMz));
    assert_eq!(detect_executable(&build_ne()), Some(ExecutableKind::Ne));
    assert_eq!(detect_executable(&build_le()), Some(ExecutableKind::Le));
    assert_eq!(detect_executable(&build_lx()), Some(ExecutableKind::Lx));
    assert_eq!(detect_executable(&build_w3()), Some(ExecutableKind::W3));
    assert_eq!(detect_executable(&build_coff()), Some(ExecutableKind::Coff));
    assert_eq!(
        detect_executable(&hello_com()),
        Some(ExecutableKind::DosCom)
    );
    assert_eq!(detect_executable(b"Hello, world!\n"), None);
    assert_eq!(detect_executable(&[]), None);

    assert_eq!(ExecutableKind::Pe.name(), "PE");
    assert_eq!(ExecutableKind::DosCom.to_string(), "DOS COM");
    assert!(ExecutableKind::Ne.is_16_bit());
    assert!(!ExecutableKind::Pe.is_16_bit());
    assert!(!ExecutableKind::Coff.is_executable());
    assert!(ExecutableKind::Le.is_executable());
}

#[test]
fn ne_header_segments_and_resources() {
    let data = build_ne();
    let ne = NeImage::parse(&data).unwrap();
    assert_eq!(ne.header_offset(), 0x40);
    let header = ne.header();
    assert!(header.is_library());
    assert!(header.has_single_data());
    assert_eq!(header.target_os_name(), "Windows");
    assert_eq!(header.entry_point(), 0x0001_0010);
    assert_eq!(header.expected_version(), "3.10");
    assert!(ne.summary().contains("NE library"));

    assert_eq!(ne.segments().len(), 2);
    let code = &ne.segments()[0];
    assert!(code.is_code());
    assert!(!code.is_data());
    assert_eq!(code.file_offset, Some(0x200));
    assert_eq!(code.available, 32);
    let data_segment = &ne.segments()[1];
    assert!(data_segment.is_data());
    assert!(data_segment.is_preloaded());
    assert_eq!(data_segment.min_alloc, 0x10);

    assert_eq!(ne.entries().len(), 2);
    assert!(ne.entries()[0].is_exported());
    assert!(ne.entries()[0].is_global());
    assert!(!ne.entries()[1].is_global());
    assert_eq!(ne.exports().len(), 2);
    assert_eq!(ne.exports()[0].name.as_deref(), Some("NEMOD"));
    assert_eq!(ne.exports()[1].name.as_deref(), Some("API"));
    assert_eq!(ne.exports()[1].offset, 0x20);

    assert_eq!(ne.module_references()[0], "KERNEL");
    assert_eq!(ne.imported_names()[0], "KERNEL");
    assert_eq!(ne.resident_names().len(), 2);
    assert_eq!(ne.module_name(), Some("NEMOD"));
    assert_eq!(ne.non_resident_names()[0].name, "LONGNAME");

    assert_eq!(ne.resources().len(), 1);
    let resource = &ne.resources()[0];
    assert_eq!(resource.type_id, NeResourceName::Id(10));
    assert_eq!(resource.name_id, NeResourceName::Id(1));
    assert_eq!(resource.type_id.display(), "10");
    assert_eq!(resource.file_offset, Some(0x200));
    assert_eq!(resource.size, 0x20);
}

#[test]
fn le_header_objects_pages_and_fixups() {
    let data = build_le();
    let le = LeImage::parse(&data).unwrap();
    let header = le.header();
    assert_eq!(header.signature(), "LE");
    assert_eq!(header.module_type(), "program module");
    assert_eq!(header.target_os_name(), "OS/2");
    assert_eq!(header.cpu_name(), "80386");
    assert_eq!(header.entry_point(), (1u64 << 32) | 0x1000);
    assert_eq!(le.module_name(), Some("LEMOD"));

    assert_eq!(le.objects().len(), 2);
    assert!(le.objects()[0].is_executable());
    assert!(le.objects()[1].is_writable());
    assert!(!le.objects()[1].is_executable());

    assert_eq!(le.pages().len(), 2);
    assert_eq!(le.pages()[0].kind(), LePageKind::Legal);
    assert_eq!(le.pages()[0].value, 1);
    assert_eq!(le.pages()[0].file_offset, Some(0x400));
    assert_eq!(le.pages()[1].kind(), LePageKind::Iterated);

    assert_eq!(le.entries().len(), 1);
    let entry = &le.entries()[0];
    assert_eq!(entry.kind, LeEntryKind::Entry16);
    assert_eq!(entry.object, Some(1));
    assert_eq!(entry.offset, Some(0x100));
    assert!(entry.is_exported());

    assert_eq!(le.fixups().len(), 2);
    let fixup = &le.fixups()[0];
    assert_eq!(fixup.page, 0);
    assert_eq!(fixup.source_offset, 0x10);
    assert_eq!(fixup.source_type, 7);
    assert_eq!(fixup.target_type, 0);
    assert_eq!(fixup.target_object, Some(1));
    assert_eq!(fixup.target_offset, Some(0x1000));
    assert_eq!(fixup.target_type_name(), "internal reference");
    let import = &le.fixups()[1];
    assert_eq!(import.page, 1);
    assert_eq!(import.target_type, 1);
    assert_eq!(import.target_ordinal, Some(2));

    assert_eq!(le.resources().len(), 1);
    assert_eq!(le.resources()[0].type_name(), Some("string"));
    assert_eq!(le.import_modules()[0], "KERNEL");
    assert_eq!(le.import_procedures()[0], "ExitProcess");
    assert_eq!(le.non_resident_names()[0].name, "NRES");
    assert!(le.summary().contains("LE program module"));
}

#[test]
fn lx_pages_and_entries() {
    let data = build_lx();
    let lx = LeImage::parse(&data).unwrap();
    assert_eq!(lx.header().signature(), "LX");
    assert_eq!(lx.header().module_type(), "library");
    assert_eq!(lx.header().target_os_name(), "Windows");
    assert_eq!(lx.objects().len(), 1);
    assert_eq!(lx.pages().len(), 2);
    assert_eq!(lx.pages()[0].kind(), LePageKind::Legal);
    assert_eq!(lx.pages()[0].file_offset, Some(0x300));
    assert_eq!(lx.pages()[1].kind(), LePageKind::Zeroed);
    assert_eq!(lx.pages()[1].file_offset, None);
    assert_eq!(lx.entries().len(), 1);
    assert_eq!(lx.entries()[0].kind, LeEntryKind::Entry32);
    assert_eq!(lx.entries()[0].offset, Some(0x2000));
    assert!(lx.fixups().is_empty());
    assert_eq!(lx.resources().len(), 1);
    assert_eq!(lx.resources()[0].type_name(), Some("pointer"));
    assert!(lx.summary().contains("LX library"));
}

#[test]
fn w3_container_lists_modules() {
    let data = build_w3();
    let w3 = W3Image::parse(&data).unwrap();
    assert_eq!(w3.magic, *b"W3");
    assert_eq!(w3.vmm_major(), 4);
    assert_eq!(w3.vmm_minor(), 3);
    assert_eq!(w3.module_count, 1);
    assert_eq!(w3.modules.len(), 1);
    assert_eq!(w3.modules[0].name, "VMM");
    assert_eq!(w3.modules[0].offset, 0x1000);
    assert_eq!(w3.modules[0].size, 0x2000);
    assert_eq!(w3.summary(), "W3 VMM 4.3: 1 modules");
}

#[test]
fn coff_object_sections_and_symbols() {
    let data = build_coff();
    let object = CoffObject::parse(&data).unwrap();
    assert_eq!(object.header.machine_name(), "x86");
    assert_eq!(object.sections.len(), 1);
    let section = &object.sections[0];
    assert_eq!(section.name, ".longsection");
    assert!(section.is_code());
    assert_eq!(section.raw_data(&data), Some(&[0xC3, 0x90, 0x90, 0x90][..]));
    assert_eq!(object.symbols.len(), 2);
    assert_eq!(object.symbols[0].name, "main");
    assert!(object.symbols[0].is_function());
    assert_eq!(object.symbols[0].section_index(), Some(0));
    assert_eq!(object.symbols[1].name, ".longsection");
    assert!(object.section(".longsection").is_some());
    assert!(object.summary().contains("COFF object"));
}

#[test]
fn dos_com_reports_entry_and_disassembly_hint() {
    let data = hello_com();
    let com = DosCom::parse(&data).unwrap();
    assert_eq!(com.code(), data.as_slice());
    assert_eq!(com.entry_point(), 0x100);
    assert_eq!(com.disassembly_arch(), hexcraft::disasm::Arch::I386);
    assert!(!com.disassembly_supported());
    let hint = com.disassembly_hint();
    assert!(hint.contains("0x100"), "{hint}");
    assert!(hint.contains("not supported"), "{hint}");

    // Plain text is not 8086 code.
    assert!(DosCom::parse(b"Hello, world!\n").is_err());
    // Neither is an MZ image or something larger than one segment.
    assert!(DosCom::parse(&build(false)).is_err());
    assert!(DosCom::parse(&vec![0x90; 0x10001]).is_err());
}

/// Run `parse` over every truncation of `data` and over byte mutations; none
/// may panic.
fn assert_never_panics(data: &[u8], parse: impl Fn(&[u8])) {
    for length in 0..=data.len() {
        parse(&data[..length]);
    }
    for offset in (0..data.len()).step_by(3) {
        let mut copy = data.to_vec();
        copy[offset] ^= 0xFF;
        parse(&copy);
    }
}

#[test]
fn executable_format_parsers_never_panic() {
    let ne = build_ne();
    assert_never_panics(&ne, |bytes| {
        let _ = detect_executable(bytes);
        let _ = NeImage::parse(bytes);
    });
    let le = build_le();
    assert_never_panics(&le, |bytes| {
        let _ = detect_executable(bytes);
        let _ = LeImage::parse(bytes);
    });
    let lx = build_lx();
    assert_never_panics(&lx, |bytes| {
        let _ = detect_executable(bytes);
        let _ = LeImage::parse(bytes);
    });
    let w3 = build_w3();
    assert_never_panics(&w3, |bytes| {
        let _ = detect_executable(bytes);
        let _ = W3Image::parse(bytes);
    });
    let coff = build_coff();
    assert_never_panics(&coff, |bytes| {
        let _ = detect_executable(bytes);
        let _ = CoffObject::parse(bytes);
    });
    let com = hello_com();
    assert_never_panics(&com, |bytes| {
        let _ = detect_executable(bytes);
        let _ = DosCom::parse(bytes);
    });
}

#[test]
fn mismatched_extended_headers_are_typed_errors() {
    // An MZ header pointing at the wrong extended signature.
    let mut data = build_ne();
    put_bytes(&mut data, 0x40, b"LE");
    assert!(matches!(
        NeImage::parse(&data),
        Err(PeError::BadExecutableHeader { format: "NE", .. })
    ));
    assert_eq!(detect_executable(&data), Some(ExecutableKind::Le));
    // e_lfanew beyond the file.
    let mut data = build_ne();
    put_u32(&mut data, 0x3C, 0xFFFF);
    assert!(matches!(
        NeImage::parse(&data),
        Err(PeError::BadDosHeader(_))
    ));
    assert_eq!(detect_executable(&data), Some(ExecutableKind::DosMz));
    // An LE header cut short.
    let data = build_le();
    assert!(matches!(
        LeImage::parse(&data[..0x80]),
        Err(PeError::Truncated { .. })
    ));
}
