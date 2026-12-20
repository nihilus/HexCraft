//! Tests for memory image identification.
//!
//! The fixtures are hand-built images: a 64-bit kernel dump with a bugcheck
//! and physical runs, a 32-bit kernel dump, a minidump with system information,
//! module, thread, memory and memory64 streams, a hibernation file, an ELF core
//! file and a raw image. Fields are written at their documented offsets so a
//! parser change that shifts one shows up as a failed assertion.

use hexcraft::memory::{MAX_STRING_BYTES, MemoryError, MemoryImage, MemoryKind};

fn put_u16(data: &mut [u8], offset: usize, value: u16) {
    data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// ------------------------------------------------------ Windows crash dumps

fn build_dump64(valid: &[u8; 4], dump_type: u32) -> Vec<u8> {
    let mut data = vec![0u8; 0x2000 + 0x1000];
    data[..4].copy_from_slice(b"PAGE");
    data[4..8].copy_from_slice(valid);
    put_u32(&mut data, 0x08, 15);
    put_u32(&mut data, 0x0C, 0x1DB0);
    put_u64(&mut data, 0x10, 0x1AB000);
    put_u64(&mut data, 0x18, 0xFFFF_F800_0000_0000);
    put_u64(&mut data, 0x20, 0xFFFF_F800_1234_5678);
    put_u64(&mut data, 0x28, 0xFFFF_F800_8765_4321);
    put_u32(&mut data, 0x30, 0x8664);
    put_u32(&mut data, 0x34, 8);
    put_u32(&mut data, 0x38, 0xD1);
    put_u64(&mut data, 0x40, 0xFFFF_F800_1111_1111);
    put_u64(&mut data, 0x48, 2);
    put_u64(&mut data, 0x50, 0);
    put_u64(&mut data, 0x58, 0xFFFF_F800_2222_2222);
    let version_user = b"15.0.19041.1 AMD64";
    data[0x60..0x60 + version_user.len()].copy_from_slice(version_user);
    put_u64(&mut data, 0x80, 0xFFFF_F800_3333_3333);

    // _PHYSICAL_MEMORY_DESCRIPTOR at 0x88.
    put_u32(&mut data, 0x88, 2);
    put_u32(&mut data, 0x8C, 0xDEAD_BEEF); // padding, must be ignored
    put_u64(&mut data, 0x90, 0x3000);
    put_u64(&mut data, 0x98, 0x100);
    put_u64(&mut data, 0xA0, 0x1000);
    put_u64(&mut data, 0xA8, 0x2000);
    put_u64(&mut data, 0xB0, 0x2000);

    put_u32(&mut data, 0x348, 0xCAFE_BABE); // context record
    put_u32(&mut data, 0xF00, 0x8000_0003); // exception code
    put_u64(&mut data, 0xF10, 0xFFFF_F800_4444_4444);
    put_u32(&mut data, 0xF98, dump_type);
    put_u64(&mut data, 0xFA0, 0x4000_0000);
    let comment = b"kernel dump comment";
    data[0xFB0..0xFB0 + comment.len()].copy_from_slice(comment);
    data
}

fn build_dump32() -> Vec<u8> {
    let mut data = vec![0u8; 0x1000 + 0x1000];
    data[..4].copy_from_slice(b"PAGE");
    data[4..8].copy_from_slice(b"DUMP");
    put_u32(&mut data, 0x08, 14);
    put_u32(&mut data, 0x0C, 0x0FA0);
    put_u32(&mut data, 0x10, 0x1AB000);
    put_u32(&mut data, 0x14, 0x1AC000);
    put_u32(&mut data, 0x18, 0x8123_4567);
    put_u32(&mut data, 0x1C, 0x8123_4500);
    put_u32(&mut data, 0x20, 0x014C);
    put_u32(&mut data, 0x24, 2);
    put_u32(&mut data, 0x28, 0x7E);
    put_u32(&mut data, 0x2C, 0xC000_0005);
    put_u32(&mut data, 0x30, 0);
    put_u32(&mut data, 0x34, 0);
    put_u32(&mut data, 0x38, 0);
    put_u32(&mut data, 0x64, 1); // run count
    put_u32(&mut data, 0x68, 0x10); // total pages
    put_u32(&mut data, 0x6C, 0x100); // run base
    put_u32(&mut data, 0x70, 0x10); // run pages
    put_u32(&mut data, 0x8A0, 2); // dump type
    put_u64(&mut data, 0x8B8, 0x2000_0000);
    data
}

#[test]
fn parses_64bit_kernel_dump() {
    let data = build_dump64(b"DU64", 2);
    let image = MemoryImage::parse(&data).unwrap();
    assert_eq!(image.kind(), MemoryKind::WindowsKernelDump);
    assert_eq!(image.len(), data.len());
    assert_eq!(image.bytes(), &data[..]);

    let dump = image.kernel_dump().unwrap();
    assert!(dump.is_64);
    assert_eq!(dump.signature, *b"PAGE");
    assert_eq!(dump.valid_dump, *b"DU64");
    assert_eq!(dump.major_version, 15);
    assert_eq!(dump.minor_version, 0x1DB0);
    assert_eq!(dump.directory_table_base, 0x1AB000);
    assert_eq!(dump.pfn_database, 0xFFFF_F800_0000_0000);
    assert_eq!(dump.ps_loaded_module_list, 0xFFFF_F800_1234_5678);
    assert_eq!(dump.ps_active_process_head, 0xFFFF_F800_8765_4321);
    assert_eq!(dump.machine_image_type, 0x8664);
    assert_eq!(dump.machine_name(), "x86-64");
    assert_eq!(dump.number_processors, 8);
    assert_eq!(dump.bugcheck_code, 0xD1);
    assert_eq!(
        dump.bugcheck_parameters,
        [0xFFFF_F800_1111_1111, 2, 0, 0xFFFF_F800_2222_2222]
    );
    assert_eq!(dump.physical_pages, 0x3000);
    assert_eq!(dump.runs.len(), 2);
    assert_eq!(dump.runs[0].base_page, 0x100);
    assert_eq!(dump.runs[0].page_count, 0x1000);
    assert_eq!(dump.runs[1].base_page, 0x2000);
    assert_eq!(dump.runs[1].page_count, 0x2000);
    assert_eq!(dump.dump_type, 2);
    assert_eq!(dump.dump_type_name(), "kernel summary dump");
    assert_eq!(dump.required_dump_space, 0x4000_0000);
    assert_eq!(dump.context_record_offset, 0x348);
    assert_eq!(dump.context_record_size, 3000);
    assert_eq!(dump.exception_code, 0x8000_0003);
    assert_eq!(dump.exception_address, 0xFFFF_F800_4444_4444);
    assert_eq!(dump.comment, "kernel dump comment");

    let bugcheck = image.bugcheck().unwrap();
    assert_eq!(bugcheck.code, 0xD1);
    assert_eq!(bugcheck.code_hex(), "0x000000D1");
    assert_eq!(bugcheck.name, "DRIVER_IRQL_NOT_LESS_OR_EQUAL");
    assert!(bugcheck.description.contains("IRQL"));
    assert_eq!(bugcheck.parameters[1], 2);

    assert_eq!(image.processor_count(), Some(8));
    assert_eq!(image.machine_type(), Some("x86-64"));
    assert_eq!(
        image.physical_ranges(),
        vec![0x100000..0x1100000, 0x2000000..0x4000000]
    );
    assert!(image.modules().is_empty());
    assert!(image.threads().is_empty());
    assert!(image.hibernation().is_none());
    assert!(image.minidump().is_none());
    assert!(image.elf_core().is_none());

    let summary = image.summary();
    assert!(summary.contains("Windows kernel memory dump"));
    assert!(summary.contains("Bugcheck 0x000000D1"));
    assert!(summary.contains("DRIVER_IRQL_NOT_LESS_OR_EQUAL"));
    assert!(summary.contains("Processors: 8"));
    assert!(summary.contains("Machine: x86-64"));
    assert!(summary.contains("Comment: kernel dump comment"));
}

#[test]
fn parses_32bit_kernel_dump() {
    let image = MemoryImage::parse(&build_dump32()).unwrap();
    assert_eq!(image.kind(), MemoryKind::WindowsKernelDump);
    let dump = image.kernel_dump().unwrap();
    assert!(!dump.is_64);
    assert_eq!(dump.valid_dump, *b"DUMP");
    assert_eq!(dump.major_version, 14);
    assert_eq!(dump.directory_table_base, 0x1AB000);
    assert_eq!(dump.machine_image_type, 0x014C);
    assert_eq!(image.machine_type(), Some("x86"));
    assert_eq!(image.processor_count(), Some(2));
    assert_eq!(dump.physical_pages, 0x10);
    assert_eq!(dump.runs.len(), 1);
    assert_eq!(dump.dump_type, 2);
    assert_eq!(dump.required_dump_space, 0x2000_0000);
    assert_eq!(dump.context_record_offset, 0x320);
    assert_eq!(dump.context_record_size, 1200);

    let bugcheck = image.bugcheck().unwrap();
    assert_eq!(bugcheck.code, 0x7E);
    assert_eq!(bugcheck.name, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED");
    assert_eq!(bugcheck.parameters[0], 0xC000_0005);

    assert_eq!(image.physical_ranges(), vec![0x100000..0x110000]);
}

#[test]
fn classifies_complete_and_small_dumps() {
    let complete = MemoryImage::parse(&build_dump64(b"DUMP", 4)).unwrap();
    assert_eq!(complete.kind(), MemoryKind::WindowsCompleteDump);
    assert!(complete.kernel_dump().unwrap().is_64);

    let small = MemoryImage::parse(&build_dump64(b"DU64", 3)).unwrap();
    assert_eq!(small.kind(), MemoryKind::WindowsSmallDump);
}

// --------------------------------------------------------- Windows minidump

const MD_DIR: usize = 0x20;
const MD_SYSINFO: usize = MD_DIR + 5 * 12;
const MD_MODULES: usize = MD_SYSINFO + 0x38;
const MD_MODULE_NAME: usize = MD_MODULES + 4 + 108;
const MD_THREADS: usize = MD_MODULE_NAME + 4 + 26;
const MD_MEMORY: usize = MD_THREADS + 4 + 48;
const MD_MEMORY64: usize = MD_MEMORY + 4 + 16;
const MD_SIZE: usize = MD_MEMORY64 + 16 + 2 * 16;

fn put_dir(data: &mut [u8], index: usize, stream_type: u32, size: u32, rva: usize) {
    let base = MD_DIR + index * 12;
    put_u32(data, base, stream_type);
    put_u32(data, base + 4, size);
    put_u32(data, base + 8, rva as u32);
}

fn build_minidump() -> Vec<u8> {
    let mut data = vec![0u8; MD_SIZE];
    data[..4].copy_from_slice(b"MDMP");
    put_u32(&mut data, 0x04, 0xA793);
    put_u32(&mut data, 0x08, 5);
    put_u32(&mut data, 0x0C, MD_DIR as u32);
    put_u32(&mut data, 0x10, 0x1234);
    put_u32(&mut data, 0x14, 0x5F5E_1000);
    put_u64(&mut data, 0x18, 0x2);

    put_dir(&mut data, 0, 7, 0x38, MD_SYSINFO);
    put_dir(&mut data, 1, 4, (4 + 108) as u32, MD_MODULES);
    put_dir(&mut data, 2, 3, (4 + 48) as u32, MD_THREADS);
    put_dir(&mut data, 3, 5, (4 + 16) as u32, MD_MEMORY);
    put_dir(&mut data, 4, 9, (16 + 2 * 16) as u32, MD_MEMORY64);

    // MINIDUMP_SYSTEM_INFO.
    put_u16(&mut data, MD_SYSINFO, 9); // AMD64
    put_u16(&mut data, MD_SYSINFO + 2, 6);
    put_u16(&mut data, MD_SYSINFO + 4, 0x3A09);
    data[MD_SYSINFO + 6] = 8;
    data[MD_SYSINFO + 7] = 1;
    put_u32(&mut data, MD_SYSINFO + 8, 10);
    put_u32(&mut data, MD_SYSINFO + 12, 0);
    put_u32(&mut data, MD_SYSINFO + 16, 19041);
    put_u32(&mut data, MD_SYSINFO + 20, 2);
    put_u16(&mut data, MD_SYSINFO + 28, 0x100);

    // MINIDUMP_MODULE_LIST with one module.
    put_u32(&mut data, MD_MODULES, 1);
    let module = MD_MODULES + 4;
    put_u64(&mut data, module, 0x7FF8_0000_0000);
    put_u32(&mut data, module + 8, 0x1F0000);
    put_u32(&mut data, module + 12, 0xABCD);
    put_u32(&mut data, module + 16, 0x5F00_0000);
    put_u32(&mut data, module + 20, MD_MODULE_NAME as u32);
    put_u32(&mut data, module + 24, 0xFEEF_04BD);
    put_u32(&mut data, module + 28, 0x0001_0000);
    put_u32(&mut data, module + 32, 0x000A_0000);
    put_u32(&mut data, module + 36, 0x4A61_0001);

    // MINIDUMP_STRING, UTF-16LE and NUL-terminated.
    put_u32(&mut data, MD_MODULE_NAME, 26);
    for (index, unit) in "kernel32.dll\0".encode_utf16().enumerate() {
        put_u16(&mut data, MD_MODULE_NAME + 4 + index * 2, unit);
    }

    // MINIDUMP_THREAD_LIST with one thread.
    put_u32(&mut data, MD_THREADS, 1);
    let thread = MD_THREADS + 4;
    put_u32(&mut data, thread, 0x1234);
    put_u32(&mut data, thread + 8, 0x20);
    put_u32(&mut data, thread + 12, 8);
    put_u64(&mut data, thread + 16, 0x7FF8_0000_1000);
    put_u64(&mut data, thread + 24, 0x7FF8_0000_2000);
    put_u32(&mut data, thread + 32, 0x2000);

    // MINIDUMP_MEMORY_LIST with one range.
    put_u32(&mut data, MD_MEMORY, 1);
    put_u64(&mut data, MD_MEMORY + 4, 0x10000);
    put_u32(&mut data, MD_MEMORY + 12, 0x2000);

    // MINIDUMP_MEMORY64_LIST with two ranges.
    put_u64(&mut data, MD_MEMORY64, 2);
    put_u64(&mut data, MD_MEMORY64 + 8, 0);
    put_u64(&mut data, MD_MEMORY64 + 16, 0x30000);
    put_u64(&mut data, MD_MEMORY64 + 24, 0x1000);
    put_u64(&mut data, MD_MEMORY64 + 32, 0x50000);
    put_u64(&mut data, MD_MEMORY64 + 40, 0x400);
    data
}

#[test]
fn parses_minidump_streams() {
    let image = MemoryImage::parse(&build_minidump()).unwrap();
    assert_eq!(image.kind(), MemoryKind::WindowsMinidump);

    let minidump = image.minidump().unwrap();
    assert_eq!(minidump.version, 0xA793);
    assert_eq!(minidump.stream_count, 5);
    assert_eq!(minidump.directory_rva, MD_DIR as u32);
    assert_eq!(minidump.checksum, 0x1234);
    assert_eq!(minidump.timestamp, 0x5F5E_1000);
    assert_eq!(minidump.flags, 0x2);
    assert_eq!(minidump.streams.len(), 5);
    assert_eq!(minidump.streams[0].stream_type, 7);
    assert_eq!(minidump.streams[0].type_name(), "system info");
    assert_eq!(minidump.streams[4].type_name(), "memory64 list");

    let system = minidump.system.unwrap();
    assert_eq!(system.architecture, 9);
    assert_eq!(system.architecture_name, "x86-64");
    assert_eq!(system.processor_level, 6);
    assert_eq!(system.processor_revision, 0x3A09);
    assert_eq!(system.number_of_processors, 8);
    assert_eq!(system.product_type, 1);
    assert_eq!(system.major_version, 10);
    assert_eq!(system.minor_version, 0);
    assert_eq!(system.build_number, 19041);
    assert_eq!(system.platform_id, 2);
    assert_eq!(system.suite_mask, 0x100);
    assert_eq!(system.version_string(), "10.0.19041");

    assert_eq!(image.processor_count(), Some(8));
    assert_eq!(image.machine_type(), Some("x86-64"));

    assert_eq!(image.modules().len(), 1);
    let module = &image.modules()[0];
    assert_eq!(module.name, "kernel32.dll");
    assert_eq!(module.base, 0x7FF8_0000_0000);
    assert_eq!(module.size, 0x1F0000);
    assert_eq!(module.timestamp, 0x5F00_0000);
    assert_eq!(module.version.as_deref(), Some("10.0.19041.1"));

    assert_eq!(image.threads().len(), 1);
    let thread = &image.threads()[0];
    assert_eq!(thread.id, 0x1234);
    assert_eq!(thread.priority_class, 0x20);
    assert_eq!(thread.priority, 8);
    assert_eq!(thread.teb, 0x7FF8_0000_1000);
    assert_eq!(thread.stack_start, 0x7FF8_0000_2000);
    assert_eq!(thread.stack_size, 0x2000);
    assert_eq!(thread.stack_range(), 0x7FF8_0000_2000..0x7FF8_0000_4000);

    assert_eq!(
        image.physical_ranges(),
        vec![0x10000..0x12000, 0x30000..0x31000, 0x50000..0x50400]
    );
    assert!(image.bugcheck().is_none());

    let found = image.strings(4, 100);
    assert!(found.iter().any(|(_, text)| text == "kernel32.dll"));
    let summary = image.summary();
    assert!(summary.contains("Windows minidump"));
    assert!(summary.contains("Windows 10.0.19041"));
    assert!(summary.contains("Modules: 1"));
    assert!(summary.contains("Threads: 1"));
}

// ------------------------------------------------------------- hibernation

fn build_hibernation(signature: &[u8; 4], version: u32) -> Vec<u8> {
    let mut data = vec![0u8; 0x3000];
    data[..4].copy_from_slice(signature);
    put_u32(&mut data, 0x04, version);
    put_u32(&mut data, 0x08, 0xDEAD_BEEF);
    put_u32(&mut data, 0x0C, 0x3000);
    put_u32(&mut data, 0x14, 4096);
    put_u32(&mut data, 0x18, 1);
    put_u32(&mut data, 0x38, 3);
    put_u64(&mut data, 0x40, 0x1234_5678_9ABC);
    put_u32(&mut data, 0x54, 0x200);
    put_u32(&mut data, 0x58, 2);
    put_u32(&mut data, 0x5C, 0x2FF);
    put_u64(&mut data, 0x2000, 0x10);
    put_u64(&mut data, 0x2008, 0x20);
    put_u64(&mut data, 0x2010, u64::MAX);
    data
}

#[test]
fn parses_hibernation_file() {
    let image = MemoryImage::parse(&build_hibernation(b"HIBR", 2)).unwrap();
    assert_eq!(image.kind(), MemoryKind::WindowsHibernation);
    let info = image.hibernation().unwrap();
    assert_eq!(info.signature, *b"HIBR");
    assert_eq!(info.version, 2);
    assert_eq!(info.checksum, 0xDEAD_BEEF);
    assert_eq!(info.page_size, 4096);
    assert_eq!(info.image_type, 1);
    assert_eq!(info.total_pages, 0x200);
    assert_eq!(info.first_table_page, 2);
    assert_eq!(info.last_file_page, 0x2FF);
    assert_eq!(info.hiber_pte, 0x1234_5678_9ABC);
    assert_eq!(info.no_hiber_ptes, 3);
    assert_eq!(info.page_table, vec![0x10, 0x20]);
    assert!(image.summary().contains("Hibernation header v2"));
}

#[test]
fn parses_hibernation_v1() {
    let image = MemoryImage::parse(&build_hibernation(b"hibr", 1)).unwrap();
    assert_eq!(image.kind(), MemoryKind::WindowsHibernation);
    assert_eq!(image.hibernation().unwrap().version, 1);
}

// ------------------------------------------- hibernation pages and XPRESS

/// A complete 9-bit code for every one of the 512 XPRESS symbols: symbol N
/// is the 9 bits of N.
fn xpress_table() -> [u8; 256] {
    [0x99; 256]
}

/// Pack (symbol, extra value, extra bit count) triples with the uniform code,
/// as 16-bit little-endian words read MSB first.
fn xpress_encode(symbols: &[(u16, u32, u32)]) -> Vec<u8> {
    let mut bits = Vec::new();
    for &(symbol, extra, extra_bits) in symbols {
        for bit in (0..9).rev() {
            bits.push((symbol >> bit) & 1 != 0);
        }
        for bit in (0..extra_bits).rev() {
            bits.push((extra >> bit) & 1 != 0);
        }
    }
    let mut words = Vec::new();
    for chunk in bits.chunks(16) {
        let mut word = 0u16;
        for (index, &bit) in chunk.iter().enumerate() {
            if bit {
                word |= 1 << (15 - index);
            }
        }
        words.extend_from_slice(&word.to_le_bytes());
    }
    words
}

/// A compressed chunk: 4-byte uncompressed length, XPRESS table, literals.
fn xpress_literal_chunk(text: &[u8]) -> Vec<u8> {
    let mut chunk = (text.len() as u32).to_le_bytes().to_vec();
    chunk.extend_from_slice(&xpress_table());
    let symbols: Vec<(u16, u32, u32)> = text.iter().map(|&byte| (u16::from(byte), 0, 0)).collect();
    chunk.extend_from_slice(&xpress_encode(&symbols));
    chunk
}

const HIBER_RAW_PAGE: usize = 0x1000;
const HIBER_COMPRESSED_PAGE: usize = 0x2000;
const HIBER_TABLE_PAGE: usize = 0x3000;
const HIBER_PAGE_TEXT: &[u8] = b"hibernation XPRESS page fixture!";

/// Logical page 0 is raw, page 1 is XPRESS-compressed, and the table is a
/// sentinel-terminated array of 64-bit file pages.
fn build_hibernation_pages(signature: &[u8; 4], version: u32) -> Vec<u8> {
    let mut data = vec![0u8; 0x4000];
    data[..4].copy_from_slice(signature);
    put_u32(&mut data, 0x04, version);
    put_u32(&mut data, 0x08, 0x1234_5678);
    put_u32(&mut data, 0x14, 4096);
    put_u32(&mut data, 0x18, 1);
    put_u32(&mut data, 0x38, 3);
    put_u32(&mut data, 0x54, 2); // logical pages in the stream
    put_u32(&mut data, 0x58, (HIBER_TABLE_PAGE / 4096) as u32);
    put_u32(&mut data, 0x5C, (HIBER_TABLE_PAGE / 4096) as u32);

    data[HIBER_RAW_PAGE..HIBER_RAW_PAGE + 4096].fill(0xAA);
    let chunk = xpress_literal_chunk(HIBER_PAGE_TEXT);
    data[HIBER_COMPRESSED_PAGE..HIBER_COMPRESSED_PAGE + chunk.len()].copy_from_slice(&chunk);

    put_u64(&mut data, HIBER_TABLE_PAGE, (HIBER_RAW_PAGE / 4096) as u64);
    put_u64(
        &mut data,
        HIBER_TABLE_PAGE + 8,
        0x8000_0000_0000_0000 | (HIBER_COMPRESSED_PAGE / 4096) as u64,
    );
    put_u64(&mut data, HIBER_TABLE_PAGE + 16, u64::MAX);
    data
}

#[test]
fn hibernation_page_stream_and_xpress() {
    let image = MemoryImage::parse(&build_hibernation_pages(b"HIBR", 2)).unwrap();
    let info = image.hibernation().unwrap();
    assert_eq!(info.page_table.len(), 2);
    assert!(!info.is_compressed_page(0));
    assert!(info.is_compressed_page(1));
    assert_eq!(info.compressed_page_ranges(), vec![1..2]);

    let raw = image.hibernation_page(0).unwrap();
    assert_eq!(raw.len(), 4096);
    assert!(raw.iter().all(|&byte| byte == 0xAA));
    assert!(image.hibernation_page(1).is_none()); // compressed: no raw slice
    assert!(image.hibernation_page(2).is_none()); // unmapped

    let mut buffer = [0xFFu8; 32];
    assert_eq!(image.hibernation_read(4096, &mut buffer), Some(32));
    assert_eq!(&buffer, HIBER_PAGE_TEXT);

    // Past a compressed page's declared length the stream reads as zeros.
    let mut zeros = [0xFFu8; 8];
    assert_eq!(image.hibernation_read(4096 + 32, &mut zeros), Some(8));
    assert_eq!(zeros, [0; 8]);

    // A read spanning a raw and a compressed page.
    let mut span = [0u8; 100];
    assert_eq!(image.hibernation_read(4096 - 50, &mut span), Some(100));
    assert!(span[..50].iter().all(|&byte| byte == 0xAA));
    assert_eq!(&span[50..82], HIBER_PAGE_TEXT);
    assert!(span[82..].iter().all(|&byte| byte == 0));

    // Short only at the end of the stream.
    let mut tail = [0u8; 16];
    assert_eq!(image.hibernation_read(2 * 4096 - 8, &mut tail), Some(8));

    // Out of range.
    let mut small = [0u8; 4];
    assert_eq!(image.hibernation_read(2 * 4096, &mut small), None);
    assert_eq!(image.hibernation_read(u64::MAX, &mut small), None);
    assert_eq!(image.hibernation_read(0, &mut []), Some(0));
}

#[test]
fn hibernation_v1_page_table_works_too() {
    let image = MemoryImage::parse(&build_hibernation_pages(b"hibr", 1)).unwrap();
    assert_eq!(image.hibernation().unwrap().version, 1);
    assert_eq!(image.hibernation_page(0).unwrap()[0], 0xAA);
    let mut buffer = [0u8; 32];
    assert_eq!(image.hibernation_read(4096, &mut buffer), Some(32));
    assert_eq!(&buffer, HIBER_PAGE_TEXT);
}

#[test]
fn hostile_hibernation_pages_never_panic() {
    let mut buffer = [0u8; 16];

    // A page table entry pointing past the end of the file.
    let mut data = build_hibernation_pages(b"HIBR", 2);
    put_u64(&mut data, HIBER_TABLE_PAGE, 0x1000_0000);
    let image = MemoryImage::parse(&data).unwrap();
    assert!(image.hibernation_page(0).is_none());
    assert!(image.hibernation_read(0, &mut buffer).is_none());

    // An absurd declared length in a compressed chunk.
    let mut data = build_hibernation_pages(b"HIBR", 2);
    put_u32(&mut data, HIBER_COMPRESSED_PAGE, u32::MAX);
    let image = MemoryImage::parse(&data).unwrap();
    assert!(image.hibernation_read(4096, &mut buffer).is_none());

    // Garbage instead of an XPRESS stream.
    let mut data = build_hibernation_pages(b"HIBR", 2);
    data[HIBER_COMPRESSED_PAGE + 4..HIBER_COMPRESSED_PAGE + 300].fill(0xFF);
    let image = MemoryImage::parse(&data).unwrap();
    assert!(image.hibernation_read(4096, &mut buffer).is_none());

    // A table page beyond the file.
    let mut data = build_hibernation_pages(b"HIBR", 2);
    put_u32(&mut data, 0x58, 0xFFFF_FFFF);
    let image = MemoryImage::parse(&data).unwrap();
    assert!(image.hibernation_page(0).is_none());
}

// ------------------------------------------------------ processes in dumps

// The first 64-bit EPROCESS layout tried by the parser (Windows 7 x64).
const EP_LINKS: usize = 0x188;
const EP_PID: usize = 0x180;
const EP_PARENT: usize = 0x290;
const EP_CREATE: usize = 0x168;
const EP_EXIT: usize = 0x170;
const EP_NAME: usize = 0x2E0;

const PROCESS_HEAD: usize = 0x2200;
const FIRST_EPROCESS: usize = 0x2800;
const SECOND_EPROCESS: usize = 0x3000;
const PROCESS_IMAGE_SIZE: usize = 0x4000;

fn put_eprocess(
    data: &mut [u8],
    base: usize,
    name: &str,
    pid: u32,
    parent_pid: u32,
    create_time: u64,
) {
    data[base] = 3; // _DISPATCHER_HEADER.Type = ProcessObject
    data[base - 0x10..base - 0x0C].fill(0x11); // pool header
    data[base - 0x0C..base - 0x08].copy_from_slice(b"Proc");
    put_u32(data, base + EP_PID, pid);
    put_u32(data, base + EP_PARENT, parent_pid);
    put_u64(data, base + EP_CREATE, create_time);
    data[base + EP_NAME..base + EP_NAME + name.len()].copy_from_slice(name.as_bytes());
}

fn build_process_dump(head_inside_image: bool) -> Vec<u8> {
    let mut data = build_dump64(b"DU64", 2);
    data.resize(PROCESS_IMAGE_SIZE, 0);
    put_eprocess(
        &mut data,
        FIRST_EPROCESS,
        "System",
        4,
        0,
        0x01D0_0000_0000_0000,
    );
    put_eprocess(
        &mut data,
        SECOND_EPROCESS,
        "smss.exe",
        392,
        4,
        0x01D0_0000_0000_1000,
    );
    put_u64(&mut data, SECOND_EPROCESS + EP_EXIT, 0x01D0_0000_0000_2000);

    let first_links = (FIRST_EPROCESS + EP_LINKS) as u64;
    let second_links = (SECOND_EPROCESS + EP_LINKS) as u64;
    if head_inside_image {
        let head = PROCESS_HEAD as u64;
        put_u64(&mut data, PROCESS_HEAD, first_links);
        put_u64(&mut data, PROCESS_HEAD + 8, second_links);
        put_u64(&mut data, FIRST_EPROCESS + EP_LINKS, second_links);
        put_u64(&mut data, FIRST_EPROCESS + EP_LINKS + 8, head);
        put_u64(&mut data, SECOND_EPROCESS + EP_LINKS, head);
        put_u64(&mut data, SECOND_EPROCESS + EP_LINKS + 8, first_links);
        put_u64(&mut data, 0x28, PROCESS_HEAD as u64);
    } else {
        // A list head the scan cannot follow, as with a kernel address.
        let head = 0xFFFF_F800_1234_5678u64;
        put_u64(&mut data, FIRST_EPROCESS + EP_LINKS, second_links);
        put_u64(&mut data, FIRST_EPROCESS + EP_LINKS + 8, head);
        put_u64(&mut data, SECOND_EPROCESS + EP_LINKS, head);
        put_u64(&mut data, SECOND_EPROCESS + EP_LINKS + 8, first_links);
    }
    data
}

#[test]
fn finds_processes_from_the_dump_list_head() {
    let image = MemoryImage::parse(&build_process_dump(true)).unwrap();
    let processes = image.processes();
    assert_eq!(processes.len(), 2);
    assert_eq!(processes[0].name, "System");
    assert_eq!(processes[0].pid, 4);
    assert_eq!(processes[0].parent_pid, 0);
    assert_eq!(processes[0].create_time, 0x01D0_0000_0000_0000);
    assert_eq!(processes[0].eprocess, FIRST_EPROCESS as u64);
    assert_eq!(processes[0].exit_time, None);
    assert_eq!(processes[1].name, "smss.exe");
    assert_eq!(processes[1].pid, 392);
    assert_eq!(processes[1].parent_pid, 4);
    assert_eq!(processes[1].create_time, 0x01D0_0000_0000_1000);
    assert_eq!(processes[1].eprocess, SECOND_EPROCESS as u64);
    assert_eq!(processes[1].exit_time, Some(0x01D0_0000_0000_2000));
}

#[test]
fn scans_pool_tagged_processes_without_a_head() {
    let image = MemoryImage::parse(&build_process_dump(false)).unwrap();
    let processes = image.processes();
    assert_eq!(processes.len(), 2);
    assert_eq!(processes[0].name, "System");
    assert_eq!(processes[0].pid, 4);
    assert_eq!(processes[1].name, "smss.exe");
    assert_eq!(processes[1].parent_pid, 4);
}

#[test]
fn wrong_dispatcher_type_yields_no_processes() {
    let mut data = build_process_dump(true);
    data[FIRST_EPROCESS] = 0;
    data[SECOND_EPROCESS] = 0;
    let image = MemoryImage::parse(&data).unwrap();
    assert!(image.processes().is_empty());
}

#[test]
fn hostile_process_links_never_panic() {
    let mut data = build_process_dump(true);
    put_u64(&mut data, FIRST_EPROCESS + EP_LINKS, u64::MAX);
    put_u64(&mut data, SECOND_EPROCESS + EP_LINKS + 8, u64::MAX);
    let image = MemoryImage::parse(&data).unwrap();
    assert!(image.processes().len() <= 2);

    // A head one byte before the end of the image is followed and fails.
    let mut data = build_process_dump(true);
    put_u64(&mut data, 0x28, PROCESS_IMAGE_SIZE as u64 - 1);
    let image = MemoryImage::parse(&data).unwrap();
    let _ = image.processes();

    // A candidate whose fields are all ones is not accepted.
    let mut data = build_process_dump(true);
    data[FIRST_EPROCESS..FIRST_EPROCESS + 0x400].fill(0xFF);
    let image = MemoryImage::parse(&data).unwrap();
    let _ = image.processes();
}

// --------------------------------------------------------------- ELF cores

#[allow(clippy::too_many_arguments)]
fn put_phdr64(
    data: &mut [u8],
    index: usize,
    p_type: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    paddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
) {
    let base = 0x40 + index * 56;
    put_u32(data, base, p_type);
    put_u32(data, base + 4, flags);
    put_u64(data, base + 8, offset);
    put_u64(data, base + 16, vaddr);
    put_u64(data, base + 24, paddr);
    put_u64(data, base + 32, filesz);
    put_u64(data, base + 40, memsz);
    put_u64(data, base + 48, align);
}

fn build_elf_core() -> Vec<u8> {
    let mut data = vec![0u8; 0x300];
    data[..4].copy_from_slice(b"\x7fELF");
    data[4] = 2; // ELFCLASS64
    data[5] = 1; // ELFDATA2LSB
    data[6] = 1; // EV_CURRENT
    put_u16(&mut data, 16, 4); // ET_CORE
    put_u16(&mut data, 18, 62); // EM_X86_64
    put_u32(&mut data, 20, 1);
    put_u64(&mut data, 32, 0x40); // e_phoff
    put_u16(&mut data, 52, 64); // e_ehsize
    put_u16(&mut data, 54, 56); // e_phentsize
    put_u16(&mut data, 56, 2); // e_phnum
    put_u16(&mut data, 58, 64); // e_shentsize

    let note_offset = 0xB0;
    let desc_size = 64;
    let note_size = 12 + 8 + desc_size;
    put_phdr64(
        &mut data,
        0,
        4, // PT_NOTE
        0,
        note_offset as u64,
        0,
        0,
        note_size as u64,
        note_size as u64,
        4,
    );
    put_phdr64(
        &mut data, 1, 1, // PT_LOAD
        6, 0x200, 0x400000, 0x100000, 0x100, 0x100, 0x1000,
    );

    put_u32(&mut data, note_offset, 5); // namesz, "CORE\0"
    put_u32(&mut data, note_offset + 4, desc_size as u32);
    put_u32(&mut data, note_offset + 8, 1); // NT_PRSTATUS
    data[note_offset + 12..note_offset + 17].copy_from_slice(b"CORE\0");
    put_u32(&mut data, note_offset + 12 + 8 + 32, 4242); // pr_pid
    data
}

#[test]
fn parses_elf_core() {
    let image = MemoryImage::parse(&build_elf_core()).unwrap();
    assert_eq!(image.kind(), MemoryKind::LinuxElfCore);
    let core = image.elf_core().unwrap();
    assert_eq!(core.class, "ELF64");
    assert_eq!(core.machine, "x86-64");
    assert_eq!(core.machine_id, 62);
    assert_eq!(core.segments, 2);
    assert_eq!(core.notes, 1);
    assert_eq!(core.prstatus_notes, 1);
    assert_eq!(image.machine_type(), Some("x86-64"));
    assert_eq!(image.processor_count(), None);
    assert_eq!(image.physical_ranges(), vec![0x100000..0x100100]);
    assert!(image.summary().contains("NT_PRSTATUS"));
}

// -------------------------------------------------------- text and raw data

#[test]
fn parses_mac_panic_log() {
    let mut text =
        b"panic(cpu 0 caller 0xffffff8000123456): Kernel trap at 0xffffff8000abcdef\n".to_vec();
    text.extend_from_slice(b"Debugger message: panic\n");
    let image = MemoryImage::parse(&text).unwrap();
    assert_eq!(image.kind(), MemoryKind::MacPanicLog);
    assert!(image.summary().contains("panic(cpu 0"));
}

#[test]
fn binary_with_panic_text_is_not_a_panic_log() {
    let mut binary = vec![0xFFu8; 0x1000];
    binary[0x100..0x109].copy_from_slice(b"panic(cpu");
    let image = MemoryImage::parse(&binary).unwrap();
    assert_eq!(image.kind(), MemoryKind::Raw);
}

#[test]
fn raw_image_and_strings() {
    let mut data = vec![0u8; 0x200];
    data[0x10..0x15].copy_from_slice(b"HELLO");
    for (index, ch) in "WORLD".chars().enumerate() {
        data[0x20 + index * 2] = ch as u8;
    }
    for (index, unit) in "Grüße".encode_utf16().enumerate() {
        put_u16(&mut data, 0x40 + index * 2, unit);
    }
    let image = MemoryImage::parse(&data).unwrap();
    assert_eq!(image.kind(), MemoryKind::Raw);
    assert_eq!(image.len(), 0x200);
    assert!(image.bugcheck().is_none());
    assert!(image.modules().is_empty());
    assert!(image.threads().is_empty());
    assert!(image.physical_ranges().is_empty());

    let found = image.strings(4, 16);
    assert_eq!(found[0], (0x10, "HELLO".to_string()));
    assert_eq!(found[1], (0x20, "WORLD".to_string()));
    assert_eq!(found[2], (0x40, "Grüße".to_string()));
    assert!(image.strings(6, 16).is_empty());
    assert_eq!(image.strings(4, 1), vec![(0x10, "HELLO".to_string())]);
    assert!(image.strings(4, 0).is_empty());
    assert!(image.summary().contains("Raw memory image"));
}

#[test]
fn long_strings_are_capped() {
    let data = vec![b'A'; 3000];
    let image = MemoryImage::parse(&data).unwrap();
    let found = image.strings(4, 10);
    assert_eq!(found[0].0, 0);
    assert_eq!(found[0].1.len(), MAX_STRING_BYTES);
    assert_eq!(found[1].0, MAX_STRING_BYTES);
}

// ------------------------------------------------------------------- errors

#[test]
fn rejects_empty_and_odd_input() {
    assert_eq!(MemoryImage::parse(&[]).unwrap_err(), MemoryError::Empty);
    assert_eq!(
        MemoryImage::parse(b"abc").unwrap_err(),
        MemoryError::OddLength(3)
    );
}

#[test]
fn rejects_bad_dump_signature() {
    let mut data = vec![0u8; 0x2000];
    data[..4].copy_from_slice(b"PAGE");
    data[4..8].copy_from_slice(b"NOPE");
    assert!(matches!(
        MemoryImage::parse(&data),
        Err(MemoryError::BadHeader(_))
    ));
}

#[test]
fn rejects_truncated_dump() {
    let mut data = vec![0u8; 0x100];
    data[..8].copy_from_slice(b"PAGEDU64");
    match MemoryImage::parse(&data) {
        Err(MemoryError::Truncated { needed, .. }) => assert_eq!(needed, 0x2000),
        other => panic!("unexpected result: {other:?}"),
    }
}

#[test]
fn rejects_truncated_minidump() {
    assert!(matches!(
        MemoryImage::parse(b"MDMP"),
        Err(MemoryError::Truncated { .. })
    ));
}

#[test]
fn rejects_truncated_hibernation() {
    assert!(matches!(
        MemoryImage::parse(b"hibr"),
        Err(MemoryError::Truncated { .. })
    ));
}

#[test]
fn rejects_bad_elf() {
    let data = b"\x7fELF\x02\x01\x01";
    assert!(matches!(MemoryImage::parse(data), Err(MemoryError::Elf(_))));
}

#[test]
fn rejects_absurd_minidump_stream_count() {
    let mut data = vec![0u8; 32];
    data[..4].copy_from_slice(b"MDMP");
    put_u32(&mut data, 8, u32::MAX);
    assert!(matches!(
        MemoryImage::parse(&data),
        Err(MemoryError::TooManyEntries { .. })
    ));
}

#[test]
fn rejects_absurd_physical_run_count() {
    let mut data = build_dump64(b"DU64", 2);
    put_u32(&mut data, 0x88, 1000);
    assert!(matches!(
        MemoryImage::parse(&data),
        Err(MemoryError::TooManyEntries { .. })
    ));
}

// --------------------------------------------------------------- robustness

fn exercise(bytes: &[u8]) {
    if let Ok(image) = MemoryImage::parse(bytes) {
        let _ = image.kind();
        let _ = image.bugcheck();
        let _ = image.processor_count();
        let _ = image.machine_type();
        let _ = image.physical_ranges();
        let _ = image.modules();
        let _ = image.threads();
        let _ = image.hibernation();
        let _ = image.kernel_dump();
        let _ = image.minidump();
        let _ = image.elf_core();
        let _ = image.processes();
        let _ = image.hibernation_page(0);
        let mut page = [0u8; 16];
        let _ = image.hibernation_read(0, &mut page);
        let _ = image.strings(4, 4);
        let _ = image.summary();
    }
}

#[test]
fn truncated_prefixes_never_panic() {
    let dump = build_dump64(b"DU64", 2);
    for length in (0..=dump.len()).step_by(0x20) {
        exercise(&dump[..length]);
    }
    for image in [
        build_dump32(),
        build_minidump(),
        build_hibernation(b"HIBR", 2),
        build_hibernation_pages(b"HIBR", 2),
        build_process_dump(true),
        build_process_dump(false),
        build_elf_core(),
        build_dump64(b"DUMP", 4),
    ] {
        for length in (0..=image.len()).step_by(0x20) {
            exercise(&image[..length]);
        }
    }
}

#[test]
fn corrupted_headers_never_panic() {
    let minidump = build_minidump();
    for offset in [0x04, 0x08, 0x0C, 0x10, 0x14, 0x18, 0x24, 0x28, 0x2C, 0x30] {
        let mut data = minidump.clone();
        for byte in &mut data[offset..offset + 4] {
            *byte = 0xFF;
        }
        exercise(&data);
    }

    let dump = build_dump64(b"DU64", 2);
    for offset in [0x34, 0x38, 0x88, 0x90, 0x98, 0xA0, 0xF98, 0xFA0] {
        let mut data = dump.clone();
        for byte in &mut data[offset..offset + 8] {
            *byte = 0xFF;
        }
        exercise(&data);
    }

    let hibernation = build_hibernation(b"HIBR", 2);
    for offset in [0x04, 0x14, 0x40, 0x54, 0x58, 0x5C] {
        let mut data = hibernation.clone();
        for byte in &mut data[offset..offset + 4] {
            *byte = 0xFF;
        }
        exercise(&data);
    }
}

// ------------------------------------------------------------ live processes

#[cfg(target_os = "linux")]
mod live_process {
    use hexcraft::memory::{
        self, MAX_MAPPING_PATH, MAX_PROCESS_TRANSFER, MemoryMapping, ProcessMemoryError,
        RegionKind, RegionPermissions, WriteAccess,
    };
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    /// A child process (fork and exec) that is killed and reaped when dropped.
    struct ChildGuard {
        child: Child,
    }

    impl ChildGuard {
        fn spawn() -> Option<ChildGuard> {
            let child = Command::new("sleep")
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .ok()?;
            Some(ChildGuard { child })
        }

        fn pid(&self) -> u32 {
            self.child.id()
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Wait until the child has exec'd `sleep`, so its mappings are stable.
    fn wait_for_exec(pid: u32) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if memory::live_processes()
                .iter()
                .any(|process| process.pid == pid && process.name == "sleep")
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    /// A spawned child that has finished exec'ing, or `None` when the system
    /// cannot provide one and the test should skip instead of fail.
    fn child_ready() -> Option<ChildGuard> {
        let child = ChildGuard::spawn()?;
        if wait_for_exec(child.pid()) {
            Some(child)
        } else {
            eprintln!("skipping: child did not exec sleep");
            None
        }
    }

    /// A zero-filled, writable window low in the child's stack, below the live
    /// stack pointer, with the bytes it held.
    fn writable_stack_window(pid: u32, length: usize) -> Option<(u64, Vec<u8>)> {
        let mappings = memory::process_mappings(pid).ok()?;
        let region = mappings
            .iter()
            .find(|mapping| mapping.kind == RegionKind::Stack && mapping.permissions.write)?;
        let length64 = length as u64;
        for offset in [0x1000u64, 0x2000, 0x4000] {
            let address = region.start.checked_add(offset)?;
            if address.checked_add(length64)? > region.end {
                continue;
            }
            match memory::read_process_memory(pid, address, length) {
                Ok(bytes) if bytes.iter().all(|&byte| byte == 0) => {
                    return Some((address, bytes));
                }
                Ok(_) => continue,
                Err(ProcessMemoryError::OutOfRange { .. }) => continue,
                Err(_) => return None,
            }
        }
        None
    }

    #[test]
    fn lists_processes_from_proc() {
        let processes = memory::live_processes();
        assert!(processes.len() <= memory::MAX_LIVE_PROCESSES);
        // Sorted by pid, with no duplicates.
        assert!(processes.windows(2).all(|pair| pair[0].pid < pair[1].pid));
        let own = processes
            .iter()
            .find(|process| process.pid == std::process::id())
            .expect("the test process is listed");
        assert!(!own.name.is_empty());
        assert!(memory::live_processes_capped(0).is_empty());
        assert!(memory::live_processes_capped(3).len() <= 3);
    }

    #[test]
    fn lists_child_with_name_and_command_line() {
        let Some(child) = child_ready() else {
            return;
        };
        let processes = memory::live_processes();
        let entry = processes
            .iter()
            .find(|process| process.pid == child.pid())
            .expect("child is listed");
        assert_eq!(entry.name, "sleep");
        assert!(entry.command_line.starts_with("sleep"));
        assert!(entry.command_line.contains("30"));
    }

    #[test]
    fn lists_child_mappings_with_caps() {
        let Some(child) = child_ready() else {
            return;
        };
        let pid = child.pid();
        let mappings = memory::process_mappings(pid).expect("child mappings");
        assert!(!mappings.is_empty());
        assert!(mappings.len() <= memory::MAX_PROCESS_REGIONS);
        for mapping in &mappings {
            assert!(mapping.start < mapping.end);
            assert_eq!(mapping.range(), mapping.start..mapping.end);
            assert_eq!(mapping.size(), mapping.end - mapping.start);
            assert!(mapping.contains(mapping.start));
            assert!(!mapping.contains(mapping.end));
            assert_eq!(
                RegionPermissions::parse(&mapping.permissions.as_string()),
                Some(mapping.permissions)
            );
        }
        assert!(
            mappings
                .iter()
                .any(|mapping| mapping.kind == RegionKind::Stack)
        );
        assert!(
            mappings
                .iter()
                .any(|mapping| mapping.kind == RegionKind::Code)
        );

        let capped = memory::process_mappings_capped(pid, 2).expect("capped mappings");
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[..], mappings[..2]);
        assert!(memory::process_mappings_capped(pid, 0).unwrap().is_empty());
    }

    #[test]
    fn reads_child_memory_and_returns_typed_errors() {
        let Some(child) = child_ready() else {
            return;
        };
        let pid = child.pid();
        let mappings = memory::process_mappings(pid).expect("child mappings");
        let stack = mappings
            .iter()
            .find(|mapping| mapping.kind == RegionKind::Stack)
            .expect("stack mapping");
        let length = 16u64.min(stack.size()) as usize;
        let address = stack.end - length as u64;
        match memory::read_process_memory(pid, address, length) {
            Ok(bytes) => assert!(bytes.len() <= length),
            Err(ProcessMemoryError::PermissionDenied { .. }) => {
                eprintln!("skipping read: ptrace is not permitted");
            }
            Err(error) => panic!("unexpected read error: {error:?}"),
        }

        // A zero-length read touches nothing.
        assert_eq!(
            memory::read_process_memory(pid, 0, 0).unwrap(),
            Vec::<u8>::new()
        );

        // An unmapped address, a range crossing a mapping's end, and an
        // over-large request are typed errors.
        let unmapped = mappings.last().unwrap().end.saturating_add(0x1000);
        assert!(matches!(
            memory::read_process_memory(pid, unmapped, 1),
            Err(ProcessMemoryError::OutOfRange { pid: target, .. }) if target == pid
        ));
        assert!(matches!(
            memory::read_process_memory(pid, stack.end - 1, 2),
            Err(ProcessMemoryError::OutOfRange { .. })
        ));
        assert!(matches!(
            memory::read_process_memory(pid, stack.start, MAX_PROCESS_TRANSFER + 1),
            Err(ProcessMemoryError::TooLarge { .. })
        ));
    }

    #[test]
    fn gone_process_is_a_typed_error() {
        let Some(child) = ChildGuard::spawn() else {
            return;
        };
        let pid = child.pid();
        drop(child);
        match memory::process_mappings(pid) {
            Err(ProcessMemoryError::NoSuchProcess { pid: target }) => assert_eq!(target, pid),
            Ok(_) => eprintln!("skipping: pid {pid} was reused"),
            Err(error) => panic!("unexpected error: {error:?}"),
        }
    }

    #[test]
    fn write_needs_explicit_access() {
        let own = std::process::id();
        assert!(!memory::is_child_of_caller(own));
        assert!(matches!(
            memory::write_process_memory(own, 0, &[0xAA], WriteAccess::ChildOnly),
            Err(ProcessMemoryError::WriteNotAllowed { pid }) if pid == own
        ));

        let Some(child) = child_ready() else {
            return;
        };
        assert!(memory::is_child_of_caller(child.pid()));
        // The allow flag passes authorisation, and address 0 is not mapped.
        assert!(matches!(
            memory::write_process_memory(child.pid(), 0, &[0xAA], WriteAccess::AllowAnyProcess),
            Err(ProcessMemoryError::OutOfRange { .. })
        ));
    }

    #[test]
    fn writing_a_read_only_mapping_is_out_of_range() {
        let Some(child) = child_ready() else {
            return;
        };
        let pid = child.pid();
        let mappings = memory::process_mappings(pid).expect("child mappings");
        let Some(region) = mappings
            .iter()
            .find(|mapping| mapping.permissions.read && !mapping.permissions.write)
        else {
            return;
        };
        match memory::write_process_memory(pid, region.start, &[0x55], WriteAccess::ChildOnly) {
            Err(ProcessMemoryError::OutOfRange {
                pid: target,
                address,
                length,
            }) => {
                assert_eq!(target, pid);
                assert_eq!(address, region.start);
                assert_eq!(length, 1);
            }
            Err(ProcessMemoryError::PermissionDenied { .. }) => {
                eprintln!("skipping: ptrace is not permitted");
            }
            other => panic!("expected OutOfRange, got {other:?}"),
        }
    }

    #[test]
    fn writes_and_restores_child_stack_memory() {
        let Some(child) = child_ready() else {
            return;
        };
        let pid = child.pid();
        let Some((address, original)) = writable_stack_window(pid, 32) else {
            eprintln!("skipping write: no free stack window or ptrace is not permitted");
            return;
        };
        let pattern: Vec<u8> = (0..original.len())
            .map(|index| 0xA5 ^ index as u8)
            .collect();
        match memory::write_process_memory(pid, address, &pattern, WriteAccess::ChildOnly) {
            Ok(count) => assert_eq!(count, pattern.len()),
            Err(ProcessMemoryError::PermissionDenied { .. }) => {
                eprintln!("skipping write: ptrace is not permitted");
                return;
            }
            Err(error) => panic!("unexpected write error: {error:?}"),
        }
        assert_eq!(
            memory::read_process_memory(pid, address, pattern.len()).unwrap(),
            pattern
        );
        memory::write_process_memory(pid, address, &original, WriteAccess::ChildOnly).unwrap();
    }

    #[test]
    fn parses_maps_lines() {
        let mapping = MemoryMapping::parse(
            "55d4b8a3d000-55d4b8a3f000 r-xp 00001000 08:02 1234567 /usr/bin/cat\n",
        )
        .unwrap();
        assert_eq!(mapping.start, 0x55d4_b8a3_d000);
        assert_eq!(mapping.end, 0x55d4_b8a3_f000);
        assert_eq!(mapping.range(), mapping.start..mapping.end);
        assert_eq!(mapping.size(), 0x2000);
        assert!(mapping.contains(mapping.start));
        assert!(!mapping.contains(mapping.end));
        assert_eq!(
            mapping.permissions,
            RegionPermissions {
                read: true,
                write: false,
                execute: true,
                shared: false,
            }
        );
        assert_eq!(mapping.permissions.as_string(), "r-xp");
        assert_eq!(mapping.offset, 0x1000);
        assert_eq!(mapping.inode, 1234567);
        assert_eq!(mapping.path.as_deref(), Some("/usr/bin/cat"));
        assert_eq!(mapping.kind, RegionKind::Code);

        let heap = MemoryMapping::parse("1000-2000 rw-p 00000000 00:00 0 [heap]").unwrap();
        assert_eq!(heap.kind, RegionKind::Heap);
        let stack = MemoryMapping::parse("1000-2000 rw-p 00000000 00:00 0 [stack:123]").unwrap();
        assert_eq!(stack.kind, RegionKind::Stack);
        let anonymous = MemoryMapping::parse("1000-2000 rw-p 00000000 00:00 0").unwrap();
        assert_eq!(anonymous.kind, RegionKind::Anonymous);
        assert_eq!(anonymous.path, None);
        let named = MemoryMapping::parse("1000-2000 rw-p 00000000 00:00 0 [anon:foo]").unwrap();
        assert_eq!(named.kind, RegionKind::Anonymous);
        let vdso = MemoryMapping::parse("1000-2000 r-xp 00000000 00:00 0 [vdso]").unwrap();
        assert_eq!(vdso.kind, RegionKind::Special);
        let data = MemoryMapping::parse("1000-2000 r--p 00000000 08:02 42 /lib/libc.so.6").unwrap();
        assert_eq!(data.kind, RegionKind::Data);
    }

    #[test]
    fn decodes_escaped_mapping_paths() {
        let mapping =
            MemoryMapping::parse("1000-2000 rw-p 00000000 00:00 0 /tmp/a\\040b\\\\c").unwrap();
        assert_eq!(mapping.path.as_deref(), Some("/tmp/a b\\c"));
    }

    #[test]
    fn hostile_maps_lines_never_panic() {
        for line in [
            "",
            "-",
            "1000",
            "1000-",
            "-2000 rw-p 0 00:00 0",
            "2000-1000 rw-p 00000000 00:00 0",
            "1000-1000 rw-p 00000000 00:00 0",
            "zzzz-2000 rw-p 00000000 00:00 0",
            "1000-2000 rwx 00000000 00:00 0",
            "1000-2000 rw-p",
            "1000-2000 rw-p 00000000 00:00 0 /path with spaces",
            "ffffffffffffffff-ffffffffffffffff rw-p 0 0 0 x",
            "1000-2000 rw-p 00000000 00:00 notanumber",
            "1000-2000 rw-p 00000000 00:00 0 \\",
        ] {
            let _ = MemoryMapping::parse(line);
        }

        let long = format!("1000-2000 rw-p 00000000 00:00 0 /{}", "a".repeat(100_000));
        let mapping = MemoryMapping::parse(&long).unwrap();
        assert_eq!(mapping.path.as_ref().unwrap().len(), MAX_MAPPING_PATH);

        assert_eq!(
            RegionPermissions::parse("rw-p"),
            Some(RegionPermissions {
                read: true,
                write: true,
                execute: false,
                shared: false,
            })
        );
        assert_eq!(
            RegionPermissions::parse("r-xs"),
            Some(RegionPermissions {
                read: true,
                write: false,
                execute: true,
                shared: true,
            })
        );
        assert_eq!(
            RegionPermissions::parse("---p"),
            Some(RegionPermissions::default())
        );
        assert_eq!(RegionPermissions::parse("rw"), None);
        assert_eq!(RegionPermissions::parse("xxxx"), None);
        assert_eq!(RegionPermissions::parse("rw-ps"), None);
    }
}

// ------------------------------------------------------- memory analysis

mod analysis {
    use super::{build_dump64, put_u16, put_u32, put_u64};
    use hexcraft::memory::{
        HandleKind, MAX_VIRTUAL_READ, MemoryAnalysis, MemoryError, MemoryImage, VirtualMemory,
        extract_file_object, extract_process_image,
    };

    /// The kernel virtual base the fixture maps.
    const BASE: u64 = 0xFFFF_8000_0000_0000;
    /// Size of the synthetic dump.
    const IMAGE_SIZE: usize = 0x32000;
    /// Physical memory starts after the 0x2000 crash-dump header.
    const PHYSICAL_BASE: u64 = 0x2000;
    /// File offset of the mapped kernel window.
    const WINDOW_FILE: u64 = 0x12000;

    /// File offset of physical address `address`.
    fn pa(address: u64) -> usize {
        (PHYSICAL_BASE + address) as usize
    }

    /// File offset of kernel virtual address `BASE + offset`.
    fn at(offset: u64) -> usize {
        (WINDOW_FILE + offset) as usize
    }

    /// Write a `UNICODE_STRING` at `offset` and its UTF-16 buffer at `buffer`.
    fn put_unicode(data: &mut [u8], offset: usize, text: &str, buffer: u64) {
        let units: Vec<u16> = text.encode_utf16().collect();
        put_u16(data, offset, (units.len() * 2) as u16);
        put_u16(data, offset + 2, (units.len() * 2 + 2) as u16);
        put_u64(data, offset + 8, buffer);
        let target = at(buffer - BASE);
        for (index, unit) in units.iter().enumerate() {
            put_u16(data, target + index * 2, *unit);
        }
    }

    /// An EPROCESS with the Windows 7 x64 layout the first heuristic uses.
    fn put_eprocess(data: &mut [u8], offset: u64, name: &str, pid: u32, parent: u32) {
        let base = at(offset);
        data[base] = 3; // ProcessObject dispatcher type
        data[base - 0x10..base - 0x0C].fill(0x11); // pool header
        data[base - 0x0C..base - 0x08].copy_from_slice(b"Proc");
        put_u32(data, base + 0x180, pid);
        put_u32(data, base + 0x290, parent);
        put_u64(data, base + 0x168, 0x01D0_0000_0000_0000);
        data[base + 0x2E0..base + 0x2E0 + name.len()].copy_from_slice(name.as_bytes());
    }

    /// A kernel dump with page tables, an active process list, a hidden
    /// process, a loaded module, a PEB, a handle table and a process address
    /// space.
    fn build_analysis_dump() -> Vec<u8> {
        let mut data = build_dump64(b"DU64", 2);
        data.resize(IMAGE_SIZE, 0);
        put_u32(&mut data, 0x88, 0); // no physical runs: physical memory is contiguous
        put_u64(&mut data, 0x10, 0x1000); // directory table base
        put_u64(&mut data, 0x28, BASE + 0x2000); // active process list head
        put_u64(&mut data, 0x20, BASE + 0x2800); // loaded module list head

        // Kernel page tables: BASE..+0x20000 maps to physical 0x10000.
        put_u64(&mut data, pa(0x1000) + 0x100 * 8, 0x2000 | 3);
        put_u64(&mut data, pa(0x2000), 0x3000 | 3);
        put_u64(&mut data, pa(0x3000), 0x4000 | 3);
        for index in 0..0x20u64 {
            put_u64(
                &mut data,
                pa(0x4000) + index as usize * 8,
                (0x10000 + index * 0x1000) | 3,
            );
        }

        // Two processes on the active list and one hidden.
        put_eprocess(&mut data, 0x1000, "test.exe", 1000, 4);
        put_eprocess(&mut data, 0x3000, "other.exe", 2000, 4);
        put_eprocess(&mut data, 0x5000, "evil.exe", 666, 4);
        let a_links = BASE + 0x1000 + 0x188;
        let b_links = BASE + 0x3000 + 0x188;
        let h_links = BASE + 0x5000 + 0x188;
        let head = BASE + 0x2000;
        put_u64(&mut data, at(0x2000), a_links);
        put_u64(&mut data, at(0x2008), b_links);
        put_u64(&mut data, at(0x1000) + 0x188, b_links);
        put_u64(&mut data, at(0x1000) + 0x190, head);
        put_u64(&mut data, at(0x3000) + 0x188, head);
        put_u64(&mut data, at(0x3000) + 0x190, a_links);
        put_u64(&mut data, at(0x5000) + 0x188, h_links);
        put_u64(&mut data, at(0x5000) + 0x190, h_links);

        // The PEB of the first process, with an image path and a command line.
        put_u64(&mut data, at(0x1000) + 0x338, BASE + 0x6000);
        put_u64(&mut data, at(0x6000) + 0x20, BASE + 0x7000);
        put_unicode(&mut data, at(0x7000) + 0x60, "C:\\test.exe", BASE + 0x8200);
        put_unicode(
            &mut data,
            at(0x7000) + 0x70,
            "test.exe --flag",
            BASE + 0x8000,
        );

        // Loaded module list with one entry.
        let module_head = BASE + 0x2800;
        let module = BASE + 0x4000;
        put_u64(&mut data, at(0x2800), module);
        put_u64(&mut data, at(0x2808), module);
        put_u64(&mut data, at(0x4000), module_head);
        put_u64(&mut data, at(0x4008), module_head);
        put_u64(&mut data, at(0x4000) + 0x30, 0xFFFF_F800_1234_0000);
        put_u32(&mut data, at(0x4000) + 0x40, 0x123000);
        put_unicode(&mut data, at(0x4000) + 0x58, "ntoskrnl.exe", BASE + 0x8400);

        // Handle table, a whole page, with a file object and a registry key.
        put_u64(&mut data, at(0x1000) + 0x200, BASE + 0x9000);
        put_u64(&mut data, at(0x9000) + 8, BASE + 0xD000);
        put_u64(&mut data, at(0xD000) + 16, BASE + 0xA000);
        put_u64(&mut data, at(0xD000) + 32, BASE + 0xB000);
        put_unicode(
            &mut data,
            at(0xA000) + 0x58,
            "\\Device\\HarddiskVolume1\\Windows\\notepad.exe",
            BASE + 0xC000,
        );
        for (index, unit) in "\\REGISTRY\\MACHINE\\SOFTWARE\\Test"
            .encode_utf16()
            .enumerate()
        {
            put_u16(&mut data, at(0xB000) + 0x100 + index * 2, unit);
        }

        // The first process's own page tables, mapping two pages at 0x40000000.
        put_u64(&mut data, at(0x1000) + 0x28, 0x8000); // DirectoryTableBase
        put_u64(&mut data, pa(0x8000), 0x9000 | 3);
        put_u64(&mut data, pa(0x9000) + 8, 0xA000 | 3);
        put_u64(&mut data, pa(0xA000), 0xB000 | 3);
        put_u64(&mut data, pa(0xB000), 0x20000 | 3);
        put_u64(&mut data, pa(0xB000) + 8, 0x21000 | 3);
        data[pa(0x20000)..pa(0x20000) + 0x1000].fill(0x41);
        data[pa(0x20000)..pa(0x20000) + 4].copy_from_slice(b"MZ\x90\x00");
        data[pa(0x21000)..pa(0x21000) + 0x1000].fill(0x42);
        data
    }

    fn analysis() -> MemoryAnalysis {
        MemoryAnalysis::new(MemoryImage::parse(&build_analysis_dump()).unwrap())
    }

    #[test]
    fn translates_virtual_addresses() {
        let image = MemoryImage::parse(&build_analysis_dump()).unwrap();
        let vm = VirtualMemory::new(&image, 0x1000);
        assert!(vm.is_64());
        assert_eq!(vm.directory_table_base(), 0x1000);
        assert_eq!(vm.translate(BASE + 0x1000), Some(0x11000));
        assert_eq!(vm.file_offset(BASE + 0x1000), Some(0x13000));
        assert_eq!(vm.read_u32(BASE + 0x1000 + 0x180), Some(1000));
        assert_eq!(vm.read_pointer(BASE + 0x2000), Some(BASE + 0x1188));
        assert_eq!(vm.read(BASE + 0x2FF8, 16).unwrap().len(), 16);

        // An unmapped address and an address past the stored bytes.
        assert_eq!(vm.translate(BASE + 0x40000), None);
        assert_eq!(vm.file_offset(BASE + 0x30000), None);
        assert!(vm.read(BASE, MAX_VIRTUAL_READ + 1).is_none());
    }

    #[test]
    fn hostile_page_tables_do_not_panic() {
        // A table entry pointing past the image.
        let mut data = build_analysis_dump();
        put_u64(&mut data, pa(0x1000) + 0x100 * 8, 0xFFFF_FFFF_0000 | 3);
        let image = MemoryImage::parse(&data).unwrap();
        let vm = VirtualMemory::new(&image, 0x1000);
        assert_eq!(vm.translate(BASE), None);

        // A cycle in the tables: the walk has a fixed depth, so it ends.
        let mut data = build_analysis_dump();
        put_u64(&mut data, pa(0x1000) + 0x100 * 8, 0x1000 | 3);
        put_u64(&mut data, pa(0x2000), 0x1000 | 3);
        let image = MemoryImage::parse(&data).unwrap();
        let vm = VirtualMemory::new(&image, 0x1000);
        let _ = vm.translate(BASE);
        let _ = vm.read(BASE, 64);

        // A truncated image whose directory table is past the end.
        let image = MemoryImage::parse(&build_analysis_dump()[..0x4000]).unwrap();
        let vm = VirtualMemory::new(&image, 0x1000);
        assert_eq!(vm.translate(BASE), None);
    }

    #[test]
    fn analyses_processes_modules_and_hidden_processes() {
        let analysis = analysis();
        let processes = analysis.processes();
        assert_eq!(processes.len(), 3);
        assert_eq!(
            processes
                .iter()
                .map(|process| process.pid)
                .collect::<Vec<_>>(),
            vec![666, 1000, 2000]
        );

        let first = processes
            .iter()
            .find(|process| process.pid == 1000)
            .unwrap();
        assert!(first.on_active_list);
        assert_eq!(first.name, "test.exe");
        assert_eq!(first.parent_pid, 4);
        assert_eq!(first.confidence, 100);
        assert_eq!(first.command_line.as_deref(), Some("test.exe --flag"));
        assert_eq!(first.image_path.as_deref(), Some("C:\\test.exe"));
        assert_eq!(first.eprocess, at(0x1000) as u64);
        assert_eq!(first.eprocess_address, BASE + 0x1000);

        let second = processes
            .iter()
            .find(|process| process.pid == 2000)
            .unwrap();
        assert!(second.on_active_list);
        assert_eq!(second.command_line, None);

        let hidden = analysis.hidden_processes();
        assert_eq!(hidden.len(), 1);
        assert_eq!(hidden[0].pid, 666);
        assert_eq!(hidden[0].name, "evil.exe");
        assert!(!hidden[0].on_active_list);

        let modules = analysis.modules();
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].name, "ntoskrnl.exe");
        assert_eq!(modules[0].base, 0xFFFF_F800_1234_0000);
        assert_eq!(modules[0].size, 0x123000);
    }

    #[test]
    fn scans_objects_with_confidence_and_caps() {
        let analysis = analysis();
        let scan = analysis.default_scan();
        let hidden = scan
            .iter()
            .find(|candidate| candidate.pid == Some(666))
            .expect("hidden process candidate");
        assert_eq!(hidden.tag, "Proc");
        assert_eq!(hidden.object_offset, at(0x5000) as u64);
        assert_eq!(hidden.tag_offset, at(0x5000) as u64 - 0x0C);
        assert!(hidden.confidence >= 70 && hidden.confidence <= 100);
        assert!(scan.iter().all(|candidate| candidate.confidence <= 100));

        assert_eq!(analysis.scan_objects(&[*b"Proc"], 1).len(), 1);
        assert!(analysis.scan_objects(&[*b"Proc"], 0).is_empty());
        assert!(
            analysis
                .scan_objects(&[[0xDE, 0xAD, 0xBE, 0xEF]], 100)
                .is_empty()
        );
    }

    #[test]
    fn recovers_handles_and_file_object_names() {
        let analysis = analysis();
        let handles = analysis.handles(1000);
        assert_eq!(handles.len(), 2);
        assert_eq!(handles[0].handle, 4);
        assert_eq!(handles[0].kind, HandleKind::File);
        assert_eq!(
            handles[0].name.as_deref(),
            Some("\\Device\\HarddiskVolume1\\Windows\\notepad.exe")
        );
        assert_eq!(handles[0].object, BASE + 0xA000);
        assert_eq!(handles[1].handle, 8);
        assert_eq!(handles[1].kind, HandleKind::RegistryKey);
        assert!(
            handles[1]
                .name
                .as_deref()
                .unwrap()
                .starts_with("\\REGISTRY")
        );
        assert!(analysis.handles(9999).is_empty());
    }

    #[test]
    fn extracts_process_images_and_file_objects() {
        let image = MemoryImage::parse(&build_analysis_dump()).unwrap();
        let directory = std::env::temp_dir();
        let image_path = directory.join(format!("hexcraft-extract-{}.hxpm", std::process::id()));
        let path = image_path.to_str().unwrap();
        let extracted = extract_process_image(&image, 1000, path).unwrap();
        assert_eq!(extracted.pid, 1000);
        assert_eq!(extracted.records, 1);
        assert_eq!(extracted.bytes, 0x2000);
        assert!(!extracted.truncated);

        let data = std::fs::read(&image_path).unwrap();
        assert_eq!(&data[..4], b"HXPM");
        assert_eq!(u32::from_le_bytes(data[4..8].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(data[8..12].try_into().unwrap()), 1000);
        assert_eq!(u64::from_le_bytes(data[16..24].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(data[24..32].try_into().unwrap()), 0x2000);
        assert_eq!(data[32], 0);
        let record = &data[40..];
        assert_eq!(
            u64::from_le_bytes(record[..8].try_into().unwrap()),
            0x4000_0000
        );
        assert_eq!(
            u32::from_le_bytes(record[8..12].try_into().unwrap()),
            0x2000
        );
        assert_eq!(&record[12..16], b"MZ\x90\x00");
        assert!(record[16..12 + 0x1000].iter().all(|&byte| byte == 0x41));
        assert!(record[12 + 0x1000..].iter().all(|&byte| byte == 0x42));
        let _ = std::fs::remove_file(&image_path);

        // A process that is not there.
        assert!(matches!(
            extract_process_image(&image, 9999, "/tmp/hexcraft-unused"),
            Err(MemoryError::NotFound { .. })
        ));

        // A file object from the handle table.
        let file_path = directory.join(format!("hexcraft-file-{}.txt", std::process::id()));
        let path = file_path.to_str().unwrap();
        let file = extract_file_object(&image, BASE + 0xA000, path).unwrap();
        assert_eq!(
            file.name.as_deref(),
            Some("\\Device\\HarddiskVolume1\\Windows\\notepad.exe")
        );
        let report = std::fs::read_to_string(&file_path).unwrap();
        assert!(report.contains("notepad.exe"));
        let _ = std::fs::remove_file(&file_path);
    }

    #[test]
    fn analysis_summary_is_text_and_jsonl() {
        let analysis = analysis();
        let summary = analysis.summary();
        assert!(summary.contains("Processes: 3 (1 hidden)"));
        assert!(summary.contains("Modules: 1"));
        assert!(summary.contains("ntoskrnl.exe"));

        let jsonl = analysis.summary_jsonl();
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 1 + 3 + 1);
        assert!(lines[0].contains("\"type\":\"image\""));
        assert!(lines.iter().any(|line| line.contains("\"hidden\":true")));
        assert!(
            lines
                .iter()
                .any(|line| line.contains("\"type\":\"module\""))
        );
        assert!(
            lines
                .iter()
                .all(|line| line.starts_with('{') && line.ends_with('}'))
        );
    }

    #[test]
    fn hostile_dumps_never_panic_in_analysis() {
        // Corrupted page-table entries.
        let mut data = build_analysis_dump();
        put_u64(&mut data, pa(0x1000) + 0x100 * 8, u64::MAX);
        let analysis = MemoryAnalysis::new(MemoryImage::parse(&data).unwrap());
        let _ = analysis.processes();
        let _ = analysis.modules();
        let _ = analysis.handles(1000);
        let _ = analysis.default_scan();
        let _ = analysis.summary();
        let _ = analysis.summary_jsonl();

        // Corrupted EPROCESS fields and list pointers.
        let mut data = build_analysis_dump();
        put_u64(&mut data, at(0x2000), u64::MAX);
        put_u32(&mut data, at(0x1000) + 0x180, u32::MAX);
        let analysis = MemoryAnalysis::new(MemoryImage::parse(&data).unwrap());
        let _ = analysis.processes();
        let _ = analysis.hidden_processes();
        let _ = analysis.handles(1000);

        // A dump truncated inside the mapped window.
        let image = MemoryImage::parse(&build_analysis_dump()[..0x14000]).unwrap();
        let analysis = MemoryAnalysis::new(image);
        let _ = analysis.processes();
        let _ = analysis.modules();
        let _ = analysis.summary();
    }
}

// ------------------------------------------------------------ kernel memory

#[cfg(target_os = "linux")]
mod kcore {
    use hexcraft::memory::{
        self, KcoreSegment, MAX_KCORE_SEGMENTS, MemoryError, parse_kcore_segments,
    };

    /// One synthetic program header: `(p_type, p_offset, p_vaddr, p_filesz)`.
    type Phdr = (u32, u64, u64, u64);

    fn put16(data: &mut [u8], offset: usize, value: u16, big_endian: bool) {
        let bytes = if big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        data[offset..offset + 2].copy_from_slice(&bytes);
    }

    fn put32(data: &mut [u8], offset: usize, value: u32, big_endian: bool) {
        let bytes = if big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        data[offset..offset + 4].copy_from_slice(&bytes);
    }

    fn put64(data: &mut [u8], offset: usize, value: u64, big_endian: bool) {
        let bytes = if big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        data[offset..offset + 8].copy_from_slice(&bytes);
    }

    /// An ELF64 core image with a program header table and no segment data.
    fn build_kcore64(big_endian: bool, phdrs: &[Phdr]) -> Vec<u8> {
        const HEADER: usize = 64;
        const PHDR: usize = 56;
        let mut data = vec![0u8; HEADER + phdrs.len() * PHDR];
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 2; // ELFCLASS64
        data[5] = if big_endian { 2 } else { 1 }; // ELFDATA2MSB / ELFDATA2LSB
        data[6] = 1;
        put16(&mut data, 16, 4, big_endian); // ET_CORE
        put16(&mut data, 18, 62, big_endian); // EM_X86_64
        put32(&mut data, 20, 1, big_endian);
        put64(&mut data, 32, HEADER as u64, big_endian); // e_phoff
        put16(&mut data, 52, HEADER as u16, big_endian); // e_ehsize
        put16(&mut data, 54, PHDR as u16, big_endian); // e_phentsize
        put16(&mut data, 56, phdrs.len() as u16, big_endian); // e_phnum
        for (index, &(p_type, offset, vaddr, filesz)) in phdrs.iter().enumerate() {
            let base = HEADER + index * PHDR;
            put32(&mut data, base, p_type, big_endian);
            put32(&mut data, base + 4, 4, big_endian); // PF_R
            put64(&mut data, base + 8, offset, big_endian);
            put64(&mut data, base + 16, vaddr, big_endian);
            put64(&mut data, base + 24, vaddr, big_endian);
            put64(&mut data, base + 32, filesz, big_endian);
            put64(&mut data, base + 40, filesz, big_endian);
            put64(&mut data, base + 48, 0x1000, big_endian);
        }
        data
    }

    /// An ELF32 core image with a program header table and no segment data.
    fn build_kcore32(phdrs: &[Phdr]) -> Vec<u8> {
        const HEADER: usize = 52;
        const PHDR: usize = 32;
        let mut data = vec![0u8; HEADER + phdrs.len() * PHDR];
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 1; // ELFCLASS32
        data[5] = 1; // ELFDATA2LSB
        data[6] = 1;
        put16(&mut data, 16, 4, false);
        put32(&mut data, 20, 1, false);
        put32(&mut data, 28, HEADER as u32, false); // e_phoff
        put16(&mut data, 40, HEADER as u16, false); // e_ehsize
        put16(&mut data, 42, PHDR as u16, false); // e_phentsize
        put16(&mut data, 44, phdrs.len() as u16, false); // e_phnum
        for (index, &(p_type, offset, vaddr, filesz)) in phdrs.iter().enumerate() {
            let base = HEADER + index * PHDR;
            put32(&mut data, base, p_type, false);
            put32(&mut data, base + 4, offset as u32, false);
            put32(&mut data, base + 8, vaddr as u32, false);
            put32(&mut data, base + 16, filesz as u32, false);
            put32(&mut data, base + 20, filesz as u32, false);
        }
        data
    }

    #[test]
    fn parses_kcore_segments() {
        let data = build_kcore64(
            false,
            &[
                (1, 0x1000, 0xFFFF_8000_0000_1000, 0x2000),
                (4, 0x3000, 0, 0x100), // PT_NOTE is not addressable
                (1, 0x4000, 0xFFFF_8000_0000_0000, 0x1000),
                (1, 0x5000, 0xFFFF_9000_0000_0000, 0), // empty segment
            ],
        );
        let segments = parse_kcore_segments(&data).unwrap();
        assert_eq!(segments.len(), 2);
        // Sorted by virtual address, whatever the header order.
        assert_eq!(
            segments[0],
            KcoreSegment {
                offset: 0x4000,
                vaddr: 0xFFFF_8000_0000_0000,
                filesz: 0x1000,
            }
        );
        assert_eq!(segments[1].offset, 0x1000);
        assert_eq!(segments[1].end(), 0xFFFF_8000_0000_3000);
        assert!(segments[1].contains(0xFFFF_8000_0000_2000));
        assert!(!segments[1].contains(segments[1].end()));

        let summary = memory::kcore_summary(&segments);
        assert!(summary.contains("2 segments"));
        assert!(summary.contains(&format!("{} addressable bytes", 0x3000)));
        assert!(summary.contains("0xffff800000000000"));
    }

    #[test]
    fn parses_big_endian_elf_core() {
        let data = build_kcore64(true, &[(1, 0x2000, 0x1000, 0x400)]);
        let segments = parse_kcore_segments(&data).unwrap();
        assert_eq!(
            segments,
            vec![KcoreSegment {
                offset: 0x2000,
                vaddr: 0x1000,
                filesz: 0x400,
            }]
        );
    }

    #[test]
    fn parses_32bit_elf_core() {
        let data = build_kcore32(&[(1, 0x2000, 0x1000, 0x400), (1, 0x3000, 0x800, 0x100)]);
        let segments = parse_kcore_segments(&data).unwrap();
        assert_eq!(segments.len(), 2);
        assert_eq!(segments[0].vaddr, 0x800);
        assert_eq!(segments[1].offset, 0x2000);
        assert_eq!(segments[1].filesz, 0x400);
    }

    #[test]
    fn hostile_kcore_headers_never_panic() {
        assert!(matches!(
            parse_kcore_segments(&[]),
            Err(MemoryError::Truncated { .. })
        ));
        assert!(matches!(
            parse_kcore_segments(b"\x7fELF"),
            Err(MemoryError::Truncated { .. })
        ));
        assert!(matches!(
            parse_kcore_segments(&[0u8; 64]),
            Err(MemoryError::BadHeader(_))
        ));

        // Unknown class and data encoding.
        let mut data = build_kcore64(false, &[(1, 0x1000, 0x1000, 0x10)]);
        data[4] = 9;
        assert!(matches!(
            parse_kcore_segments(&data),
            Err(MemoryError::BadHeader(_))
        ));
        let mut data = build_kcore64(false, &[(1, 0x1000, 0x1000, 0x10)]);
        data[5] = 9;
        assert!(matches!(
            parse_kcore_segments(&data),
            Err(MemoryError::BadHeader(_))
        ));

        // The program header count is capped.
        let mut data = build_kcore64(false, &[]);
        put16(&mut data, 56, u16::MAX, false);
        assert!(matches!(
            parse_kcore_segments(&data),
            Err(MemoryError::TooManyEntries { .. })
        ));

        // A table beyond the bytes.
        let mut data = build_kcore64(false, &[(1, 0x1000, 0x1000, 0x10)]);
        put64(&mut data, 32, u64::MAX, false);
        assert!(matches!(
            parse_kcore_segments(&data),
            Err(MemoryError::BadHeader(_))
        ));

        // An entry smaller than a program header.
        let mut data = build_kcore64(false, &[(1, 0x1000, 0x1000, 0x10)]);
        put16(&mut data, 54, 8, false);
        assert!(matches!(
            parse_kcore_segments(&data),
            Err(MemoryError::BadHeader(_))
        ));

        // A segment whose address space wraps.
        let data = build_kcore64(false, &[(1, 0x1000, u64::MAX, 2)]);
        assert!(matches!(
            parse_kcore_segments(&data),
            Err(MemoryError::BadHeader(_))
        ));

        // A header table truncated after the first entry.
        let mut data = build_kcore64(
            false,
            &[(1, 0x1000, 0x1000, 0x10), (1, 0x2000, 0x2000, 0x10)],
        );
        data.truncate(64 + 56 + 8);
        assert!(matches!(
            parse_kcore_segments(&data),
            Err(MemoryError::Truncated { .. })
        ));
    }

    #[test]
    fn opening_kcore_degrades_without_root() {
        match memory::KcoreSource::open() {
            // As an unprivileged user /proc/kcore is mode 0400 root:root.
            Err(MemoryError::PermissionDenied) => {}
            Ok(mut source) => {
                // Running as root: everything stays bounded, and an address
                // outside the segments is a typed error.
                assert!(source.segments().len() <= MAX_KCORE_SEGMENTS);
                let len = source
                    .segments()
                    .iter()
                    .map(|segment| segment.filesz)
                    .fold(0u64, u64::saturating_add);
                assert_eq!(source.len(), len);
                assert_eq!(source.is_empty(), source.segments().is_empty());
                assert!(!source.summary().is_empty());
                let outside = source
                    .segments()
                    .last()
                    .map(|segment| segment.end().saturating_add(0x1000))
                    .unwrap_or(0);
                assert!(matches!(
                    source.reads_at(outside, &mut [0u8; 4]),
                    Err(MemoryError::OutOfRange { .. })
                ));
            }
            Err(error) => panic!("unexpected /proc/kcore error: {error:?}"),
        }
    }
}

// ------------------------------------------------------------ linux analysis

mod linux_analysis {
    use super::{build_dump64, put_u16, put_u32, put_u64};
    use hexcraft::memory::{
        LinuxAnalysis, LinuxTask, MAX_VIRTUAL_READ, MemoryError, MemoryImage, VmaKind,
    };

    /// Kernel virtual base of the fixture segment.
    const BASE: u64 = 0xFFFF_8000_0000_0000;
    /// File offset of the segment's first byte.
    const SEGMENT_OFFSET: u64 = 0x1000;
    /// Bytes the main fixture segment maps.
    const SEGMENT_SIZE: u64 = 0x80000;

    // task_struct offsets of the x86-64 6.8 layout.
    const T_STATE: u64 = 0x18;
    const T_TASKS: u64 = 0x8D0;
    const T_MM: u64 = 0x920;
    const T_PID: u64 = 0x9A0;
    const T_TGID: u64 = 0x9A4;
    const T_REAL_PARENT: u64 = 0x9B0;
    const T_COMM: u64 = 0xBC0;
    const T_FILES: u64 = 0xC08;

    // mm_struct offsets.
    const MM_START_CODE: u64 = 320;
    const MM_END_CODE: u64 = 328;
    const MM_START_DATA: u64 = 336;
    const MM_END_DATA: u64 = 344;
    const MM_START_BRK: u64 = 352;
    const MM_BRK: u64 = 360;
    const MM_START_STACK: u64 = 368;
    const MM_HEAD: u64 = 0x80;

    // vm_area_struct offsets.
    const VMA_START: u64 = 0;
    const VMA_END: u64 = 8;
    const VMA_MM: u64 = 16;
    const VMA_FLAGS: u64 = 32;
    const VMA_NEXT: u64 = 0x78;
    const VMA_FILE: u64 = 0x88;

    // file, path and dentry offsets.
    const FILE_PATH: u64 = 152;
    const PATH_DENTRY: u64 = 8;
    const DENTRY_PARENT: u64 = 24;
    const DENTRY_NAME: u64 = 32;
    const QSTR_LEN: u64 = 4;
    const QSTR_NAME: u64 = 8;

    // files_struct and fdtable offsets.
    const FILES_FDT: u64 = 32;
    const FDTABLE_MAX_FDS: u64 = 0;
    const FDTABLE_FD: u64 = 8;
    const FDTABLE_OPEN_FDS: u64 = 24;

    // sock offsets.
    const SOCK_LOCAL_ADDRESS: u64 = 4;
    const SOCK_REMOTE_ADDRESS: u64 = 0;
    const SOCK_LOCAL_PORT: u64 = 14;
    const SOCK_REMOTE_PORT: u64 = 12;
    const SOCK_FAMILY: u64 = 16;
    const SOCK_STATE: u64 = 18;
    const SOCK_PROT: u64 = 40;
    const SOCK_TYPE: u64 = 514;
    const SOCK_PROTOCOL: u64 = 516;

    // mount offsets.
    const MOUNT_PARENT: u64 = 16;
    const MOUNT_MOUNTPOINT: u64 = 24;
    const MOUNT_MOUNTS: u64 = 88;
    const MOUNT_DEVNAME: u64 = 136;
    const MOUNT_ID: u64 = 300;

    // Objects in the fixture.
    const TASK_A: u64 = BASE + 0x10000;
    const TASK_B: u64 = BASE + 0x14000;
    const TASK_HIDDEN: u64 = BASE + 0x18000;
    const MM: u64 = BASE + 0x20000;
    const VMA_CODE: u64 = BASE + 0x24000;
    const VMA_DATA: u64 = BASE + 0x25000;
    const VMA_HEAP: u64 = BASE + 0x26000;
    const VMA_STACK: u64 = BASE + 0x27000;
    const FILES: u64 = BASE + 0x30000;
    const FDTABLE: u64 = BASE + 0x31000;
    const FD_ARRAY: u64 = BASE + 0x32000;
    const OPEN_FDS: u64 = BASE + 0x33000;
    const FILE_INIT: u64 = BASE + 0x40000;
    const DENTRY_BIN: u64 = BASE + 0x41000;
    const STRING_BIN: u64 = BASE + 0x41100;
    const DENTRY_ROOT: u64 = BASE + 0x43000;
    const STRING_ROOT: u64 = BASE + 0x43100;
    const FILE_CONSOLE: u64 = BASE + 0x44000;
    const DENTRY_INIT: u64 = BASE + 0x47000;
    const STRING_INIT: u64 = BASE + 0x47100;
    const DENTRY_CONSOLE: u64 = BASE + 0x48000;
    const STRING_CONSOLE: u64 = BASE + 0x48100;
    const DENTRY_DEV: u64 = BASE + 0x49000;
    const STRING_DEV: u64 = BASE + 0x49100;
    const SOCK_INET: u64 = BASE + 0x50000;
    const SOCK_UNIX: u64 = BASE + 0x51000;
    const PROTO: u64 = BASE + 0x60000;
    const MOUNT_ROOT: u64 = BASE + 0x70000;
    const DENTRY_MOUNT_ROOT: u64 = BASE + 0x71000;
    const STRING_MOUNT_ROOT: u64 = BASE + 0x71100;
    const MOUNT_PROC: u64 = BASE + 0x72000;
    const DENTRY_MOUNT_PROC: u64 = BASE + 0x73000;
    const STRING_MOUNT_PROC: u64 = BASE + 0x73100;
    const STRING_ROOTFS: u64 = BASE + 0x74000;
    const STRING_PROC: u64 = BASE + 0x74100;

    /// File offset of virtual address `address`.
    fn at(address: u64) -> usize {
        (SEGMENT_OFFSET + (address - BASE)) as usize
    }

    /// An ELF64 core with one directly addressable segment of `size` bytes.
    fn build_core(size: u64) -> Vec<u8> {
        let mut data = vec![0u8; (SEGMENT_OFFSET + size) as usize];
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 2; // ELFCLASS64
        data[5] = 1; // ELFDATA2LSB
        data[6] = 1;
        put_u16(&mut data, 16, 4); // ET_CORE
        put_u16(&mut data, 18, 62); // EM_X86_64
        put_u32(&mut data, 20, 1);
        put_u64(&mut data, 32, 0x40); // e_phoff
        put_u16(&mut data, 52, 64); // e_ehsize
        put_u16(&mut data, 54, 56); // e_phentsize
        put_u16(&mut data, 56, 1); // e_phnum
        put_u16(&mut data, 58, 64); // e_shentsize
        put_u32(&mut data, 0x40, 1); // PT_LOAD
        put_u32(&mut data, 0x44, 6); // PF_R | PF_W
        put_u64(&mut data, 0x48, SEGMENT_OFFSET); // p_offset
        put_u64(&mut data, 0x50, BASE); // p_vaddr
        put_u64(&mut data, 0x58, BASE); // p_paddr
        put_u64(&mut data, 0x60, size); // p_filesz
        put_u64(&mut data, 0x68, size); // p_memsz
        put_u64(&mut data, 0x70, 0x1000); // p_align
        data
    }

    fn put_task(
        data: &mut [u8],
        address: u64,
        comm: &str,
        pid: u32,
        tgid: u32,
        state: u32,
        mm: u64,
        parent: u64,
        files: u64,
    ) {
        let base = at(address);
        put_u32(data, base + T_STATE as usize, state);
        put_u32(data, base + T_PID as usize, pid);
        put_u32(data, base + T_TGID as usize, tgid);
        put_u64(data, base + T_MM as usize, mm);
        put_u64(data, base + T_REAL_PARENT as usize, parent);
        put_u64(data, base + T_FILES as usize, files);
        data[base + T_COMM as usize..base + T_COMM as usize + comm.len()]
            .copy_from_slice(comm.as_bytes());
    }

    /// Make two tasks each other's list neighbours.
    fn link_tasks(data: &mut [u8], first: u64, second: u64) {
        let first_node = first + T_TASKS;
        let second_node = second + T_TASKS;
        put_u64(data, at(first) + T_TASKS as usize, second_node);
        put_u64(data, at(first) + T_TASKS as usize + 8, second_node);
        put_u64(data, at(second) + T_TASKS as usize, first_node);
        put_u64(data, at(second) + T_TASKS as usize + 8, first_node);
    }

    fn put_vma(
        data: &mut [u8],
        address: u64,
        start: u64,
        end: u64,
        flags: u64,
        next: u64,
        file: u64,
    ) {
        let base = at(address);
        put_u64(data, base + VMA_START as usize, start);
        put_u64(data, base + VMA_END as usize, end);
        put_u64(data, base + VMA_MM as usize, MM);
        put_u64(data, base + VMA_FLAGS as usize, flags);
        put_u64(data, base + VMA_NEXT as usize, next);
        put_u64(data, base + VMA_FILE as usize, file);
    }

    fn put_dentry(data: &mut [u8], dentry: u64, name: &str, string: u64, parent: u64) {
        let base = at(dentry);
        put_u64(data, base + DENTRY_PARENT as usize, parent);
        put_u32(
            data,
            base + (DENTRY_NAME + QSTR_LEN) as usize,
            name.len() as u32,
        );
        put_u64(data, base + (DENTRY_NAME + QSTR_NAME) as usize, string);
        data[at(string)..at(string) + name.len()].copy_from_slice(name.as_bytes());
    }

    fn put_file(data: &mut [u8], file: u64, dentry: u64) {
        put_u64(data, at(file) + (FILE_PATH + PATH_DENTRY) as usize, dentry);
    }

    #[allow(clippy::too_many_arguments)]
    fn put_socket(data: &mut [u8], address: u64, family: u16, state: u8, kind: u16, protocol: u16) {
        let base = at(address);
        put_u16(data, base + SOCK_FAMILY as usize, family);
        data[base + SOCK_STATE as usize] = state;
        put_u16(data, base + SOCK_TYPE as usize, kind);
        put_u16(data, base + SOCK_PROTOCOL as usize, protocol);
        put_u64(data, base + SOCK_PROT as usize, PROTO);
    }

    #[allow(clippy::too_many_arguments)]
    fn put_mount(
        data: &mut [u8],
        address: u64,
        next: u64,
        previous: u64,
        parent: u64,
        mountpoint: u64,
        device: u64,
        id: u32,
    ) {
        let base = at(address);
        put_u64(data, base + MOUNT_PARENT as usize, parent);
        put_u64(data, base + MOUNT_MOUNTPOINT as usize, mountpoint);
        put_u64(data, base + MOUNT_MOUNTS as usize, next);
        put_u64(data, base + MOUNT_MOUNTS as usize + 8, previous);
        put_u64(data, base + MOUNT_DEVNAME as usize, device);
        put_u32(data, base + MOUNT_ID as usize, id);
    }

    /// One ELF core with tasks, an mm and VMAs, a fd table, sockets, mounts
    /// and the dentry trees their paths need.
    fn build_linux_core() -> Vec<u8> {
        let mut data = build_core(SEGMENT_SIZE);

        // Two tasks on one list and one whose links point at itself.
        put_task(&mut data, TASK_A, "init", 1, 1, 0, MM, TASK_A, FILES);
        put_task(&mut data, TASK_B, "sshd", 1000, 1000, 1, MM, TASK_A, 0);
        put_task(
            &mut data,
            TASK_HIDDEN,
            "rootkit",
            4242,
            4242,
            2,
            0,
            TASK_A,
            0,
        );
        link_tasks(&mut data, TASK_A, TASK_B);
        let hidden_node = TASK_HIDDEN + T_TASKS;
        put_u64(&mut data, at(TASK_HIDDEN) + T_TASKS as usize, hidden_node);
        put_u64(
            &mut data,
            at(TASK_HIDDEN) + T_TASKS as usize + 8,
            hidden_node,
        );

        // mm boundaries and the VMA list head.
        let mm = at(MM);
        put_u64(&mut data, mm + MM_START_CODE as usize, 0x400000);
        put_u64(&mut data, mm + MM_END_CODE as usize, 0x450000);
        put_u64(&mut data, mm + MM_START_DATA as usize, 0x460000);
        put_u64(&mut data, mm + MM_END_DATA as usize, 0x470000);
        put_u64(&mut data, mm + MM_START_BRK as usize, 0x480000);
        put_u64(&mut data, mm + MM_BRK as usize, 0x490000);
        put_u64(&mut data, mm + MM_START_STACK as usize, 0x7FF0_0800);
        put_u64(&mut data, mm + MM_HEAD as usize, VMA_CODE);

        // The VMA chain, ascending: code, data, heap, stack.
        put_vma(
            &mut data, VMA_CODE, 0x400000, 0x410000, 0x5, VMA_DATA, FILE_INIT,
        );
        put_vma(&mut data, VMA_DATA, 0x460000, 0x470000, 0x3, VMA_HEAP, 0);
        put_vma(&mut data, VMA_HEAP, 0x480000, 0x4A0000, 0x3, VMA_STACK, 0);
        put_vma(&mut data, VMA_STACK, 0x7FF0_0000, 0x7FF0_1000, 0x3, 0, 0);

        // Dentry trees for /bin/init and /dev/console.
        put_dentry(&mut data, DENTRY_ROOT, "/", STRING_ROOT, DENTRY_ROOT);
        put_dentry(&mut data, DENTRY_BIN, "bin", STRING_BIN, DENTRY_ROOT);
        put_dentry(&mut data, DENTRY_INIT, "init", STRING_INIT, DENTRY_BIN);
        put_dentry(&mut data, DENTRY_DEV, "dev", STRING_DEV, DENTRY_ROOT);
        put_dentry(
            &mut data,
            DENTRY_CONSOLE,
            "console",
            STRING_CONSOLE,
            DENTRY_DEV,
        );
        put_file(&mut data, FILE_INIT, DENTRY_INIT);
        put_file(&mut data, FILE_CONSOLE, DENTRY_CONSOLE);

        // fd table with descriptors 1 and 2 open.
        put_u64(&mut data, at(FILES) + FILES_FDT as usize, FDTABLE);
        put_u32(&mut data, at(FDTABLE) + FDTABLE_MAX_FDS as usize, 8);
        put_u64(&mut data, at(FDTABLE) + FDTABLE_FD as usize, FD_ARRAY);
        put_u64(&mut data, at(FDTABLE) + FDTABLE_OPEN_FDS as usize, OPEN_FDS);
        put_u64(&mut data, at(FD_ARRAY) + 8, FILE_INIT);
        put_u64(&mut data, at(FD_ARRAY) + 16, FILE_CONSOLE);
        put_u64(&mut data, at(OPEN_FDS), 0b110);

        // An IPv4 TCP socket and a unix socket.
        put_socket(&mut data, SOCK_INET, 2, 1, 1, 6);
        put_socket(&mut data, SOCK_UNIX, 1, 1, 2, 0);
        let inet = at(SOCK_INET);
        put_u32(
            &mut data,
            inet + SOCK_LOCAL_ADDRESS as usize,
            u32::from_le_bytes([192, 168, 1, 10]),
        );
        put_u32(
            &mut data,
            inet + SOCK_REMOTE_ADDRESS as usize,
            u32::from_le_bytes([10, 0, 0, 1]),
        );
        put_u16(&mut data, inet + SOCK_LOCAL_PORT as usize, 54321);
        put_u16(&mut data, inet + SOCK_REMOTE_PORT as usize, 80u16.to_be());

        // Two mounts on one list, with dentry mountpoints and device names.
        put_dentry(
            &mut data,
            DENTRY_MOUNT_ROOT,
            "/",
            STRING_MOUNT_ROOT,
            DENTRY_MOUNT_ROOT,
        );
        put_dentry(
            &mut data,
            DENTRY_MOUNT_PROC,
            "proc",
            STRING_MOUNT_PROC,
            DENTRY_MOUNT_ROOT,
        );
        put_mount(
            &mut data,
            MOUNT_ROOT,
            MOUNT_PROC + MOUNT_MOUNTS,
            MOUNT_PROC + MOUNT_MOUNTS,
            MOUNT_ROOT,
            DENTRY_MOUNT_ROOT,
            STRING_ROOTFS,
            22,
        );
        put_mount(
            &mut data,
            MOUNT_PROC,
            MOUNT_ROOT + MOUNT_MOUNTS,
            MOUNT_ROOT + MOUNT_MOUNTS,
            MOUNT_ROOT,
            DENTRY_MOUNT_PROC,
            STRING_PROC,
            23,
        );
        data[at(STRING_ROOTFS)..at(STRING_ROOTFS) + 6].copy_from_slice(b"rootfs");
        data[at(STRING_PROC)..at(STRING_PROC) + 4].copy_from_slice(b"proc");
        data
    }

    fn analysis() -> LinuxAnalysis {
        LinuxAnalysis::new(MemoryImage::parse(&build_linux_core()).unwrap())
    }

    fn sample_task(mm: u64) -> LinuxTask {
        LinuxTask {
            pid: 7,
            tgid: 7,
            comm: "probe".to_string(),
            state: 0,
            mm,
            parent_pid: 0,
            address: 0,
            files: 0,
        }
    }

    #[test]
    fn finds_tasks_and_hidden_tasks() {
        let analysis = analysis();
        let tasks = analysis.tasks();
        assert_eq!(
            tasks
                .iter()
                .map(|task| (task.pid, task.tgid))
                .collect::<Vec<_>>(),
            vec![(1, 1), (1000, 1000), (4242, 4242)]
        );
        let first = &tasks[0];
        assert_eq!(first.comm, "init");
        assert_eq!(first.state, 0);
        assert_eq!(first.state_name(), "running");
        assert_eq!(first.mm, MM);
        assert_eq!(first.parent_pid, 1);
        assert_eq!(first.address, TASK_A);
        assert_eq!(first.files, FILES);
        assert_eq!(tasks[1].state_name(), "interruptible");
        assert_eq!(tasks[2].state_name(), "uninterruptible");

        let hidden = analysis.hidden_tasks();
        assert_eq!(hidden.len(), 1);
        assert_eq!(hidden[0].pid, 4242);
        assert_eq!(hidden[0].comm, "rootkit");
        assert_eq!(hidden[0].mm, 0);
    }

    #[test]
    fn lists_vmas_with_permissions_and_kinds() {
        let analysis = analysis();
        let task = analysis
            .tasks()
            .into_iter()
            .find(|task| task.pid == 1)
            .unwrap();
        let mm = analysis.mm(&task).unwrap();
        assert_eq!(mm.code_range(), 0x400000..0x450000);
        assert_eq!(mm.data_range(), 0x460000..0x470000);
        assert_eq!(mm.heap_range(), 0x480000..0x490000);
        assert_eq!(mm.start_stack, 0x7FF0_0800);

        let vmas = analysis.vmas(&task);
        assert_eq!(vmas.len(), 4);

        assert_eq!((vmas[0].start, vmas[0].end), (0x400000, 0x410000));
        assert_eq!(vmas[0].permissions(), "r-xp");
        assert_eq!(vmas[0].kind, VmaKind::Code);
        assert_eq!(vmas[0].path.as_deref(), Some("/bin/init"));
        assert_eq!(vmas[0].size(), 0x10000);

        assert_eq!(vmas[1].kind, VmaKind::Data);
        assert_eq!(vmas[1].permissions(), "rw-p");
        assert_eq!(vmas[1].path, None);

        assert_eq!(vmas[2].kind, VmaKind::Heap);
        assert_eq!(vmas[2].permissions(), "rw-p");

        assert_eq!(vmas[3].kind, VmaKind::Stack);
        assert_eq!(vmas[3].size(), 0x1000);

        // A kernel thread has no mm, and a garbage mm translates nowhere.
        let hidden = analysis.hidden_tasks().into_iter().next().unwrap();
        assert!(analysis.vmas(&hidden).is_empty());
        assert!(analysis.mm(&hidden).is_none());
        assert!(analysis.vmas(&sample_task(u64::MAX)).is_empty());
    }

    #[test]
    fn reads_open_files_and_file_tables() {
        let analysis = analysis();
        let task = analysis
            .tasks()
            .into_iter()
            .find(|task| task.pid == 1)
            .unwrap();
        let files = analysis.open_files(&task);
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].fd, 1);
        assert_eq!(files[0].file, FILE_INIT);
        assert_eq!(files[0].path.as_deref(), Some("/bin/init"));
        assert_eq!(files[1].fd, 2);
        assert_eq!(files[1].path.as_deref(), Some("/dev/console"));

        let tables = analysis.file_tables();
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].offset, at(FILES) as u64);
        assert_eq!(tables[0].fdt, FDTABLE);
        assert_eq!(tables[0].max_fds, 8);
        assert_eq!(tables[0].files.len(), 2);

        // A task without a files_struct has no open files.
        let other = analysis
            .tasks()
            .into_iter()
            .find(|task| task.pid == 1000)
            .unwrap();
        assert!(analysis.open_files(&other).is_empty());
    }

    #[test]
    fn scans_sockets_and_mounts() {
        let analysis = analysis();
        let sockets = analysis.sockets();
        assert_eq!(sockets.len(), 2);
        assert_eq!(sockets[0].family, 2);
        assert_eq!(sockets[0].family_name(), "inet");
        assert_eq!(sockets[0].protocol, 6);
        assert_eq!(sockets[0].protocol_name(), "tcp");
        assert_eq!(sockets[0].kind, 1);
        assert_eq!(sockets[0].state, 1);
        assert_eq!(
            sockets[0].local_endpoint().as_deref(),
            Some("192.168.1.10:54321")
        );
        assert_eq!(sockets[0].remote_endpoint().as_deref(), Some("10.0.0.1:80"));
        assert_eq!(sockets[1].family_name(), "unix");
        assert_eq!(sockets[1].protocol_name(), "unix");
        assert!(sockets[1].local_endpoint().is_none());

        let mounts = analysis.mounts();
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].offset, at(MOUNT_ROOT) as u64);
        assert_eq!(mounts[0].id, 22);
        assert_eq!(mounts[0].device.as_deref(), Some("rootfs"));
        assert_eq!(mounts[0].mountpoint.as_deref(), Some("/"));
        assert_eq!(mounts[1].id, 23);
        assert_eq!(mounts[1].device.as_deref(), Some("proc"));
        assert_eq!(mounts[1].mountpoint.as_deref(), Some("/proc"));
    }

    #[test]
    fn summary_is_text_and_jsonl() {
        let analysis = analysis();
        let summary = analysis.summary();
        assert!(summary.contains("Linux ELF core"));
        assert!(summary.contains("Tasks: 3 (1 hidden)"));
        assert!(summary.contains("Sockets: 2"));
        assert!(summary.contains("Mounts: 2"));
        assert!(summary.contains("File tables: 1 (2 files)"));
        assert!(summary.contains("rootkit"));
        assert!(summary.contains("192.168.1.10:54321"));

        let jsonl = analysis.summary_jsonl();
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 1 + 3 + 2 + 2);
        assert!(lines[0].contains("\"type\":\"linux_image\""));
        assert!(lines.iter().any(|line| line.contains("\"hidden\":true")));
        assert!(
            lines
                .iter()
                .any(|line| line.contains("\"type\":\"linux_socket\""))
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("\"type\":\"linux_mount\""))
        );
        assert!(
            lines
                .iter()
                .all(|line| line.starts_with('{') && line.ends_with('}'))
        );
    }

    #[test]
    fn typed_reads_report_errors() {
        let analysis = analysis();
        assert_eq!(analysis.read(TASK_A, 8).unwrap().len(), 8);
        assert!(matches!(
            analysis.read(BASE + 0x90000, 8),
            Err(MemoryError::OutOfRange { .. })
        ));
        assert!(matches!(
            analysis.read(BASE, MAX_VIRTUAL_READ + 1),
            Err(MemoryError::TooManyEntries { .. })
        ));
    }

    #[test]
    fn task_state_names() {
        let named = |state| LinuxTask {
            state,
            ..sample_task(0)
        };
        assert_eq!(named(0).state_name(), "running");
        assert_eq!(named(1).state_name(), "interruptible");
        assert_eq!(named(2).state_name(), "uninterruptible");
        assert_eq!(named(2 | 0x100).state_name(), "uninterruptible");
        assert_eq!(named(0x20).state_name(), "zombie");
        assert_eq!(named(0x9999).state_name(), "other");
    }

    /// A raw image whose page tables map BASE..BASE+0x20000 to physical
    /// 0x10000, holding an mm and a two-VMA chain.
    fn build_page_table_image() -> Vec<u8> {
        let mut data = vec![0u8; 0x32000];
        put_u64(&mut data, 0x1000 + 0x100 * 8, 0x2000 | 3);
        put_u64(&mut data, 0x2000, 0x3000 | 3);
        put_u64(&mut data, 0x3000, 0x4000 | 3);
        for index in 0..0x20u64 {
            put_u64(
                &mut data,
                0x4000 + index as usize * 8,
                (0x10000 + index * 0x1000) | 3,
            );
        }
        let mm = BASE + 0x3000;
        put_u64(&mut data, 0x13000 + MM_START_CODE as usize, 0x400000);
        put_u64(&mut data, 0x13000 + MM_END_CODE as usize, 0x410000);
        put_u64(&mut data, 0x13000 + MM_START_STACK as usize, 0x7FF0_0000);
        put_u64(&mut data, 0x13000 + MM_HEAD as usize, BASE + 0x5000);
        put_u64(&mut data, 0x15000 + VMA_START as usize, 0x400000);
        put_u64(&mut data, 0x15000 + VMA_END as usize, 0x401000);
        put_u64(&mut data, 0x15000 + VMA_MM as usize, mm);
        put_u64(&mut data, 0x15000 + VMA_FLAGS as usize, 5);
        put_u64(&mut data, 0x15000 + VMA_NEXT as usize, BASE + 0x6000);
        put_u64(&mut data, 0x16000 + VMA_START as usize, 0x401000);
        put_u64(&mut data, 0x16000 + VMA_END as usize, 0x402000);
        put_u64(&mut data, 0x16000 + VMA_MM as usize, mm);
        put_u64(&mut data, 0x16000 + VMA_FLAGS as usize, 3);
        data
    }

    #[test]
    fn reads_vmas_through_page_tables() {
        let image = MemoryImage::parse(&build_page_table_image()).unwrap();
        let analysis = LinuxAnalysis::with_directory_table(image, 0x1000);
        let task = sample_task(BASE + 0x3000);
        let vmas = analysis.vmas(&task);
        assert_eq!(vmas.len(), 2);
        assert_eq!(vmas[0].start, 0x400000);
        assert_eq!(vmas[0].permissions(), "r-xp");
        assert_eq!(vmas[1].start, 0x401000);
        assert_eq!(vmas[1].permissions(), "rw-p");
        assert_eq!(analysis.read(BASE + 0x3000, 8).unwrap().len(), 8);
        // A read across a page boundary follows both mappings.
        assert_eq!(analysis.read(BASE + 0x2FF8, 16).unwrap().len(), 16);
        assert!(matches!(
            analysis.read(BASE + 0x30000, 4),
            Err(MemoryError::OutOfRange { .. })
        ));
    }

    #[test]
    fn non_linux_images_yield_nothing() {
        let image = MemoryImage::parse(&build_dump64(b"DU64", 2)).unwrap();
        let analysis = LinuxAnalysis::new(image);
        assert!(analysis.tasks().is_empty());
        assert!(analysis.hidden_tasks().is_empty());
        assert!(analysis.sockets().is_empty());
        assert!(analysis.mounts().is_empty());
        assert!(analysis.vmas(&sample_task(0)).is_empty());
        assert!(analysis.open_files(&sample_task(0)).is_empty());
        assert!(!analysis.summary().is_empty());
        assert!(!analysis.summary_jsonl().is_empty());
    }

    #[test]
    fn truncated_cores_are_typed_errors_or_empty() {
        let data = build_linux_core();
        assert!(matches!(
            MemoryImage::parse(&data[..0x40]),
            Err(MemoryError::Elf(_))
        ));

        // The header parses but the segment's bytes are missing: the analysis
        // keeps no segment and stays bounded.
        let image = MemoryImage::parse(&data[..0x800]).unwrap();
        let analysis = LinuxAnalysis::new(image);
        assert!(analysis.segments().is_empty());
        assert!(analysis.tasks().is_empty());
        assert!(!analysis.summary().is_empty());
    }

    fn exercise_linux(bytes: &[u8]) {
        if let Ok(image) = MemoryImage::parse(bytes) {
            let analysis = LinuxAnalysis::new(image);
            let tasks = analysis.tasks();
            let _ = analysis.hidden_tasks();
            for task in tasks.iter().take(4) {
                let _ = analysis.vmas(task);
                let _ = analysis.open_files(task);
            }
            let _ = analysis.sockets();
            let _ = analysis.mounts();
            let _ = analysis.file_tables();
            let _ = analysis.summary();
            let _ = analysis.summary_jsonl();
        }
    }

    #[test]
    fn corrupted_linux_cores_never_panic() {
        let good = build_linux_core();
        let mut seed = 0x1234_5678u64;
        for _ in 0..8 {
            let mut data = good.clone();
            for _ in 0..8 {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let position = ((seed >> 33) as usize) % data.len();
                data[position] = (seed >> 17) as u8;
            }
            if let Ok(image) = MemoryImage::parse(&data) {
                let analysis = LinuxAnalysis::new(image);
                let tasks = analysis.tasks();
                let _ = analysis.hidden_tasks();
                if let Some(task) = tasks.first() {
                    let _ = analysis.vmas(task);
                    let _ = analysis.open_files(task);
                }
                let _ = analysis.sockets();
                let _ = analysis.mounts();
                let _ = analysis.file_tables();
            }
        }
    }

    #[test]
    fn hostile_linux_images_never_panic() {
        let good = build_linux_core();

        // A task list whose next pointer is garbage.
        let mut data = good.clone();
        put_u64(&mut data, at(TASK_A) + T_TASKS as usize, u64::MAX);
        exercise_linux(&data);

        // A VMA chain that loops back: the walk stops at the repeated VMA.
        let mut data = good.clone();
        put_u64(&mut data, at(VMA_STACK) + VMA_NEXT as usize, VMA_HEAP);
        let analysis = LinuxAnalysis::new(MemoryImage::parse(&data).unwrap());
        let task = analysis.tasks().into_iter().next().unwrap();
        assert_eq!(analysis.vmas(&task).len(), 4);

        // A segment that claims more bytes than the image holds.
        let mut data = good.clone();
        put_u64(&mut data, 0x60, u64::MAX); // p_filesz
        put_u64(&mut data, 0x68, u64::MAX); // p_memsz
        exercise_linux(&data);

        // Comm-looking spam: every 16-byte field starts with a name.
        let mut data = build_core(0x20000);
        for chunk in data[at(BASE)..].chunks_exact_mut(16) {
            chunk[..4].copy_from_slice(b"AAAA");
        }
        let analysis = LinuxAnalysis::new(MemoryImage::parse(&data).unwrap());
        assert!(analysis.tasks().is_empty());
        assert!(!analysis.summary().is_empty());
    }
}

// -------------------------------------------------------- symbol analysis

mod symbol_analysis {
    use super::{build_dump64, put_u16, put_u32, put_u64};
    use hexcraft::memory::{MemoryImage, SymbolAnalysis, SymbolAnalysisError};
    use hexcraft::symbols::parse_isf;

    // Offsets inside the synthetic _EPROCESS, in bytes.
    const E_PID: u64 = 0x20;
    const E_PPID: u64 = 0x28;
    const E_NAME: u64 = 0x40;
    const E_CREATE: u64 = 0x50;
    const E_EXIT: u64 = 0x58;
    const E_AUDIT: u64 = 0x60;
    const E_LINKS: u64 = 0x100;
    const E_PEB: u64 = 0x120;

    // Objects in the Windows fixture.
    const HEAD: u64 = 0x1000;
    const MODULE_HEAD: u64 = 0x1800;
    const MODULE_ENTRY: u64 = 0x1900;
    const MODULE_NAME: u64 = 0x1A00;
    const PROC_A: u64 = 0x2000;
    const PROC_B: u64 = 0x3000;
    const POOL_HIDDEN: u64 = 0x5000;
    const PROC_HIDDEN: u64 = 0x5040;
    const AUDIT_STRING: u64 = 0x7080;
    const AUDIT_BUFFER: u64 = 0x7100;
    const PEB_B: u64 = 0x7200;
    const PARAMS_B: u64 = 0x7300;
    const IMAGE_B: u64 = 0x7400;

    const WINDOWS_ISF: &str = r#"
    {
      "metadata": {"format": "6.2.0", "windows": {"pdb": {"machine_type": "x64"}}},
      "base_types": {
        "char": {"kind": "char", "size": 1, "signed": true, "endian": "little"},
        "wchar_t": {"kind": "char", "size": 2, "signed": false, "endian": "little"},
        "ushort": {"kind": "int", "size": 2, "signed": false, "endian": "little"},
        "int": {"kind": "int", "size": 4, "signed": true, "endian": "little"},
        "unsigned int": {"kind": "int", "size": 4, "signed": false, "endian": "little"},
        "long": {"kind": "int", "size": 8, "signed": true, "endian": "little"},
        "pointer": {"kind": "int", "size": 8, "signed": false, "endian": "little"},
        "void": {"kind": "void", "size": 0}
      },
      "user_types": {
        "_LIST_ENTRY": {"kind": "struct", "size": 16, "fields": {
          "Flink": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "_LIST_ENTRY"}}, "offset": 0},
          "Blink": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "_LIST_ENTRY"}}, "offset": 64}
        }},
        "_UNICODE_STRING": {"kind": "struct", "size": 16, "fields": {
          "Length": {"type": {"kind": "base", "name": "ushort"}, "offset": 0},
          "MaximumLength": {"type": {"kind": "base", "name": "ushort"}, "offset": 16},
          "Buffer": {"type": {"kind": "pointer", "subtype": {"kind": "base", "name": "wchar_t"}}, "offset": 64}
        }},
        "_SE_AUDIT_PROCESS_CREATION_INFO": {"kind": "struct", "size": 8, "fields": {
          "ImageFileName": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "_UNICODE_STRING"}}, "offset": 0}
        }},
        "_PEB": {"kind": "struct", "size": 64, "fields": {
          "ProcessParameters": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "_RTL_USER_PROCESS_PARAMETERS"}}, "offset": 256}
        }},
        "_RTL_USER_PROCESS_PARAMETERS": {"kind": "struct", "size": 256, "fields": {
          "ImagePathName": {"type": {"kind": "struct", "name": "_UNICODE_STRING"}, "offset": 768}
        }},
        "_EPROCESS": {"kind": "struct", "size": 1024, "fields": {
          "UniqueProcessId": {"type": {"kind": "pointer", "subtype": {"kind": "base", "name": "void"}}, "offset": 256},
          "InheritedFromUniqueProcessId": {"type": {"kind": "pointer", "subtype": {"kind": "base", "name": "void"}}, "offset": 320},
          "ImageFileName": {"type": {"kind": "array", "subtype": {"kind": "base", "name": "char"}, "count": 15}, "offset": 512},
          "CreateTime": {"type": {"kind": "base", "name": "long"}, "offset": 640},
          "ExitTime": {"type": {"kind": "base", "name": "long"}, "offset": 704},
          "SeAuditProcessCreationInfo": {"type": {"kind": "struct", "name": "_SE_AUDIT_PROCESS_CREATION_INFO"}, "offset": 768},
          "ActiveProcessLinks": {"type": {"kind": "struct", "name": "_LIST_ENTRY"}, "offset": 2048},
          "Peb": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "_PEB"}}, "offset": 2304}
        }},
        "_LDR_DATA_TABLE_ENTRY": {"kind": "struct", "size": 256, "fields": {
          "InLoadOrderLinks": {"type": {"kind": "struct", "name": "_LIST_ENTRY"}, "offset": 0},
          "DllBase": {"type": {"kind": "pointer", "subtype": {"kind": "base", "name": "void"}}, "offset": 384},
          "SizeOfImage": {"type": {"kind": "base", "name": "unsigned int"}, "offset": 512},
          "BaseDllName": {"type": {"kind": "struct", "name": "_UNICODE_STRING"}, "offset": 704}
        }}
      },
      "symbols": {
        "PsActiveProcessHead": {"address": 4096, "type": "_LIST_ENTRY"},
        "PsLoadedModuleList": {"address": 6144, "type": "_LIST_ENTRY"}
      }
    }
    "#;

    /// A minimal table with no process or module symbols, for the fallback.
    const WINDOWS_ISF_NO_SYMBOLS: &str = r#"
    {
      "metadata": {"windows": {}},
      "base_types": {
        "char": {"kind": "char", "size": 1, "signed": true, "endian": "little"},
        "pointer": {"kind": "int", "size": 8, "signed": false, "endian": "little"}
      },
      "symbols": {}
    }
    "#;

    fn put_name(data: &mut [u8], offset: usize, name: &str) {
        let bytes = name.as_bytes();
        let count = bytes.len().min(15);
        data[offset..offset + count].copy_from_slice(&bytes[..count]);
    }

    fn put_unicode(
        data: &mut [u8],
        locate: &dyn Fn(u64) -> usize,
        string: u64,
        buffer: u64,
        text: &str,
    ) {
        let units: Vec<u16> = text.encode_utf16().collect();
        put_u16(data, locate(string), (units.len() * 2) as u16);
        put_u16(data, locate(string) + 2, (units.len() * 2 + 2) as u16);
        put_u64(data, locate(string) + 8, buffer);
        for (index, unit) in units.iter().enumerate() {
            put_u16(data, locate(buffer) + index * 2, *unit);
        }
    }

    /// The Windows objects of the fixture, written at `locate(address)`.
    fn build_windows_scene(data: &mut [u8], locate: &dyn Fn(u64) -> usize) {
        // The active process list head.
        put_u64(data, locate(HEAD), PROC_A + E_LINKS);
        put_u64(data, locate(HEAD) + 8, PROC_B + E_LINKS);

        // Process A: linked, image path through the audit creation info.
        put_u32(data, locate(PROC_A) + E_PID as usize, 100);
        put_u32(data, locate(PROC_A) + E_PPID as usize, 4);
        put_name(data, locate(PROC_A) + E_NAME as usize, "alpha.exe");
        put_u64(data, locate(PROC_A) + E_CREATE as usize, 0x1111);
        put_u64(data, locate(PROC_A) + E_AUDIT as usize, AUDIT_STRING);
        put_u64(data, locate(PROC_A) + E_LINKS as usize, PROC_B + E_LINKS);
        put_u64(data, locate(PROC_A) + E_LINKS as usize + 8, HEAD);

        // Process B: linked, image path through the PEB, already exited.
        put_u32(data, locate(PROC_B) + E_PID as usize, 200);
        put_u32(data, locate(PROC_B) + E_PPID as usize, 100);
        put_name(data, locate(PROC_B) + E_NAME as usize, "beta.exe");
        put_u64(data, locate(PROC_B) + E_CREATE as usize, 0x2222);
        put_u64(data, locate(PROC_B) + E_EXIT as usize, 0x4444);
        put_u64(data, locate(PROC_B) + E_LINKS as usize, HEAD);
        put_u64(
            data,
            locate(PROC_B) + E_LINKS as usize + 8,
            PROC_A + E_LINKS,
        );
        put_u64(data, locate(PROC_B) + E_PEB as usize, PEB_B);

        // The hidden process: a valid EPROCESS with self-linked list node.
        put_u32(data, locate(POOL_HIDDEN), 0x40 << 16);
        data[locate(POOL_HIDDEN) + 4..locate(POOL_HIDDEN) + 8].copy_from_slice(b"Proc");
        put_u32(data, locate(PROC_HIDDEN) + E_PID as usize, 666);
        put_u32(data, locate(PROC_HIDDEN) + E_PPID as usize, 4);
        put_name(data, locate(PROC_HIDDEN) + E_NAME as usize, "evil.exe");
        put_u64(data, locate(PROC_HIDDEN) + E_CREATE as usize, 0x3333);
        put_u64(
            data,
            locate(PROC_HIDDEN) + E_LINKS as usize,
            PROC_HIDDEN + E_LINKS,
        );
        put_u64(
            data,
            locate(PROC_HIDDEN) + E_LINKS as usize + 8,
            PROC_HIDDEN + E_LINKS,
        );

        // Strings for A's audit info and B's PEB.
        put_unicode(data, locate, AUDIT_STRING, AUDIT_BUFFER, "C:\\alpha.exe");
        put_u64(data, locate(PEB_B) + 0x20, PARAMS_B);
        put_unicode(data, locate, PARAMS_B + 0x60, IMAGE_B, "C:\\beta.exe");

        // The loaded module list with one entry.
        put_u64(data, locate(MODULE_HEAD), MODULE_ENTRY);
        put_u64(data, locate(MODULE_HEAD) + 8, MODULE_ENTRY);
        put_u64(data, locate(MODULE_ENTRY), MODULE_HEAD);
        put_u64(data, locate(MODULE_ENTRY) + 8, MODULE_HEAD);
        put_u64(data, locate(MODULE_ENTRY) + 0x30, 0xFFFF_F800_0001_0000);
        put_u32(data, locate(MODULE_ENTRY) + 0x40, 0x5000);
        put_unicode(
            data,
            locate,
            MODULE_ENTRY + 0x58,
            MODULE_NAME,
            "ntoskrnl.exe",
        );
    }

    fn raw_windows_dump() -> Vec<u8> {
        let mut data = vec![0u8; 0x8000];
        let locate = |address: u64| address as usize;
        build_windows_scene(&mut data, &locate);
        data
    }

    /// Physical memory starts after the crash-dump header.
    const PHYSICAL_BASE: u64 = 0x2000;
    /// File offset of virtual address 0 in the mapped window.
    const WINDOW_FILE: u64 = 0x12000;

    fn pa(address: u64) -> usize {
        (PHYSICAL_BASE + address) as usize
    }

    fn virtual_windows_dump() -> Vec<u8> {
        let mut data = build_dump64(b"DU64", 2);
        data.resize(0x1A000, 0);
        put_u32(&mut data, 0x88, 0); // no physical runs: contiguous
        put_u64(&mut data, 0x10, 0x1000); // directory table base
        put_u64(&mut data, 0x28, 0); // no heuristic list head
        put_u64(&mut data, 0x20, 0);
        // Map virtual 0..0x8000 to physical 0x10000.
        put_u64(&mut data, pa(0x1000), 0x2000 | 3);
        put_u64(&mut data, pa(0x2000), 0x3000 | 3);
        put_u64(&mut data, pa(0x3000), 0x4000 | 3);
        for index in 0..8u64 {
            put_u64(
                &mut data,
                pa(0x4000) + index as usize * 8,
                (0x10000 + index * 0x1000) | 3,
            );
        }
        let locate = |address: u64| (WINDOW_FILE + address) as usize;
        build_windows_scene(&mut data, &locate);
        data
    }

    fn pids(processes: &[hexcraft::memory::SymbolProcess]) -> Vec<u32> {
        processes.iter().map(|process| process.pid).collect()
    }

    #[test]
    fn symbol_walk_finds_linked_processes_and_scanner_finds_hidden() {
        let table = parse_isf(WINDOWS_ISF).unwrap();
        let analysis =
            SymbolAnalysis::new(MemoryImage::parse(&raw_windows_dump()).unwrap(), &table);
        let processes = analysis.processes();
        assert_eq!(pids(&processes), vec![100, 200, 666]);

        let alpha = processes.iter().find(|process| process.pid == 100).unwrap();
        assert!(alpha.on_active_list);
        assert_eq!(alpha.parent_pid, 4);
        assert_eq!(alpha.name, "alpha.exe");
        assert_eq!(alpha.create_time, Some(0x1111));
        assert_eq!(alpha.exit_time, None);
        assert_eq!(alpha.image_path.as_deref(), Some("C:\\alpha.exe"));
        assert_eq!(alpha.address, PROC_A);
        assert_eq!(alpha.file_offset, Some(PROC_A));

        let beta = processes.iter().find(|process| process.pid == 200).unwrap();
        assert!(beta.on_active_list);
        assert_eq!(beta.parent_pid, 100);
        assert_eq!(beta.image_path.as_deref(), Some("C:\\beta.exe"));
        assert_eq!(beta.exit_time, Some(0x4444));

        let hidden = analysis.hidden_processes();
        assert_eq!(hidden.len(), 1);
        assert_eq!(hidden[0].pid, 666);
        assert!(!hidden[0].on_active_list);
        assert_eq!(hidden[0].name, "evil.exe");
        assert_eq!(hidden[0].file_offset, Some(PROC_HIDDEN));

        let modules = analysis.modules();
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].name, "ntoskrnl.exe");
        assert_eq!(modules[0].base, 0xFFFF_F800_0001_0000);
        assert_eq!(modules[0].size, 0x5000);

        let summary = analysis.summary();
        assert!(summary.contains("Processes: 3 (1 hidden)"));
        assert!(summary.contains("Modules: 1"));
        assert!(summary.contains("alpha.exe"));
        assert!(summary.contains("Platform: windows"));
    }

    #[test]
    fn symbol_walk_translates_through_page_tables() {
        let table = parse_isf(WINDOWS_ISF).unwrap();
        let analysis =
            SymbolAnalysis::new(MemoryImage::parse(&virtual_windows_dump()).unwrap(), &table);
        assert_eq!(analysis.directory_table_base(), 0x1000);
        let processes = analysis.processes();
        assert_eq!(pids(&processes), vec![100, 200, 666]);

        let alpha = processes.iter().find(|process| process.pid == 100).unwrap();
        assert_eq!(alpha.address, PROC_A);
        assert_eq!(alpha.file_offset, Some(WINDOW_FILE + PROC_A));
        assert_eq!(alpha.image_path.as_deref(), Some("C:\\alpha.exe"));

        let hidden = analysis.hidden_processes();
        assert_eq!(hidden.len(), 1);
        assert_eq!(hidden[0].pid, 666);
        assert_eq!(hidden[0].file_offset, Some(WINDOW_FILE + PROC_HIDDEN));

        let modules = analysis.modules();
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].name, "ntoskrnl.exe");
    }

    #[test]
    fn missing_symbols_fall_back_to_the_symbol_less_scan() {
        let mut data = build_dump64(b"DU64", 2);
        put_u64(&mut data, 0x10, 0); // no directory table base
        put_u64(&mut data, 0x28, 0); // no active list head
        data[0x1FF4..0x1FF8].copy_from_slice(b"Proc");
        data[0x2000] = 3; // dispatcher type of the first heuristic layout
        put_u32(&mut data, 0x2000 + 0x180, 4242);
        put_u32(&mut data, 0x2000 + 0x290, 4);
        put_u64(&mut data, 0x2000 + 0x168, 0x1234);
        data[0x2000 + 0x2E0..0x2000 + 0x2E0 + 12].copy_from_slice(b"fallback.exe");
        let links = 0x2000 + 0x188;
        put_u64(&mut data, links, links as u64);
        put_u64(&mut data, links + 8, links as u64);

        let table = parse_isf(WINDOWS_ISF_NO_SYMBOLS).unwrap();
        let analysis = SymbolAnalysis::new(MemoryImage::parse(&data).unwrap(), &table);
        assert!(matches!(
            analysis.try_processes(),
            Err(SymbolAnalysisError::MissingSymbol(name)) if name == "PsActiveProcessHead"
        ));
        assert!(matches!(
            analysis.try_modules(),
            Err(SymbolAnalysisError::MissingSymbol(name)) if name == "PsLoadedModuleList"
        ));
        let processes = analysis.processes();
        assert!(processes.iter().any(|process| process.pid == 4242
            && process.name == "fallback.exe"
            && !process.on_active_list));
        assert_eq!(analysis.hidden_processes().len(), 1);
        assert!(analysis.modules().is_empty());
    }

    #[test]
    fn hostile_layouts_return_typed_errors_and_never_panic() {
        let data = raw_windows_dump();

        // A type without the list member.
        let table =
            parse_isf(&WINDOWS_ISF.replace("\"ActiveProcessLinks\"", "\"NopeLinks\"")).unwrap();
        let analysis = SymbolAnalysis::new(MemoryImage::parse(&data).unwrap(), &table);
        assert!(matches!(
            analysis.try_processes(),
            Err(SymbolAnalysisError::BadLayout { .. })
        ));
        let _ = analysis.processes();
        let _ = analysis.hidden_processes();
        let _ = analysis.modules();
        let _ = analysis.summary();

        // A member offset far past the image.
        let table =
            parse_isf(&WINDOWS_ISF.replace("\"offset\": 2048", "\"offset\": 268435456")).unwrap();
        let analysis = SymbolAnalysis::new(MemoryImage::parse(&data).unwrap(), &table);
        assert!(analysis.try_processes().is_err());
        let _ = analysis.processes();

        // A list that loops onto itself: the visited set stops the walk.
        let mut cyclic = data.clone();
        put_u64(&mut cyclic, (PROC_A + E_LINKS) as usize, PROC_A + E_LINKS);
        let table = parse_isf(WINDOWS_ISF).unwrap();
        let analysis = SymbolAnalysis::new(MemoryImage::parse(&cyclic).unwrap(), &table);
        let processes = analysis.processes();
        assert!(processes.iter().any(|process| process.pid == 100));
        assert!(processes.iter().any(|process| process.pid == 666));

        // A head pointer that points nowhere.
        let mut broken = data.clone();
        put_u64(&mut broken, HEAD as usize, u64::MAX);
        let analysis = SymbolAnalysis::new(MemoryImage::parse(&broken).unwrap(), &table);
        assert!(analysis.try_processes().is_err());
        let _ = analysis.processes();

        // Truncated images: every read is bounds-checked.
        for end in [0x800usize, 0x1000, 0x1800, 0x2000, 0x4000] {
            let analysis = SymbolAnalysis::new(MemoryImage::parse(&data[..end]).unwrap(), &table);
            let _ = analysis.try_processes();
            let _ = analysis.try_modules();
            let _ = analysis.processes();
            let _ = analysis.hidden_processes();
            let _ = analysis.modules();
            let _ = analysis.summary();
        }
    }

    // ------------------------------------------------------------- Linux

    const LINUX_ISF: &str = r#"
    {
      "metadata": {"linux": {"banner": "Linux version test", "architecture": "x86_64"}},
      "base_types": {
        "char": {"kind": "char", "size": 1, "signed": true, "endian": "little"},
        "int": {"kind": "int", "size": 4, "signed": true, "endian": "little"},
        "long": {"kind": "int", "size": 8, "signed": true, "endian": "little"},
        "unsigned long": {"kind": "int", "size": 8, "signed": false, "endian": "little"},
        "pointer": {"kind": "int", "size": 8, "signed": false, "endian": "little"}
      },
      "user_types": {
        "list_head": {"kind": "struct", "size": 16, "fields": {
          "next": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}, "offset": 0},
          "prev": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}, "offset": 64}
        }},
        "task_struct": {"kind": "struct", "size": 2048, "fields": {
          "tasks": {"type": {"kind": "struct", "name": "list_head"}, "offset": 128},
          "pid": {"type": {"kind": "base", "name": "int"}, "offset": 256},
          "comm": {"type": {"kind": "array", "subtype": {"kind": "base", "name": "char"}, "count": 16}, "offset": 384},
          "real_parent": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "task_struct"}}, "offset": 512},
          "start_time": {"type": {"kind": "base", "name": "unsigned long"}, "offset": 576},
          "mm": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "_mm_struct"}}, "offset": 640},
          "exit_time": {"type": {"kind": "base", "name": "long"}, "offset": 704}
        }},
        "_mm_struct": {"kind": "struct", "size": 64, "fields": {
          "exe_file": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "file"}}, "offset": 128}
        }},
        "file": {"kind": "struct", "size": 64, "fields": {
          "f_path": {"type": {"kind": "struct", "name": "path"}, "offset": 128}
        }},
        "path": {"kind": "struct", "size": 16, "fields": {
          "dentry": {"type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "dentry"}}, "offset": 64}
        }},
        "dentry": {"kind": "struct", "size": 64, "fields": {
          "d_name": {"type": {"kind": "struct", "name": "qstr"}, "offset": 256}
        }},
        "qstr": {"kind": "struct", "size": 16, "fields": {
          "name": {"type": {"kind": "pointer", "subtype": {"kind": "base", "name": "char"}}, "offset": 64}
        }},
        "module": {"kind": "struct", "size": 128, "fields": {
          "list": {"type": {"kind": "struct", "name": "list_head"}, "offset": 128},
          "name": {"type": {"kind": "array", "subtype": {"kind": "base", "name": "char"}, "count": 16}, "offset": 256},
          "core_layout": {"type": {"kind": "struct", "name": "module_layout"}, "offset": 512}
        }},
        "module_layout": {"kind": "struct", "size": 16, "fields": {
          "base": {"type": {"kind": "pointer", "subtype": {"kind": "base", "name": "char"}}, "offset": 0},
          "size": {"type": {"kind": "base", "name": "unsigned long"}, "offset": 64}
        }}
      },
      "symbols": {
        "init_task": {"address": 4096, "type": "task_struct"},
        "modules": {"address": 6144, "type": "list_head"}
      }
    }
    "#;

    fn build_linux_dump() -> Vec<u8> {
        let mut data = vec![0u8; 0x4000];
        // init_task at 0x1000, its tasks node at 0x1010.
        put_u32(&mut data, 0x1000 + 0x20, 0);
        data[0x1000 + 0x30..0x1000 + 0x38].copy_from_slice(b"swapper\0");
        put_u64(&mut data, 0x1000 + 0x40, 0x1000);
        put_u64(&mut data, 0x1010, 0x2010);
        put_u64(&mut data, 0x1018, 0x2810);
        // Task A at 0x2000.
        put_u32(&mut data, 0x2000 + 0x20, 1);
        data[0x2000 + 0x30..0x2000 + 0x35].copy_from_slice(b"init\0");
        put_u64(&mut data, 0x2000 + 0x40, 0x1000);
        put_u64(&mut data, 0x2000 + 0x48, 100);
        put_u64(&mut data, 0x2000 + 0x50, 0x3000);
        put_u64(&mut data, 0x2010, 0x2810);
        put_u64(&mut data, 0x2018, 0x1010);
        // Task B at 0x2800, a kernel thread that exited.
        put_u32(&mut data, 0x2800 + 0x20, 2);
        data[0x2800 + 0x30..0x2800 + 0x39].copy_from_slice(b"kthreadd\0");
        put_u64(&mut data, 0x2800 + 0x40, 0x2000);
        put_u64(&mut data, 0x2800 + 0x48, 200);
        put_u64(&mut data, 0x2800 + 0x58, 300);
        put_u64(&mut data, 0x2810, 0x1010);
        put_u64(&mut data, 0x2818, 0x2010);
        // A's mm, executable file and dentry path.
        put_u64(&mut data, 0x3000 + 0x10, 0x3200);
        put_u64(&mut data, 0x3200 + 0x10, 0x3210);
        put_u64(&mut data, 0x3210 + 0x08, 0x3300);
        put_u64(&mut data, 0x3300 + 0x20, 0x3320);
        put_u64(&mut data, 0x3320 + 0x08, 0x3400);
        data[0x3400..0x340B].copy_from_slice(b"/sbin/init\0");
        // The module list with one entry.
        put_u64(&mut data, 0x1800, 0x1910);
        put_u64(&mut data, 0x1808, 0x1910);
        put_u64(&mut data, 0x1910, 0x1800);
        put_u64(&mut data, 0x1918, 0x1800);
        data[0x1920..0x1928].copy_from_slice(b"testmod\0");
        put_u64(&mut data, 0x1940, 0x4000);
        put_u64(&mut data, 0x1948, 0x2000);
        data
    }

    #[test]
    fn symbol_walk_follows_the_linux_task_list() {
        let table = parse_isf(LINUX_ISF).unwrap();
        let analysis =
            SymbolAnalysis::new(MemoryImage::parse(&build_linux_dump()).unwrap(), &table);
        let processes = analysis.processes();
        assert_eq!(pids(&processes), vec![0, 1, 2]);

        let init = processes.iter().find(|process| process.pid == 1).unwrap();
        assert_eq!(init.name, "init");
        assert_eq!(init.parent_pid, 0);
        assert_eq!(init.create_time, Some(100));
        assert_eq!(init.image_path.as_deref(), Some("/sbin/init"));

        let thread = processes.iter().find(|process| process.pid == 2).unwrap();
        assert_eq!(thread.parent_pid, 1);
        assert_eq!(thread.exit_time, Some(300));
        assert_eq!(thread.image_path, None);

        let modules = analysis.modules();
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].name, "testmod");
        assert_eq!(modules[0].base, 0x4000);
        assert_eq!(modules[0].size, 0x2000);

        assert!(analysis.summary().contains("Platform: linux"));
    }

    // --------------------------------------------------------------- macOS

    const MAC_ISF: &str = r#"
    {
      "metadata": {"mac": {"banner": "Darwin test", "architecture": "arm64e"}},
      "base_types": {
        "pointer": {"kind": "int", "size": 8, "signed": false, "endian": "little"}
      },
      "symbols": {}
    }
    "#;

    const DYLD_BASE: u64 = 0x1_0000_0000;
    const DYLD_IMAGE: u64 = DYLD_BASE + 0x1000;
    const DYLD_SYMBOL: u64 = DYLD_IMAGE + 0x100;
    const DYLD_SECOND: u64 = DYLD_IMAGE + 0x200;
    const DYLD_IMAGE_PATH: &str = "/usr/lib/libdyldtest.dylib";

    /// A minimal dyld shared cache: one mapping, one image, and a
    /// classic local-symbol chunk with two defined symbols and one
    /// undefined import for the image at `DYLD_IMAGE`.
    fn build_dyld_cache() -> Vec<u8> {
        let mut data = vec![0u8; 0x400];
        data[..16].copy_from_slice(b"dyld_v1   arm64e");
        put_u32(&mut data, 0x10, 0x200); // mapping offset
        put_u32(&mut data, 0x14, 1); // mapping count
        put_u32(&mut data, 0x1C0, 0x220); // images offset (new field)
        put_u32(&mut data, 0x1C4, 1); // images count (new field)
        put_u64(&mut data, 0x48, 0x300); // local symbols offset
        put_u64(&mut data, 0x50, 0x100); // local symbols size

        // The one mapping: the whole file at DYLD_BASE.
        put_u64(&mut data, 0x200, DYLD_BASE);
        put_u64(&mut data, 0x208, 0x400);
        put_u64(&mut data, 0x210, 0);
        put_u32(&mut data, 0x218, 7);
        put_u32(&mut data, 0x21C, 5);

        // The one image, its header at DYLD_IMAGE.
        put_u64(&mut data, 0x220, DYLD_IMAGE);
        put_u32(&mut data, 0x220 + 24, 0x240);
        data[0x240..0x240 + DYLD_IMAGE_PATH.len()].copy_from_slice(DYLD_IMAGE_PATH.as_bytes());

        // The local-symbol chunk at 0x300.
        let strings = b"\0_dyld_symbol\0_dyld_second\0_undef_import\0";
        put_u32(&mut data, 0x300, 0x40); // nlist offset, within the chunk
        put_u32(&mut data, 0x304, 3); // nlist count
        put_u32(&mut data, 0x308, 0x80); // strings offset
        put_u32(&mut data, 0x30C, strings.len() as u32);
        put_u32(&mut data, 0x310, 0x18); // entries offset
        put_u32(&mut data, 0x314, 1); // entries count
        // Entry: the image's VM offset from the shared base, 3 nlists.
        put_u64(&mut data, 0x318, 0x1000);
        put_u32(&mut data, 0x320, 0);
        put_u32(&mut data, 0x324, 3);
        // nlist entries (16 bytes each): string index, type, sect, desc, value.
        let nlist = 0x340;
        put_u32(&mut data, nlist, 1);
        data[nlist + 4] = 0x0E; // N_SECT
        data[nlist + 5] = 1;
        put_u64(&mut data, nlist + 8, DYLD_SYMBOL);
        put_u32(&mut data, nlist + 16, 14);
        data[nlist + 20] = 0x0E;
        data[nlist + 21] = 1;
        put_u64(&mut data, nlist + 24, DYLD_SECOND);
        put_u32(&mut data, nlist + 32, 27);
        data[nlist + 36] = 0x01; // N_EXT | N_UNDF: an import, not a definition
        data[0x380..0x380 + strings.len()].copy_from_slice(strings);
        data
    }

    #[test]
    fn mac_dyld_symbols_resolve_by_name_and_address() {
        let cache = build_dyld_cache();
        let table = parse_isf(MAC_ISF).unwrap();
        let analysis = SymbolAnalysis::new(MemoryImage::parse(&cache).unwrap(), &table);

        let symbols = analysis.mac_symbols(&cache).unwrap();
        assert_eq!(symbols.len(), 2); // the undefined import is skipped
        assert_eq!(symbols[0].name, "_dyld_symbol");
        assert_eq!(symbols[0].address, DYLD_SYMBOL);
        assert_eq!(symbols[0].image_path.as_deref(), Some(DYLD_IMAGE_PATH));
        assert_eq!(symbols[0].image_address, Some(DYLD_IMAGE));
        assert_eq!(symbols[1].name, "_dyld_second");
        assert_eq!(symbols[1].address, DYLD_SECOND);

        let symbol = analysis
            .mac_symbol(&cache, "_dyld_symbol")
            .unwrap()
            .unwrap();
        assert_eq!(symbol.address, DYLD_SYMBOL);
        // The underscore Mach-O names carry may be omitted.
        assert_eq!(
            analysis.mac_symbol_address(&cache, "dyld_symbol").unwrap(),
            Some(DYLD_SYMBOL)
        );
        assert_eq!(analysis.mac_symbol(&cache, "_undef_import").unwrap(), None);
        assert_eq!(analysis.mac_symbol(&cache, "_missing").unwrap(), None);
        assert_eq!(
            analysis.mac_symbol_address(&cache, "_missing").unwrap(),
            None
        );

        // Address lookup takes the nearest defined symbol at or below it.
        assert_eq!(
            analysis
                .mac_symbol_for_address(&cache, DYLD_SYMBOL + 0x10)
                .unwrap()
                .unwrap()
                .name,
            "_dyld_symbol"
        );
        assert_eq!(
            analysis
                .mac_symbol_for_address(&cache, DYLD_SECOND)
                .unwrap()
                .unwrap()
                .name,
            "_dyld_second"
        );
        assert_eq!(
            analysis.mac_symbol_for_address(&cache, DYLD_BASE).unwrap(),
            None
        );
    }

    #[test]
    fn mac_dyld_corrupt_cache_returns_typed_error() {
        let cache = build_dyld_cache();
        let table = parse_isf(MAC_ISF).unwrap();
        let analysis = SymbolAnalysis::new(MemoryImage::parse(&cache).unwrap(), &table);

        // Bad magic, a truncated cache, and hostile header offsets all
        // come back as the typed dyld error, never a panic.
        assert!(matches!(
            analysis.mac_symbols(&[b'X'; 0x40]),
            Err(SymbolAnalysisError::DyldCache(_))
        ));
        assert!(matches!(
            analysis.mac_symbols(&cache[..0x100]),
            Err(SymbolAnalysisError::DyldCache(_))
        ));
        let mut hostile = cache.clone();
        put_u32(&mut hostile, 0x10, u32::MAX); // mapping offset
        assert!(matches!(
            analysis.mac_symbols(&hostile),
            Err(SymbolAnalysisError::DyldCache(_))
        ));
        let mut hostile = cache.clone();
        put_u64(&mut hostile, 0x48, u64::MAX); // local symbols offset
        assert!(matches!(
            analysis.mac_symbol(&hostile, "_dyld_symbol"),
            Err(SymbolAnalysisError::DyldCache(_))
        ));
        for end in (0..cache.len()).step_by(13) {
            let _ = analysis.mac_symbols(&cache[..end]);
            let _ = analysis.mac_symbol_for_address(&cache[..end], DYLD_SYMBOL);
        }

        // A non-macOS table may not drive dyld resolution.
        let windows = parse_isf(WINDOWS_ISF).unwrap();
        let windows_analysis = SymbolAnalysis::new(MemoryImage::parse(&cache).unwrap(), &windows);
        assert!(matches!(
            windows_analysis.mac_symbols(&cache),
            Err(SymbolAnalysisError::UnsupportedPlatform)
        ));
    }

    #[test]
    fn mac_modules_list_the_cache_images() {
        let cache = build_dyld_cache();
        let table = parse_isf(MAC_ISF).unwrap();
        let analysis = SymbolAnalysis::new(MemoryImage::parse(&cache).unwrap(), &table);

        // The XNU process walk itself is not implemented.
        assert!(matches!(
            analysis.try_processes(),
            Err(SymbolAnalysisError::UnsupportedPlatform)
        ));
        assert!(analysis.processes().is_empty());

        let modules = analysis.try_modules().unwrap();
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].name, DYLD_IMAGE_PATH);
        assert_eq!(modules[0].base, DYLD_IMAGE);
        assert_eq!(analysis.modules().len(), 1);
        assert!(analysis.summary().contains("Platform: mac"));
        assert!(analysis.summary().contains("Modules: 1"));
    }
}
