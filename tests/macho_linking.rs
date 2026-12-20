//! Static libraries and the linking data of Mach-O images. The samples are
//! described in `tests/data/macho/README.md`.

use hexcraft::ar::Archive;
use hexcraft::dyld_cache::DyldCache;
use hexcraft::img4::{self, Compression, Img4Error};
use hexcraft::macho::MachO;
use hexcraft::macho_linking::{bindings, exports, relocations};

const OBJECT: &[u8] = include_bytes!("data/macho/lib-arm64.o");
const DYLIB: &[u8] = include_bytes!("data/macho/libadd.dylib");
const CHAINED: &[u8] = include_bytes!("data/macho/libext.dylib");
const OPCODES: &[u8] = include_bytes!("data/macho/libext-x86.dylib");
const GNU_ARCHIVE: &[u8] = include_bytes!("data/macho/libadd.a");
const BSD_ARCHIVE: &[u8] = include_bytes!("data/macho/libadd-bsd.a");
const FAT: &[u8] = include_bytes!("data/macho/fat.o");
const FAT_LIBRARY: &[u8] = include_bytes!("data/macho/fat.a");

fn thin_exports(bytes: &[u8]) -> Vec<(String, u64)> {
    let file = MachO::parse(bytes).unwrap();
    let mut found: Vec<(String, u64)> = exports(file.thin(0).unwrap())
        .unwrap()
        .into_iter()
        .map(|export| (export.name, export.address))
        .collect();
    found.sort();
    found
}

/// `(address, symbol, library)` of every binding.
fn thin_bindings(bytes: &[u8]) -> Vec<(u64, String, String)> {
    let file = MachO::parse(bytes).unwrap();
    let mut found: Vec<(u64, String, String)> = bindings(file.thin(0).unwrap())
        .unwrap()
        .into_iter()
        .map(|binding| (binding.address, binding.symbol, binding.library))
        .collect();
    found.sort();
    found
}

#[test]
fn export_trie() {
    assert_eq!(
        thin_exports(DYLIB),
        [("_add".into(), 0x320), ("_counter".into(), 0x4000)]
    );
    assert_eq!(
        thin_exports(CHAINED),
        [("_call".into(), 0x408), ("_pointer".into(), 0x8000)]
    );
    assert!(thin_exports(OBJECT).is_empty());
}

#[test]
fn chained_fixups() {
    let flat = |address, symbol: &str| (address, symbol.to_string(), "flat-namespace".to_string());
    assert_eq!(
        thin_bindings(CHAINED),
        [
            flat(0x4000, "_shared_value"),
            flat(0x4008, "_outside"),
            flat(0x8000, "_outside"),
        ]
    );
}

#[test]
fn bind_opcodes() {
    let found = thin_bindings(OPCODES);
    let names: Vec<(u64, &str)> = found
        .iter()
        .map(|(address, symbol, _)| (*address, symbol.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            (0x2000, "_shared_value"),
            (0x2008, "dyld_stub_binder"),
            (0x3000, "_outside"),
            (0x3008, "_outside"),
        ]
    );
}

#[test]
fn object_relocations() {
    let file = MachO::parse(OBJECT).unwrap();
    let thin = file.thin(0).unwrap();
    let text = thin
        .sections()
        .iter()
        .find(|s| s.sectname == "__text")
        .unwrap();
    let found: Vec<(u32, &str, bool, String)> = relocations(thin, text)
        .into_iter()
        .map(|r| (r.address, r.kind, r.pc_relative, r.target))
        .collect();
    assert_eq!(
        found,
        [
            (4, "PAGEOFF12", false, "_counter".to_string()),
            (0, "PAGE21", true, "_counter".to_string()),
        ]
    );
}

#[test]
fn archives_in_both_dialects() {
    for bytes in [GNU_ARCHIVE, BSD_ARCHIVE] {
        let archive = Archive::parse(bytes).unwrap();
        let members: Vec<(&str, usize)> = archive
            .members
            .iter()
            .map(|member| (member.name.as_str(), member.data.len()))
            .collect();
        assert_eq!(members, [("lib-arm64.o", 704), ("main-arm64.o", 544)]);
        let first = &archive.members[0];
        assert_eq!(&bytes[first.data.clone()], OBJECT);
    }
}

#[test]
fn disassembles_code_sections() {
    let file = MachO::parse(DYLIB).unwrap();
    let thin = file.thin(0).unwrap();
    let text = &thin.sections()[0];
    assert!(text.is_code());
    let listing = thin.disassemble(text, 100);
    assert_eq!(listing.len(), 7);
    assert_eq!(
        (listing[0].address, listing[0].mnemonic.as_str()),
        (0x320, "nop")
    );
    assert_eq!(listing[6].mnemonic, "ret");
    assert_eq!(thin.file_offset(0x320), Some(0x320));
    assert_eq!(thin.file_offset(u64::MAX), None);
}

#[test]
fn universal_static_library() {
    let slices = MachO::fat_table(FAT_LIBRARY).unwrap().unwrap();
    let ranges: Vec<_> = slices.iter().map(|slice| slice.range.clone()).collect();
    assert_eq!(ranges, [48..976, 976..1872]);
    for range in ranges {
        let archive = Archive::parse(&FAT_LIBRARY[range]).unwrap();
        assert_eq!(archive.members.len(), 1);
    }
    assert_eq!(MachO::fat_table(OBJECT), Ok(None));
    let described = hexcraft::filetype::identify(FAT_LIBRARY).description;
    assert_eq!(
        described,
        "Mach-O universal static library with 2 architectures"
    );
    let described = hexcraft::filetype::identify(GNU_ARCHIVE).description;
    assert_eq!(described, "ar archive (static library)");
}

#[test]
fn parser_tree_follows_containers() {
    let roots = hexcraft::app::parser_tree(FAT_LIBRARY);
    let universal = &roots[0];
    assert_eq!(universal.label, "Universal file (2 slices)");
    let library = &universal.children[1].children[0];
    assert_eq!(library.label, "Static library (1 members)");
    let object = &library.children[0].children[0];
    assert_eq!(object.label, "Mach-O ARM64 OBJECT");
    // Offsets are positions in the whole document.
    let text = &object.children[0].children[0];
    assert_eq!(text.label, "__TEXT,__text");
    let offset = text.offset.unwrap();
    assert_eq!(&FAT_LIBRARY[offset..offset + 4], &OBJECT[488..492]);
}

const COMPLZSS: &[u8] = include_bytes!("data/macho/kernelcache.complzss");
const IM4P: &[u8] = include_bytes!("data/macho/kernelcache.im4p");
const IMG4: &[u8] = include_bytes!("data/macho/kernelcache.img4");
const ENCRYPTED: &[u8] = include_bytes!("data/macho/encrypted.im4p");
const CACHE: &[u8] = include_bytes!("data/macho/dyld_shared_cache_arm64e");

#[test]
fn compressed_kernelcaches_unpack() {
    for (bytes, container, compression) in [
        (COMPLZSS, None, Compression::Lzss),
        (IM4P, Some("IM4P"), Compression::Lzfse),
        (IMG4, Some("IMG4"), Compression::Lzss),
    ] {
        let image = img4::parse(bytes).unwrap();
        assert_eq!(
            (image.container, image.compression),
            (container, compression)
        );
        assert_eq!(image.unpack().unwrap(), DYLIB, "{container:?}");
    }
    let image = img4::parse(IM4P).unwrap();
    assert_eq!(
        (image.kind.as_str(), image.description.as_str()),
        ("krnl", "test kernel")
    );
    let described = hexcraft::filetype::identify(IM4P).description;
    assert_eq!(described, "Apple IM4P krnl image, LZFSE compressed");
}

#[test]
fn encrypted_payloads_are_reported() {
    let image = img4::parse(ENCRYPTED).unwrap();
    assert!(image.encrypted);
    assert_eq!(image.unpack(), Err(Img4Error::Encrypted));
    assert_eq!(img4::parse(OBJECT), None);
}

#[test]
fn a_wrong_checksum_is_refused() {
    let mut damaged = COMPLZSS.to_vec();
    damaged[8] ^= 1;
    let image = img4::parse(&damaged).unwrap();
    assert!(matches!(image.unpack(), Err(Img4Error::Corrupt(_))));
}

#[test]
fn dyld_shared_cache_lists_its_images() {
    let cache = DyldCache::parse(CACHE).unwrap();
    assert_eq!(cache.architecture, "arm64e");
    assert_eq!(cache.mappings.len(), 1);
    assert_eq!(cache.images.len(), 1);
    assert_eq!(cache.images[0].path, "/usr/lib/libadd.dylib");
    assert_eq!(cache.images[0].offset, Some(0x1000));
    let described = hexcraft::filetype::identify(CACHE).description;
    assert_eq!(described, "dyld shared cache (arm64e), 1 images");
    let roots = hexcraft::app::parser_tree(CACHE);
    let image = &roots[0].children[1].children[0];
    assert_eq!(image.label, "/usr/lib/libadd.dylib");
    assert_eq!(image.offset, Some(0x1000));
}

#[test]
fn damaged_files_never_panic() {
    for sample in [
        OBJECT,
        DYLIB,
        CHAINED,
        OPCODES,
        GNU_ARCHIVE,
        BSD_ARCHIVE,
        FAT,
        FAT_LIBRARY,
        COMPLZSS,
        IM4P,
        IMG4,
        CACHE,
    ] {
        let mut state = 0x9e37_79b9_u64;
        for round in 0..3000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let mut damaged = sample.to_vec();
            // Alternate between the headers and the linking data at the end.
            let span = damaged.len().min(2048);
            let at = (state >> 33) as usize % span;
            let at = if round % 2 == 0 {
                at
            } else {
                damaged.len() - 1 - at
            };
            damaged[at] ^= (state >> 7) as u8 | 1;
            let _ = Archive::parse(&damaged);
            let _ = DyldCache::parse(&damaged);
            if let Some(image) = img4::parse(&damaged) {
                let _ = image.unpack();
            }
            let _ = hexcraft::app::parser_tree(&damaged);
            let Ok(file) = MachO::parse(&damaged) else {
                continue;
            };
            if let Some(thin) = file.thin(0) {
                let _ = exports(thin);
                let _ = bindings(thin);
                for section in thin.sections() {
                    let _ = relocations(thin, section);
                }
            }
        }
    }
}

fn ar_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = format!("{name:<16}{:<32}{:<10}`\n", "0", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(2), b'\n');
    out
}

#[test]
fn microsoft_import_libraries() {
    let mut library = b"!<arch>\n".to_vec();
    library.extend(ar_member("/", b"symbols"));
    library.extend(ar_member("/<XFGHASHMAP>/", b"hashes"));
    library.extend(ar_member(
        "//",
        b"first-long-name.obj\0second-long-name.obj\0",
    ));
    library.extend(ar_member("/0", b"one"));
    library.extend(ar_member("/20", b"two"));
    library.extend(ar_member("short.obj/", b"three"));
    let archive = Archive::parse(&library).unwrap();
    let names: Vec<&str> = archive.members.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(
        names,
        ["first-long-name.obj", "second-long-name.obj", "short.obj"]
    );
}

/// Members that all name one long line must not multiply it.
#[test]
fn a_member_name_has_a_limit() {
    let mut library = b"!<arch>\n".to_vec();
    library.extend(ar_member("//", &[b'x'; 1 << 20]));
    library.extend(ar_member("/0", b""));
    let archive = Archive::parse(&library).unwrap();
    assert_eq!(archive.members[0].name.len(), 4096);
}

fn read_u32(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

/// Where the load command `kind` of a 64-bit image starts.
fn command_offset(image: &[u8], kind: usize) -> usize {
    let mut at = 32;
    while read_u32(image, at) != kind {
        at += read_u32(image, at + 4);
    }
    at
}

/// `CHAINED` with its last pointer in the ARM64E format.
fn arm64e_pointer(value: u64) -> Vec<u8> {
    let mut image = CHAINED.to_vec();
    let fixups = read_u32(&image, command_offset(&image, 0x8000_0034) + 8);
    let starts = fixups + read_u32(&image, fixups + 4);
    let segments = read_u32(&image, starts);
    let offsets: Vec<usize> = (0..segments)
        .map(|index| read_u32(&image, starts + 4 + 4 * index))
        .filter(|&offset| offset != 0)
        .collect();
    // Only the last segment with pointers keeps its chain.
    for index in 0..segments {
        let at = starts + 4 + 4 * index;
        if read_u32(&image, at) != *offsets.last().unwrap() {
            image[at..at + 4].fill(0);
        }
    }
    let segment = starts + offsets.last().unwrap();
    image[segment + 6..segment + 8].copy_from_slice(&1u16.to_le_bytes());
    let address = 0x8000;
    let file = MachO::parse(CHAINED).unwrap();
    let pointer = file.thin(0).unwrap().file_offset(address).unwrap() as usize;
    image[pointer..pointer + 8].copy_from_slice(&value.to_le_bytes());
    image
}

#[test]
fn arm64e_binds_carry_a_signed_addend() {
    let addend_of = |value: u64| {
        let image = arm64e_pointer(value);
        let file = MachO::parse(&image).unwrap();
        let found = bindings(file.thin(0).unwrap()).unwrap();
        assert_eq!(found.len(), 1);
        found[0].addend
    };
    const BIND: u64 = 1 << 62;
    const AUTHENTICATED: u64 = 1 << 63;
    assert_eq!(addend_of(BIND), 0);
    assert_eq!(addend_of(BIND | 0x10 << 32), 0x10);
    assert_eq!(addend_of(BIND | 0x7_FFF8 << 32), -8);
    // The bits of a signed pointer hold its key and diversity instead.
    assert_eq!(addend_of(AUTHENTICATED | BIND | 0x1234 << 32), 0);
}

/// `OPCODES` with `data` appended as the table at `field` of the dyld info.
fn with_dyld_table(field: usize, data: &[u8]) -> Vec<u8> {
    let mut image = OPCODES.to_vec();
    let command = command_offset(&image, 0x8000_0022);
    let start = image.len() as u32;
    image[command + field..command + field + 4].copy_from_slice(&start.to_le_bytes());
    image[command + field + 4..command + field + 8]
        .copy_from_slice(&(data.len() as u32).to_le_bytes());
    image.extend_from_slice(data);
    image
}

#[test]
fn a_repeated_long_symbol_is_refused() {
    let mut opcodes = vec![0x40];
    opcodes.extend_from_slice(&[b's'; 4000]);
    // End of the name, segment 1, then 100,000 binds 8 bytes apart.
    opcodes.extend_from_slice(&[0, 0x71, 0, 0xC0, 0xA0, 0x8D, 0x06, 0]);
    let image = with_dyld_table(16, &opcodes);
    let file = MachO::parse(&image).unwrap();
    assert!(bindings(file.thin(0).unwrap()).is_err());
}

#[test]
fn long_export_names_are_refused() {
    let uleb = |value: usize| {
        [
            value as u8 | 0x80,
            (value >> 7) as u8 | 0x80,
            (value >> 14) as u8,
        ]
    };
    const FANOUT: usize = 200;
    // The root leads over one long edge to a node with 200 children, each
    // with 200 leaves.
    let mut trie = vec![0, 1];
    trie.extend_from_slice(&[b'e'; 4000]);
    trie.push(0);
    let middle = trie.len() + 3;
    trie.extend_from_slice(&uleb(middle));
    let inner = middle + 2 + FANOUT * 5;
    let inner_bytes = 2 + FANOUT * 5;
    let leaves = inner + FANOUT * inner_bytes;
    trie.extend_from_slice(&[0, FANOUT as u8]);
    for child in 0..FANOUT {
        trie.extend_from_slice(b"a\0");
        trie.extend_from_slice(&uleb(inner + child * inner_bytes));
    }
    for child in 0..FANOUT {
        trie.extend_from_slice(&[0, FANOUT as u8]);
        for leaf in 0..FANOUT {
            trie.extend_from_slice(b"b\0");
            trie.extend_from_slice(&uleb(leaves + (child * FANOUT + leaf) * 2));
        }
    }
    trie.resize(leaves + FANOUT * FANOUT * 2, 0);
    let image = with_dyld_table(40, &trie);
    let file = MachO::parse(&image).unwrap();
    assert!(exports(file.thin(0).unwrap()).is_err());
}

#[test]
fn a_symbol_name_has_a_limit() {
    let mut image = OBJECT.to_vec();
    let command = command_offset(&image, 2);
    let start = image.len() as u32;
    image[command + 16..command + 20].copy_from_slice(&start.to_le_bytes());
    image[command + 20..command + 24].copy_from_slice(&(1u32 << 20).to_le_bytes());
    image.resize(image.len() + (1 << 20), b'n');
    let file = MachO::parse(&image).unwrap();
    let symbols = file.thin(0).unwrap().symbols();
    assert!(symbols.iter().any(|symbol| symbol.name.len() == 4096));
    assert!(symbols.iter().all(|symbol| symbol.name.len() <= 4096));
}
