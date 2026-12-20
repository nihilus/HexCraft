//! Tests for the macOS Unified Log (tracev3) parser.
//!
//! No real `.tracev3` files are available on this machine, so the fixtures are
//! built byte by byte: a genuine header chunk (from Mandiant's published
//! `macos-unifiedlogs` test data), a hand-built catalog, chunk sets in both
//! stored and LZ4 form, firehose entries with their data items, and UUID text
//! and shared-cache strings files.

use hexcraft::macos_log::{
    Catalog, FILE_SIGNATURE, LogHeader, LogLevel, MAX_MESSAGE_BYTES, StringCache, UnifiedLog,
    UnifiedLogError,
};

// ---------------------------------------------------------------------------
// Shared fixture values
// ---------------------------------------------------------------------------

const MAIN_UUID: [u8; 16] = [0x11; 16];
const DSC_UUID: [u8; 16] = [0x22; 16];
const FIRST_PROC_ID: u64 = 0x1234_5678_9abc_def0;
const SECOND_PROC_ID: u32 = 0x0102_0304;
const PID: u32 = 4242;
const SUBSYSTEM_ID: u16 = 7;
const SUBSYSTEM: &str = "com.example.subsystem";
const CATEGORY: &str = "example-category";
const IMAGE_PATH: &str = "/usr/libexec/example";

/// Continuous time recorded by the header fixture.
const HEADER_CONTINUOUS: u64 = 139_417_370_585_359;
/// Wall-clock seconds recorded by the header fixture.
const HEADER_WALLCLOCK: u64 = 1_645_401_904;

/// A real header chunk (224 bytes: 16-byte preamble and 208-byte header).
const HEADER_CHUNK: &[u8] = &[
    0, 16, 0, 0, 17, 0, 0, 0, 208, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 15, 105, 217, 162,
    204, 126, 0, 0, 48, 215, 18, 98, 0, 0, 0, 0, 203, 138, 9, 0, 44, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0,
    0, 0, 97, 0, 0, 8, 0, 0, 0, 6, 112, 124, 198, 169, 153, 1, 0, 1, 97, 0, 0, 56, 0, 0, 0, 7, 0,
    0, 0, 8, 0, 0, 0, 50, 49, 65, 53, 53, 57, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 77, 97, 99, 66, 111,
    111, 107, 80, 114, 111, 49, 54, 44, 49, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    2, 97, 0, 0, 24, 0, 0, 0, 195, 32, 184, 206, 151, 250, 77, 165, 159, 49, 125, 57, 46, 56, 156,
    234, 85, 0, 0, 0, 0, 0, 0, 0, 3, 97, 0, 0, 48, 0, 0, 0, 47, 118, 97, 114, 47, 100, 98, 47, 116,
    105, 109, 101, 122, 111, 110, 101, 47, 122, 111, 110, 101, 105, 110, 102, 111, 47, 65, 109,
    101, 114, 105, 99, 97, 47, 78, 101, 119, 95, 89, 111, 114, 107, 0, 0, 0, 0, 0, 0,
];

/// A real firehose chunk with three activity records (0x6001, 168 bytes:
/// a 16-byte preamble and 152 bytes of data), also from Mandiant's test data.
const FIREHOSE_ACTIVITY_CHUNK: &[u8] = &[
    1, 96, 0, 0, 0, 0, 0, 0, 152, 0, 0, 0, 0, 0, 0, 0, 133, 16, 0, 0, 0, 0, 0, 0, 157, 38, 0, 0, 0,
    0, 0, 0, 136, 0, 0, 16, 0, 0, 0, 2, 42, 188, 25, 14, 104, 4, 0, 0, 2, 1, 4, 0, 240, 243, 53, 0,
    176, 232, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 12, 0, 176, 249, 0, 0, 0, 0, 0, 128, 163, 133,
    51, 0, 0, 0, 0, 0, 2, 1, 4, 0, 32, 250, 53, 0, 177, 232, 0, 0, 0, 0, 0, 0, 209, 67, 85, 0, 16,
    0, 12, 0, 177, 249, 0, 0, 0, 0, 0, 128, 237, 115, 51, 0, 0, 0, 0, 0, 2, 1, 4, 0, 48, 57, 126,
    0, 179, 232, 0, 0, 0, 0, 0, 0, 40, 101, 197, 1, 16, 0, 12, 0, 178, 249, 0, 0, 0, 0, 0, 128,
    105, 67, 61, 0, 0, 0, 0, 0,
];

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

/// One chunk: 16-byte preamble, the data, and 8-byte alignment padding.
fn chunk(tag: u32, subtag: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&subtag.to_le_bytes());
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    out
}

/// Catalog chunk data with one process and one subsystem entry.
fn catalog_data() -> Vec<u8> {
    let mut strings = Vec::new();
    let subsystem_offset = 0u16;
    strings.extend_from_slice(SUBSYSTEM.as_bytes());
    strings.push(0);
    let category_offset = strings.len() as u16;
    strings.extend_from_slice(CATEGORY.as_bytes());
    strings.push(0);

    let uuid_count = 2usize;
    let subsystem_strings_offset = (uuid_count * 16) as u16;
    let process_offset = subsystem_strings_offset + strings.len() as u16;

    let mut process = Vec::new();
    process.extend_from_slice(&0u16.to_le_bytes()); // index
    process.extend_from_slice(&0u16.to_le_bytes()); // unknown
    process.extend_from_slice(&0u16.to_le_bytes()); // main UUID index
    process.extend_from_slice(&1u16.to_le_bytes()); // dsc UUID index
    process.extend_from_slice(&FIRST_PROC_ID.to_le_bytes());
    process.extend_from_slice(&SECOND_PROC_ID.to_le_bytes());
    process.extend_from_slice(&PID.to_le_bytes());
    process.extend_from_slice(&501u32.to_le_bytes()); // euid
    process.extend_from_slice(&0u32.to_le_bytes()); // persona
    process.extend_from_slice(&1u32.to_le_bytes()); // UUID info count
    process.extend_from_slice(&0u32.to_le_bytes()); // unknown
    process.extend_from_slice(&0x1_0000u32.to_le_bytes()); // image size
    process.extend_from_slice(&0u32.to_le_bytes()); // unknown
    process.extend_from_slice(&0u16.to_le_bytes()); // UUID index
    process.extend_from_slice(&0x1000_0000u32.to_le_bytes()); // load address low
    process.extend_from_slice(&0u16.to_le_bytes()); // load address high
    process.extend_from_slice(&1u32.to_le_bytes()); // subsystem count
    process.extend_from_slice(&0u32.to_le_bytes()); // unknown
    process.extend_from_slice(&SUBSYSTEM_ID.to_le_bytes());
    process.extend_from_slice(&subsystem_offset.to_le_bytes());
    process.extend_from_slice(&category_offset.to_le_bytes());
    while process.len() % 8 != 0 {
        process.push(0);
    }

    let subchunks_offset = process_offset + process.len() as u16;

    let mut data = Vec::new();
    data.extend_from_slice(&subsystem_strings_offset.to_le_bytes());
    data.extend_from_slice(&process_offset.to_le_bytes());
    data.extend_from_slice(&1u16.to_le_bytes()); // process count
    data.extend_from_slice(&subchunks_offset.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes()); // sub-chunk count
    data.extend_from_slice(&0u16.to_le_bytes()); // persona offset
    data.extend_from_slice(&0u16.to_le_bytes()); // persona count
    data.extend_from_slice(&0u16.to_le_bytes()); // unknown
    data.extend_from_slice(&0u64.to_le_bytes()); // earliest firehose timestamp
    data.extend_from_slice(&MAIN_UUID);
    data.extend_from_slice(&DSC_UUID);
    data.extend_from_slice(&strings);
    data.extend_from_slice(&process);
    data
}

/// One data item of a firehose entry.
enum TestItem<'a> {
    Number { width: u8, value: i64 },
    Text(&'a str),
    Binary(&'a [u8]),
}

/// The items data of a tracepoint: unknown, count, item headers, values.
fn items_data(entries: &[TestItem<'_>]) -> Vec<u8> {
    let mut headers = Vec::new();
    let mut values = Vec::new();
    headers.push(0u8); // unknown
    headers.push(entries.len() as u8);
    for item in entries {
        match item {
            TestItem::Number { width, value } => {
                headers.push(0x02);
                headers.push(*width);
                headers.extend_from_slice(
                    value
                        .to_le_bytes()
                        .get(..usize::from(*width))
                        .unwrap_or_default(),
                );
            }
            TestItem::Text(text) => {
                headers.push(0x20);
                headers.push(4);
                headers.extend_from_slice(&0u16.to_le_bytes()); // value offset
                headers.extend_from_slice(&((text.len() + 1) as u16).to_le_bytes());
                values.extend_from_slice(text.as_bytes());
                values.push(0);
            }
            TestItem::Binary(bytes) => {
                headers.push(0x30);
                headers.push(4);
                headers.extend_from_slice(&0u16.to_le_bytes());
                headers.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                values.extend_from_slice(bytes);
            }
        }
    }
    headers.extend_from_slice(&values);
    headers
}

/// One firehose tracepoint header and body.
fn firehose_entry(
    record_type: u8,
    log_type: u8,
    flags: u16,
    format_location: u32,
    delta: u64,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(record_type);
    out.push(log_type);
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&format_location.to_le_bytes());
    out.extend_from_slice(&0xabcdu64.to_le_bytes()); // thread
    out.extend_from_slice(&(delta as u32).to_le_bytes());
    out.extend_from_slice(&((delta >> 32) as u16).to_le_bytes());
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// A firehose chunk holding `entries`, each padded to 8 bytes.
fn firehose_chunk(base_continuous_time: u64, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut public = Vec::new();
    for entry in entries {
        public.extend_from_slice(entry);
        let data_size = u16::from_le_bytes([entry[22], entry[23]]) as usize;
        let padding = (8 - data_size % 8) % 8;
        public.extend(std::iter::repeat_n(0u8, padding));
    }
    let mut data = Vec::new();
    data.extend_from_slice(&FIRST_PROC_ID.to_le_bytes());
    data.extend_from_slice(&SECOND_PROC_ID.to_le_bytes());
    data.push(0); // ttl
    data.push(0); // collapsed
    data.extend_from_slice(&[0, 0]);
    data.extend_from_slice(&((16 + public.len()) as u16).to_le_bytes());
    data.extend_from_slice(&0x1000u16.to_le_bytes()); // no private data
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&base_continuous_time.to_le_bytes());
    data.extend_from_slice(&public);
    chunk(0x6001, 0, &data)
}

/// A chunk set with one stored block holding `payload`.
fn chunkset_stored(payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(b"bv4-");
    data.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    data.extend_from_slice(payload);
    data.extend_from_slice(b"bv4$");
    chunk(0x600d, 0, &data)
}

/// An LZ4 block made only of literals: the token, extension bytes and data.
fn lz4_literal_block(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let length = data.len();
    if length < 15 {
        out.push((length as u8) << 4);
    } else {
        out.push(0xf0);
        let mut remaining = length - 15;
        while remaining >= 255 {
            out.push(255);
            remaining -= 255;
        }
        out.push(remaining as u8);
    }
    out.extend_from_slice(data);
    out
}

/// A chunk set with one LZ4 (`bv41`) block holding `payload`.
fn chunkset_lz4(payload: &[u8]) -> Vec<u8> {
    let block = lz4_literal_block(payload);
    let mut data = Vec::new();
    data.extend_from_slice(b"bv41");
    data.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    data.extend_from_slice(&(block.len() as u32).to_le_bytes());
    data.extend_from_slice(&block);
    data.extend_from_slice(b"bv4$");
    chunk(0x600d, 0, &data)
}

/// A header chunk followed by a catalog and a chunk set.
fn log_with_chunkset(chunkset: &[u8]) -> Vec<u8> {
    let mut out = HEADER_CHUNK.to_vec();
    out.extend_from_slice(&chunk(0x600b, 0, &catalog_data()));
    out.extend_from_slice(chunkset);
    out
}

/// The body of a log (non-activity) tracepoint.
fn log_body(subsystem: bool, data_ref: Option<u32>, items: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x00ab_cdefu32.to_le_bytes()); // sender pc
    if subsystem {
        body.extend_from_slice(&SUBSYSTEM_ID.to_le_bytes());
    }
    if let Some(reference) = data_ref {
        body.extend_from_slice(&reference.to_le_bytes());
    }
    body.extend_from_slice(items);
    body
}

/// A complete log with one firehose log entry in a stored chunk set.
fn log_with_entry(
    flags: u16,
    format_location: u32,
    log_type: u8,
    items: &[TestItem<'_>],
) -> Vec<u8> {
    let body = log_body(flags & 0x200 != 0, None, &items_data(items));
    let entry = firehose_entry(0x04, log_type, flags, format_location, 250_000_000, &body);
    let firehose = firehose_chunk(HEADER_CONTINUOUS + 1_000_000_000, &[entry]);
    log_with_chunkset(&chunkset_stored(&firehose))
}

/// A UUID text file whose single range holds `format` and whose footer ends
/// with `image_path`.
fn uuidtext(format: &str, image_path: &str) -> Vec<u8> {
    let mut text = Vec::new();
    text.extend_from_slice(format.as_bytes());
    text.push(0);
    let entry_size = text.len() as u32;
    text.extend_from_slice(image_path.as_bytes());
    text.push(0);

    let mut data = Vec::new();
    data.extend_from_slice(&0x6677_8899u32.to_le_bytes());
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes()); // entry count
    data.extend_from_slice(&0u32.to_le_bytes()); // range start
    data.extend_from_slice(&entry_size.to_le_bytes());
    data.extend_from_slice(&text);
    data
}

fn string_cache(format: &str) -> StringCache {
    let mut cache = StringCache::new();
    cache
        .add_uuidtext(MAIN_UUID, &uuidtext(format, IMAGE_PATH))
        .unwrap();
    cache
}

/// A version 2 shared-cache strings file with one range and one UUID.
fn dsc(format: &str, library_path: &str) -> Vec<u8> {
    let mut format_bytes = format.as_bytes().to_vec();
    format_bytes.push(0);
    let strings_offset = 16 + 24 + 32;
    let path_offset = strings_offset + format_bytes.len();

    let mut data = Vec::new();
    data.extend_from_slice(b"hcsd");
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes()); // range count
    data.extend_from_slice(&1u32.to_le_bytes()); // UUID count
    data.extend_from_slice(&0u64.to_le_bytes()); // range offset
    data.extend_from_slice(&(strings_offset as u32).to_le_bytes());
    data.extend_from_slice(&(format_bytes.len() as u32).to_le_bytes());
    data.extend_from_slice(&0u64.to_le_bytes()); // UUID index
    data.extend_from_slice(&0u64.to_le_bytes()); // text offset
    data.extend_from_slice(&(format_bytes.len() as u32).to_le_bytes());
    data.extend_from_slice(&DSC_UUID);
    data.extend_from_slice(&(path_offset as u32).to_le_bytes());
    data.extend_from_slice(&format_bytes);
    data.extend_from_slice(library_path.as_bytes());
    data.push(0);
    data
}

fn oversize_chunk(data_ref: u32, entries: &[TestItem<'_>]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&FIRST_PROC_ID.to_le_bytes());
    data.extend_from_slice(&SECOND_PROC_ID.to_le_bytes());
    data.push(0); // ttl
    data.extend_from_slice(&[0, 0, 0]);
    data.extend_from_slice(&(HEADER_CONTINUOUS + 1_000_000_000).to_le_bytes());
    data.extend_from_slice(&data_ref.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes()); // data size
    data.extend_from_slice(&0u16.to_le_bytes()); // private size
    data.extend_from_slice(&items_data(entries));
    chunk(0x6002, 0, &data)
}

fn state_dump_chunk(title: &str) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&FIRST_PROC_ID.to_le_bytes());
    data.extend_from_slice(&SECOND_PROC_ID.to_le_bytes());
    data.push(0); // ttl
    data.extend_from_slice(&[0, 0, 0]);
    data.extend_from_slice(&(HEADER_CONTINUOUS + 2_000_000_000).to_le_bytes());
    data.extend_from_slice(&0u64.to_le_bytes()); // activity
    data.extend_from_slice(&MAIN_UUID); // sender
    data.extend_from_slice(&1u32.to_le_bytes()); // data type
    data.extend_from_slice(&4u32.to_le_bytes()); // data size
    data.extend_from_slice(&[0u8; 64]); // decoder library
    data.extend_from_slice(&[0u8; 64]); // decoder type
    let mut title_bytes = title.as_bytes().to_vec();
    title_bytes.resize(64, 0);
    data.extend_from_slice(&title_bytes);
    data.extend_from_slice(&[1, 2, 3, 4]); // state data
    chunk(0x6003, 0, &data)
}

fn simple_dump_chunk(subsystem: &str, message: &str) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&FIRST_PROC_ID.to_le_bytes());
    data.extend_from_slice(&SECOND_PROC_ID.to_le_bytes());
    data.push(0); // ttl
    data.push(0x01); // info
    data.extend_from_slice(&[0, 0]);
    data.extend_from_slice(&(HEADER_CONTINUOUS + 3_000_000_000).to_le_bytes());
    data.extend_from_slice(&0u64.to_le_bytes()); // thread
    data.extend_from_slice(&0u64.to_le_bytes()); // load address
    data.extend_from_slice(&MAIN_UUID);
    data.extend_from_slice(&DSC_UUID);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&((subsystem.len() + 1) as u32).to_le_bytes());
    data.extend_from_slice(&((message.len() + 1) as u32).to_le_bytes());
    data.extend_from_slice(subsystem.as_bytes());
    data.push(0);
    data.extend_from_slice(message.as_bytes());
    data.push(0);
    chunk(0x6004, 0, &data)
}

/// CRC-32 (IEEE) for gzip, written out so the fixture does not share the
/// parser's implementation.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A gzip member with one stored DEFLATE block.
fn gzip(data: &[u8]) -> Vec<u8> {
    assert!(data.len() <= 0xffff);
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    out.push(0x01); // final stored block
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

#[test]
fn header_fixture_is_a_header_chunk() {
    assert_eq!(HEADER_CHUNK.len(), 224);
    assert!(HEADER_CHUNK.starts_with(&FILE_SIGNATURE));
    let log = UnifiedLog::parse(HEADER_CHUNK).unwrap();
    assert!(log.entries().is_empty());
    let header = log.header();
    assert_eq!(header.version, 0x11);
    assert_eq!(header.timebase_numerator, 1);
    assert_eq!(header.timebase_denominator, 1);
    assert_eq!(header.continuous_time, HEADER_CONTINUOUS);
    assert_eq!(header.wallclock_seconds, HEADER_WALLCLOCK as u32);
    assert_eq!(header.timezone_bias_minutes, 300);
    assert!(!header.daylight_savings);
    assert_eq!(header.build_version, "21A559");
    assert_eq!(header.hardware_model, "MacBookPro16,1");
    assert_eq!(header.logd_pid, 85);
    assert_eq!(header.logd_exit_status, 0);
    assert_eq!(
        header.timezone_path,
        "/var/db/timezone/zoneinfo/America/New_York"
    );
    assert_eq!(header.timezone_name(), "New_York");
    assert_eq!(
        header.boot_uuid_string(),
        "C320B8CE-97FA-4DA5-9F31-7D392E389CEA"
    );
}

#[test]
fn continuous_time_converts_to_unix_nanoseconds() {
    let header = LogHeader::parse(&HEADER_CHUNK[16..]).unwrap();
    assert_eq!(
        header.unix_ns(header.continuous_time),
        HEADER_WALLCLOCK * 1_000_000_000
    );
    assert_eq!(
        header.unix_ns(header.continuous_time + 1_500_000_000),
        HEADER_WALLCLOCK * 1_000_000_000 + 1_500_000_000
    );
    // Times before the recorded start convert backwards, not around.
    assert_eq!(
        header.unix_ns(header.continuous_time - 1_000_000_000),
        HEADER_WALLCLOCK * 1_000_000_000 - 1_000_000_000
    );
    // A time before the epoch clamps to 0 instead of wrapping.
    let at_epoch = LogHeader {
        continuous_time: 100,
        ..LogHeader::default()
    };
    assert_eq!(at_epoch.unix_ns(0), 0);
}

#[test]
fn apple_silicon_timebase_converts_ticks() {
    let header = LogHeader {
        timebase_numerator: 125,
        timebase_denominator: 3,
        continuous_time: 1_000,
        wallclock_seconds: 10,
        ..LogHeader::default()
    };
    // 24 ticks at 125/3 ns per tick is exactly 1000 ns.
    assert_eq!(header.unix_ns(1_024), 10_000_000_000 + 1_000);
    // A zero denominator is treated as 1 instead of dividing by zero.
    let broken = LogHeader {
        timebase_denominator: 0,
        ..header.clone()
    };
    assert_eq!(broken.unix_ns(1_024), 10_000_000_000 + 24 * 125);
}

#[test]
fn header_alone_has_no_entries() {
    let log = UnifiedLog::parse(HEADER_CHUNK).unwrap();
    assert!(log.is_empty());
    assert!(log.to_text().is_empty());
    assert!(log.to_jsonl().is_empty());
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

#[test]
fn catalog_parses_processes_and_subsystems() {
    let catalog = Catalog::parse(&catalog_data()).unwrap();
    assert_eq!(catalog.uuids(), &[MAIN_UUID, DSC_UUID]);
    assert_eq!(catalog.processes().len(), 1);
    let process = catalog.process(FIRST_PROC_ID, SECOND_PROC_ID).unwrap();
    assert_eq!(process.pid, PID);
    assert_eq!(process.euid, 501);
    assert_eq!(process.main_uuid, Some(MAIN_UUID));
    assert_eq!(process.dsc_uuid, Some(DSC_UUID));
    assert_eq!(process.uuid_infos.len(), 1);
    assert_eq!(process.uuid_infos[0].uuid, Some(MAIN_UUID));
    assert_eq!(process.uuid_infos[0].load_address, 0x1000_0000);
    assert_eq!(
        catalog.subsystem(FIRST_PROC_ID, SECOND_PROC_ID, SUBSYSTEM_ID),
        (SUBSYSTEM.to_string(), CATEGORY.to_string())
    );
    assert_eq!(
        catalog.subsystem(FIRST_PROC_ID, SECOND_PROC_ID, 99),
        (String::new(), String::new())
    );
    assert!(catalog.process(0, 0).is_none());
}

#[test]
fn catalog_rejects_offsets_outside_the_chunk() {
    let mut data = catalog_data();
    // The subsystem strings offset must be a multiple of 16.
    data[0..2].copy_from_slice(&15u16.to_le_bytes());
    assert!(matches!(
        Catalog::parse(&data),
        Err(UnifiedLogError::BadCatalog { .. })
    ));

    let mut data = catalog_data();
    // The process table cannot start before the subsystem strings.
    data[2..4].copy_from_slice(&0u16.to_le_bytes());
    assert!(matches!(
        Catalog::parse(&data),
        Err(UnifiedLogError::BadCatalog { .. })
    ));
}

#[test]
fn catalog_tolerates_a_bad_subsystem_string_offset() {
    let mut data = catalog_data();
    // The subsystem entry's string offset now points past the string table:
    // that name is empty, not an error, and the category is still read.
    let entry_start = data.len() - 8;
    data[entry_start + 2..entry_start + 4].copy_from_slice(&60_000u16.to_le_bytes());
    let catalog = Catalog::parse(&data).unwrap();
    assert_eq!(
        catalog.subsystem(FIRST_PROC_ID, SECOND_PROC_ID, SUBSYSTEM_ID),
        (String::new(), CATEGORY.to_string())
    );
}

// ---------------------------------------------------------------------------
// String cache
// ---------------------------------------------------------------------------

#[test]
fn uuidtext_cache_resolves_format_strings() {
    let cache = string_cache("hello %d");
    assert_eq!(cache.lookup(&MAIN_UUID, 0), Some("hello %d"));
    assert_eq!(cache.lookup(&MAIN_UUID, 6), Some("%d"));
    assert_eq!(cache.lookup(&MAIN_UUID, 1000), None);
    assert_eq!(cache.image_path(&MAIN_UUID), Some(IMAGE_PATH));
    assert_eq!(cache.lookup(&DSC_UUID, 0), None);
    assert!(!cache.is_empty());
    assert_eq!(cache.uuidtext_count(), 1);
}

#[test]
fn dsc_cache_resolves_format_strings() {
    let mut cache = StringCache::new();
    cache
        .add_dsc(
            DSC_UUID,
            &dsc("shared %s", "/usr/lib/system/libexample.dylib"),
        )
        .unwrap();
    assert_eq!(cache.lookup(&DSC_UUID, 0), Some("shared %s"));
    assert_eq!(cache.lookup(&DSC_UUID, 7), Some("%s"));
    assert_eq!(cache.lookup(&DSC_UUID, 0xffff), None);
    assert_eq!(
        cache.dsc_library_path(&DSC_UUID, 0),
        Some("/usr/lib/system/libexample.dylib")
    );
    assert_eq!(cache.dsc_count(), 1);
}

#[test]
fn string_cache_rejects_bad_files() {
    let mut cache = StringCache::new();
    assert!(matches!(
        cache.add_uuidtext(MAIN_UUID, b"nope"),
        Err(UnifiedLogError::BadString { .. })
    ));
    assert!(matches!(
        cache.add_dsc(DSC_UUID, b"nope"),
        Err(UnifiedLogError::BadString { .. })
    ));
    // A corrupted entry count cannot force a huge allocation or a long loop.
    let mut data = uuidtext("x", "/y");
    data[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(cache.add_uuidtext(MAIN_UUID, &data).is_err());
    assert!(cache.is_empty());
}

// ---------------------------------------------------------------------------
// Firehose entries
// ---------------------------------------------------------------------------

#[test]
fn parses_entries_with_substitutions() {
    let format = "value=%d name=%s hex=0x%x";
    let log = log_with_entry(
        0x202,
        0,
        0x10,
        &[
            TestItem::Number {
                width: 4,
                value: -5,
            },
            TestItem::Text("abc"),
            TestItem::Number {
                width: 2,
                value: 0xbeef,
            },
        ],
    );
    let parsed = UnifiedLog::parse_with_strings(&log, &string_cache(format)).unwrap();
    assert_eq!(parsed.len(), 1);
    let entry = &parsed.entries()[0];
    assert_eq!(
        entry.timestamp,
        HEADER_WALLCLOCK * 1_000_000_000 + 1_250_000_000
    );
    assert_eq!(entry.subsystem, SUBSYSTEM);
    assert_eq!(entry.category, CATEGORY);
    assert_eq!(entry.process, "example");
    assert_eq!(entry.level, LogLevel::Error);
    assert_eq!(entry.message, "value=-5 name=abc hex=0xbeef");
}

#[test]
fn without_strings_the_reference_is_reported() {
    let log = log_with_entry(
        0x202,
        0x1234,
        0x01,
        &[
            TestItem::Number {
                width: 4,
                value: 42,
            },
            TestItem::Text("abc"),
        ],
    );
    let parsed = UnifiedLog::parse(&log).unwrap();
    let entry = &parsed.entries()[0];
    assert_eq!(entry.process, format!("pid:{PID}"));
    assert!(entry.message.starts_with("<unresolved format 0x00001234>"));
    assert!(entry.message.contains("42"));
    assert!(entry.message.contains("\"abc\""));
}

#[test]
fn dynamic_format_uses_the_first_string() {
    let log = log_with_entry(0x02, 0x8000_0005, 0x00, &[TestItem::Text("dynamic text")]);
    let parsed = UnifiedLog::parse(&log).unwrap();
    assert_eq!(parsed.entries()[0].message, "dynamic text");
}

#[test]
fn binary_values_fall_back_to_a_hexdump() {
    let log = log_with_entry(
        0x02,
        0,
        0x02,
        &[TestItem::Binary(&[0xde, 0xad, 0xbe, 0xef])],
    );
    let parsed = UnifiedLog::parse_with_strings(&log, &string_cache("%P")).unwrap();
    let message = &parsed.entries()[0].message;
    assert!(message.contains("de ad be ef"), "message: {message:?}");
    assert!(message.contains("|....|"), "message: {message:?}");
}

#[test]
fn shared_cache_formatter_uses_dsc() {
    let mut cache = StringCache::new();
    cache
        .add_dsc(
            DSC_UUID,
            &dsc("dsc says %s", "/usr/lib/system/libexample.dylib"),
        )
        .unwrap();
    // Formatter type 4 (shared cache) and a subsystem.
    let log = log_with_entry(0x204, 0, 0x01, &[TestItem::Text("hi")]);
    let parsed = UnifiedLog::parse_with_strings(&log, &cache).unwrap();
    assert_eq!(parsed.entries()[0].message, "dsc says hi");
}

#[test]
fn activity_records_are_skipped() {
    let mut out = HEADER_CHUNK.to_vec();
    out.extend_from_slice(FIREHOSE_ACTIVITY_CHUNK);
    let parsed = UnifiedLog::parse(&out).unwrap();
    assert!(parsed.entries().is_empty());
}

#[test]
fn loss_records_report_the_lost_count() {
    let mut body = Vec::new();
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&17u64.to_le_bytes());
    let entry = firehose_entry(0x07, 0x10, 0, 0, 5, &body);
    let firehose = firehose_chunk(HEADER_CONTINUOUS + 1_000_000_000, &[entry]);
    let log = log_with_chunkset(&chunkset_stored(&firehose));
    let parsed = UnifiedLog::parse(&log).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed.entries()[0].message, "17 messages lost");
}

// ---------------------------------------------------------------------------
// Chunk sets
// ---------------------------------------------------------------------------

#[test]
fn lz4_chunk_set_is_decompressed() {
    let body = log_body(
        true,
        None,
        &items_data(&[TestItem::Number { width: 8, value: 9 }]),
    );
    let entry = firehose_entry(0x04, 0x02, 0x202, 0, 0, &body);
    let firehose = firehose_chunk(HEADER_CONTINUOUS, &[entry]);
    let log = log_with_chunkset(&chunkset_lz4(&firehose));
    let parsed = UnifiedLog::parse(&log).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed.entries()[0].subsystem, SUBSYSTEM);
}

#[test]
fn multiple_chunk_set_blocks_are_concatenated() {
    let body = log_body(
        true,
        None,
        &items_data(&[TestItem::Number { width: 4, value: 3 }]),
    );
    let entry = firehose_entry(0x04, 0x02, 0x202, 0, 0, &body);
    let firehose = firehose_chunk(HEADER_CONTINUOUS, &[entry]);
    let (first, second) = firehose.split_at(firehose.len() / 2);

    let mut data = Vec::new();
    for part in [first, second] {
        let block = lz4_literal_block(part);
        data.extend_from_slice(b"bv41");
        data.extend_from_slice(&(part.len() as u32).to_le_bytes());
        data.extend_from_slice(&(block.len() as u32).to_le_bytes());
        data.extend_from_slice(&block);
    }
    data.extend_from_slice(b"bv4$");
    let log = log_with_chunkset(&chunk(0x600d, 0, &data));
    let parsed = UnifiedLog::parse(&log).unwrap();
    assert_eq!(parsed.len(), 1);
}

#[test]
fn chunk_set_with_unknown_marker_is_an_error() {
    let log = log_with_chunkset(&chunk(0x600d, 0, b"XXXX"));
    assert!(matches!(
        UnifiedLog::parse(&log),
        Err(UnifiedLogError::BadChunk { .. })
    ));
}

#[test]
fn chunk_set_with_oversized_block_is_refused() {
    let mut data = Vec::new();
    data.extend_from_slice(b"bv41");
    data.extend_from_slice(&u32::MAX.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    let log = log_with_chunkset(&chunk(0x600d, 0, &data));
    assert!(matches!(
        UnifiedLog::parse(&log),
        Err(UnifiedLogError::TooLarge { .. })
    ));
}

// ---------------------------------------------------------------------------
// gzip
// ---------------------------------------------------------------------------

#[test]
fn gzip_wrapped_log_is_inflated() {
    let log = log_with_entry(0x02, 0x8000_0000, 0x00, &[TestItem::Text("wrapped")]);
    let compressed = gzip(&log);
    let parsed = UnifiedLog::parse(&compressed).unwrap();
    assert_eq!(parsed.entries()[0].message, "wrapped");
}

#[test]
fn broken_gzip_is_a_typed_error() {
    let mut data = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    data.extend_from_slice(b"not deflate");
    assert!(matches!(
        UnifiedLog::parse(&data),
        Err(UnifiedLogError::Gzip(_))
    ));
}

// ---------------------------------------------------------------------------
// Oversize, state dump and simple dump
// ---------------------------------------------------------------------------

#[test]
fn oversize_items_are_appended_even_when_later() {
    let body = log_body(true, Some(9), &items_data(&[]));
    let entry = firehose_entry(0x04, 0x01, 0x202 | 0x800, 0, 0, &body);
    let firehose = firehose_chunk(HEADER_CONTINUOUS, &[entry]);

    // The oversize record comes after the entry that references it.
    let mut payload = firehose;
    payload.extend_from_slice(&oversize_chunk(9, &[TestItem::Text("oversized value")]));
    let log = log_with_chunkset(&chunkset_stored(&payload));

    let parsed = UnifiedLog::parse_with_strings(&log, &string_cache("%s")).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed.entries()[0].message, "oversized value");
}

#[test]
fn missing_oversize_reference_is_reported() {
    let body = log_body(false, Some(77), &items_data(&[]));
    let entry = firehose_entry(0x04, 0x01, 0x02 | 0x800, 0, 0, &body);
    let firehose = firehose_chunk(HEADER_CONTINUOUS, &[entry]);
    let log = log_with_chunkset(&chunkset_stored(&firehose));
    let parsed = UnifiedLog::parse_with_strings(&log, &string_cache("no arguments")).unwrap();
    assert_eq!(
        parsed.entries()[0].message,
        "no arguments <oversize 0x0000004d not found>"
    );
}

#[test]
fn state_dump_becomes_an_entry() {
    let mut log = HEADER_CHUNK.to_vec();
    log.extend_from_slice(&chunk(0x600b, 0, &catalog_data()));
    log.extend_from_slice(&state_dump_chunk("my state"));
    let parsed = UnifiedLog::parse(&log).unwrap();
    assert_eq!(parsed.len(), 1);
    let entry = &parsed.entries()[0];
    assert_eq!(entry.message, "my state");
    assert_eq!(entry.category, "statedump");
    assert_eq!(entry.process, format!("pid:{PID}"));
    assert_eq!(
        entry.timestamp,
        HEADER_WALLCLOCK * 1_000_000_000 + 2_000_000_000
    );
}

#[test]
fn simple_dump_becomes_an_entry() {
    let mut log = HEADER_CHUNK.to_vec();
    log.extend_from_slice(&simple_dump_chunk("com.example.simple", "simple message"));
    let parsed = UnifiedLog::parse(&log).unwrap();
    assert_eq!(parsed.len(), 1);
    let entry = &parsed.entries()[0];
    assert_eq!(entry.subsystem, "com.example.simple");
    assert_eq!(entry.message, "simple message");
    assert_eq!(entry.level, LogLevel::Info);
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

#[test]
fn text_and_jsonl_outputs() {
    let log = log_with_entry(
        0x202,
        0,
        0x11,
        &[
            TestItem::Text("x\"y\\z\nw"),
            TestItem::Number { width: 4, value: 7 },
        ],
    );
    let parsed = UnifiedLog::parse_with_strings(&log, &string_cache("first %s then %d")).unwrap();
    let entry = &parsed.entries()[0];
    assert_eq!(entry.message, "first x\"y\\z\nw then 7");

    let text = parsed.to_text();
    assert!(text.contains("Fault"));
    assert!(text.contains(SUBSYSTEM));
    assert!(text.contains("first x"));

    let jsonl = parsed.to_jsonl();
    assert!(jsonl.ends_with('\n'));
    // The message's newline is escaped: only the line's own newline remains.
    assert_eq!(jsonl.matches('\n').count(), 1);
    assert!(jsonl.contains("\\n"));
    assert!(jsonl.contains("\\\""));
    assert!(jsonl.contains("\\\\"));
    assert!(jsonl.contains("\"subsystem\":\"com.example.subsystem\""));
    assert!(jsonl.contains(&format!(
        "\"timestamp\":{}",
        HEADER_WALLCLOCK * 1_000_000_000 + 1_250_000_000
    )));
}

#[test]
fn messages_are_capped() {
    let format = "%999999999d";
    let log = log_with_entry(0x02, 0, 0x00, &[TestItem::Number { width: 4, value: 1 }]);
    let parsed = UnifiedLog::parse_with_strings(&log, &string_cache(format)).unwrap();
    assert_eq!(parsed.entries()[0].message.len(), MAX_MESSAGE_BYTES);
}

#[test]
fn log_levels_map_from_the_raw_byte() {
    assert_eq!(LogLevel::from_raw(0x00), LogLevel::Default);
    assert_eq!(LogLevel::from_raw(0x01), LogLevel::Info);
    assert_eq!(LogLevel::from_raw(0x02), LogLevel::Debug);
    assert_eq!(LogLevel::from_raw(0x10), LogLevel::Error);
    assert_eq!(LogLevel::from_raw(0x11), LogLevel::Fault);
    assert_eq!(LogLevel::from_raw(0x42), LogLevel::Signpost);
    assert_eq!(LogLevel::from_raw(0xc1), LogLevel::Signpost);
    assert_eq!(LogLevel::from_raw(0x99), LogLevel::Other(0x99));
    assert_eq!(LogLevel::Other(0x99).raw(), 0x99);
    assert_eq!(LogLevel::Fault.label(), "Fault");
    assert_eq!(LogLevel::Fault.to_string(), "Fault");
}

// ---------------------------------------------------------------------------
// Hostile and truncated input
// ---------------------------------------------------------------------------

#[test]
fn bad_inputs_are_typed_errors() {
    assert!(matches!(
        UnifiedLog::parse(&[]),
        Err(UnifiedLogError::TooShort { .. })
    ));
    assert!(matches!(
        UnifiedLog::parse(&[0u8; 8]),
        Err(UnifiedLogError::TooShort { .. })
    ));
    assert!(matches!(
        UnifiedLog::parse(b"not a tracev3 file at all"),
        Err(UnifiedLogError::BadSignature)
    ));

    // A chunk that claims to be enormous.
    let mut data = Vec::new();
    data.extend_from_slice(&0x1000u32.to_le_bytes());
    data.extend_from_slice(&0x11u32.to_le_bytes());
    data.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        UnifiedLog::parse(&data),
        Err(UnifiedLogError::TooLarge { .. })
    ));

    // A chunk that extends past the end.
    let mut data = Vec::new();
    data.extend_from_slice(&0x1000u32.to_le_bytes());
    data.extend_from_slice(&0x11u32.to_le_bytes());
    data.extend_from_slice(&1000u64.to_le_bytes());
    data.extend_from_slice(&[0u8; 32]);
    assert!(matches!(
        UnifiedLog::parse(&data),
        Err(UnifiedLogError::BadChunk { .. })
    ));
}

#[test]
fn unknown_chunks_are_skipped_with_a_warning() {
    let mut log = HEADER_CHUNK.to_vec();
    log.extend_from_slice(&chunk(0x7000, 3, b"future chunk"));
    let parsed = UnifiedLog::parse(&log).unwrap();
    assert!(parsed.is_empty());
    assert_eq!(parsed.warnings().len(), 1);
    assert!(parsed.warnings()[0].contains("0x7000"));
}

#[test]
fn truncated_firehose_entries_are_skipped() {
    let mut data = Vec::new();
    data.extend_from_slice(&FIRST_PROC_ID.to_le_bytes());
    data.extend_from_slice(&SECOND_PROC_ID.to_le_bytes());
    data.push(0);
    data.push(0);
    data.extend_from_slice(&[0, 0]);
    data.extend_from_slice(&64u16.to_le_bytes());
    data.extend_from_slice(&0x1000u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&HEADER_CONTINUOUS.to_le_bytes());
    // An entry header that declares more body than the chunk holds.
    data.extend_from_slice(&[
        0x04, 0x10, 0x02, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0x00,
    ]);
    let mut log = HEADER_CHUNK.to_vec();
    log.extend_from_slice(&chunk(0x6001, 0, &data));
    let parsed = UnifiedLog::parse(&log).unwrap();
    assert!(parsed.is_empty());
    assert!(!parsed.warnings().is_empty());
}

#[test]
fn hostile_item_counts_do_not_panic() {
    // A count of 255 with almost no item data: parsing stops at the end.
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_le_bytes()); // pc
    body.extend_from_slice(&[0, 0xff, 0x20, 4, 0, 0, 16, 0]);
    let entry = firehose_entry(0x04, 0x10, 0x02, 0, 0, &body);
    let firehose = firehose_chunk(HEADER_CONTINUOUS, &[entry]);
    let log = log_with_chunkset(&chunkset_stored(&firehose));
    let parsed = UnifiedLog::parse(&log).unwrap();
    assert_eq!(parsed.len(), 1);
}

#[test]
fn every_prefix_is_handled() {
    let log = log_with_entry(
        0x202,
        0,
        0x10,
        &[
            TestItem::Number { width: 4, value: 1 },
            TestItem::Text("prefix"),
        ],
    );
    let cache = string_cache("%d %s");
    for end in 0..=log.len() {
        let _ = UnifiedLog::parse(&log[..end]);
        let _ = UnifiedLog::parse_with_strings(&log[..end], &cache);
    }
}

#[test]
fn corrupted_bytes_are_handled() {
    let log = log_with_entry(0x202, 0, 0x10, &[TestItem::Number { width: 4, value: 1 }]);
    for position in 0..log.len().min(512) {
        for flip in [0x01u8, 0x80, 0xff] {
            let mut corrupted = log.clone();
            corrupted[position] ^= flip;
            let _ = UnifiedLog::parse(&corrupted);
        }
    }
}

#[test]
fn star_precision_consumes_argument() {
    let cache = string_cache("value=%.*s end");
    let log_bytes = log_with_entry(
        0x202,
        0,
        0x10,
        &[
            TestItem::Number { width: 4, value: 3 },
            TestItem::Text("hello"),
        ],
    );
    let log = UnifiedLog::parse_with_strings(&log_bytes, &cache).unwrap();
    assert_eq!(log.entries()[0].message, "value=hel end");
}
