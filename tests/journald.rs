//! Integration tests for the systemd journal parser.
//!
//! Fixtures are real journal files assembled byte by byte (both the classic
//! and the compact layout, keyed and unkeyed hashes), so every structure the
//! parser reads is exercised: header, hash tables, data, fields, entries,
//! entry arrays and tags.

use std::fs;

use hexcraft::journald::*;

#[path = "common/temp_dir_named.rs"]
mod temp_dir_named;
use temp_dir_named::temp_dir_named as temp_dir;

// ---------------------------------------------------------------------------
// Reference hashes
// ---------------------------------------------------------------------------

#[test]
fn jenkins_hash_matches_lookup3() {
    // Values produced by the reference lookup3 hashlittle2() with seed 0,
    // combined as (pc << 32) | pb like journal files do.
    assert_eq!(jenkins_hash64(b""), 0xdead_beef_dead_beef);
    assert_eq!(jenkins_hash64(b"MESSAGE=hello"), 0x87dd_eff2_fd1b_d06d);
    assert_eq!(jenkins_hash64(b"_PID=1234"), 0x99c8_8996_107d_8cc1);
    assert_eq!(
        jenkins_hash64(b"The quick brown fox jumps over the lazy dog"),
        0x64a2_cd46_627c_4e79
    );
    assert_eq!(
        jenkins_hash64(b"_BOOT_ID=6c7c6013a26343b29e964691ff25d04c"),
        0x0e73_e8f3_5be0_e811
    );
}

#[test]
fn siphash_matches_reference_vectors() {
    // SipHash-2-4 reference vectors: key 000102...0f, input 00 01 .. n-1.
    let key: [u8; 16] = core::array::from_fn(|i| i as u8);
    let expected = [
        0x726f_db47_dd0e_0e31u64,
        0x74f8_39c5_93dc_67fd,
        0x0d6c_8009_d9a9_4f5a,
        0x8567_6696_d7fb_7e2d,
        0xcf27_94e0_2771_87b7,
        0x1876_5564_cd99_a68d,
        0xcbc9_466e_58fe_e3ce,
        0xab02_00f5_8b01_d137,
        0x93f5_f579_9a93_2462,
        0x9e00_82df_0ba9_e4b0,
        0x7a5d_bbc5_94dd_b9f3,
        0xf4b3_2f46_226b_ada7,
        0x751e_8fbc_860e_e5fb,
        0x14ea_5627_c084_3d90,
        0xf723_ca90_8e7a_f2ee,
    ];
    let input: Vec<u8> = (0..15u8).collect();
    for (len, want) in expected.iter().enumerate() {
        assert_eq!(siphash24(&input[..len], &key), *want, "length {len}");
    }
}

// ---------------------------------------------------------------------------
// Fixture builder
// ---------------------------------------------------------------------------

const FILE_ID: Id128 = Id128([0x11; 16]);
const SEQNUM_ID: Id128 = Id128([0x22; 16]);
const BOOT_ID: Id128 = Id128([0x42; 16]);

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn append_object(bytes: &mut Vec<u8>, kind: ObjectType, flags: u8, body: &[u8]) -> u64 {
    let offset = bytes.len() as u64;
    bytes.push(kind.as_u8().expect("known object type"));
    bytes.push(flags);
    bytes.extend_from_slice(&[0u8; 6]);
    bytes.extend_from_slice(&((16 + body.len()) as u64).to_le_bytes());
    bytes.extend_from_slice(body);
    while !bytes.len().is_multiple_of(8) {
        bytes.push(0);
    }
    offset
}

fn append_raw_object(bytes: &mut Vec<u8>, raw_type: u8, flags: u8, body: &[u8]) -> u64 {
    let offset = bytes.len() as u64;
    bytes.push(raw_type);
    bytes.push(flags);
    bytes.extend_from_slice(&[0u8; 6]);
    bytes.extend_from_slice(&((16 + body.len()) as u64).to_le_bytes());
    bytes.extend_from_slice(body);
    while !bytes.len().is_multiple_of(8) {
        bytes.push(0);
    }
    offset
}

struct DataRecord {
    offset: u64,
    payload: Vec<u8>,
    hash: u64,
    entries: Vec<u64>,
}

struct FieldRecord {
    offset: u64,
    name: String,
    hash: u64,
}

struct Builder {
    bytes: Vec<u8>,
    compact: bool,
    keyed: bool,
    file_id: Id128,
    seqnum_id: Id128,
    data_table_offset: u64,
    data_table_size: u64,
    field_table_offset: u64,
    field_table_size: u64,
    data: Vec<DataRecord>,
    fields: Vec<FieldRecord>,
    entries: Vec<u64>,
    arrays: Vec<(u64, usize)>,
    entry_array_offset: u64,
    last_offset: u64,
    n_objects: u64,
    n_tags: u64,
    head_seqnum: u64,
    tail_seqnum: u64,
    head_realtime: u64,
    tail_realtime: u64,
    tail_monotonic: u64,
}

impl Builder {
    fn new(compact: bool, keyed: bool) -> Self {
        let mut bytes = vec![0u8; HEADER_SIZE_CURRENT];
        let data_buckets = 8u64;
        let field_buckets = 4u64;
        let data_object = append_object(
            &mut bytes,
            ObjectType::DataHashTable,
            0,
            &vec![0u8; (data_buckets * HASH_ITEM_SIZE as u64) as usize],
        );
        let field_object = append_object(
            &mut bytes,
            ObjectType::FieldHashTable,
            0,
            &vec![0u8; (field_buckets * HASH_ITEM_SIZE as u64) as usize],
        );
        Self {
            bytes,
            compact,
            keyed,
            file_id: FILE_ID,
            seqnum_id: SEQNUM_ID,
            data_table_offset: data_object + 16,
            data_table_size: data_buckets * HASH_ITEM_SIZE as u64,
            field_table_offset: field_object + 16,
            field_table_size: field_buckets * HASH_ITEM_SIZE as u64,
            data: Vec::new(),
            fields: Vec::new(),
            entries: Vec::new(),
            arrays: Vec::new(),
            entry_array_offset: 0,
            last_offset: field_object,
            n_objects: 2,
            n_tags: 0,
            head_seqnum: 0,
            tail_seqnum: 0,
            head_realtime: 0,
            tail_realtime: 0,
            tail_monotonic: 0,
        }
    }

    fn hash(&self, data: &[u8]) -> u64 {
        if self.keyed {
            siphash24(data, &self.file_id.0)
        } else {
            jenkins_hash64(data)
        }
    }

    fn add_data(&mut self, payload: &[u8]) -> u64 {
        self.add_data_with(payload, 0, None)
    }

    fn add_data_with(&mut self, payload: &[u8], flags: u8, stored: Option<&[u8]>) -> u64 {
        let hash = self.hash(payload);
        let mut body = Vec::new();
        body.extend_from_slice(&hash.to_le_bytes());
        body.extend_from_slice(&[0u8; 40]); // next hash, next field, entry, entry array, n_entries
        if self.compact {
            body.extend_from_slice(&[0u8; 8]); // tail entry array offset and count
        }
        body.extend_from_slice(stored.unwrap_or(payload));
        let offset = append_object(&mut self.bytes, ObjectType::Data, flags, &body);
        self.data.push(DataRecord {
            offset,
            payload: payload.to_vec(),
            hash,
            entries: Vec::new(),
        });
        self.n_objects += 1;
        self.last_offset = offset;
        offset
    }

    fn add_field(&mut self, name: &str) -> u64 {
        let hash = self.hash(name.as_bytes());
        let mut body = Vec::new();
        body.extend_from_slice(&hash.to_le_bytes());
        body.extend_from_slice(&[0u8; 16]); // next hash, head data
        body.extend_from_slice(name.as_bytes());
        let offset = append_object(&mut self.bytes, ObjectType::Field, 0, &body);
        self.fields.push(FieldRecord {
            offset,
            name: name.to_string(),
            hash,
        });
        self.n_objects += 1;
        self.last_offset = offset;
        offset
    }

    fn add_entry(&mut self, seqnum: u64, realtime: u64, monotonic: u64, items: &[u64]) -> u64 {
        let mut xor_hash = 0u64;
        for item in items {
            if let Some(record) = self.data.iter().find(|record| record.offset == *item) {
                xor_hash ^= jenkins_hash64(&record.payload);
            }
        }
        let mut body = Vec::new();
        body.extend_from_slice(&seqnum.to_le_bytes());
        body.extend_from_slice(&realtime.to_le_bytes());
        body.extend_from_slice(&monotonic.to_le_bytes());
        body.extend_from_slice(&BOOT_ID.0);
        body.extend_from_slice(&xor_hash.to_le_bytes());
        for item in items {
            if self.compact {
                body.extend_from_slice(&(*item as u32).to_le_bytes());
            } else {
                body.extend_from_slice(&item.to_le_bytes());
                let hash = self
                    .data
                    .iter()
                    .find(|record| record.offset == *item)
                    .map(|record| record.hash)
                    .unwrap_or(0);
                body.extend_from_slice(&hash.to_le_bytes());
            }
        }
        let offset = append_object(&mut self.bytes, ObjectType::Entry, 0, &body);
        for item in items {
            if let Some(record) = self.data.iter_mut().find(|record| record.offset == *item) {
                record.entries.push(offset);
            }
        }
        self.entries.push(offset);
        self.n_objects += 1;
        self.last_offset = offset;
        if self.head_seqnum == 0 || seqnum < self.head_seqnum {
            self.head_seqnum = seqnum;
            self.head_realtime = realtime;
        }
        if seqnum >= self.tail_seqnum {
            self.tail_seqnum = seqnum;
            self.tail_realtime = realtime;
            self.tail_monotonic = monotonic;
        }
        offset
    }

    fn add_entry_array(&mut self, items: &[u64], next: u64) -> u64 {
        let mut body = Vec::new();
        body.extend_from_slice(&next.to_le_bytes());
        for item in items {
            if self.compact {
                body.extend_from_slice(&(*item as u32).to_le_bytes());
            } else {
                body.extend_from_slice(&item.to_le_bytes());
            }
        }
        let offset = append_object(&mut self.bytes, ObjectType::EntryArray, 0, &body);
        if self.entry_array_offset == 0 {
            self.entry_array_offset = offset;
        }
        self.arrays.push((offset, items.len()));
        self.n_objects += 1;
        self.last_offset = offset;
        offset
    }

    fn link_entry_array(&mut self, array: u64, next: u64) {
        put_u64(&mut self.bytes, array as usize + 16, next);
    }

    fn add_tag(&mut self, seqnum: u64, epoch: u64) -> u64 {
        let mut body = Vec::new();
        body.extend_from_slice(&seqnum.to_le_bytes());
        body.extend_from_slice(&epoch.to_le_bytes());
        body.extend_from_slice(&[0xAA; TAG_LENGTH]);
        let offset = append_object(&mut self.bytes, ObjectType::Tag, 0, &body);
        self.n_objects += 1;
        self.n_tags += 1;
        self.last_offset = offset;
        offset
    }

    fn finish(mut self) -> Vec<u8> {
        // Data hash table chains.
        let data_buckets = (self.data_table_size / HASH_ITEM_SIZE as u64) as usize;
        let mut heads = vec![0u64; data_buckets];
        let mut tails = vec![0u64; data_buckets];
        for record in &self.data {
            let bucket = (record.hash % data_buckets as u64) as usize;
            if heads[bucket] == 0 {
                heads[bucket] = record.offset;
            } else {
                put_u64(&mut self.bytes, tails[bucket] as usize + 24, record.offset);
            }
            tails[bucket] = record.offset;
        }
        for bucket in 0..data_buckets {
            put_u64(
                &mut self.bytes,
                self.data_table_offset as usize + bucket * 16,
                heads[bucket],
            );
            put_u64(
                &mut self.bytes,
                self.data_table_offset as usize + bucket * 16 + 8,
                tails[bucket],
            );
        }

        // Field hash table chains and each field's data chain.
        let field_buckets = (self.field_table_size / HASH_ITEM_SIZE as u64) as usize;
        let mut heads = vec![0u64; field_buckets];
        let mut tails = vec![0u64; field_buckets];
        for record in &self.fields {
            let bucket = (record.hash % field_buckets as u64) as usize;
            if heads[bucket] == 0 {
                heads[bucket] = record.offset;
            } else {
                put_u64(&mut self.bytes, tails[bucket] as usize + 24, record.offset);
            }
            tails[bucket] = record.offset;
        }
        for bucket in 0..field_buckets {
            put_u64(
                &mut self.bytes,
                self.field_table_offset as usize + bucket * 16,
                heads[bucket],
            );
            put_u64(
                &mut self.bytes,
                self.field_table_offset as usize + bucket * 16 + 8,
                tails[bucket],
            );
        }
        for field in &self.fields {
            let mut head = 0u64;
            for record in &self.data {
                let matches = record
                    .payload
                    .split(|byte| *byte == b'=')
                    .next()
                    .is_some_and(|name| name == field.name.as_bytes());
                if matches {
                    put_u64(&mut self.bytes, record.offset as usize + 32, head);
                    head = record.offset;
                }
            }
            put_u64(&mut self.bytes, field.offset as usize + 32, head);
        }

        // Inline entry references of each data object.
        for record in &self.data {
            if let Some(first) = record.entries.first() {
                put_u64(&mut self.bytes, record.offset as usize + 40, *first);
            }
            put_u64(
                &mut self.bytes,
                record.offset as usize + 56,
                record.entries.len() as u64,
            );
        }

        // Header.
        let file_len = self.bytes.len() as u64;
        self.bytes[..8].copy_from_slice(&MAGIC);
        put_u32(&mut self.bytes, 8, COMPATIBLE_TAIL_ENTRY_BOOT_ID);
        let mut incompatible = 0;
        if self.compact {
            incompatible |= INCOMPATIBLE_COMPACT;
        }
        if self.keyed {
            incompatible |= INCOMPATIBLE_KEYED_HASH;
        }
        put_u32(&mut self.bytes, 12, incompatible);
        self.bytes[16] = STATE_ARCHIVED;
        self.bytes[24..40].copy_from_slice(&self.file_id.0);
        self.bytes[40..56].copy_from_slice(&Id128([0x33; 16]).0);
        self.bytes[56..72].copy_from_slice(&BOOT_ID.0);
        self.bytes[72..88].copy_from_slice(&self.seqnum_id.0);
        put_u64(&mut self.bytes, 88, HEADER_SIZE_CURRENT as u64);
        put_u64(&mut self.bytes, 96, file_len - HEADER_SIZE_CURRENT as u64);
        put_u64(&mut self.bytes, 104, self.data_table_offset);
        put_u64(&mut self.bytes, 112, self.data_table_size);
        put_u64(&mut self.bytes, 120, self.field_table_offset);
        put_u64(&mut self.bytes, 128, self.field_table_size);
        put_u64(&mut self.bytes, 136, self.last_offset);
        put_u64(&mut self.bytes, 144, self.n_objects);
        put_u64(&mut self.bytes, 152, self.entries.len() as u64);
        put_u64(&mut self.bytes, 160, self.tail_seqnum);
        put_u64(&mut self.bytes, 168, self.head_seqnum);
        put_u64(&mut self.bytes, 176, self.entry_array_offset);
        put_u64(&mut self.bytes, 184, self.head_realtime);
        put_u64(&mut self.bytes, 192, self.tail_realtime);
        put_u64(&mut self.bytes, 200, self.tail_monotonic);
        put_u64(&mut self.bytes, 208, self.data.len() as u64);
        put_u64(&mut self.bytes, 216, self.fields.len() as u64);
        put_u64(&mut self.bytes, 224, self.n_tags);
        put_u64(&mut self.bytes, 232, self.arrays.len() as u64);
        put_u64(&mut self.bytes, 240, 0);
        put_u64(&mut self.bytes, 248, 0);
        if let Some((offset, count)) = self.arrays.last() {
            put_u32(&mut self.bytes, 256, *offset as u32);
            put_u32(&mut self.bytes, 260, *count as u32);
        }
        put_u64(
            &mut self.bytes,
            264,
            self.entries.last().copied().unwrap_or(0),
        );
        put_u64(&mut self.bytes, 272, self.tail_monotonic);
        self.bytes
    }
}

fn sample_file(compact: bool, keyed: bool) -> Vec<u8> {
    let mut builder = Builder::new(compact, keyed);
    let message = builder.add_data(b"MESSAGE=hello world");
    let pid = builder.add_data(b"_PID=4242");
    let host = builder.add_data(b"_HOSTNAME=box");
    let field_message = builder.add_field("MESSAGE");
    let field_pid = builder.add_field("_PID");
    let field_host = builder.add_field("_HOSTNAME");
    let first = builder.add_entry(1, 1_700_000_000_000_001, 1_000, &[message, pid, host]);
    let second = builder.add_entry(2, 1_700_000_000_000_002, 2_000, &[message]);
    let array = builder.add_entry_array(&[first, second], 0);
    let _ = (field_message, field_pid, field_host, array);
    builder.add_tag(1, 0);
    builder.finish()
}

// ---------------------------------------------------------------------------
// Header and object walking
// ---------------------------------------------------------------------------

#[test]
fn header_fields_are_parsed() {
    for (compact, keyed) in [(false, false), (true, false), (false, true), (true, true)] {
        let bytes = sample_file(compact, keyed);
        let file = JournalFile::parse(&bytes).expect("parse sample");
        let header = file.header();
        assert_eq!(header.file_id, FILE_ID);
        assert_eq!(header.seqnum_id, SEQNUM_ID);
        assert_eq!(header.state, STATE_ARCHIVED);
        assert_eq!(header.state_name(), "archived");
        assert_eq!(header.header_size, HEADER_SIZE_CURRENT as u64);
        assert_eq!(header.tail_entry_seqnum, 2);
        assert_eq!(header.head_entry_seqnum, 1);
        assert_eq!(header.n_entries, 2);
        assert_eq!(header.is_compact(), compact);
        assert_eq!(header.is_keyed_hash(), keyed);
        assert_eq!(header.n_data, Some(3));
        assert_eq!(header.n_fields, Some(3));
        assert_eq!(header.n_tags, Some(1));
        assert!(header.tail_entry_offset.is_some());
        assert!(header.tail_entry_boottime.is_some());
        assert_eq!(file.arena_end(), bytes.len() as u64);
        assert!(file.warnings().is_empty(), "{:?}", file.warnings());
    }
}

#[test]
fn object_walk_reports_every_type() {
    let bytes = sample_file(false, false);
    let file = JournalFile::parse(&bytes).expect("parse sample");
    let kinds: Vec<ObjectType> = file
        .objects()
        .into_iter()
        .map(|(_, header)| header.kind())
        .collect();
    assert!(kinds.contains(&ObjectType::DataHashTable));
    assert!(kinds.contains(&ObjectType::FieldHashTable));
    assert!(kinds.contains(&ObjectType::Data));
    assert!(kinds.contains(&ObjectType::Field));
    assert!(kinds.contains(&ObjectType::Entry));
    assert!(kinds.contains(&ObjectType::EntryArray));
    assert!(kinds.contains(&ObjectType::Tag));
    assert_eq!(kinds.len() as u64, file.header().n_objects);
    assert_eq!(file.tag_objects().len(), 1);
    assert_eq!(file.tag_objects()[0].seqnum, 1);
}

#[test]
fn unknown_object_types_are_skipped() {
    let mut bytes = sample_file(false, false);
    let unknown = append_raw_object(&mut bytes, 200, 0, &[0x55; 8]);
    let len = bytes.len() as u64;
    put_u64(&mut bytes, 96, len - HEADER_SIZE_CURRENT as u64);
    put_u64(&mut bytes, 136, unknown);

    let file = JournalFile::parse(&bytes).expect("parse");
    let kinds: Vec<ObjectType> = file.objects().into_iter().map(|(_, h)| h.kind()).collect();
    assert!(kinds.contains(&ObjectType::Unknown));
    // The data objects before it are still reachable.
    assert!(file.lookup_data(b"MESSAGE=hello world").is_some());
    assert_eq!(file.entries().len(), 2);
}

#[test]
fn old_short_header_has_no_optional_fields() {
    let mut bytes = sample_file(false, false);
    put_u64(&mut bytes, 88, HEADER_MIN_SIZE as u64);
    let file = JournalFile::parse(&bytes).expect("parse");
    let header = file.header();
    assert_eq!(header.header_size, HEADER_MIN_SIZE as u64);
    assert_eq!(header.n_data, None);
    assert_eq!(header.n_tags, None);
    assert_eq!(header.tail_entry_array_offset, None);
    assert_eq!(header.tail_entry_offset, None);
    assert_eq!(header.tail_entry_boottime, None);
    // The first object now starts inside the old header's reserved space,
    // which is zeroed, so the walk stops cleanly.
    assert!(file.object_offsets().is_empty());
}

#[test]
fn id128_parsing_is_bounded() {
    assert_eq!(Id128::from_hex(&BOOT_ID.to_hex()), Some(BOOT_ID));
    assert_eq!(
        Id128::from_hex("4242-4242-4242-4242-4242-4242-4242-4242"),
        Some(BOOT_ID)
    );
    assert_eq!(Id128::from_hex(""), None);
    assert_eq!(Id128::from_hex("zz"), None);
    // 32 bytes of multi-byte characters must not panic on slicing.
    assert_eq!(Id128::from_hex(&"é".repeat(32)), None);
    assert!(Id128::NULL.is_null());
    assert!(!BOOT_ID.is_null());
}

// ---------------------------------------------------------------------------
// Hash tables
// ---------------------------------------------------------------------------

#[test]
fn hash_tables_lookup_by_payload_and_field() {
    for compact in [false, true] {
        let mut builder = Builder::new(compact, false);
        let first = builder.add_data(b"MESSAGE=hello");
        let second = builder.add_data(b"MESSAGE=world");
        let pid = builder.add_data(b"_PID=7");
        let message = builder.add_field("MESSAGE");
        let field_pid = builder.add_field("_PID");
        builder.add_entry(1, 10, 1, &[first, pid]);
        builder.add_entry(2, 20, 2, &[second]);
        let bytes = builder.finish();

        let file = JournalFile::parse(&bytes).expect("parse");
        assert_eq!(file.lookup_data(b"MESSAGE=hello"), Some(first));
        assert_eq!(file.lookup_data(b"MESSAGE=world"), Some(second));
        assert_eq!(file.lookup_data(b"_PID=7"), Some(pid));
        assert_eq!(file.lookup_data(b"MESSAGE=missing"), None);
        assert_eq!(file.lookup_field("MESSAGE"), Some(message));
        assert_eq!(file.lookup_field("_PID"), Some(field_pid));
        assert_eq!(file.lookup_field("NOPE"), None);
        assert_eq!(
            file.field_names(),
            vec!["MESSAGE".to_string(), "_PID".to_string()]
        );

        let messages = file.data_offsets_for_field("MESSAGE");
        assert_eq!(messages, vec![second, first]);
        assert!(file.data_offsets_for_field("NOPE").is_empty());

        let data = file.data_object(first).expect("data object");
        assert_eq!(data.field_name(), Some("MESSAGE"));
        assert_eq!(data.value_str(), Some("hello"));
    }
}

// ---------------------------------------------------------------------------
// Entry reconstruction
// ---------------------------------------------------------------------------

#[test]
fn entry_is_reconstructed() {
    for compact in [false, true] {
        let mut builder = Builder::new(compact, false);
        let message = builder.add_data(b"MESSAGE=hello world");
        let pid = builder.add_data(b"_PID=4242");
        let host = builder.add_data(b"_HOSTNAME=box");
        builder.add_field("MESSAGE");
        builder.add_field("_PID");
        builder.add_field("_HOSTNAME");
        let entry_offset = builder.add_entry(7, 1_700_000_000_123_456, 999, &[message, pid, host]);
        builder.add_entry_array(&[entry_offset], 0);
        let bytes = builder.finish();

        let file = JournalFile::parse(&bytes).expect("parse");
        let entry = file.entry_at(entry_offset).expect("entry");
        assert_eq!(entry.timestamp, 1_700_000_000_123_456);
        assert_eq!(entry.monotonic, 999);
        assert_eq!(entry.boot_id, BOOT_ID);
        assert_eq!(entry.seqnum, 7);
        assert_eq!(entry.field("MESSAGE"), Some("hello world"));
        assert_eq!(entry.field("_PID"), Some("4242"));
        assert_eq!(entry.field("_HOSTNAME"), Some("box"));
        assert_eq!(entry.message(), Some("hello world"));
        assert!(
            entry
                .cursor
                .starts_with(&format!("s={SEQNUM_ID};i=7;b={BOOT_ID};m=3e7;t="))
        );
        assert!(entry.cursor.contains(";x="));

        let entries = file.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], entry);
    }
}

#[test]
fn binary_values_are_decoded_and_escaped() {
    let mut builder = Builder::new(false, false);
    let newline = builder.add_data(b"MESSAGE=foo\nbar");
    let pid = builder.add_data(&[b'_', b'P', b'I', b'D', b'=', 0x34, 0x12]);
    let raw = builder.add_data(&[b'B', b'I', b'N', b'=', 0xff, 0xfe]);
    let entry_offset = builder.add_entry(1, 1, 1, &[newline, pid, raw]);
    builder.add_entry_array(&[entry_offset], 0);
    let bytes = builder.finish();

    let file = JournalFile::parse(&bytes).expect("parse");
    let entry = file.entry_at(entry_offset).expect("entry");
    assert_eq!(entry.field("MESSAGE"), Some("foo\\nbar"));
    assert_eq!(entry.field("_PID"), Some("4660"));
    assert_eq!(entry.field("BIN"), Some("\\xff\\xfe"));
}

#[test]
fn entries_are_ordered_and_newest_first() {
    let mut builder = Builder::new(false, false);
    let data = builder.add_data(b"MESSAGE=x");
    builder.add_field("MESSAGE");
    let first = builder.add_entry(1, 100, 10, &[data]);
    let second = builder.add_entry(2, 200, 20, &[data]);
    let third = builder.add_entry(3, 300, 30, &[data]);
    let first_array = builder.add_entry_array(&[first, second], 0);
    let second_array = builder.add_entry_array(&[third], 0);
    builder.link_entry_array(first_array, second_array);
    let bytes = builder.finish();

    let file = JournalFile::parse(&bytes).expect("parse");
    assert_eq!(file.entry_array_offsets().len(), 2);
    let seqnums: Vec<u64> = file.entries().iter().map(|entry| entry.seqnum).collect();
    assert_eq!(seqnums, vec![1, 2, 3]);
    let newest: Vec<u64> = file
        .entries_newest_first()
        .iter()
        .map(|entry| entry.seqnum)
        .collect();
    assert_eq!(newest, vec![3, 2, 1]);
    let jsonl = file.to_jsonl();
    assert_eq!(jsonl.lines().count(), 3);
    assert!(jsonl.starts_with("{\"__CURSOR\""));
    assert!(file.summary().contains("entries:"));
}

// ---------------------------------------------------------------------------
// Directory of rotated files
// ---------------------------------------------------------------------------

fn write_file(entries: &[(u64, u64)], path: &std::path::Path) {
    let mut builder = Builder::new(false, false);
    let data = builder.add_data(b"MESSAGE=rotated");
    builder.add_field("MESSAGE");
    let mut offsets = Vec::new();
    for (seqnum, realtime) in entries {
        offsets.push(builder.add_entry(*seqnum, *realtime, seqnum * 10, &[data]));
    }
    builder.add_entry_array(&offsets, 0);
    let bytes = builder.finish();
    fs::write(path, bytes).expect("write journal file");
}

#[test]
fn directory_sorts_rotated_files_by_seqnum() {
    let dir = temp_dir("directory");
    // Deliberately anti-alphabetical names: z holds the oldest entries.
    write_file(&[(1, 100), (2, 200)], &dir.join("z.journal"));
    write_file(&[(3, 300), (4, 400)], &dir.join("a.journal"));
    fs::write(dir.join("broken.journal"), b"not a journal").expect("write broken file");
    fs::write(dir.join("ignored.txt"), b"ignored").expect("write ignored file");

    let directory = JournalDirectory::open(&dir).expect("open directory");
    assert_eq!(directory.files().len(), 2);
    assert_eq!(directory.warnings().len(), 1);
    assert!(directory.files()[0].path().unwrap().ends_with("z.journal"));
    assert!(directory.files()[1].path().unwrap().ends_with("a.journal"));

    let seqnums: Vec<u64> = directory
        .entries()
        .iter()
        .map(|entry| entry.seqnum)
        .collect();
    assert_eq!(seqnums, vec![1, 2, 3, 4]);
    let newest: Vec<u64> = directory
        .entries_newest_first()
        .iter()
        .map(|entry| entry.seqnum)
        .collect();
    assert_eq!(newest, vec![4, 3, 2, 1]);
    assert_eq!(directory.to_jsonl().lines().count(), 4);
    let summary = directory.summary();
    assert!(summary.contains("files: 2"));
    assert!(summary.contains("z.journal"));

    fs::remove_dir_all(&dir).expect("clean up");
}

// ---------------------------------------------------------------------------
// Errors and hostile input
// ---------------------------------------------------------------------------

#[test]
fn bad_input_returns_typed_errors() {
    assert!(matches!(
        JournalFile::parse(&[]),
        Err(JournalError::TooShort { .. })
    ));
    assert!(matches!(
        JournalFile::parse(b"LPKSHHRH"),
        Err(JournalError::TooShort { .. })
    ));
    assert!(matches!(
        JournalFile::parse(&[0u8; HEADER_MIN_SIZE]),
        Err(JournalError::BadMagic)
    ));

    let mut bytes = sample_file(false, false);
    bytes[16] = 9; // state
    assert!(matches!(
        JournalFile::parse(&bytes),
        Err(JournalError::BadState(9))
    ));

    let mut bytes = sample_file(false, false);
    put_u32(&mut bytes, 12, 1u32 << 30);
    assert!(matches!(
        JournalFile::parse(&bytes),
        Err(JournalError::UnsupportedIncompatibleFlags(_))
    ));

    let mut bytes = sample_file(false, false);
    put_u64(&mut bytes, 104, 0); // data hash table offset without size
    assert!(matches!(
        JournalFile::parse(&bytes),
        Err(JournalError::BadHashTable { .. })
    ));
}

#[test]
fn truncated_input_never_panics() {
    let bytes = sample_file(false, false);
    for len in 0..=bytes.len() {
        if let Ok(file) = JournalFile::parse(&bytes[..len]) {
            let _ = file.object_offsets();
            let _ = file.objects();
            let _ = file.field_names();
            let _ = file.entry_array_offsets();
            let _ = file.entries_checked();
            let _ = file.entries_newest_first();
            let _ = file.tag_objects();
            let _ = file.to_jsonl();
            let _ = file.summary();
            for offset in file.object_offsets() {
                let _ = file.object_header(offset);
                let _ = file.data_object(offset);
                let _ = file.field_object(offset);
                let _ = file.entry_object(offset);
                let _ = file.entry_array(offset);
                let _ = file.entry_at(offset);
            }
        }
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn mutated_input_never_panics() {
    let original = sample_file(true, true);
    let mut rng = Rng(0x5eed_1234_abcd_9876);
    for _ in 0..300 {
        let mut bytes = original.clone();
        for _ in 0..4 {
            let index = (rng.next() as usize) % bytes.len();
            bytes[index] ^= (rng.next() & 0xff) as u8;
        }
        if let Ok(file) = JournalFile::parse(&bytes) {
            let _ = file.entries_checked();
            let _ = file.to_jsonl();
            let _ = file.summary();
            let _ = file.field_names();
            let _ = file.lookup_data(b"MESSAGE=hello world");
            let _ = file.lookup_field("MESSAGE");
            let _ = file.data_offsets_for_field("MESSAGE");
        }
    }
}

#[test]
fn hash_chain_loops_terminate() {
    let mut builder = Builder::new(false, false);
    let data = builder.add_data(b"MESSAGE=loop");
    builder.add_field("MESSAGE");
    let entry = builder.add_entry(1, 1, 1, &[data]);
    builder.add_entry_array(&[entry], 0);
    let mut bytes = builder.finish();

    // Make the bucket of another payload start at this non-matching object,
    // whose next link points at itself.
    let hash = jenkins_hash64(b"MESSAGE=needle");
    let buckets = 8u64;
    let bucket_offset = HEADER_SIZE_CURRENT + 16 + (hash % buckets) as usize * 16;
    put_u64(&mut bytes, bucket_offset, data);
    put_u64(&mut bytes, data as usize + 24, data);

    let file = JournalFile::parse(&bytes).expect("parse");
    assert_eq!(file.lookup_data(b"MESSAGE=needle"), None);
    assert_eq!(file.lookup_data(b"MESSAGE=loop"), Some(data));
    assert_eq!(file.entries().len(), 1);

    // A next_field link that does not move backward is rejected too.
    let mut bytes = sample_file(false, false);
    let file = JournalFile::parse(&bytes).expect("parse");
    let field = file.lookup_field("MESSAGE").expect("field");
    let head = file
        .field_object(field)
        .expect("field object")
        .head_data_offset;
    put_u64(&mut bytes, head as usize + 32, head + 8);
    let file = JournalFile::parse(&bytes).expect("parse");
    assert_eq!(file.data_offsets_for_field("MESSAGE").len(), 1);
}

#[test]
fn entry_item_out_of_range_is_skipped() {
    let mut builder = Builder::new(false, false);
    let data = builder.add_data(b"MESSAGE=ok");
    builder.add_field("MESSAGE");
    let good = builder.add_entry(1, 10, 1, &[data]);
    let bad = builder.add_entry(2, 20, 2, &[0xdead_beef0]);
    builder.add_entry_array(&[good, bad], 0);
    let bytes = builder.finish();

    let file = JournalFile::parse(&bytes).expect("parse");
    assert!(file.entry_at(bad).is_err());
    let checked = file.entries_checked();
    assert_eq!(checked.len(), 2);
    assert!(checked[0].is_ok());
    assert!(checked[1].is_err());
    let entries = file.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].seqnum, 1);
}

#[test]
fn entry_array_loops_terminate() {
    let mut builder = Builder::new(false, false);
    let data = builder.add_data(b"MESSAGE=x");
    builder.add_field("MESSAGE");
    let entry = builder.add_entry(1, 1, 1, &[data]);
    let array = builder.add_entry_array(&[entry], 0);
    // The array points at itself.
    let mut bytes = builder.finish();
    put_u64(&mut bytes, array as usize + 16, array);

    let file = JournalFile::parse(&bytes).expect("parse");
    assert_eq!(file.entry_array_offsets(), vec![array]);
    assert_eq!(file.entries().len(), 1);
}

#[test]
fn oversized_object_is_rejected() {
    let mut builder = Builder::new(false, false);
    let data = builder.add_data(b"MESSAGE=x");
    builder.add_entry(1, 1, 1, &[data]);
    let mut bytes = builder.finish();
    put_u64(&mut bytes, data as usize + 8, u64::MAX);

    let file = JournalFile::parse(&bytes).expect("parse");
    assert!(matches!(
        file.data_object(data),
        Err(JournalError::OffsetOutOfRange { .. })
    ));
}

// ---------------------------------------------------------------------------
// Compression
// ---------------------------------------------------------------------------

#[test]
fn lz4_compressed_data_is_decoded() {
    let payload = b"MESSAGE=compressed with lz4";
    let block = lz4_flex::block::compress(payload);
    let mut stored = Vec::new();
    stored.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    stored.extend_from_slice(&block);

    let mut builder = Builder::new(false, false);
    let data = builder.add_data_with(payload, OBJECT_COMPRESSED_LZ4, Some(&stored[..]));
    builder.add_field("MESSAGE");
    let entry = builder.add_entry(1, 1, 1, &[data]);
    builder.add_entry_array(&[entry], 0);
    let bytes = builder.finish();

    let file = JournalFile::parse(&bytes).expect("parse");
    let object = file.data_object(data).expect("data");
    assert_eq!(object.payload.as_ref(), &payload[..]);
    assert_eq!(
        file.entry_at(entry).expect("entry").message(),
        Some("compressed with lz4")
    );
}

#[test]
fn xz_compressed_data_is_decoded() {
    let payload = b"MESSAGE=compressed with xz";
    let mut stored = Vec::new();
    let mut reader = &payload[..];
    lzma_rs::xz_compress(&mut reader, &mut stored).expect("xz compress");

    let mut builder = Builder::new(true, false);
    let data = builder.add_data_with(payload, OBJECT_COMPRESSED_XZ, Some(&stored[..]));
    builder.add_field("MESSAGE");
    let entry = builder.add_entry(1, 1, 1, &[data]);
    builder.add_entry_array(&[entry], 0);
    let bytes = builder.finish();

    let file = JournalFile::parse(&bytes).expect("parse");
    let object = file.data_object(data).expect("data");
    assert_eq!(object.payload.as_ref(), &payload[..]);
}

// ---------------------------------------------------------------------------
// Export format
// ---------------------------------------------------------------------------

#[test]
fn export_format_text_and_binary() {
    let mut stream = Vec::new();
    stream.extend_from_slice(b"__CURSOR=s=0011;i=5;b=4242;m=10;t=20;x=0\n");
    stream.extend_from_slice(b"__REALTIME_TIMESTAMP=20\n");
    stream.extend_from_slice(b"__MONOTONIC_TIMESTAMP=10\n");
    stream.extend_from_slice(b"__SEQNUM=5\n");
    stream.extend_from_slice(b"_BOOT_ID=42424242424242424242424242424242\n");
    stream.extend_from_slice(b"MESSAGE=hello\n");
    stream.extend_from_slice(b"_PID=42\n");
    stream.extend_from_slice(b"BINARY\n");
    stream.extend_from_slice(&3u64.to_le_bytes());
    stream.extend_from_slice(b"a\nb");
    stream.extend_from_slice(b"\n");
    stream.extend_from_slice(b"\n");
    stream.extend_from_slice(b"MESSAGE=second\n");
    stream.extend_from_slice(b"\n");

    let entries = parse_export(&stream);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].get("MESSAGE"), Some(&b"hello"[..]));
    assert_eq!(entries[0].get("BINARY"), Some(&b"a\nb"[..]));
    assert_eq!(entries[0].field_names().len(), 8);
    assert_eq!(entries[1].get("MESSAGE"), Some(&b"second"[..]));

    let entry = entries[0].to_journal_entry();
    assert_eq!(entry.timestamp, 20);
    assert_eq!(entry.monotonic, 10);
    assert_eq!(entry.seqnum, 5);
    assert_eq!(entry.boot_id, BOOT_ID);
    assert_eq!(entry.field("MESSAGE"), Some("hello"));
    assert_eq!(entry.field("BINARY"), Some("a\\nb"));
    assert_eq!(entry.field("_PID"), Some("42"));
    assert!(!entry.fields.contains_key("__SEQNUM"));

    let converted = parse_export_entries(&stream);
    assert_eq!(converted.len(), 2);
    assert_eq!(converted[1].message(), Some("second"));
}

#[test]
fn export_truncation_never_panics() {
    let mut stream = Vec::new();
    stream.extend_from_slice(b"MESSAGE=hello\nBINARY\n");
    stream.extend_from_slice(&5u64.to_le_bytes());
    stream.extend_from_slice(b"12345");
    stream.extend_from_slice(b"\n\n");
    for len in 0..=stream.len() {
        let entries = parse_export(&stream[..len]);
        for entry in &entries {
            let _ = entry.to_journal_entry();
        }
    }
    let mut rng = Rng(99);
    for _ in 0..200 {
        let mut bytes = stream.clone();
        for _ in 0..3 {
            let index = (rng.next() as usize) % bytes.len();
            bytes[index] ^= (rng.next() & 0xff) as u8;
        }
        let _ = parse_export(&bytes);
    }
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

#[test]
fn json_escapes_values() {
    let entry = JournalEntry {
        timestamp: 1,
        monotonic: 2,
        boot_id: BOOT_ID,
        seqnum: 3,
        cursor: "s=1;i=3".to_string(),
        fields: std::collections::BTreeMap::from([(
            "MESSAGE".to_string(),
            "quote \" backslash \\ newline \n".to_string(),
        )]),
    };
    let json = entry.to_json();
    assert!(json.contains("\\\""));
    assert!(json.contains("\\\\"));
    assert!(json.contains("\\n"));
    assert!(!json.contains('\n'));
    assert!(json.starts_with("{\"__CURSOR\":\"s=1;i=3\""));
    assert!(json.ends_with('}'));
    assert!(entry.summary_line().contains("i=3"));
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

#[test]
fn verify_valid_file_is_clean() {
    for (compact, keyed) in [(false, false), (true, false), (false, true), (true, true)] {
        let bytes = sample_file(compact, keyed);
        let report = verify(&bytes).expect("verify sample");
        assert!(
            report.is_valid(),
            "compact={compact} keyed={keyed}: {report:?}"
        );
        assert_eq!(report.keyed_hash, keyed);
        assert_eq!(report.data_objects_checked, 3);
        assert_eq!(report.field_objects_checked, 3);
        assert_eq!(report.entry_arrays_checked, 1);
        let file = JournalFile::parse(&bytes).expect("parse sample");
        assert_eq!(report.objects_checked as u64, file.header().n_objects);
        assert_eq!(file.verify(), report);
    }
}

#[test]
fn verify_tampered_payload_reports_hash_mismatch() {
    let mut builder = Builder::new(false, false);
    let data = builder.add_data(b"MESSAGE=hello world");
    builder.add_field("MESSAGE");
    let entry = builder.add_entry(1, 1, 1, &[data]);
    builder.add_entry_array(&[entry], 0);
    let mut bytes = builder.finish();

    // One payload byte, well inside the value.
    let payload_at = data as usize + 64 + b"MESSAGE=".len();
    assert_eq!(bytes[payload_at], b'h');
    bytes[payload_at] = b'i';

    let report = verify(&bytes).expect("verify tampered");
    assert!(!report.is_valid());
    assert_eq!(report.broken_links.len(), 0, "{:?}", report.broken_links);
    assert_eq!(report.bad_objects.len(), 0, "{:?}", report.bad_objects);
    assert_eq!(report.hash_mismatches.len(), 1);
    let mismatch = report.hash_mismatches[0];
    assert_eq!(mismatch.offset, data);
    assert_eq!(mismatch.stored, jenkins_hash64(b"MESSAGE=hello world"));
    assert_eq!(mismatch.computed, jenkins_hash64(b"MESSAGE=iello world"));

    // Keyed files recompute SipHash with the header's file ID.
    let mut builder = Builder::new(false, true);
    let data = builder.add_data(b"MESSAGE=hello world");
    builder.add_field("MESSAGE");
    let entry = builder.add_entry(1, 1, 1, &[data]);
    builder.add_entry_array(&[entry], 0);
    let mut bytes = builder.finish();
    let payload_at = data as usize + 64 + b"MESSAGE=".len();
    assert_eq!(bytes[payload_at], b'h');
    bytes[payload_at] = b'i';
    let report = verify(&bytes).expect("verify tampered keyed");
    assert!(report.keyed_hash);
    assert_eq!(report.hash_mismatches.len(), 1);
    assert_eq!(report.hash_mismatches[0].offset, data);
    assert_eq!(
        report.hash_mismatches[0].stored,
        siphash24(b"MESSAGE=hello world", &FILE_ID.0)
    );
    assert_eq!(
        report.hash_mismatches[0].computed,
        siphash24(b"MESSAGE=iello world", &FILE_ID.0)
    );
}

#[test]
fn verify_tampered_field_name_reports_hash_mismatch() {
    let mut builder = Builder::new(false, false);
    let data = builder.add_data(b"MESSAGE=hello");
    let field = builder.add_field("MESSAGE");
    let entry = builder.add_entry(1, 1, 1, &[data]);
    builder.add_entry_array(&[entry], 0);
    let mut bytes = builder.finish();
    bytes[field as usize + 40] = b'X';

    let report = verify(&bytes).expect("verify");
    assert_eq!(report.hash_mismatches.len(), 1, "{report:?}");
    assert_eq!(report.hash_mismatches[0].offset, field);
    assert_eq!(
        report.hash_mismatches[0].computed,
        jenkins_hash64(b"XESSAGE")
    );
}

#[test]
fn verify_broken_next_hash_link_is_reported() {
    let mut builder = Builder::new(false, false);
    let data = builder.add_data(b"MESSAGE=hello");
    builder.add_field("MESSAGE");
    let entry = builder.add_entry(1, 1, 1, &[data]);
    builder.add_entry_array(&[entry], 0);
    let mut bytes = builder.finish();

    // next_hash_offset points at the object itself: not strictly forward.
    put_u64(&mut bytes, data as usize + 24, data);
    let report = verify(&bytes).expect("verify");
    assert!(!report.is_valid());
    assert!(report.hash_mismatches.is_empty(), "{report:?}");
    assert!(
        report.broken_links.iter().any(|link| link.from == data
            && link.to == data
            && link.reason == BrokenLinkReason::NonForward),
        "{:?}",
        report.broken_links
    );

    // A bucket head pointing outside the file loses the whole chain.
    let mut bytes = without_self_loop(&bytes, data);
    let hash = jenkins_hash64(b"MESSAGE=hello");
    let bucket_offset = HEADER_SIZE_CURRENT + 16 + (hash % 8) as usize * 16;
    put_u64(&mut bytes, bucket_offset, 0xdead_beef0);
    let report = verify(&bytes).expect("verify");
    assert!(
        report
            .broken_links
            .iter()
            .any(|link| link.from == bucket_offset as u64
                && link.to == 0xdead_beef0
                && link.reason == BrokenLinkReason::OutOfRange),
        "{:?}",
        report.broken_links
    );
    assert!(
        report
            .broken_links
            .iter()
            .any(|link| link.to == data && link.reason == BrokenLinkReason::Unreachable),
        "{:?}",
        report.broken_links
    );

    fn without_self_loop(bytes: &[u8], data: u64) -> Vec<u8> {
        // Undo the self-loop written above so only the head link is broken.
        let mut bytes = bytes.to_vec();
        put_u64(&mut bytes, data as usize + 24, 0);
        bytes
    }
}

#[test]
fn verify_broken_entry_array_link_is_reported() {
    let mut builder = Builder::new(false, false);
    let data = builder.add_data(b"MESSAGE=x");
    builder.add_field("MESSAGE");
    let entry = builder.add_entry(1, 1, 1, &[data]);
    let array = builder.add_entry_array(&[entry], 0);
    builder.link_entry_array(array, array);
    let bytes = builder.finish();

    let report = verify(&bytes).expect("verify");
    assert_eq!(report.entry_arrays_checked, 1);
    assert!(
        report.broken_links.iter().any(|link| link.from == array
            && link.to == array
            && link.reason == BrokenLinkReason::NonForward),
        "{:?}",
        report.broken_links
    );
}

#[test]
fn verify_compressed_data_is_clean() {
    let payload = b"MESSAGE=compressed with lz4";
    let block = lz4_flex::block::compress(payload);
    let mut stored = Vec::new();
    stored.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    stored.extend_from_slice(&block);

    let mut builder = Builder::new(false, false);
    let data = builder.add_data_with(payload, OBJECT_COMPRESSED_LZ4, Some(&stored[..]));
    builder.add_field("MESSAGE");
    let entry = builder.add_entry(1, 1, 1, &[data]);
    builder.add_entry_array(&[entry], 0);
    let bytes = builder.finish();

    let report = verify(&bytes).expect("verify");
    assert!(report.is_valid(), "{report:?}");
    assert_eq!(report.data_objects_checked, 1);
}

#[test]
fn verify_truncated_file_errors_without_panicking() {
    assert!(matches!(verify(&[]), Err(JournalError::TooShort { .. })));
    assert!(matches!(
        verify(b"LPKSHHRH"),
        Err(JournalError::TooShort { .. })
    ));

    let bytes = sample_file(false, false);
    for len in 0..=bytes.len() {
        if let Ok(report) = verify(&bytes[..len]) {
            let _ = report.is_valid();
        }
    }

    // Cutting the tail object reports it instead of silently passing.
    let truncated = &bytes[..bytes.len() - 10];
    match verify(truncated).expect("header still parses") {
        report if report.is_valid() => panic!("truncated file must not verify clean"),
        report => assert!(
            !report.bad_objects.is_empty()
                || !report.broken_links.is_empty()
                || !report.hash_mismatches.is_empty(),
            "{report:?}"
        ),
    }
}

// ---------------------------------------------------------------------------
// The live system journal
// ---------------------------------------------------------------------------

#[test]
#[ignore = "reads a live system journal; set JOURNALD_REAL_DIR to a journal directory"]
fn parses_a_real_system_journal() {
    let Some(dir) = std::env::var_os("JOURNALD_REAL_DIR") else {
        return;
    };
    let directory = JournalDirectory::open(&dir).expect("open journal directory");
    assert!(!directory.files().is_empty());

    let mut data_checked = 0;
    let mut entries_checked = 0;
    for file in directory.files() {
        // A live file may be caught mid-append; only archived files are stable.
        if file.header().state == STATE_ONLINE {
            continue;
        }
        // Every data object must be reachable through its hash bucket, which
        // checks the hash function against files written by systemd itself.
        for offset in file.object_offsets() {
            let Ok(header) = file.object_header(offset) else {
                continue;
            };
            if header.kind() != ObjectType::Data {
                continue;
            }
            let Ok(data) = file.data_object(offset) else {
                continue;
            };
            assert_eq!(
                file.lookup_data(&data.payload),
                Some(offset),
                "data lookup at {offset}"
            );
            if let Some(name) = data.field_name() {
                assert!(file.lookup_field(name).is_some(), "field lookup {name}");
                assert!(!file.data_offsets_for_field(name).is_empty());
            }
            data_checked += 1;
        }

        let entries = file.entries();
        assert!(!entries.is_empty(), "no entries in {:?}", file.path());
        for entry in entries.iter().take(2000) {
            assert!(entry.seqnum > 0);
            assert!(entry.timestamp > 0);
            assert!(!entry.fields.is_empty());
            entries_checked += 1;
        }
    }
    assert!(data_checked > 0, "no data objects read");
    assert!(entries_checked > 0, "no entries read");
}
