//! Tests for the APFS reader, run against a synthetic container built here.
//!
//! The image is 64 blocks of 4096 bytes. Block 0 is the primary NXSB and
//! block 1 a newer checkpoint NXSB; block 2 holds the checkpoint map, which
//! resolves the container object map (block 3) and its B-tree (block 4).
//! The object map maps volume oid 100 to block 10 (a live APSB named "Test")
//! for transaction 1 and to block 11 (a stale APSB named "Stale") for
//! transaction 3, so selecting by checkpoint xid (2) is observable. The
//! volume's own object map maps fs-tree oid 200 to block 14, whose root node
//! holds the root directory inode, one directory record, a file inode and a
//! file extent pointing at block 20.

use hexcraft::apfs::{
    ApfsContainer, ApfsError, ApfsWarning, EntryKind, KekProtection, KeybagError, KeybagTag,
    ObjectHeader, Snapshot, XATTR_DATA_EMBEDDED, XATTR_DATA_STREAM, XATTR_FILE_SYSTEM_OWNED, Xattr,
    decrypt_keybag_area, object_checksum, parse_wrapped_key, uuid_string, verify_object_checksum,
};
use hexcraft::luks::{HashAlgorithm, aes_key_wrap, aes_xts_encrypt, pbkdf2_hmac_sha256};

const BS: usize = 4096;
const BLOCKS: usize = 64;

const NXSB_PRIMARY: usize = 0;
const NXSB_CHECKPOINT: usize = 1;
const CHECKPOINT_MAP: usize = 2;
const CONTAINER_OMAP: usize = 3;
const CONTAINER_OMAP_TREE: usize = 4;
const VOLUME_SUPERBLOCK: usize = 10;
const STALE_VOLUME: usize = 11;
const VOLUME_OMAP: usize = 12;
const VOLUME_OMAP_TREE: usize = 13;
const FS_TREE_ROOT: usize = 14;
const SNAP_META_TREE: usize = 15;
const FILE_DATA: usize = 20;
const FILE_TAIL: usize = 21;

const CONTAINER_UUID: [u8; 16] = [0x42; 16];
const VOLUME_UUID: [u8; 16] = [0x11; 16];
const VOLUME_OID: u64 = 100;
const FS_TREE_OID: u64 = 200;
const OMAP_OID: u64 = 103;
const SNAP_META_TREE_OID: u64 = 301;
/// Packed key type of a snapshot record, as assumed by the reader.
const APFS_TYPE_SNAPSHOT: u64 = 11;
/// Packed key type of an inode record, for the wrong-type key test.
const APFS_TYPE_INODE: u64 = 3;

const ROOT: u16 = 0x1;
const LEAF: u16 = 0x2;
const FIXED: u16 = 0x4;

// ---------------------------------------------------------------------------
// Little-endian writing helpers
// ---------------------------------------------------------------------------

fn put_u16(block: &mut [u8], offset: usize, value: u16) {
    block[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(block: &mut [u8], offset: usize, value: u32) {
    block[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(block: &mut [u8], offset: usize, value: u64) {
    block[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// ---------------------------------------------------------------------------
// Synthetic image
// ---------------------------------------------------------------------------

struct Builder {
    bytes: Vec<u8>,
}

impl Builder {
    fn new() -> Builder {
        Builder {
            bytes: vec![0u8; BS * BLOCKS],
        }
    }

    fn block(&mut self, index: usize) -> &mut [u8] {
        &mut self.bytes[index * BS..(index + 1) * BS]
    }

    /// Recompute and store the Fletcher-64 checksum of a block.
    fn stamp(&mut self, index: usize) {
        let block = self.block(index);
        let checksum = object_checksum(block);
        block[..8].copy_from_slice(&checksum.to_le_bytes());
    }
}

fn write_nxsb(block: &mut [u8], xid: u64) {
    put_u64(block, 8, 1);
    put_u64(block, 16, xid);
    put_u32(block, 24, 0x1); // OBJECT_TYPE_NX_SUPERBLOCK
    put_u32(block, 32, 0x4253_584E); // "NXSB"
    put_u32(block, 36, BS as u32);
    put_u64(block, 40, BLOCKS as u64);
    block[72..88].copy_from_slice(&CONTAINER_UUID);
    put_u64(block, 88, 500); // next oid
    put_u64(block, 96, xid + 1); // next xid
    put_u32(block, 104, 2); // checkpoint descriptor blocks
    put_u32(block, 108, 8); // checkpoint data blocks
    put_u64(block, 112, 1); // checkpoint descriptor base
    put_u64(block, 120, 3); // checkpoint data base
    put_u32(block, 136, 0); // descriptor index
    put_u32(block, 140, 2); // descriptor length
    put_u64(block, 152, 500); // spaceman oid
    put_u64(block, 160, OMAP_OID); // container object map oid
    put_u64(block, 168, 501); // reaper oid
    put_u32(block, 180, 1); // max file systems
    put_u64(block, 184, VOLUME_OID);
}

fn write_checkpoint_map(block: &mut [u8], xid: u64) {
    put_u64(block, 8, 2);
    put_u64(block, 16, xid);
    put_u32(block, 24, 0x8000_000C); // OBJECT_TYPE_CHECKPOINT_MAP | EPHEMERAL
    put_u32(block, 36, 2); // entry count
    // cpm_type, subtype, size, pad, fs_oid, oid, paddr
    put_u64(block, 40 + 24, OMAP_OID);
    put_u64(block, 40 + 32, CONTAINER_OMAP as u64);
    put_u64(block, 40 + 40 + 24, 500);
    put_u64(block, 40 + 40 + 32, 30);
}

fn write_omap_object(block: &mut [u8], oid: u64, xid: u64, tree_block: usize) {
    put_u64(block, 8, oid);
    put_u64(block, 16, xid);
    put_u32(block, 24, 0x4000_000B); // OBJECT_TYPE_OMAP | PHYSICAL
    put_u32(block, 40, 0x4000_0002); // omap tree type: BTREE | PHYSICAL
    put_u64(block, 48, tree_block as u64);
}

fn write_apsb(
    block: &mut [u8],
    oid: u64,
    xid: u64,
    name: &str,
    root_tree_oid: u64,
    omap_oid: u64,
    incompatible_features: u64,
) {
    put_u64(block, 8, oid);
    put_u64(block, 16, xid);
    put_u32(block, 24, 0xD); // OBJECT_TYPE_FS
    put_u32(block, 32, 0x4253_5041); // "APSB"
    put_u32(block, 36, 0); // fs index
    put_u64(block, 56, incompatible_features);
    put_u64(block, 88, 7); // allocated block count
    put_u32(block, 116, 0x2); // root tree type
    put_u64(block, 128, omap_oid);
    put_u64(block, 136, root_tree_oid);
    put_u64(block, 184, 1); // files
    put_u64(block, 192, 1); // directories
    put_u64(block, 216, 2); // snapshots
    put_u64(block, 224, 3); // blocks allocated
    block[240..256].copy_from_slice(&VOLUME_UUID);
    put_u64(block, 264, 1); // fs flags: unencrypted
    block[704..704 + name.len()].copy_from_slice(name.as_bytes());
}

/// Write one B-tree node. `entries` are (key, value) pairs in tree order.
fn write_node(
    block: &mut [u8],
    oid: u64,
    xid: u64,
    object_type: u32,
    flags: u16,
    key_size: u32,
    val_size: u32,
    entries: &[(Vec<u8>, Vec<u8>)],
) {
    put_u64(block, 8, oid);
    put_u64(block, 16, xid);
    put_u32(block, 24, object_type);
    put_u16(block, 32, flags);
    put_u16(block, 34, 0); // level: all test nodes are leaves
    put_u32(block, 36, entries.len() as u32);

    let fixed = flags & FIXED != 0;
    let toc_size = if fixed { 4 } else { 8 };
    let table_len = entries.len() * toc_size;
    put_u16(block, 40, 0); // table space offset
    put_u16(block, 42, table_len as u16);

    let keys_start = 56 + table_len;
    let values_start = if flags & ROOT != 0 { BS - 40 } else { BS };
    let mut key_offset = 0usize;
    let mut value_offset = 0usize;
    for (index, (key, value)) in entries.iter().enumerate() {
        let key_pos = keys_start + key_offset;
        block[key_pos..key_pos + key.len()].copy_from_slice(key);
        value_offset += value.len();
        let value_pos = values_start - value_offset;
        block[value_pos..value_pos + value.len()].copy_from_slice(value);
        if fixed {
            put_u16(block, 56 + index * 4, key_offset as u16);
            put_u16(block, 56 + index * 4 + 2, value_offset as u16);
            key_offset += key_size as usize;
        } else {
            put_u16(block, 56 + index * 8, key_offset as u16);
            put_u16(block, 56 + index * 8 + 2, key.len() as u16);
            put_u16(block, 56 + index * 8 + 4, value_offset as u16);
            put_u16(block, 56 + index * 8 + 6, value.len() as u16);
            key_offset += key.len();
        }
    }

    if flags & ROOT != 0 {
        let info = BS - 40;
        put_u32(block, info, 0); // btree flags
        put_u32(block, info + 4, BS as u32); // node size
        put_u32(block, info + 8, key_size);
        put_u32(block, info + 12, val_size);
        put_u64(block, info + 24, entries.len() as u64); // key count
        put_u64(block, info + 32, 1); // node count
    }
}

// ---------------------------------------------------------------------------
// APFS record helpers
// ---------------------------------------------------------------------------

fn jkey(object_id: u64, object_type: u64) -> u64 {
    object_id | (object_type << 60)
}

fn omap_key(oid: u64, xid: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(16);
    key.extend_from_slice(&oid.to_le_bytes());
    key.extend_from_slice(&xid.to_le_bytes());
    key
}

fn omap_value(paddr: u64) -> Vec<u8> {
    let mut value = vec![0u8; 16];
    put_u32(&mut value, 0, 0); // flags
    put_u32(&mut value, 4, BS as u32); // size
    put_u64(&mut value, 8, paddr);
    value
}

fn dstream(size: u64) -> Vec<u8> {
    let mut data = vec![0u8; 40];
    put_u64(&mut data, 0, size);
    put_u64(&mut data, 8, BS as u64);
    data
}

/// An `xf_blob_t` with one or more extended fields.
fn xfields(fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0u8; 4];
    put_u16(&mut out, 0, fields.len() as u16);
    let mut used = 0usize;
    for (field_type, data) in fields {
        out.push(*field_type);
        out.push(0);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        used += (data.len() + 7) & !7;
    }
    put_u16(&mut out, 2, used as u16);
    let data_start = out.len();
    for (_, data) in fields {
        out.extend_from_slice(data);
        while !(out.len() - data_start).is_multiple_of(8) {
            out.push(0);
        }
    }
    out
}

fn inode_key(id: u64) -> Vec<u8> {
    jkey(id, 3).to_le_bytes().to_vec()
}

fn inode_value(parent: u64, id: u64, mode: u16, size: u64) -> Vec<u8> {
    let mut value = vec![0u8; 92];
    put_u64(&mut value, 0, parent);
    put_u64(&mut value, 8, id);
    put_u64(&mut value, 16, 1_000); // create time
    put_u64(&mut value, 24, 2_000); // mod time
    put_u32(&mut value, 56, 1); // nchildren / nlink
    put_u16(&mut value, 80, mode);
    put_u64(&mut value, 84, 0); // uncompressed size
    value.extend_from_slice(&xfields(&[(8, dstream(size))]));
    value
}

fn drec_key(parent: u64, name: &[u8]) -> Vec<u8> {
    let mut key = jkey(parent, 9).to_le_bytes().to_vec();
    key.extend_from_slice(&(name.len() as u16).to_le_bytes());
    key.extend_from_slice(name);
    key
}

/// The key form used on case-insensitive or normalization-insensitive volumes.
fn drec_hashed_key(parent: u64, name: &[u8], hash: u32) -> Vec<u8> {
    let mut key = jkey(parent, 9).to_le_bytes().to_vec();
    let len_and_hash = (hash << 10) | (name.len() as u32 & 0x3FF);
    key.extend_from_slice(&len_and_hash.to_le_bytes());
    key.extend_from_slice(name);
    key
}

fn drec_value(file_id: u64, flags: u16) -> Vec<u8> {
    let mut value = vec![0u8; 18];
    put_u64(&mut value, 0, file_id);
    put_u64(&mut value, 8, 1234);
    put_u16(&mut value, 16, flags);
    value
}

fn extent_key(inode: u64, logical: u64) -> Vec<u8> {
    let mut key = jkey(inode, 8).to_le_bytes().to_vec();
    key.extend_from_slice(&logical.to_le_bytes());
    key
}

fn extent_value(length: u64, block: u64) -> Vec<u8> {
    let mut value = vec![0u8; 24];
    put_u64(&mut value, 0, length);
    put_u64(&mut value, 8, block);
    value
}

fn xattr_key(inode: u64, name: &[u8]) -> Vec<u8> {
    // j_xattr_key_t: packed id and type, name length including the NUL.
    let mut key = jkey(inode, 4).to_le_bytes().to_vec();
    key.extend_from_slice(&((name.len() + 1) as u16).to_le_bytes());
    key.extend_from_slice(name);
    key.push(0);
    key
}

fn xattr_value(flags: u16, data: &[u8]) -> Vec<u8> {
    // j_xattr_val_t: flags, data length, data.
    let mut value = vec![0u8; 4];
    put_u16(&mut value, 0, flags);
    put_u16(&mut value, 2, data.len() as u16);
    value.extend_from_slice(data);
    value
}

fn xattr_dstream_value(stream_id: u64, size: u64) -> Vec<u8> {
    // j_xattr_dstream_t followed by an apfs_dstream whose size is first.
    let mut payload = vec![0u8; 48];
    put_u64(&mut payload, 0, stream_id);
    put_u64(&mut payload, 8, size);
    put_u64(&mut payload, 16, size);
    xattr_value(XATTR_DATA_STREAM, &payload)
}

fn snap_key(oid: u64) -> Vec<u8> {
    jkey(oid, APFS_TYPE_SNAPSHOT).to_le_bytes().to_vec()
}

/// A snapshot record value: xid range, flags, name length, name bytes.
fn snap_value(xid_min: u64, xid_max: u64, flags: u32, name: Option<&str>) -> Vec<u8> {
    let mut value = vec![0u8; 24];
    put_u64(&mut value, 0, xid_min);
    put_u64(&mut value, 8, xid_max);
    put_u32(&mut value, 16, flags);
    if let Some(name) = name {
        put_u16(&mut value, 20, name.len() as u16);
        value.extend_from_slice(name.as_bytes());
    }
    value
}

/// Point the volume superblock at a snapshot metadata tree holding
/// `entries`, map that tree in the volume object map next to the fs-tree,
/// and declare `declared` snapshots. The tree block is written as stored,
/// through the volume omap, exactly like the fs-tree block.
fn apply_snapshots(image: &mut Builder, entries: &[(Vec<u8>, Vec<u8>)], declared: u64) {
    {
        let block = image.block(VOLUME_SUPERBLOCK);
        put_u64(block, 152, SNAP_META_TREE_OID); // apfs_snap_meta_tree_oid
        put_u64(block, 216, declared); // apfs_num_snapshots
    }
    image.stamp(VOLUME_SUPERBLOCK);

    image.block(VOLUME_OMAP_TREE).fill(0);
    write_node(
        image.block(VOLUME_OMAP_TREE),
        VOLUME_OMAP_TREE as u64,
        2,
        0x4000_0002,
        ROOT | LEAF | FIXED,
        16,
        16,
        &[
            (omap_key(FS_TREE_OID, 1), omap_value(FS_TREE_ROOT as u64)),
            (
                omap_key(SNAP_META_TREE_OID, 1),
                omap_value(SNAP_META_TREE as u64),
            ),
        ],
    );
    image.stamp(VOLUME_OMAP_TREE);

    write_node(
        image.block(SNAP_META_TREE),
        SNAP_META_TREE_OID,
        2,
        0x2, // OBJECT_TYPE_BTREE_NODE, virtual
        ROOT | LEAF,
        0,
        0,
        entries,
    );
    image.stamp(SNAP_META_TREE);
}

fn build_snapshot_image(entries: &[(Vec<u8>, Vec<u8>)]) -> Builder {
    let mut image = build_image();
    apply_snapshots(&mut image, entries, entries.len() as u64);
    image
}

// ---------------------------------------------------------------------------
// The container
// ---------------------------------------------------------------------------

fn build_image() -> Builder {
    build_image_with(true)
}

/// `hashed_names` selects the case-insensitive volume layout, where
/// directory-record keys carry a name hash.
fn build_image_with(hashed_names: bool) -> Builder {
    build_image_with_extra(hashed_names, &[])
}

/// `build_image_with` plus extra fs-tree records, for xattr tests.
fn build_image_with_extra(hashed_names: bool, extra_fs_entries: &[(Vec<u8>, Vec<u8>)]) -> Builder {
    let mut image = Builder::new();

    for (block, xid) in [(NXSB_PRIMARY, 1u64), (NXSB_CHECKPOINT, 2)] {
        write_nxsb(image.block(block), xid);
        image.stamp(block);
    }

    write_checkpoint_map(image.block(CHECKPOINT_MAP), 2);
    image.stamp(CHECKPOINT_MAP);

    write_omap_object(
        image.block(CONTAINER_OMAP),
        OMAP_OID,
        2,
        CONTAINER_OMAP_TREE,
    );
    image.stamp(CONTAINER_OMAP);

    write_node(
        image.block(CONTAINER_OMAP_TREE),
        CONTAINER_OMAP_TREE as u64,
        2,
        0x4000_0002, // OBJECT_TYPE_BTREE_NODE | PHYSICAL
        ROOT | LEAF | FIXED,
        16,
        16,
        &[
            (
                omap_key(VOLUME_OID, 1),
                omap_value(VOLUME_SUPERBLOCK as u64),
            ),
            (omap_key(VOLUME_OID, 3), omap_value(STALE_VOLUME as u64)),
        ],
    );
    image.stamp(CONTAINER_OMAP_TREE);

    write_apsb(
        image.block(VOLUME_SUPERBLOCK),
        VOLUME_OID,
        2,
        "Test",
        FS_TREE_OID,
        VOLUME_OMAP as u64,
        if hashed_names { 1 } else { 0 },
    );
    image.stamp(VOLUME_SUPERBLOCK);

    write_apsb(image.block(STALE_VOLUME), VOLUME_OID, 2, "Stale", 0, 0, 0);
    image.stamp(STALE_VOLUME);

    write_omap_object(
        image.block(VOLUME_OMAP),
        VOLUME_OMAP as u64,
        2,
        VOLUME_OMAP_TREE,
    );
    image.stamp(VOLUME_OMAP);

    write_node(
        image.block(VOLUME_OMAP_TREE),
        VOLUME_OMAP_TREE as u64,
        2,
        0x4000_0002,
        ROOT | LEAF | FIXED,
        16,
        16,
        &[(omap_key(FS_TREE_OID, 1), omap_value(FS_TREE_ROOT as u64))],
    );
    image.stamp(VOLUME_OMAP_TREE);

    let mut fs_entries = vec![
        (inode_key(2), inode_value(1, 2, 0o040755, 0)),
        (
            if hashed_names {
                drec_hashed_key(2, b"hello.txt\0", 0)
            } else {
                drec_key(2, b"hello.txt\0")
            },
            drec_value(16, 8),
        ),
        (inode_key(16), inode_value(2, 16, 0o100644, 15)),
        (extent_key(16, 0), extent_value(11, FILE_DATA as u64)),
        (extent_key(16, 11), extent_value(4, FILE_TAIL as u64)),
    ];
    fs_entries.extend_from_slice(extra_fs_entries);
    write_node(
        image.block(FS_TREE_ROOT),
        FS_TREE_OID,
        2,
        0x2, // OBJECT_TYPE_BTREE_NODE, virtual
        ROOT | LEAF,
        0,
        0,
        &fs_entries,
    );
    image.stamp(FS_TREE_ROOT);

    image.block(FILE_DATA)[..11].copy_from_slice(b"Hello, APFS");
    image.block(FILE_TAIL)[..4].copy_from_slice(b"more");
    image
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn parses_container_superblock() {
    let image = build_image();
    let container = ApfsContainer::parse(&image.bytes).expect("parse container");
    assert_eq!(container.block_size(), 4096);
    assert_eq!(container.block_count(), 64);
    assert_eq!(container.uuid(), CONTAINER_UUID);
    assert_eq!(container.checkpoint_descriptor_area(), (1, 2));
    // The checkpoint NXSB (xid 2) is newer than block 0 (xid 1).
    assert_eq!(container.xid(), 2);
    assert_eq!(container.checkpoint_block(), NXSB_CHECKPOINT as u64);
    assert_eq!(container.omap_oid(), OMAP_OID);
    assert_eq!(container.spaceman_oid(), 500);
    assert_eq!(container.reaper_oid(), 501);
    assert_eq!(container.next_oid(), 500);
    assert!(
        container.warnings().is_empty(),
        "{:?}",
        container.warnings()
    );
}

#[test]
fn parses_volume_superblock() {
    let image = build_image();
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    let volumes = container.volumes();
    assert_eq!(volumes.len(), 1);
    let volume = &volumes[0];
    // The omap maps oid 100 for xid 1 to "Test" and for xid 3 to "Stale";
    // checkpoint xid 2 must pick the former.
    assert_eq!(volume.name, "Test");
    assert_eq!(volume.uuid, VOLUME_UUID);
    assert_eq!(volume.index, 0);
    assert!(!volume.case_sensitive);
    assert!(!volume.normalization_insensitive);
    assert_eq!(volume.alloc_count, 7);
    assert_eq!(volume.file_count, 1);
    assert_eq!(volume.directory_count, 1);
    assert_eq!(volume.snapshot_count, 2);
    assert_eq!(volume.block_size, 4096);
    assert_eq!(volume.root_tree_oid, FS_TREE_OID);
    assert_eq!(volume.omap_oid, VOLUME_OMAP as u64);
    assert_eq!(volume.root_directory_id, 2);
    assert_eq!(
        uuid_string(&volume.uuid),
        "11111111-1111-1111-1111-111111111111"
    );
}

#[test]
fn lists_root_directory_entries() {
    let image = build_image();
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    let entries = container.entries(0);
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert_eq!(entries[0].name, "/");
    assert_eq!(entries[0].inode, 2);
    assert_eq!(entries[0].kind, EntryKind::Directory);

    let file = entries
        .iter()
        .find(|entry| entry.name == "hello.txt")
        .expect("hello.txt");
    assert_eq!(file.inode, 16);
    assert_eq!(file.parent, 2);
    assert_eq!(file.kind, EntryKind::File);
    assert_eq!(file.mode, 0o100644);
    assert_eq!(file.size, 15);
    assert_eq!(file.created, 1_000);
    assert_eq!(file.modified, 2_000);

    assert!(container.entries(7).is_empty());
}

#[test]
fn case_sensitive_volume_uses_plain_drec_keys() {
    let image = build_image_with(false);
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    let volumes = container.volumes();
    assert_eq!(volumes.len(), 1);
    assert!(volumes[0].case_sensitive);
    assert!(
        container
            .entries(0)
            .iter()
            .any(|entry| entry.name == "hello.txt")
    );
}

#[test]
fn reads_file_data_through_extents() {
    let image = build_image();
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert_eq!(
        container.read_file(0, 16),
        Some(b"Hello, APFSmore".to_vec())
    );
    assert_eq!(container.read_file(0, 99), None);
    assert_eq!(container.volume(0).unwrap().file_size(16), Some(15));
    assert_eq!(
        container.volume(0).unwrap().extents(16),
        &[
            hexcraft::apfs::Extent {
                logical: 0,
                length: 11,
                block: FILE_DATA as u64,
            },
            hexcraft::apfs::Extent {
                logical: 11,
                length: 4,
                block: FILE_TAIL as u64,
            },
        ]
    );
}

#[test]
fn detects_checksum_failure() {
    let mut image = build_image();
    // Corrupt one byte of the volume name without re-stamping the block.
    image.bytes[VOLUME_SUPERBLOCK * BS + 704] ^= 0xFF;
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(container.volumes().is_empty());
    assert!(
        container
            .warnings()
            .contains(&ApfsWarning::ChecksumMismatch {
                paddr: VOLUME_SUPERBLOCK as u64
            }),
        "{:?}",
        container.warnings()
    );
}

#[test]
fn rejects_truncated_input() {
    let image = build_image();
    assert_eq!(ApfsContainer::parse(&[]).unwrap_err(), ApfsError::TooSmall);
    assert_eq!(
        ApfsContainer::parse(&image.bytes[..100]).unwrap_err(),
        ApfsError::TooSmall
    );

    // One block is a valid block 0, but the rest of the container is gone:
    // parsing continues with warnings instead of panicking.
    let one_block = ApfsContainer::parse(&image.bytes[..BS]).unwrap();
    assert!(
        one_block
            .warnings()
            .contains(&ApfsWarning::TruncatedContainer {
                expected: BLOCKS as u64,
                available: 1,
            })
    );
    assert!(one_block.volumes().is_empty());
    assert!(one_block.entries(0).is_empty());
}

#[test]
fn rejects_non_apfs_and_bad_block_size() {
    let mut bytes = build_image().bytes;
    bytes[32] ^= 0xFF; // break the NXSB magic
    assert_eq!(
        ApfsContainer::parse(&bytes).unwrap_err(),
        ApfsError::NotApfs
    );

    let mut bytes = build_image().bytes;
    put_u32(&mut bytes, 36, 1234); // not a power of two
    assert_eq!(
        ApfsContainer::parse(&bytes).unwrap_err(),
        ApfsError::UnsupportedBlockSize(1234)
    );
}

#[test]
fn hostile_btree_node_is_contained() {
    let mut image = build_image();
    {
        let block = image.block(FS_TREE_ROOT);
        put_u32(block, 36, u32::MAX); // nkeys
    }
    image.stamp(FS_TREE_ROOT); // keep the checksum valid, so nkeys is the check
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(container.entries(0).is_empty());
    assert!(
        container
            .warnings()
            .contains(&ApfsWarning::BtreeNodeRejected {
                paddr: FS_TREE_ROOT as u64
            }),
        "{:?}",
        container.warnings()
    );
}

#[test]
fn object_header_fields() {
    let image = build_image();
    let header = ObjectHeader::parse(&image.bytes[..BS]).unwrap();
    assert_eq!(header.oid, 1);
    assert_eq!(header.xid, 1);
    assert_eq!(header.kind(), 1);
    assert!(!header.is_noheader());
    assert!(ObjectHeader::parse(&[0u8; 8]).is_none());
}

#[test]
fn fletcher64_checksum_round_trip() {
    let mut block = vec![0u8; BS];
    for (index, byte) in block.iter_mut().enumerate().skip(8) {
        *byte = (index * 31 + 7) as u8;
    }
    let mut ignored = block.clone();
    ignored[..8].fill(0xAB);
    let checksum = object_checksum(&block);
    assert_eq!(object_checksum(&ignored), checksum);
    block[..8].copy_from_slice(&checksum.to_le_bytes());

    assert!(verify_object_checksum(&block));

    block[100] ^= 1;
    assert!(!verify_object_checksum(&block));
    assert!(!verify_object_checksum(&[]));
    assert!(!verify_object_checksum(&[0u8; 64]));
}

// ---------------------------------------------------------------------------
// Keybag and volume encryption
// ---------------------------------------------------------------------------

/// Offset of `nx_keylocker` in the container superblock.
const KEYBAG_OFFSET: usize = 0x510;
const CONTAINER_KEYBAG: usize = 30;
const VOLUME_KEYBAG: usize = 32;
const APFS_DATA: usize = 34;

const PASSPHRASE: &[u8] = b"correct horse battery staple";
const KEK: [u8; 32] = [0x44; 32];
const VEK: [u8; 32] = [0x55; 32];
const KEK_SALT: [u8; 16] = [0x66; 16];
const KEK_USER_UUID: [u8; 16] = [0x77; 16];
const SEP_USER_UUID: [u8; 16] = [0x88; 16];
const OTHER_USER_UUID: [u8; 16] = [0x99; 16];
const ITERATIONS: u32 = 1000;

fn ber_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn ber(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    ber_length(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

fn ber_u32(tag: u8, value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(3);
    ber(tag, &bytes[first..])
}

/// A wrapped key record: `SEQUENCE { [0], [1] hmac, [2] salt, [3] keyblob }`
/// where the keyblob holds the uuid, metadata, wrapped key and optional KDF
/// parameters.
fn key_record(
    uuid: &[u8; 16],
    flags: &[u8],
    wrapped_key: &[u8],
    iterations: Option<u32>,
    salt: Option<&[u8]>,
) -> Vec<u8> {
    let mut keyblob = ber(0x80, &[0]);
    keyblob.extend_from_slice(&ber(0x81, uuid));
    keyblob.extend_from_slice(&ber(0x82, flags));
    keyblob.extend_from_slice(&ber(0x83, wrapped_key));
    if let Some(iterations) = iterations {
        keyblob.extend_from_slice(&ber_u32(0x84, iterations));
    }
    if let Some(salt) = salt {
        keyblob.extend_from_slice(&ber(0x85, salt));
    }
    let mut sequence = ber(0x80, &[0]);
    sequence.extend_from_slice(&ber(0x81, &[0x11; 32]));
    sequence.extend_from_slice(&ber(0x82, &[0x22; 8]));
    sequence.extend_from_slice(&ber(0xA3, &keyblob));
    ber(0x30, &sequence)
}

fn keybag_object(object_type: u32, entries: &[([u8; 16], u16, Vec<u8>)]) -> Vec<u8> {
    let mut block = vec![0u8; BS];
    put_u64(&mut block, 8, 1);
    put_u64(&mut block, 16, 1);
    put_u32(&mut block, 24, object_type);
    put_u16(&mut block, 32, 2); // kl_version
    put_u16(&mut block, 34, entries.len() as u16);
    let mut offset = 48;
    for (uuid, tag, data) in entries {
        block[offset..offset + 16].copy_from_slice(uuid);
        put_u16(&mut block, offset + 16, *tag);
        put_u16(&mut block, offset + 18, data.len() as u16);
        block[offset + 24..offset + 24 + data.len()].copy_from_slice(data);
        offset += ((24 + data.len() + 15) & !15).max(16);
    }
    put_u32(&mut block, 36, (offset - 32) as u32); // kl_nbytes
    let checksum = object_checksum(&block);
    block[..8].copy_from_slice(&checksum.to_le_bytes());
    block
}

/// AES-XTS encrypt a keybag the way APFS stores it: 512-byte sectors keyed by
/// `uuid` twice, tweak = absolute sector index.
fn encrypt_keybag(block: &mut [u8], uuid: &[u8; 16], block_index: usize) {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(uuid);
    key[16..].copy_from_slice(uuid);
    let first_sector = (block_index * BS / 512) as u64;
    for (index, sector) in block.chunks_mut(512).enumerate() {
        aes_xts_encrypt(&key, first_sector + index as u64, sector).unwrap();
    }
}

/// The container of `build_image()` with keybags added and the volume marked
/// encrypted. `encrypt` stores the keybags AES-XTS encrypted (or plaintext),
/// `corrupt_vek` breaks the KEK-wrapped volume key.
fn build_keybag_image(encrypt: bool, corrupt_vek: bool) -> Builder {
    build_keybag_image_with(encrypt, corrupt_vek, |_| {})
}

/// Like [`build_keybag_image`], but `configure` can add to or replace the
/// volume keybag entries (each is a UUID, a tag and the entry data).
fn build_keybag_image_with(
    encrypt: bool,
    corrupt_vek: bool,
    configure: impl FnOnce(&mut Vec<([u8; 16], u16, Vec<u8>)>),
) -> Builder {
    let mut image = build_image_with(false);
    for block_index in [NXSB_PRIMARY, NXSB_CHECKPOINT] {
        let block = image.block(block_index);
        put_u64(block, KEYBAG_OFFSET, CONTAINER_KEYBAG as u64);
        put_u64(block, KEYBAG_OFFSET + 8, 1);
        image.stamp(block_index);
    }
    {
        let block = image.block(VOLUME_SUPERBLOCK);
        put_u64(block, 264, 0); // APFS_FS_UNENCRYPTED is clear
        put_u16(block, 0x60, 5); // meta crypto major
        put_u16(block, 0x62, 0); // meta crypto minor
        put_u32(block, 0x64, 1); // crypto flags
        put_u32(block, 0x68, 4); // persistent class
        put_u32(block, 0x6C, 0x10); // key OS version
        put_u16(block, 0x70, 1); // key revision
        image.stamp(VOLUME_SUPERBLOCK);
    }

    let mut derived = [0u8; 32];
    pbkdf2_hmac_sha256(PASSPHRASE, &KEK_SALT, ITERATIONS, &mut derived).unwrap();
    let wrapped_kek = aes_key_wrap(&derived, &KEK).unwrap();
    let mut wrapped_vek = aes_key_wrap(&KEK, &VEK).unwrap();
    if corrupt_vek {
        let last = wrapped_vek.len() - 1;
        wrapped_vek[last] ^= 0xFF;
    }

    let vek_record = key_record(&VOLUME_UUID, &[0u8; 8], &wrapped_vek, None, None);
    let kek_record = key_record(
        &KEK_USER_UUID,
        &[0u8; 8],
        &wrapped_kek,
        Some(ITERATIONS),
        Some(&KEK_SALT),
    );
    let mut prange = Vec::new();
    prange.extend_from_slice(&(VOLUME_KEYBAG as u64).to_le_bytes());
    prange.extend_from_slice(&1u64.to_le_bytes());
    let container_keybag = keybag_object(
        0x6B65_7973, // 'keys'
        &[
            (VOLUME_UUID, 2, vek_record),
            (VOLUME_UUID, 3, prange),
            (VOLUME_UUID, 4, b"container hint\0".to_vec()),
        ],
    );
    let mut volume_entries = vec![
        (KEK_USER_UUID, 3, kek_record),
        (KEK_USER_UUID, 4, b"volume hint\0".to_vec()),
    ];
    configure(&mut volume_entries);
    let volume_keybag = keybag_object(
        0x7265_6373, // 'recs'
        &volume_entries,
    );
    let mut container = container_keybag;
    let mut volume = volume_keybag;
    if encrypt {
        encrypt_keybag(&mut container, &CONTAINER_UUID, CONTAINER_KEYBAG);
        encrypt_keybag(&mut volume, &VOLUME_UUID, VOLUME_KEYBAG);
    }
    image.block(CONTAINER_KEYBAG).copy_from_slice(&container);
    image.block(VOLUME_KEYBAG).copy_from_slice(&volume);

    // A data block encrypted with the volume key, tweak = its sector index.
    let plaintext: Vec<u8> = (0..BS).map(|index| (index % 251) as u8).collect();
    let mut ciphertext = plaintext.clone();
    let first_sector = (APFS_DATA * BS / 512) as u64;
    for (index, sector) in ciphertext.chunks_mut(512).enumerate() {
        aes_xts_encrypt(&VEK, first_sector + index as u64, sector).unwrap();
    }
    image.block(APFS_DATA).copy_from_slice(&ciphertext);
    image
}

fn keybag_image() -> Builder {
    build_keybag_image(true, false)
}

#[test]
fn container_keybag_and_volume_encryption_metadata() {
    let image = keybag_image();
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert_eq!(container.keylocker_extent(), (CONTAINER_KEYBAG as u64, 1));
    let keybag = container.keybag().expect("container keybag");
    assert_eq!(keybag.version, 2);
    assert_eq!(keybag.entries().len(), 3);
    assert_eq!(keybag.entries()[0].tag, KeybagTag::VolumeKey);
    assert_eq!(keybag.entries()[0].uuid, VOLUME_UUID);
    assert_eq!(keybag.entries()[1].tag, KeybagTag::VolumeUnlockRecords);
    assert_eq!(keybag.entries()[2].tag, KeybagTag::VolumePassphraseHint);

    let volume = container.volume(0).unwrap();
    let encryption = &volume.encryption;
    assert!(encryption.encrypted);
    assert!(encryption.keybag_present);
    assert_eq!(encryption.keybag_extent, Some((VOLUME_KEYBAG as u64, 1)));
    assert_eq!(encryption.wrapped_volume_key_len, Some(40));
    assert_eq!(encryption.pbkdf2_iterations, Some(ITERATIONS));
    assert_eq!(encryption.pbkdf2_salt.as_deref(), Some(KEK_SALT.as_slice()));
    assert_eq!(encryption.passphrase_hint.as_deref(), Some("volume hint"));
    assert_eq!(encryption.kek_records, 1);
    assert_eq!(encryption.meta_crypto_major, 5);
    assert_eq!(encryption.persistent_class, 4);
    assert_eq!(encryption.key_revision, 1);
    assert!(container.volume_keybag(0).is_some());
    assert!(container.volume_keybag(1).is_none());
}

#[test]
fn apfs_keybag_unlocks_volume_key() {
    let image = keybag_image();
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    let key = container.unlock_volume(0, PASSPHRASE).expect("unlock");
    assert_eq!(key.as_bytes(), &VEK);
    // The key is never printed.
    assert!(!format!("{key:?}").contains("55"));

    assert!(matches!(
        container.unlock_volume(0, b"wrong passphrase"),
        Err(KeybagError::WrongPassphrase)
    ));
    assert!(matches!(
        container.unlock_volume(9, PASSPHRASE),
        Err(KeybagError::UnknownVolume)
    ));
}

/// A flags=2 KEK record (AES-128 CoreStorage-compatible mode): the
/// password key is 16 bytes of PBKDF2 output unwrapping a 24-byte
/// wrapped KEK, and the volume key it protects is the matching
/// 128-bit record, extended to the AES-XTS pair on unlock. The
/// flags are the first little-endian u32 of the 8-byte metadata.
#[test]
fn flags2_kek_record_derives_a_128_bit_password_key() {
    let mut flags = [0u8; 8];
    flags[..4].copy_from_slice(&2u32.to_le_bytes());
    let mut derived16 = [0u8; 16];
    pbkdf2_hmac_sha256(PASSPHRASE, &KEK_SALT, ITERATIONS, &mut derived16).unwrap();
    let wrapped_kek = aes_key_wrap(&derived16, &KEK[..16]).unwrap();
    assert_eq!(wrapped_kek.len(), 24);

    let mut image = build_keybag_image_with(true, false, |entries| {
        entries.clear();
        entries.push((
            KEK_USER_UUID,
            3,
            key_record(
                &KEK_USER_UUID,
                &flags,
                &wrapped_kek,
                Some(ITERATIONS),
                Some(&KEK_SALT),
            ),
        ));
    });

    // The volume key record to match: a 128-bit VEK wrapped with the
    // same 128-bit KEK, flags 2.
    let wrapped_vek = aes_key_wrap(&KEK[..16], &VEK[..16]).unwrap();
    let vek_record = key_record(&VOLUME_UUID, &flags, &wrapped_vek, None, None);
    let mut prange = Vec::new();
    prange.extend_from_slice(&(VOLUME_KEYBAG as u64).to_le_bytes());
    prange.extend_from_slice(&1u64.to_le_bytes());
    let container_keybag = keybag_object(
        0x6B65_7973, // 'keys'
        &[
            (VOLUME_UUID, 2, vek_record),
            (VOLUME_UUID, 3, prange),
            (VOLUME_UUID, 4, b"container hint\0".to_vec()),
        ],
    );
    let mut cipher = container_keybag;
    encrypt_keybag(&mut cipher, &CONTAINER_UUID, CONTAINER_KEYBAG);
    image.block(CONTAINER_KEYBAG).copy_from_slice(&cipher);

    let container = ApfsContainer::parse(&image.bytes).unwrap();
    let encryption = &container.volume(0).unwrap().encryption;
    assert_eq!(encryption.pbkdf2_iterations, Some(ITERATIONS));
    assert_eq!(encryption.users.len(), 1);
    assert_eq!(encryption.users[0].flags, Some(2));
    assert_eq!(encryption.users[0].wrapped_kek_len, 24);
    assert_eq!(encryption.users[0].protection, KekProtection::Passphrase);

    let key = container
        .unlock_volume(0, PASSPHRASE)
        .expect("unlock with a flags=2 record");
    let mut expected = [0u8; 32];
    expected[..16].copy_from_slice(&VEK[..16]);
    let mut input = [0u8; 32];
    input[..16].copy_from_slice(&VEK[..16]);
    input[16..].copy_from_slice(&VOLUME_UUID);
    let digest = HashAlgorithm::Sha256.digest(&input);
    expected[16..].copy_from_slice(&digest[..16]);
    assert_eq!(key.as_bytes(), &expected);

    assert!(matches!(
        container.unlock_volume(0, b"wrong passphrase"),
        Err(KeybagError::WrongPassphrase)
    ));
}

#[test]
fn key_hierarchy_summarises_users_and_unlock() {
    let image = keybag_image();
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    let mut hierarchy = container.key_hierarchy(0).expect("hierarchy");
    assert_eq!(hierarchy.user_count(), 1);
    let user = &hierarchy.users()[0];
    assert_eq!(user.uuid, KEK_USER_UUID);
    assert_eq!(user.protection, KekProtection::Passphrase);
    assert_eq!(user.iterations, Some(ITERATIONS));
    assert_eq!(user.salt.as_deref(), Some(KEK_SALT.as_slice()));
    assert_eq!(hierarchy.hint(), Some("volume hint"));
    assert_eq!(hierarchy.vek_strength(), Some(256));
    assert_eq!(hierarchy.wrapped_volume_key_len(), Some(40));
    assert!(!hierarchy.is_unlocked());
    assert_eq!(hierarchy.unlocked_index(), None);
    assert_eq!(hierarchy.unlocked_user(), None);
    assert_eq!(hierarchy.se_protected_users(), 0);
    assert_eq!(hierarchy.corrupt_users(), 0);
    assert!(hierarchy.take_volume_key().is_none());

    let mut hierarchy = container.unlock_hierarchy(0, PASSPHRASE).expect("unlock");
    assert!(hierarchy.is_unlocked());
    assert_eq!(hierarchy.unlocked_index(), Some(0));
    assert_eq!(hierarchy.unlocked_user().unwrap().uuid, KEK_USER_UUID);
    let key = hierarchy.take_volume_key().expect("volume key");
    assert_eq!(key.as_bytes(), &VEK);
    assert!(!hierarchy.is_unlocked());

    // The summary reports users and strength but never key bytes.
    let debug = format!("{hierarchy:?}");
    assert!(debug.contains("KeyHierarchy"), "{debug}");
    assert!(debug.contains("vek_strength"), "{debug}");
    assert!(!debug.contains("[85, 85"), "{debug}");
    assert!(!debug.contains("[68, 68"), "{debug}");
}

#[test]
fn tries_every_user_record() {
    let image = build_keybag_image_with(true, false, |entries| {
        // A well-formed passphrase record for another passphrase comes first:
        // its KEK unwrap fails, and the second user must still be tried.
        let mut other = [0u8; 32];
        pbkdf2_hmac_sha256(b"other passphrase", &KEK_SALT, ITERATIONS, &mut other).unwrap();
        let wrong_kek = aes_key_wrap(&other, &KEK).unwrap();
        let wrong = key_record(
            &OTHER_USER_UUID,
            &[0u8; 8],
            &wrong_kek,
            Some(ITERATIONS),
            Some(&KEK_SALT),
        );
        entries.insert(0, (OTHER_USER_UUID, 3, wrong));
    });
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    let hierarchy = container
        .unlock_hierarchy(0, PASSPHRASE)
        .expect("the second user unlocks");
    assert_eq!(hierarchy.user_count(), 2);
    assert_eq!(hierarchy.users()[0].uuid, OTHER_USER_UUID);
    assert_eq!(hierarchy.users()[1].uuid, KEK_USER_UUID);
    assert_eq!(hierarchy.unlocked_index(), Some(1));
    assert_eq!(hierarchy.unlocked_user().unwrap().uuid, KEK_USER_UUID);
}

#[test]
fn secure_enclave_record_needs_sep() {
    let image = build_keybag_image_with(true, false, |entries| {
        entries.clear();
        // A valid wrapped KEK with no PBKDF2 parameters: only the SEP holds
        // the key that unwraps it.
        let wrapped = aes_key_wrap(&[0xAB; 32], &KEK).unwrap();
        let sep = key_record(&SEP_USER_UUID, &[0u8; 8], &wrapped, None, None);
        entries.push((SEP_USER_UUID, 3, sep));
    });
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    let encryption = &container.volume(0).unwrap().encryption;
    assert_eq!(encryption.users.len(), 1);
    assert_eq!(encryption.users[0].protection, KekProtection::SecureEnclave);
    assert_eq!(encryption.se_protected_records, 1);
    assert_eq!(encryption.pbkdf2_iterations, None);
    assert!(matches!(
        container.unlock_volume(0, PASSPHRASE),
        Err(KeybagError::SeKeyRequired)
    ));
}

#[test]
fn corrupt_user_record_is_distinguished_from_wrong_passphrase() {
    let image = build_keybag_image_with(true, false, |entries| {
        entries.clear();
        let wrapped = aes_key_wrap(&[0xAB; 32], &KEK).unwrap();
        // Iterations without a salt: incomplete PBKDF2 parameters.
        let corrupt = key_record(&SEP_USER_UUID, &[0u8; 8], &wrapped, Some(ITERATIONS), None);
        entries.push((SEP_USER_UUID, 3, corrupt));
    });
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert_eq!(container.volume(0).unwrap().encryption.corrupt_records, 1);
    assert!(matches!(
        container.unlock_volume(0, PASSPHRASE),
        Err(KeybagError::CorruptRecord { index: 0, .. })
    ));

    // A valid record with the wrong passphrase is still just wrong.
    let image = keybag_image();
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(matches!(
        container.unlock_volume(0, b"wrong passphrase"),
        Err(KeybagError::WrongPassphrase)
    ));
}

#[test]
fn iteration_cap_is_enforced() {
    let image = build_keybag_image_with(true, false, |entries| {
        entries.clear();
        let wrapped = aes_key_wrap(&[0xAB; 32], &KEK).unwrap();
        let huge = key_record(
            &KEK_USER_UUID,
            &[0u8; 8],
            &wrapped,
            Some(u32::MAX),
            Some(&KEK_SALT),
        );
        entries.push((KEK_USER_UUID, 3, huge));
    });
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(matches!(
        container.unlock_volume(0, PASSPHRASE),
        Err(KeybagError::Unsupported { .. })
    ));
}

#[test]
fn corrupt_wrapped_volume_key_is_key_unwrap_error() {
    let image = build_keybag_image(true, true);
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(matches!(
        container.unlock_volume(0, PASSPHRASE),
        Err(KeybagError::KeyUnwrap { what: "volume key" })
    ));
}

#[test]
fn plaintext_keybag_is_accepted() {
    let mut image = build_keybag_image(false, false);
    // A multi-block extent: the plaintext check must look at the first block's
    // checksum, while the locker's kl_nbytes still bounds the entries.
    for block_index in [NXSB_PRIMARY, NXSB_CHECKPOINT] {
        let block = image.block(block_index);
        put_u64(block, KEYBAG_OFFSET + 8, 2);
        image.stamp(block_index);
    }
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(container.keybag().is_some());
    assert!(container.unlock_volume(0, PASSPHRASE).is_ok());
}

#[test]
fn keybag_area_decryption_is_sector_based() {
    let uuid = [0x42u8; 16];
    let plain: Vec<u8> = (0..1024).map(|index| (index % 251) as u8).collect();
    let mut cipher = plain.clone();
    encrypt_keybag(&mut cipher, &uuid, 2);
    assert_eq!(decrypt_keybag_area(&cipher, &uuid, 16).unwrap(), plain);
    assert_ne!(decrypt_keybag_area(&cipher, &uuid, 0).unwrap(), plain);
    assert!(matches!(
        decrypt_keybag_area(&cipher[..100], &uuid, 0),
        Err(KeybagError::OutOfRange { .. })
    ));
    assert!(matches!(
        decrypt_keybag_area(&[], &uuid, 0),
        Err(KeybagError::OutOfRange { .. })
    ));
}

#[test]
fn wrapped_key_ber_is_bounds_checked() {
    assert!(parse_wrapped_key(&[]).is_none());
    assert!(parse_wrapped_key(&[0x30]).is_none());
    // Indefinite length is not accepted.
    assert!(parse_wrapped_key(&[0x30, 0x80, 0x00, 0x00]).is_none());
    // A length far beyond the data.
    assert!(parse_wrapped_key(&[0x30, 0x82, 0xFF, 0xFF, 0x00]).is_none());
    // An over-long wrapped key is rejected.
    let mut keyblob = ber(0x80, &[0]);
    keyblob.extend_from_slice(&ber(0x83, &[0xAA; 129]));
    assert!(parse_wrapped_key(&ber(0x30, &ber(0xA3, &keyblob))).is_none());
    // A truncated field after a valid wrapped key leaves it uninterpreted.
    let mut keyblob = ber(0x83, &[0xAA; 40]);
    keyblob.extend_from_slice(&[0x84, 0x7F, 0x00]);
    let parsed = parse_wrapped_key(&ber(0x30, &ber(0xA3, &keyblob))).unwrap();
    assert_eq!(parsed.wrapped_key.len(), 40);
    assert_eq!(parsed.iterations, None);
    assert_eq!(parsed.salt, None);
}

/// Decrypt the container keybag block, patch its plaintext, and store it
/// encrypted again, so hostile-field tests corrupt what the parser sees.
fn patch_container_keybag(image: &mut Builder, patch: impl FnOnce(&mut [u8])) {
    let first_sector = (CONTAINER_KEYBAG * BS / 512) as u64;
    let mut plain =
        decrypt_keybag_area(image.block(CONTAINER_KEYBAG), &CONTAINER_UUID, first_sector).unwrap();
    patch(&mut plain);
    encrypt_keybag(&mut plain, &CONTAINER_UUID, CONTAINER_KEYBAG);
    image.block(CONTAINER_KEYBAG).copy_from_slice(&plain);
}

#[test]
fn hostile_keybag_fields_are_contained() {
    // An entry whose key length runs past the locker.
    let mut image = build_keybag_image(true, false);
    patch_container_keybag(&mut image, |block| put_u16(block, 48 + 18, 0xFFFF));
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(container.keybag().is_some());
    assert!(matches!(
        container.unlock_volume(0, PASSPHRASE),
        Err(KeybagError::MissingVolumeKey)
    ));

    // kl_nbytes larger than the keybag block.
    let mut image = build_keybag_image(true, false);
    patch_container_keybag(&mut image, |block| put_u32(block, 36, u32::MAX));
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(container.keybag().is_none());
    assert!(container.warnings().contains(&ApfsWarning::InvalidKeybag {
        paddr: CONTAINER_KEYBAG as u64
    }));

    // A key locker extent outside the image.
    let mut image = build_keybag_image(true, false);
    for block_index in [NXSB_PRIMARY, NXSB_CHECKPOINT] {
        let block = image.block(block_index);
        put_u64(block, KEYBAG_OFFSET, 1_000_000);
        image.stamp(block_index);
    }
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(container.keybag().is_none());
    assert!(
        container
            .warnings()
            .contains(&ApfsWarning::KeybagUnreadable { paddr: 1_000_000 })
    );

    // kl_nkeys far beyond the entries actually present.
    let mut image = build_keybag_image(true, false);
    patch_container_keybag(&mut image, |block| put_u16(block, 34, u16::MAX));
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert_eq!(container.keybag().unwrap().entries().len(), 3);
}

// ---------------------------------------------------------------------------
// Extended attributes
// ---------------------------------------------------------------------------

#[test]
fn xattrs_on_a_file_are_parsed() {
    let binary: Vec<u8> = vec![0x00, 0xFF, 0xFE, b'a', 0x00, b'b'];
    let image = build_image_with_extra(
        true,
        &[
            // Deliberately unordered: the listing comes back sorted by name.
            (
                xattr_key(16, b"user.test"),
                xattr_value(XATTR_DATA_EMBEDDED, &binary),
            ),
            (
                xattr_key(16, b"com.apple.FinderInfo"),
                xattr_value(XATTR_DATA_EMBEDDED | XATTR_FILE_SYSTEM_OWNED, &[0xAA; 32]),
            ),
            (
                xattr_key(16, b"user.empty"),
                xattr_value(XATTR_DATA_EMBEDDED, &[]),
            ),
            (
                xattr_key(2, b"user.root"),
                xattr_value(XATTR_DATA_EMBEDDED, b"rootval"),
            ),
        ],
    );
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(
        container.warnings().is_empty(),
        "{:?}",
        container.warnings()
    );
    let volume = container.volume(0).unwrap();

    let xattrs = volume.xattrs(16);
    let names: Vec<&str> = xattrs.iter().map(|xattr| xattr.name.as_str()).collect();
    assert_eq!(names, ["com.apple.FinderInfo", "user.empty", "user.test"]);
    assert!(xattrs.iter().all(|xattr| xattr.inode == 16));
    assert_eq!(
        xattrs[0].flags,
        XATTR_DATA_EMBEDDED | XATTR_FILE_SYSTEM_OWNED
    );
    assert_eq!(xattrs[0].value, vec![0xAA; 32]);
    assert_eq!(xattrs[1].value, Vec::<u8>::new());
    assert_eq!(xattrs[2].value, binary);

    assert_eq!(volume.xattr(16, "user.test").unwrap().value, binary);
    assert_eq!(volume.xattr(16, "user.root"), None);
    assert_eq!(volume.xattr(2, "user.root").unwrap().value, b"rootval");
    assert_eq!(
        container.xattrs(0, 16),
        vec![
            Xattr {
                inode: 16,
                name: "com.apple.FinderInfo".to_string(),
                flags: XATTR_DATA_EMBEDDED | XATTR_FILE_SYSTEM_OWNED,
                value: vec![0xAA; 32],
            },
            Xattr {
                inode: 16,
                name: "user.empty".to_string(),
                flags: XATTR_DATA_EMBEDDED,
                value: Vec::new(),
            },
            Xattr {
                inode: 16,
                name: "user.test".to_string(),
                flags: XATTR_DATA_EMBEDDED,
                value: binary,
            },
        ]
    );
    assert!(container.xattrs(9, 16).is_empty());
}

#[test]
fn file_without_xattrs_has_none() {
    let image = build_image();
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    let volume = container.volume(0).unwrap();
    assert!(volume.xattrs(16).is_empty());
    assert!(volume.xattrs(2).is_empty());
    assert!(volume.xattrs(999).is_empty());
    assert_eq!(volume.xattr(16, "user.test"), None);
    assert!(container.xattrs(0, 16).is_empty());
    assert!(
        !container
            .warnings()
            .iter()
            .any(|warning| matches!(warning, ApfsWarning::InvalidXattrRecord { .. })),
        "{:?}",
        container.warnings()
    );
}

#[test]
fn large_xattr_value_comes_from_its_data_stream() {
    let mut image = build_image_with_extra(
        true,
        &[
            (xattr_key(16, b"user.big"), xattr_dstream_value(300, 20)),
            (extent_key(300, 0), extent_value(11, FILE_DATA as u64)),
            (extent_key(300, 11), extent_value(9, FILE_TAIL as u64)),
        ],
    );
    image.block(FILE_TAIL)[..9].copy_from_slice(b"tail-tail");
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(
        container.warnings().is_empty(),
        "{:?}",
        container.warnings()
    );
    let xattr = container
        .volume(0)
        .unwrap()
        .xattr(16, "user.big")
        .expect("user.big");
    assert_eq!(xattr.inode, 16);
    assert_eq!(xattr.flags, XATTR_DATA_STREAM);
    assert_eq!(xattr.value, b"Hello, APFStail-tail");
}

#[test]
fn symlink_target_comes_from_symlink_xattr() {
    // APFS stores a symlink's target in the filesystem-owned
    // `com.apple.fs.symlink` xattr, NUL-terminated as stored; the stream
    // form carries the same bytes through its extents. Both must surface
    // as file content, with the target length as the entry size.
    let image = build_image_with_extra(
        false,
        &[
            (inode_key(24), inode_value(2, 24, 0o120777, 0)),
            (drec_key(2, b"a_link\0"), drec_value(24, 0xA)),
            (
                xattr_key(24, b"com.apple.fs.symlink"),
                xattr_value(
                    XATTR_DATA_EMBEDDED | XATTR_FILE_SYSTEM_OWNED,
                    b"a_directory/another_file\x00",
                ),
            ),
            (inode_key(25), inode_value(2, 25, 0o120777, 0)),
            (drec_key(2, b"stream_link\0"), drec_value(25, 0xA)),
            (
                xattr_key(25, b"com.apple.fs.symlink"),
                xattr_dstream_value(300, 12),
            ),
            (extent_key(300, 0), extent_value(11, FILE_DATA as u64)),
            // Block 22 is unused and zero-filled, so the twelfth stream
            // byte is the stored NUL terminator.
            (extent_key(300, 11), extent_value(1, 22)),
        ],
    );
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(
        container.warnings().is_empty(),
        "{:?}",
        container.warnings()
    );
    let volume = container.volume(0).unwrap();

    let entries = container.entries(0);
    let link = entries
        .iter()
        .find(|entry| entry.name == "a_link")
        .expect("a_link");
    assert_eq!(link.inode, 24);
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(link.mode, 0o120777);
    assert_eq!(link.size, 24);
    assert_eq!(
        container.read_file(0, 24),
        Some(b"a_directory/another_file".to_vec())
    );
    assert_eq!(volume.file_size(24), Some(24));
    // The xattr itself keeps the stored bytes, terminator included.
    assert_eq!(
        volume.xattr(24, "com.apple.fs.symlink").unwrap().value,
        b"a_directory/another_file\x00".to_vec()
    );

    let stream_link = entries
        .iter()
        .find(|entry| entry.name == "stream_link")
        .expect("stream_link");
    assert_eq!(stream_link.kind, EntryKind::Symlink);
    assert_eq!(stream_link.size, 11);
    assert_eq!(container.read_file(0, 25), Some(b"Hello, APFS".to_vec()));
    assert_eq!(volume.file_size(25), Some(11));

    // A regular file is unaffected.
    assert_eq!(
        container.read_file(0, 16),
        Some(b"Hello, APFSmore".to_vec())
    );
}

#[test]
fn hostile_xattr_records_are_dropped() {
    // A value header claiming far more data than the record holds.
    let mut truncated = vec![0u8; 4];
    put_u16(&mut truncated, 0, XATTR_DATA_EMBEDDED);
    put_u16(&mut truncated, 2, 100);
    truncated.extend_from_slice(b"abc");
    let mut absurd = vec![0u8; 4];
    put_u16(&mut absurd, 0, XATTR_DATA_EMBEDDED);
    put_u16(&mut absurd, 2, u16::MAX);
    absurd.extend_from_slice(b"data");
    // A name length running past the key.
    let mut bad_name_len = jkey(16, 4).to_le_bytes().to_vec();
    bad_name_len.extend_from_slice(&500u16.to_le_bytes());
    bad_name_len.extend_from_slice(b"user.badname\0");
    // A name with no NUL terminator where its length ends.
    let mut no_nul = jkey(16, 4).to_le_bytes().to_vec();
    no_nul.extend_from_slice(&(b"user.nonul".len() as u16).to_le_bytes());
    no_nul.extend_from_slice(b"user.nonul");
    // A data-stream record that is not one stream record long.
    let bad_dstream_key = xattr_key(16, b"user.baddstream");
    // An empty name: length 1 holding only the terminator.
    let mut empty_name = jkey(16, 4).to_le_bytes().to_vec();
    empty_name.extend_from_slice(&1u16.to_le_bytes());
    empty_name.push(0);

    let image = build_image_with_extra(
        true,
        &[
            (
                xattr_key(16, b"user.good"),
                xattr_value(XATTR_DATA_EMBEDDED, b"good"),
            ),
            (
                xattr_key(16, b"user.dup"),
                xattr_value(XATTR_DATA_EMBEDDED, b"first"),
            ),
            (
                xattr_key(16, b"user.dup"),
                xattr_value(XATTR_DATA_EMBEDDED, b"second"),
            ),
            (xattr_key(16, b"user.trunc"), truncated),
            (xattr_key(16, b"user.absurd"), absurd),
            (bad_name_len, xattr_value(XATTR_DATA_EMBEDDED, b"x")),
            (no_nul, xattr_value(XATTR_DATA_EMBEDDED, b"x")),
            (empty_name, xattr_value(XATTR_DATA_EMBEDDED, b"x")),
            (bad_dstream_key, xattr_value(XATTR_DATA_STREAM, &[0u8; 10])),
            (
                xattr_key(16, b"user.toobig"),
                xattr_dstream_value(301, 16 * 1024 * 1024),
            ),
        ],
    );
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    let volume = container.volume(0).unwrap();
    let xattrs = volume.xattrs(16);
    let names: Vec<&str> = xattrs.iter().map(|xattr| xattr.name.as_str()).collect();
    assert_eq!(names, ["user.dup", "user.good"], "{xattrs:?}");
    assert_eq!(volume.xattr(16, "user.dup").unwrap().value, b"first");
    assert_eq!(volume.xattr(16, "user.trunc"), None);
    assert_eq!(volume.xattr(16, "user.toobig"), None);
    assert!(
        container
            .warnings()
            .contains(&ApfsWarning::InvalidXattrRecord { inode: 16 }),
        "{:?}",
        container.warnings()
    );
    // The rest of the tree is unaffected.
    assert!(
        container
            .entries(0)
            .iter()
            .any(|entry| entry.name == "hello.txt")
    );
    assert_eq!(
        container.read_file(0, 16),
        Some(b"Hello, APFSmore".to_vec())
    );
}

// ---------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------

#[test]
fn volume_without_snapshot_tree_has_no_snapshots() {
    // The plain synthetic image declares a snapshot count but no tree oid:
    // that is an absence, not an error, and stays warning-free.
    let image = build_image();
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(container.volume(0).unwrap().snapshots().is_empty());
    assert!(container.snapshots(0).is_empty());
    assert!(container.snapshots(9).is_empty());
    assert!(
        container.warnings().is_empty(),
        "{:?}",
        container.warnings()
    );

    // An empty snapshot tree (oid present, no records) is likewise empty.
    let image = build_snapshot_image(&[]);
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert_eq!(container.volume(0).unwrap().snapshot_count, 0);
    assert!(container.snapshots(0).is_empty());
    assert!(
        container.warnings().is_empty(),
        "{:?}",
        container.warnings()
    );
}

#[test]
fn single_snapshot_is_listed_with_name_and_xid_range() {
    let image =
        build_snapshot_image(&[(snap_key(1001), snap_value(10, 19, 0, Some("daily-backup")))]);
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(
        container.warnings().is_empty(),
        "{:?}",
        container.warnings()
    );
    let expected = vec![Snapshot {
        oid: 1001,
        xid: 10,
        xid_min: 10,
        xid_max: 19,
        flags: 0,
        name: Some("daily-backup".to_string()),
    }];
    assert_eq!(
        container.volume(0).unwrap().snapshots(),
        expected.as_slice()
    );
    assert_eq!(container.snapshots(0), expected);
    assert_eq!(container.volume(0).unwrap().snapshot_count, 1);
    assert_eq!(
        container.volume(0).unwrap().snap_meta_tree_oid,
        SNAP_META_TREE_OID
    );
}

#[test]
fn multiple_snapshots_are_sorted_by_xid_range() {
    // Deliberately unordered in the tree: the listing is by xid range.
    let image = build_snapshot_image(&[
        (snap_key(1003), snap_value(30, 39, 2, Some("weekly"))),
        (snap_key(1001), snap_value(10, 19, 0, Some("daily"))),
        (
            snap_key(1002),
            snap_value(20, 29, 1, Some("com.apple.TimeMachine.2026-01-01")),
        ),
    ]);
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(
        container.warnings().is_empty(),
        "{:?}",
        container.warnings()
    );
    let snapshots = container.snapshots(0);
    let names: Vec<Option<&str>> = snapshots.iter().map(|s| s.name.as_deref()).collect();
    assert_eq!(
        names,
        [
            Some("daily"),
            Some("com.apple.TimeMachine.2026-01-01"),
            Some("weekly")
        ]
    );
    assert_eq!(
        snapshots
            .iter()
            .map(|s| (s.oid, s.xid, s.xid_min, s.xid_max, s.flags))
            .collect::<Vec<_>>(),
        [
            (1001, 10, 10, 19, 0),
            (1002, 20, 20, 29, 1),
            (1003, 30, 30, 39, 2)
        ]
    );
}

#[test]
fn snapshot_without_a_name_has_none_name() {
    let image = build_snapshot_image(&[
        (snap_key(1001), snap_value(10, 19, 0, None)),
        (snap_key(1002), snap_value(20, 29, 0, Some("named"))),
        // A name that is only a terminator is also absent, not an error.
        (snap_key(1003), snap_value(30, 39, 0, Some("\0ignored"))),
    ]);
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(
        container.warnings().is_empty(),
        "{:?}",
        container.warnings()
    );
    let snapshots = container.snapshots(0);
    assert_eq!(snapshots.len(), 3, "{snapshots:?}");
    assert_eq!(snapshots[0].name, None);
    assert_eq!(snapshots[1].name.as_deref(), Some("named"));
    assert_eq!(snapshots[2].name, None);
}

#[test]
fn hostile_snapshot_records_are_dropped_with_a_warning() {
    // A name length running past the value.
    let mut bad_name_len = snap_value(40, 49, 0, Some("short"));
    put_u16(&mut bad_name_len, 20, 500);
    // A name length past the cap, with the bytes actually present.
    let mut huge_name = snap_value(50, 59, 0, None);
    put_u16(&mut huge_name, 20, u16::MAX);
    huge_name.resize(24 + 1025, b'n');

    let image = build_snapshot_image(&[
        (snap_key(1001), snap_value(10, 19, 0, Some("good"))),
        // Truncated key: shorter than the packed oid.
        (vec![0x01, 0x02], snap_value(5, 9, 0, Some("truncated-key"))),
        // Truncated value: shorter than the fixed header.
        (snap_key(2002), vec![0u8; 8]),
        // Absurd xid ranges: reversed, zero start, and open-ended.
        (snap_key(2003), snap_value(50, 10, 0, Some("reversed"))),
        (snap_key(2004), snap_value(0, 10, 0, Some("zero-xid"))),
        (
            snap_key(2005),
            snap_value(10, u64::MAX, 0, Some("open-ended")),
        ),
        // Absurd name lengths.
        (snap_key(2006), bad_name_len),
        (snap_key(2007), huge_name),
        // Duplicate xid start (1001 sorts first and wins) and duplicate oid.
        (snap_key(1009), snap_value(10, 29, 0, Some("duplicate-xid"))),
        (snap_key(1001), snap_value(70, 79, 0, Some("duplicate-oid"))),
        // A record of another packed type is ignored, not an error.
        (
            jkey(3001, APFS_TYPE_INODE).to_le_bytes().to_vec(),
            snap_value(80, 89, 0, Some("not-a-snapshot")),
        ),
    ]);
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    let snapshots = container.snapshots(0);
    assert_eq!(
        snapshots,
        vec![Snapshot {
            oid: 1001,
            xid: 10,
            xid_min: 10,
            xid_max: 19,
            flags: 0,
            name: Some("good".to_string()),
        }],
        "{snapshots:?}"
    );
    assert!(
        container
            .warnings()
            .iter()
            .any(|warning| matches!(warning, ApfsWarning::InvalidSnapshotRecord { .. })),
        "{:?}",
        container.warnings()
    );
    // The rest of the volume is unaffected.
    assert!(
        container
            .entries(0)
            .iter()
            .any(|entry| entry.name == "hello.txt")
    );
    assert_eq!(
        container.read_file(0, 16),
        Some(b"Hello, APFSmore".to_vec())
    );
}

#[test]
fn missing_snapshot_tree_is_a_warning_not_an_error() {
    let mut image = build_image();
    apply_snapshots(&mut image, &[], 3);
    // Point the superblock at a tree oid the volume omap does not map.
    {
        let block = image.block(VOLUME_SUPERBLOCK);
        put_u64(block, 152, 999);
    }
    image.stamp(VOLUME_SUPERBLOCK);
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(container.snapshots(0).is_empty());
    assert!(
        container
            .warnings()
            .contains(&ApfsWarning::MissingSnapshotTree { oid: 999 }),
        "{:?}",
        container.warnings()
    );
    assert!(
        container
            .entries(0)
            .iter()
            .any(|entry| entry.name == "hello.txt")
    );
}

#[test]
fn corrupt_snapshot_tree_is_contained_like_the_fs_tree() {
    // Break the snapshot tree block without re-stamping: the same
    // checksum-gated walk as the fs-tree rejects it, and the fs-tree
    // listing is unaffected. No separate decryption path is involved,
    // so an encrypted volume's snapshot tree is contained the same way.
    let mut image = build_snapshot_image(&[(snap_key(1001), snap_value(10, 19, 0, Some("daily")))]);
    image.bytes[SNAP_META_TREE * BS + 100] ^= 0xFF;
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(container.snapshots(0).is_empty());
    assert!(
        container
            .warnings()
            .contains(&ApfsWarning::ChecksumMismatch {
                paddr: SNAP_META_TREE as u64
            }),
        "{:?}",
        container.warnings()
    );
    assert!(
        container
            .entries(0)
            .iter()
            .any(|entry| entry.name == "hello.txt")
    );
}

/// An encrypted volume whose fs-tree and volume-omap blocks are
/// AES-XTS encrypted with the volume key (as on real APFS images):
/// parsing without the key yields no file entries, parsing with the
/// key reads entries and file data, and the in-place decrypted
/// image parses as a plaintext container.
#[test]
fn encrypted_volume_trees_decrypt_with_the_volume_key() {
    let mut image = keybag_image();
    // Encrypt hello.txt's extent blocks (20, 21) too: on a real
    // encrypted volume every volume-owned block is encrypted.
    for block_index in [FS_TREE_ROOT, VOLUME_OMAP_TREE, 20, 21] {
        let first_sector = (block_index * BS / 512) as u64;
        let block = image.block(block_index);
        for (index, sector) in block.chunks_exact_mut(512).enumerate() {
            aes_xts_encrypt(&VEK, first_sector + index as u64, sector).unwrap();
        }
    }
    let locked = ApfsContainer::parse(&image.bytes).expect("locked container parses");
    let locked_entries = locked.entries(0);
    assert!(
        locked_entries.iter().all(|entry| entry.name != "hello.txt"),
        "hello.txt is not listed while locked: {locked_entries:?}"
    );

    let unlocked =
        ApfsContainer::parse_with_volume_keys(&image.bytes, &[(0, VEK)]).expect("parse with key");
    let entries = unlocked.entries(0);
    let hello = entries
        .iter()
        .find(|entry| entry.name == "hello.txt")
        .expect("hello.txt listed after unlock");
    assert_eq!(
        unlocked.read_file(0, hello.inode).expect("hello.txt reads"),
        b"Hello, APFSmore".to_vec(),
        "extent data decrypts to the builder plaintext"
    );

    let decrypted =
        ApfsContainer::decrypted_image(&image.bytes, &[(0, VEK)]).expect("decrypted image");
    let plain = ApfsContainer::parse(&decrypted).expect("decrypted image parses");
    let plain_entries = plain.entries(0);
    let plain_hello = plain_entries
        .iter()
        .find(|entry| entry.name == "hello.txt")
        .expect("hello.txt listed in decrypted image");
    assert_eq!(
        plain.read_file(0, plain_hello.inode).expect("reads"),
        b"Hello, APFSmore".to_vec()
    );
}

#[test]
fn sparse_holes_read_as_zeros() {
    // A sparse file: a physical-block-number-0 extent and an
    // allocated-unwritten extent are holes and read as zeros, as does
    // the trailing hole; the data segments keep their bytes. Block 0
    // of the image is the NXSB, so copying a hole extent's "physical"
    // blocks would put container metadata in the file.
    let mut image = build_image_with_extra(
        false,
        &[
            (inode_key(400), inode_value(2, 400, 0o100644, 32)),
            (drec_key(2, b"sparse\0"), drec_value(400, 8)),
            (extent_key(400, 0), extent_value(5, FILE_DATA as u64)),
            (extent_key(400, 5), extent_value(8, 0)),
            (extent_key(400, 13), extent_value(6, FILE_TAIL as u64)),
            (
                extent_key(400, 19),
                extent_value(8 | (0x02u64 << 56), FILE_DATA as u64),
            ),
            (extent_key(400, 27), extent_value(5, 0)),
        ],
    );
    image.block(FILE_DATA)[..5].copy_from_slice(b"start");
    image.block(FILE_TAIL)[..6].copy_from_slice(b"middle");
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(
        container.warnings().is_empty(),
        "{:?}",
        container.warnings()
    );
    let extents: Vec<(u64, u64, u64)> = container
        .volume(0)
        .unwrap()
        .extents(400)
        .iter()
        .map(|extent| (extent.logical, extent.length, extent.block))
        .collect();
    assert_eq!(
        extents,
        vec![
            (0, 5, FILE_DATA as u64),
            (5, 8, 0),
            (13, 6, FILE_TAIL as u64),
            (19, 8, 0),
            (27, 5, 0),
        ]
    );
    let mut expected = b"start".to_vec();
    expected.extend_from_slice(&[0u8; 8]);
    expected.extend_from_slice(b"middle");
    expected.extend_from_slice(&[0u8; 13]);
    assert_eq!(container.read_file(0, 400), Some(expected));
}

#[test]
fn sparse_block_aligned_holes_zero_fill_between_real_extents() {
    // The shape macOS writes for a seek-created sparse file (measured on a
    // real image): block-aligned real extents, a long phys-0 hole, a real
    // extent after the hole, and a phys-0 trailing hole. Copying a hole
    // extent's "physical" blocks (block 0 onwards: the NXSB and its
    // neighbours) or applying a following extent at the wrong logical
    // offset would fill the hole with container metadata or neighbouring
    // file data instead of zeros.
    let bs = BS as u64;
    let size = 10 * bs;
    let mut image = build_image_with_extra(
        false,
        &[
            (inode_key(401), inode_value(2, 401, 0o100644, size)),
            (drec_key(2, b"lehni_sparse\0"), drec_value(401, 8)),
            (extent_key(401, 0), extent_value(2 * bs, FILE_DATA as u64)),
            (extent_key(401, 2 * bs), extent_value(bs, 22)),
            (extent_key(401, 3 * bs), extent_value(4 * bs, 0)),
            (extent_key(401, 7 * bs), extent_value(bs, 23)),
            (extent_key(401, 8 * bs), extent_value(2 * bs, 0)),
        ],
    );
    image.block(FILE_DATA).fill(0x11);
    image.block(FILE_TAIL).fill(0x22);
    image.block(22).fill(0x33);
    image.block(23).fill(0);
    image.block(23)[..6].copy_from_slice(b"middle");
    let container = ApfsContainer::parse(&image.bytes).unwrap();
    assert!(
        container.warnings().is_empty(),
        "{:?}",
        container.warnings()
    );
    let extents: Vec<(u64, u64, u64)> = container
        .volume(0)
        .unwrap()
        .extents(401)
        .iter()
        .map(|extent| (extent.logical, extent.length, extent.block))
        .collect();
    assert_eq!(
        extents,
        vec![
            (0, 2 * bs, FILE_DATA as u64),
            (2 * bs, bs, 22),
            (3 * bs, 4 * bs, 0),
            (7 * bs, bs, 23),
            (8 * bs, 2 * bs, 0),
        ]
    );
    let mut expected = vec![0x11u8; BS];
    expected.extend_from_slice(&[0x22u8; BS]);
    expected.extend_from_slice(&[0x33u8; BS]);
    expected.extend_from_slice(&[0u8; (4 * BS) as usize]);
    expected.extend_from_slice(b"middle");
    expected.resize((8 * BS) as usize, 0);
    expected.extend_from_slice(&[0u8; (2 * BS) as usize]);
    assert_eq!(expected.len() as u64, size);
    assert_eq!(container.read_file(0, 401), Some(expected));
}
