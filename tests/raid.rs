//! RAID superblock parsing and assembly against synthetic member images.

use hexcraft::raid::{
    ArrayState, IMSM_SIGNATURE, ImSmMetadata, MAX_ASSEMBLED_BYTES, MD_DISK_ROLE_FAULTY,
    MD_DISK_ROLE_SPARE, MD_MAGIC, MdFormat, MdSuperblock, Raid5eGeometry, Raid5eVariant, RaidError,
    RaidMetadata, TripleParityLayout, assemble_imsm, assemble_nested, assemble_raid1e,
    assemble_raid5e, assemble_triple_parity, gf_div, gf_inv, gf_mul, gf_pow2, probe_metadata,
    recover_triple_parity_chunk,
};

const CHUNK: usize = 1024;
const DATA_OFFSET: usize = 8192;
const UUID: [u8; 16] = [0x42; 16];

// ---------------------------------------------------------------------------
// Superblock writers
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SbSpec {
    level: i32,
    layout: u32,
    raid_disks: u32,
    chunk: u32,
    device_number: u32,
    roles: Vec<u16>,
    events: u64,
    set_uuid: [u8; 16],
    data_offset: u64,
    /// 0 means "use the data length".
    data_size: u64,
    name: &'static str,
}

impl SbSpec {
    fn new(level: i32, raid_disks: u32, device_number: u32, roles: Vec<u16>) -> Self {
        Self {
            level,
            layout: 0,
            raid_disks,
            chunk: CHUNK as u32,
            device_number,
            roles,
            events: 1,
            set_uuid: UUID,
            data_offset: DATA_OFFSET as u64,
            data_size: 0,
            name: "test:0",
        }
    }
}

fn put_u16(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// Fill a 4 KiB version-1 superblock, as md writes it. `super_offset` is in
/// sectors from the start of the member.
fn write_v1(block: &mut [u8], spec: &SbSpec, data_size: u64, super_offset: u64) {
    put_u32(block, 0, MD_MAGIC);
    put_u32(block, 4, 1);
    put_u32(block, 8, 0);
    block[16..32].copy_from_slice(&spec.set_uuid);
    let name = spec.name.as_bytes();
    let name_len = name.len().min(32);
    block[32..32 + name_len].copy_from_slice(&name[..name_len]);
    put_u64(block, 64, 1_700_000_000);
    put_u32(block, 72, spec.level as u32);
    put_u32(block, 76, spec.layout);
    put_u64(block, 80, data_size / 512);
    put_u32(block, 88, spec.chunk / 512);
    put_u32(block, 92, spec.raid_disks);
    put_u64(block, 128, spec.data_offset / 512);
    put_u64(block, 136, data_size / 512);
    put_u64(block, 144, super_offset);
    put_u32(block, 160, spec.device_number);
    for index in 0..16 {
        block[168 + index] = (spec.device_number as u8)
            .wrapping_mul(17)
            .wrapping_add(index as u8);
    }
    put_u64(block, 200, spec.events);
    put_u32(block, 220, spec.roles.len() as u32);
    for (index, role) in spec.roles.iter().enumerate() {
        put_u16(block, 256 + index * 2, *role);
    }
}

/// A 1.2 member image: superblock at 4 KiB, data at [`DATA_OFFSET`].
fn member_v12(spec: &SbSpec, data: &[u8]) -> Vec<u8> {
    let data_size = if spec.data_size == 0 {
        data.len() as u64
    } else {
        spec.data_size
    };
    let mut image = vec![0u8; DATA_OFFSET + data.len()];
    image[DATA_OFFSET..DATA_OFFSET + data.len()].copy_from_slice(data);
    let mut block = vec![0u8; 4096];
    write_v1(&mut block, spec, data_size, 8);
    image[4096..8192].copy_from_slice(&block);
    image
}

/// A 1.1 member image: superblock at the start.
fn member_v11(spec: &SbSpec, data: &[u8]) -> Vec<u8> {
    let mut image = vec![0u8; DATA_OFFSET + data.len()];
    image[DATA_OFFSET..DATA_OFFSET + data.len()].copy_from_slice(data);
    let mut block = vec![0u8; 4096];
    write_v1(&mut block, spec, data.len() as u64, 0);
    image[0..4096].copy_from_slice(&block);
    image
}

/// A 1.0 member image: data first, superblock 8 KiB before the end, 4 KiB
/// aligned.
fn member_v10(spec: &SbSpec, data: &[u8]) -> Vec<u8> {
    let mut spec = spec.clone();
    spec.data_offset = 0;
    let total = 64 * 1024;
    let mut image = vec![0u8; total];
    image[..data.len()].copy_from_slice(data);
    let offset = (total - 8 * 1024) & !(4096 - 1);
    let mut block = vec![0u8; 4096];
    write_v1(&mut block, &spec, data.len() as u64, offset as u64 / 512);
    image[offset..offset + 4096].copy_from_slice(&block);
    image
}

/// A 0.90 member image: data first, superblock 64 KiB aligned near the end.
fn member_v090(spec: &SbSpec, data: &[u8]) -> Vec<u8> {
    let total = 256 * 1024;
    let mut image = vec![0u8; total];
    image[..data.len()].copy_from_slice(data);
    let sectors = total as u64 / 512;
    let sb_offset = ((sectors & !127) - 128) as usize * 512;
    let block = &mut image[sb_offset..sb_offset + 4096];
    put_u32(block, 0, MD_MAGIC);
    put_u32(block, 4, 0);
    put_u32(block, 8, 90);
    put_u32(block, 24, 1_600_000_000);
    put_u32(block, 28, spec.level as u32);
    put_u32(block, 32, (data.len() / 1024) as u32);
    put_u32(block, 36, spec.raid_disks);
    put_u32(block, 40, spec.raid_disks);
    put_u32(block, 44, 42);
    for (index, word) in spec.set_uuid.chunks_exact(4).enumerate() {
        let value = u32::from_le_bytes(word.try_into().unwrap());
        let offset = match index {
            0 => 20,
            1 => 52,
            2 => 56,
            _ => 60,
        };
        put_u32(block, offset, value);
    }
    put_u32(block, 132, 1);
    put_u32(block, 156, 5);
    put_u32(block, 160, 1);
    put_u32(block, 256, spec.layout);
    put_u32(block, 260, spec.chunk);
    for disk in 0..spec.roles.len() {
        let entry = 512 + disk * 32;
        put_u32(block, entry, disk as u32);
        put_u32(block, entry + 12, u32::from(spec.roles[disk]));
        put_u32(block, entry + 16, 0b110);
    }
    let entry = 512 + spec.device_number as usize * 32;
    let mut this_disk = [0u8; 32];
    this_disk.copy_from_slice(&block[entry..entry + 32]);
    block[3968..4000].copy_from_slice(&this_disk);
    image
}

// ---------------------------------------------------------------------------
// Array builders
// ---------------------------------------------------------------------------

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|index| {
            let value = (index as u32)
                .wrapping_mul(131)
                .wrapping_add(u32::from(seed).wrapping_mul(17));
            (value % 251) as u8
        })
        .collect()
}

fn block(fill: u8) -> Vec<u8> {
    vec![fill; CHUNK]
}

/// P and Q disk of one RAID6 stripe, from the kernel's layout arithmetic.
fn parity_disks(layout: u32, n: usize, stripe: usize) -> (usize, usize) {
    let data_disks = n - 2;
    let rotation = stripe % n;
    match layout {
        0 | 2 => (n - 1 - rotation, (n - rotation) % n),
        1 | 3 | 8 => (rotation, (rotation + 1) % n),
        4 => (0, 1),
        5 => (data_disks, data_disks + 1),
        9 => {
            let rotation = (rotation + 1) % n;
            (n - 1 - rotation, (n - rotation) % n)
        }
        10 => {
            let parity = n - 1 - rotation;
            (parity, (parity + n - 1) % n)
        }
        16 | 18 => (data_disks - stripe % (n - 1), n - 1),
        17 | 19 => (stripe % (n - 1), n - 1),
        20 => (0, n - 1),
        _ => panic!("unsupported RAID6 layout {layout}"),
    }
}

/// Data disk order of one stripe, written straight from the layout
/// definitions rather than from the assembly arithmetic.
fn data_order(level: i32, layout: u32, n: usize, stripe: usize) -> Vec<usize> {
    let data_disks = if level == 6 { n - 2 } else { n - 1 };
    let rotation = stripe % n;
    match level {
        4 => (0..n - 1).collect(),
        5 => {
            let parity = match layout {
                0 | 2 => data_disks - rotation,
                1 | 3 => rotation,
                4 => 0,
                5 => data_disks,
                _ => panic!("unsupported RAID5 layout {layout}"),
            };
            match layout {
                0 | 1 => (0..n).filter(|disk| *disk != parity).collect(),
                2 | 3 => (1..=data_disks).map(|i| (parity + i) % n).collect(),
                4 => (1..n).collect(),
                5 => (0..data_disks).collect(),
                _ => unreachable!(),
            }
        }
        6 => {
            let (parity, q) = parity_disks(layout, n, stripe);
            match layout {
                0 | 1 | 8 | 9 => (0..n)
                    .filter(|disk| *disk != parity && *disk != q)
                    .collect(),
                2 | 3 => (1..=data_disks).map(|i| (parity + 1 + i) % n).collect(),
                10 => (1..=data_disks).map(|i| (parity + i) % n).collect(),
                4 => (2..n).collect(),
                5 => (0..data_disks).collect(),
                16 | 17 | 20 => (0..n - 1).filter(|disk| *disk != parity).collect(),
                18 | 19 => (1..=data_disks).map(|i| (parity + i) % (n - 1)).collect(),
                _ => unreachable!(),
            }
        }
        _ => panic!("no stripe order for level {level}"),
    }
}

/// Build a complete striped array, placing `logical` on its members.
/// Parity and unused space stay at 0xAA, so reading them shows up as a
/// mismatch.
fn build_striped(
    level: i32,
    layout: u32,
    n: usize,
    stripes: usize,
    logical: &[u8],
) -> Vec<Vec<u8>> {
    assert_eq!(logical.len() % CHUNK, 0);
    let component = stripes * CHUNK;
    let mut member_data = vec![vec![0xAAu8; component]; n];
    let data_disks = match level {
        6 => n - 2,
        4 | 5 => n - 1,
        _ => n,
    };
    for (index, chunk) in logical.chunks(CHUNK).enumerate() {
        let (disk, offset) = match level {
            0 => (index % n, (index / n) * CHUNK),
            4 => (index % data_disks, (index / data_disks) * CHUNK),
            5 | 6 => {
                let stripe = index / data_disks;
                let data_index = index % data_disks;
                let order = data_order(level, layout, n, stripe);
                (order[data_index], stripe * CHUNK)
            }
            10 => {
                let scaled = index * 2;
                (scaled % n, (scaled / n) * CHUNK)
            }
            _ => unreachable!(),
        };
        member_data[disk][offset..offset + CHUNK].copy_from_slice(chunk);
    }
    let roles: Vec<u16> = (0..n as u16).collect();
    (0..n)
        .map(|disk| {
            let mut spec = SbSpec::new(level, n as u32, disk as u32, roles.clone());
            spec.layout = layout;
            member_v12(&spec, &member_data[disk])
        })
        .collect()
}

/// Assemble members in reverse input order, proving device-number sorting.
fn assemble_all(members: &[Vec<u8>]) -> Result<Vec<u8>, RaidError> {
    let refs: Vec<&[u8]> = members.iter().rev().map(Vec::as_slice).collect();
    MdSuperblock::assemble(&refs)
}

/// Q coefficient of a RAID6 data disk: md numbers the slots from the disk
/// after Q (from disk 0 when Q is last), skipping the parity disks; the DDF
/// layouts (8, 9, 10) number the physical disks instead.
fn q_coefficient(layout: u32, n: usize, stripe: usize, disk: usize) -> u8 {
    if matches!(layout, 8..=10) {
        return gf_pow2(disk);
    }
    let (p, q) = parity_disks(layout, n, stripe);
    let start = if q + 1 == n { 0 } else { q + 1 };
    let mut slot = 0;
    let mut current = start;
    while current != disk {
        if current != p && current != q {
            slot += 1;
        }
        current = (current + 1) % n;
    }
    gf_pow2(slot)
}

/// Build a complete RAID6 array with real P and Q.
fn build_raid6(layout: u32, n: usize, stripes: usize, logical: &[u8]) -> Vec<Vec<u8>> {
    let data_disks = n - 2;
    assert_eq!(logical.len(), stripes * data_disks * CHUNK);
    let component = stripes * CHUNK;
    let mut member_data = vec![vec![0u8; component]; n];
    for (index, chunk) in logical.chunks(CHUNK).enumerate() {
        let stripe = index / data_disks;
        let data_index = index % data_disks;
        let disk = data_order(6, layout, n, stripe)[data_index];
        member_data[disk][stripe * CHUNK..(stripe + 1) * CHUNK].copy_from_slice(chunk);
    }
    for stripe in 0..stripes {
        let (p, q) = parity_disks(layout, n, stripe);
        let start = stripe * CHUNK;
        let sources: Vec<(usize, u8)> = data_order(6, layout, n, stripe)
            .into_iter()
            .map(|disk| (disk, q_coefficient(layout, n, stripe, disk)))
            .collect();
        for offset in 0..CHUNK {
            let mut parity = 0u8;
            let mut syndrome = 0u8;
            for (disk, coefficient) in &sources {
                let byte = member_data[*disk][start + offset];
                parity ^= byte;
                syndrome ^= gf_mul(byte, *coefficient);
            }
            member_data[p][start + offset] = parity;
            member_data[q][start + offset] = syndrome;
        }
    }
    let roles: Vec<u16> = (0..n as u16).collect();
    (0..n)
        .map(|disk| {
            let mut spec = SbSpec::new(6, n as u32, disk as u32, roles.clone());
            spec.layout = layout;
            member_v12(&spec, &member_data[disk])
        })
        .collect()
}

/// Build a complete RAID4/5 array with real XOR parity on the one disk
/// the stripe's data order leaves out.
fn build_raid5_with_parity(
    level: i32,
    layout: u32,
    n: usize,
    stripes: usize,
    logical: &[u8],
) -> Vec<Vec<u8>> {
    let data_disks = n - 1;
    assert_eq!(logical.len(), stripes * data_disks * CHUNK);
    let component = stripes * CHUNK;
    let mut member_data = vec![vec![0u8; component]; n];
    for (index, chunk) in logical.chunks(CHUNK).enumerate() {
        let stripe = index / data_disks;
        let data_index = index % data_disks;
        let disk = data_order(level, layout, n, stripe)[data_index];
        member_data[disk][stripe * CHUNK..(stripe + 1) * CHUNK].copy_from_slice(chunk);
    }
    for stripe in 0..stripes {
        let order = data_order(level, layout, n, stripe);
        let parity_disk = (0..n).find(|disk| !order.contains(disk)).unwrap();
        let start = stripe * CHUNK;
        for offset in 0..CHUNK {
            let mut parity = 0u8;
            for disk in &order {
                parity ^= member_data[*disk][start + offset];
            }
            member_data[parity_disk][start + offset] = parity;
        }
    }
    let roles: Vec<u16> = (0..n as u16).collect();
    (0..n)
        .map(|disk| {
            let mut spec = SbSpec::new(level, n as u32, disk as u32, roles.clone());
            spec.layout = layout;
            member_v12(&spec, &member_data[disk])
        })
        .collect()
}

/// Assemble after dropping the members holding the `dropped` roles (the
/// builders put role `r` on member `r`), passing the rest in reverse order.
fn assemble_degraded(members: &[Vec<u8>], dropped: &[usize]) -> Result<Vec<u8>, RaidError> {
    let refs: Vec<&[u8]> = members
        .iter()
        .enumerate()
        .filter(|(role, _)| !dropped.contains(role))
        .rev()
        .map(|(_, member)| member.as_slice())
        .collect();
    MdSuperblock::assemble(&refs)
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

#[test]
fn parse_v12_fields() {
    let mut spec = SbSpec::new(5, 3, 1, vec![0, 2, 1]);
    spec.layout = 2;
    spec.chunk = 4096;
    spec.events = 7;
    spec.name = "host:array";
    let image = member_v12(&spec, &pattern(4096, 1));
    let sb = MdSuperblock::parse(&image).unwrap();
    assert_eq!(sb.format(), MdFormat::V1_2);
    assert_eq!(sb.level(), 5);
    assert_eq!(sb.layout(), 2);
    assert_eq!(sb.raid_disks(), 3);
    assert_eq!(sb.chunk_size(), 4096);
    assert_eq!(sb.data_offset(), DATA_OFFSET as u64);
    assert_eq!(sb.data_size(), 4096);
    assert_eq!(sb.super_offset(), 4096);
    assert_eq!(sb.set_name(), "host:array");
    assert_eq!(sb.set_uuid(), UUID);
    assert_eq!(sb.device_number(), 1);
    assert_eq!(sb.events(), 7);
    assert_eq!(sb.role(), Some(2));
    assert_eq!(sb.array_state(), ArrayState::Active);
    assert_eq!(sb.dev_roles(), &[0, 2, 1]);
    assert_eq!(sb.max_dev(), 3);
    assert_eq!(sb.minor(), 0);
}

#[test]
fn parse_v11_at_start() {
    let spec = SbSpec::new(0, 2, 0, vec![0, 1]);
    let image = member_v11(&spec, &pattern(4096, 2));
    let sb = MdSuperblock::parse(&image).unwrap();
    assert_eq!(sb.format(), MdFormat::V1_1);
    assert_eq!(sb.level(), 0);
    assert_eq!(sb.data_offset(), DATA_OFFSET as u64);
}

#[test]
fn parse_v10_at_end() {
    let spec = SbSpec::new(1, 2, 0, vec![0, 1]);
    let image = member_v10(&spec, &pattern(32768, 3));
    let sb = MdSuperblock::parse(&image).unwrap();
    assert_eq!(sb.format(), MdFormat::V1_0);
    assert_eq!(sb.level(), 1);
    assert_eq!(sb.data_offset(), 0);
    assert_eq!(sb.super_offset(), 57344);
}

#[test]
fn parse_v090_fields() {
    let mut spec = SbSpec::new(5, 3, 1, vec![0, 2, 1]);
    spec.layout = 2;
    spec.chunk = 4096;
    let image = member_v090(&spec, &pattern(32768, 4));
    let sb = MdSuperblock::parse(&image).unwrap();
    assert_eq!(sb.format(), MdFormat::V0_90);
    assert_eq!(sb.level(), 5);
    assert_eq!(sb.layout(), 2);
    assert_eq!(sb.raid_disks(), 3);
    assert_eq!(sb.chunk_size(), 4096);
    assert_eq!(sb.data_offset(), 0);
    assert_eq!(sb.data_size(), 32768);
    assert_eq!(sb.super_offset(), 196608);
    assert_eq!(sb.set_name(), "");
    assert_eq!(sb.set_uuid(), UUID);
    assert_eq!(sb.device_number(), 1);
    assert_eq!(sb.events(), (1 << 32) | 5);
    assert_eq!(sb.role(), Some(2));
    assert_eq!(sb.array_state(), ArrayState::Active);
    assert_eq!(&sb.dev_roles()[..3], &[0, 2, 1]);
    assert_eq!(sb.minor(), 42);
}

#[test]
fn parse_role_markers() {
    let roles = vec![0, MD_DISK_ROLE_SPARE, MD_DISK_ROLE_FAULTY];
    for (device, state) in [
        (1, ArrayState::Spare),
        (2, ArrayState::Faulty),
        (0, ArrayState::Active),
    ] {
        let spec = SbSpec::new(5, 3, device, roles.clone());
        let sb = MdSuperblock::parse(&member_v12(&spec, &pattern(1024, 5))).unwrap();
        assert_eq!(sb.array_state(), state, "device {device}");
    }
}

#[test]
fn parse_rejects_bad_magic() {
    assert!(MdSuperblock::parse(&[]).is_none());
    assert!(MdSuperblock::parse(&vec![0u8; 1 << 20]).is_none());
    let spec = SbSpec::new(5, 3, 0, vec![0, 1, 2]);
    let mut image = member_v12(&spec, &pattern(4096, 6));
    image[4096..4100].copy_from_slice(&0u32.to_le_bytes());
    assert!(MdSuperblock::parse(&image).is_none());
}

#[test]
fn parse_rejects_truncated_images() {
    let spec = SbSpec::new(5, 3, 0, vec![0, 1, 2]);
    let image = member_v12(&spec, &pattern(4096, 7));
    // Magic present at 4 KiB but the header is cut short.
    assert!(MdSuperblock::parse(&image[..4096 + 64]).is_none());
    // Nothing at all.
    assert!(MdSuperblock::parse(&image[..100]).is_none());
    // A 0.90 candidate whose tail is cut off.
    let spec = SbSpec::new(1, 2, 0, vec![0, 1]);
    let legacy = member_v090(&spec, &pattern(32768, 7));
    assert!(MdSuperblock::parse(&legacy[..legacy.len() - 1024]).is_none());
}

#[test]
fn parse_caps_hostile_device_tables() {
    let spec = SbSpec::new(5, 3, 0, vec![0, 1, 2]);
    let mut image = member_v12(&spec, &pattern(1024, 8));
    put_u32(&mut image[4096..8192], 220, u32::MAX);
    put_u32(&mut image[4096..8192], 92, u32::MAX);
    // raid_disks out of range makes the superblock unusable.
    assert!(MdSuperblock::parse(&image).is_none());

    put_u32(&mut image[4096..8192], 92, 3);
    let sb = MdSuperblock::parse(&image).unwrap();
    assert!(sb.max_dev() <= 1920);
    assert_eq!(sb.dev_roles().len() as u32, sb.max_dev());
}

#[test]
fn parse_never_panics_on_prefixes() {
    let spec = SbSpec::new(6, 4, 2, vec![0, 1, 2, 3]);
    let image = member_v12(&spec, &pattern(8192, 9));
    for len in 0..=image.len() {
        let _ = MdSuperblock::parse(&image[..len]);
    }
}

// ---------------------------------------------------------------------------
// Assembly
// ---------------------------------------------------------------------------

#[test]
fn assemble_linear_concatenates() {
    let first = pattern(2048, 10);
    let second = pattern(4096, 11);
    let roles = vec![0, 1];
    let mut spec = SbSpec::new(-1, 2, 0, roles.clone());
    spec.chunk = 0;
    let member0 = member_v12(&spec, &first);
    spec.device_number = 1;
    let member1 = member_v12(&spec, &second);
    let assembled = assemble_all(&[member0, member1]).unwrap();
    let mut expected = first;
    expected.extend_from_slice(&second);
    assert_eq!(assembled, expected);
}

#[test]
fn assemble_raid1_returns_first_member() {
    let first = pattern(4096, 12);
    let second = pattern(4096, 13);
    let roles = vec![0, 1];
    let spec0 = SbSpec::new(1, 2, 0, roles.clone());
    let spec1 = SbSpec::new(1, 2, 1, roles);
    let member0 = member_v12(&spec0, &first);
    let member1 = member_v12(&spec1, &second);
    // Members passed in reverse: the lowest device number wins.
    let refs = [member1.as_slice(), member0.as_slice()];
    assert_eq!(MdSuperblock::assemble(&refs).unwrap(), first);
}

#[test]
fn assemble_raid0_stripes() {
    let logical = pattern(4 * CHUNK * 3, 14);
    let members = build_striped(0, 0, 3, 4, &logical);
    assert_eq!(assemble_all(&members).unwrap(), logical);
}

#[test]
fn assemble_raid4() {
    let logical = pattern(3 * CHUNK * 3, 15);
    let members = build_striped(4, 0, 4, 3, &logical);
    assert_eq!(assemble_all(&members).unwrap(), logical);
}

#[test]
fn assemble_raid5_layouts() {
    for layout in [0, 1, 2, 3, 4, 5] {
        let logical = pattern(3 * CHUNK * 3, layout as u8 + 20);
        let members = build_striped(5, layout, 4, 3, &logical);
        assert_eq!(assemble_all(&members).unwrap(), logical, "layout {layout}");
    }
}

#[test]
fn assemble_raid6_layouts() {
    for layout in [0, 1, 2, 3, 4, 5, 16, 17, 18, 19, 20] {
        let logical = pattern(2 * CHUNK * 3, layout as u8 + 40);
        let members = build_striped(6, layout, 5, 2, &logical);
        assert_eq!(assemble_all(&members).unwrap(), logical, "layout {layout}");
    }
}

#[test]
fn assemble_raid6_ddf_layouts() {
    for layout in [8, 9, 10] {
        let logical = pattern(2 * CHUNK * 3, layout as u8 + 50);
        let members = build_striped(6, layout, 5, 2, &logical);
        assert_eq!(assemble_all(&members).unwrap(), logical, "layout {layout}");
    }
}

#[test]
fn assemble_raid10_near() {
    let logical = pattern(3 * CHUNK * 2, 60);
    let members = build_striped(10, 0x102, 4, 3, &logical);
    assert_eq!(assemble_all(&members).unwrap(), logical);
}

// ---------------------------------------------------------------------------
// RAID6 reconstruction
// ---------------------------------------------------------------------------

#[test]
fn assemble_raid6_reconstructs_missing_members() {
    let stripes = 2;
    for n in [3, 4, 5] {
        let logical = pattern((n - 2) * stripes * CHUNK, 100 + n as u8);
        for layout in [0, 1, 2, 3, 4, 5, 8, 9, 10, 16, 17, 18, 19, 20] {
            let members = build_raid6(layout, n, stripes, &logical);
            let (p, q) = parity_disks(layout, n, 0);
            let order = data_order(6, layout, n, 0);
            let mut cases = vec![vec![p], vec![q], vec![p, q]];
            for (index, disk) in order.iter().enumerate() {
                cases.push(vec![*disk]);
                cases.push(vec![*disk, p]);
                cases.push(vec![*disk, q]);
                for other in &order[index + 1..] {
                    cases.push(vec![*disk, *other]);
                }
            }
            for dropped in cases {
                assert_eq!(
                    assemble_degraded(&members, &dropped).unwrap(),
                    logical,
                    "n {n} layout {layout} dropped {dropped:?}"
                );
            }
        }
    }
}

#[test]
fn assemble_raid5_reconstructs_one_missing_member() {
    // One disk per stripe count equal to n, so every parity rotation of
    // every layout 0-5 is exercised with each single disk dropped, data
    // and parity alike.
    for n in [2, 3, 4, 5] {
        let stripes = n;
        let logical = pattern((n - 1) * stripes * CHUNK, 110 + n as u8);
        for layout in 0..=5 {
            let members = build_raid5_with_parity(5, layout, n, stripes, &logical);
            for dropped in 0..n {
                assert_eq!(
                    assemble_degraded(&members, &[dropped]).unwrap(),
                    logical,
                    "n {n} layout {layout} dropped {dropped}"
                );
            }
            if n > 2 {
                assert_eq!(
                    assemble_degraded(&members, &[0, 1]),
                    Err(RaidError::MissingMember { role: 0 }),
                    "n {n} layout {layout} dropped two"
                );
            }
        }
    }
}

#[test]
fn assemble_raid4_reconstructs_one_missing_member() {
    for n in [3, 4] {
        let stripes = n;
        let logical = pattern((n - 1) * stripes * CHUNK, 118 + n as u8);
        let members = build_raid5_with_parity(4, 0, n, stripes, &logical);
        for dropped in 0..n {
            assert_eq!(
                assemble_degraded(&members, &[dropped]).unwrap(),
                logical,
                "n {n} dropped {dropped}"
            );
        }
        assert_eq!(
            assemble_degraded(&members, &[0, 1]),
            Err(RaidError::MissingMember { role: 0 }),
            "n {n} dropped two"
        );
    }
}

#[test]
fn raid5_hand_computed_reconstruction() {
    // Three disks, layout 2 (left symmetric), two stripes:
    // stripe 0: A on 0, B on 1, P=A^B on 2.
    // stripe 1: D on 0, P=C^D on 1, C on 2.
    let a = block(0x11);
    let b = block(0x22);
    let c = block(0x33);
    let d = block(0x44);
    let xor = |x: &[u8], y: &[u8]| -> Vec<u8> { x.iter().zip(y).map(|(p, q)| p ^ q).collect() };
    let members = manual_members(
        5,
        2,
        &[
            [a.clone(), d.clone()].concat(),
            [b.clone(), xor(&c, &d)].concat(),
            [xor(&a, &b), c.clone()].concat(),
        ],
    );
    for dropped in [0, 1, 2] {
        assert_eq!(
            assemble_degraded(&members, &[dropped]).unwrap(),
            expected_abcd(),
            "dropped {dropped}"
        );
    }
}

#[test]
fn assemble_raid5_6_unsupported_layouts_stay_typed() {
    // The kernel accepts RAID5 layouts 0-5 and RAID6 layouts 0-5, 8-10
    // and 16-20 (20 is parity-first-6, 5 is parity-last-6). Everything
    // else, including the DDF and _6 numbers on the wrong level, stays a
    // typed error rather than a guessed rotation.
    for (level, layouts) in [
        (5, [6, 7, 8, 9, 11, 16, 20, 21, u32::MAX].as_slice()),
        (6, [6, 7, 11, 12, 15, 21, u32::MAX].as_slice()),
    ] {
        for &layout in layouts {
            let roles = vec![0, 1, 2, 3];
            let data = pattern(2 * CHUNK, 119);
            let members: Vec<Vec<u8>> = (0..4)
                .map(|disk| {
                    let mut spec = SbSpec::new(level, 4, disk, roles.clone());
                    spec.layout = layout;
                    member_v12(&spec, &data)
                })
                .collect();
            assert_eq!(
                assemble_all(&members),
                Err(RaidError::UnsupportedLayout { level, layout }),
                "level {level} layout {layout}"
            );
        }
    }
}

#[test]
fn assemble_raid5_6_reject_too_few_disks() {
    for (level, n, layout) in [
        (5i32, 1u32, 0u32),
        (6, 1, 0),
        (6, 2, 8),
        (6, 2, 16),
        (6, 2, 20),
    ] {
        let roles: Vec<u16> = (0..n).map(|disk| disk as u16).collect();
        let data = pattern(CHUNK, 120);
        let members: Vec<Vec<u8>> = (0..n)
            .map(|disk| {
                let mut spec = SbSpec::new(level, n, disk, roles.clone());
                spec.layout = layout;
                member_v12(&spec, &data)
            })
            .collect();
        assert_eq!(
            assemble_all(&members),
            Err(RaidError::InvalidGeometry),
            "level {level} n {n} layout {layout}"
        );
    }
}

#[test]
fn raid6_hand_computed_reconstruction() {
    // Four disks, layout 2 (left symmetric), one stripe:
    // Q on 0, A on 1, B on 2, P on 3. Slots start after Q, so the
    // coefficients are 2^0 for A and 2^1 for B: Q = A + 2*B.
    let a = block(0x11);
    let b = block(0x22);
    let p: Vec<u8> = a.iter().zip(&b).map(|(x, y)| x ^ y).collect();
    let q: Vec<u8> = a
        .iter()
        .zip(&b)
        .map(|(x, y)| gf_mul(*x, 1) ^ gf_mul(*y, 2))
        .collect();
    let members = manual_members(6, 2, &[q, a.clone(), b.clone(), p]);
    let mut expected = a;
    expected.extend_from_slice(&b);
    // Both data disks, A with P, A with Q, and B with P.
    for dropped in [vec![1, 2], vec![1, 3], vec![1, 0], vec![2, 3]] {
        assert_eq!(
            assemble_degraded(&members, &dropped).unwrap(),
            expected,
            "dropped {dropped:?}"
        );
    }
}

#[test]
fn assemble_raid6_rejects_three_missing() {
    let n = 5;
    let logical = pattern(3 * CHUNK, 101);
    let members = build_raid6(2, n, 1, &logical);
    assert_eq!(
        assemble_degraded(&members, &[0, 1, 2]),
        Err(RaidError::MissingMember { role: 0 })
    );
}

#[test]
fn assemble_raid6_degenerate_coefficients() {
    // 256 data disks: the Q coefficients repeat after 255 slots, so the two
    // disks sharing a coefficient cannot be told apart. Refuse rather than
    // fabricate data.
    let n = 258;
    let logical = pattern((n - 2) * CHUNK, 105);
    let members = build_raid6(2, n, 1, &logical);
    assert_eq!(
        assemble_degraded(&members, &[1, 256]),
        Err(RaidError::InvalidGeometry)
    );
}

#[test]
fn assemble_rejects_sub_sector_chunk() {
    // 0.90 metadata stores the chunk size in bytes; 256 is below md's
    // 512-byte sector granularity and would only multiply work.
    let roles = vec![0, 1, 2];
    let data = pattern(32768, 106);
    let members: Vec<Vec<u8>> = (0..3)
        .map(|disk| {
            let mut spec = SbSpec::new(5, 3, disk, roles.clone());
            spec.chunk = 256;
            member_v090(&spec, &data)
        })
        .collect();
    assert_eq!(assemble_all(&members), Err(RaidError::InvalidChunkSize));
}

#[test]
fn assemble_raid6_caps_hostile_chunk() {
    let roles = vec![0, 1, 2];
    let data = pattern(CHUNK, 103);
    let members: Vec<Vec<u8>> = (0..3)
        .map(|disk| {
            let mut spec = SbSpec::new(6, 3, disk, roles.clone());
            spec.chunk = u32::MAX; // sectors: far beyond the member data
            member_v12(&spec, &data)
        })
        .collect();
    assert_eq!(assemble_all(&members), Err(RaidError::InvalidGeometry));
}

// ---------------------------------------------------------------------------
// Nested arrays (RAID50/60)
// ---------------------------------------------------------------------------

/// A RAID0 over two sub-arrays of `inner_level`: each sub-array's logical
/// image starts with the outer superblock at 4 KiB, then holds that
/// member's half of the outer data.
fn nested_members(
    inner_level: i32,
    outer_logical: &[u8],
    drop_from_first: Option<usize>,
) -> Vec<Vec<u8>> {
    assert_eq!(outer_logical.len() % (2 * CHUNK), 0);
    let outer_roles = vec![0u16, 1];
    // RAID0 stripes the outer chunks over the two sub-arrays.
    let mut outer_data = vec![vec![0u8; outer_logical.len() / 2]; 2];
    for (index, chunk) in outer_logical.chunks(CHUNK).enumerate() {
        let offset = (index / 2) * CHUNK;
        outer_data[index % 2][offset..offset + CHUNK].copy_from_slice(chunk);
    }
    let mut raw = Vec::new();
    for (member, data) in outer_data.iter().enumerate() {
        let mut spec = SbSpec::new(0, 2, member as u32, outer_roles.clone());
        spec.data_offset = 8192;
        spec.set_uuid = [0x24; 16];
        let mut block = vec![0u8; 4096];
        write_v1(&mut block, &spec, data.len() as u64, 8);
        let mut inner = vec![0u8; 4096];
        inner.extend_from_slice(&block);
        inner.extend_from_slice(data);
        let stripes = inner.len() / (2 * CHUNK);
        let disks = if inner_level == 6 { 4 } else { 3 };
        let mut sub = if inner_level == 6 {
            build_raid6(2, disks, stripes, &inner)
        } else {
            build_striped(inner_level, 0, disks, stripes, &inner)
        };
        // Each sub-array is its own md set: give its members a distinct UUID.
        for image in &mut sub {
            image[4096 + 16..4096 + 32].copy_from_slice(&[0x11 + member as u8; 16]);
        }
        if member == 0
            && let Some(role) = drop_from_first
        {
            sub.remove(role);
        }
        raw.extend(sub);
    }
    raw
}

#[test]
fn assemble_nested_raid50() {
    let outer = pattern(4 * CHUNK, 120);
    let raw = nested_members(5, &outer, None);
    let refs: Vec<&[u8]> = raw.iter().map(Vec::as_slice).collect();
    assert_eq!(assemble_nested(&refs).unwrap(), vec![outer]);
}

#[test]
fn assemble_nested_raid60_reconstructs_inner() {
    let outer = pattern(4 * CHUNK, 121);
    // One member of the first RAID6 sub-array is gone.
    let raw = nested_members(6, &outer, Some(2));
    let refs: Vec<&[u8]> = raw.iter().map(Vec::as_slice).collect();
    assert_eq!(assemble_nested(&refs).unwrap(), vec![outer]);
}

#[test]
fn assemble_nested_reports_incomplete_sub_array() {
    let outer = pattern(4 * CHUNK, 122);
    // A RAID0 sub-array has no parity to rebuild a missing member from,
    // so the sub-array stays short and the error is reported.
    let mut raw = nested_members(0, &outer, None);
    raw.remove(1);
    let refs: Vec<&[u8]> = raw.iter().map(Vec::as_slice).collect();
    assert_eq!(
        assemble_nested(&refs),
        Err(RaidError::MissingMember { role: 1 })
    );
}

/// Deterministic pseudo-random source for mutation tests.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
}

#[test]
fn assemble_never_panics_on_mutated_members() {
    let logical = pattern(2 * CHUNK * 2, 107);
    let base = build_raid6(2, 4, 2, &logical);
    let mut rng = Lcg(0x5eed);
    for _ in 0..2000 {
        let mut members = base.clone();
        let mutations = 1 + rng.next() % 6;
        for _ in 0..mutations {
            let member = (rng.next() % members.len() as u64) as usize;
            let offset = (rng.next() % members[member].len() as u64) as usize;
            members[member][offset] = rng.next() as u8;
        }
        let keep = 2 + (rng.next() % 3) as usize;
        let refs: Vec<&[u8]> = members.iter().take(keep).map(Vec::as_slice).collect();
        let _ = MdSuperblock::assemble(&refs);
    }
}

#[test]
fn raid6_degraded_never_panics_on_prefixes() {
    let n = 5;
    let logical = pattern(3 * CHUNK, 104);
    let members = build_raid6(2, n, 1, &logical);
    let kept: Vec<&[u8]> = members[2..].iter().map(Vec::as_slice).collect();
    for len in 0..=kept[0].len() {
        let _ = MdSuperblock::assemble(&[&kept[0][..len], kept[1], kept[2]]);
    }
}

// Hand-placed stripes: 3 disks, 2 stripes, one chunk each.

fn manual_members(level: i32, layout: u32, member_data: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let n = member_data.len();
    let roles: Vec<u16> = (0..n as u16).collect();
    member_data
        .iter()
        .enumerate()
        .map(|(disk, data)| {
            let mut spec = SbSpec::new(level, n as u32, disk as u32, roles.clone());
            spec.layout = layout;
            member_v12(&spec, data)
        })
        .collect()
}

fn expected_abcd() -> Vec<u8> {
    let mut expected = Vec::new();
    for fill in [0x11, 0x22, 0x33, 0x44] {
        expected.extend(block(fill));
    }
    expected
}

#[test]
fn raid5_known_placement_left_asymmetric() {
    // Stripe 0: P on disk 2, A on 0, B on 1. Stripe 1: P on 1, C on 0, D on 2.
    let a = block(0x11);
    let b = block(0x22);
    let c = block(0x33);
    let d = block(0x44);
    let p = block(0xAA);
    let members = manual_members(
        5,
        0,
        &[
            [a.clone(), c.clone()].concat(),
            [b.clone(), p.clone()].concat(),
            [p, d.clone()].concat(),
        ],
    );
    assert_eq!(assemble_all(&members).unwrap(), expected_abcd());
}

#[test]
fn raid5_known_placement_right_asymmetric() {
    // Stripe 0: P on disk 0, A on 1, B on 2. Stripe 1: P on 1, C on 0, D on 2.
    let a = block(0x11);
    let b = block(0x22);
    let c = block(0x33);
    let d = block(0x44);
    let p = block(0xAA);
    let members = manual_members(
        5,
        1,
        &[
            [p.clone(), c.clone()].concat(),
            [a.clone(), p.clone()].concat(),
            [b.clone(), d.clone()].concat(),
        ],
    );
    assert_eq!(assemble_all(&members).unwrap(), expected_abcd());
}

#[test]
fn raid5_known_placement_left_symmetric() {
    // Stripe 0: P on 2, A on 0, B on 1. Stripe 1: P on 1, C on 2, D on 0.
    let a = block(0x11);
    let b = block(0x22);
    let c = block(0x33);
    let d = block(0x44);
    let p = block(0xAA);
    let members = manual_members(
        5,
        2,
        &[
            [a.clone(), d.clone()].concat(),
            [b.clone(), p.clone()].concat(),
            [p, c.clone()].concat(),
        ],
    );
    assert_eq!(assemble_all(&members).unwrap(), expected_abcd());
}

#[test]
fn raid5_known_placement_right_symmetric() {
    // Stripe 0: P on 0, A on 1, B on 2. Stripe 1: P on 1, C on 2, D on 0.
    let a = block(0x11);
    let b = block(0x22);
    let c = block(0x33);
    let d = block(0x44);
    let p = block(0xAA);
    let members = manual_members(
        5,
        3,
        &[
            [p.clone(), d.clone()].concat(),
            [a.clone(), p.clone()].concat(),
            [b.clone(), c.clone()].concat(),
        ],
    );
    assert_eq!(assemble_all(&members).unwrap(), expected_abcd());
}

#[test]
fn raid6_known_placement_left_symmetric() {
    // Plain layout 2 on 4 disks.
    // Stripe 0: Q0 on 0, A on 1, B on 2, P0 on 3.
    // Stripe 1: C on 0, D on 1, P1 on 2, Q1 on 3.
    let a = block(0x11);
    let b = block(0x22);
    let c = block(0x33);
    let d = block(0x44);
    let p = block(0xAA);
    let q = block(0xBB);
    let members = manual_members(
        6,
        2,
        &[
            [q.clone(), c.clone()].concat(),
            [a.clone(), d.clone()].concat(),
            [b.clone(), p.clone()].concat(),
            [p, q].concat(),
        ],
    );
    assert_eq!(assemble_all(&members).unwrap(), expected_abcd());
}

#[test]
fn raid6_known_placement_left_symmetric_6() {
    // Layout 18 on 4 disks: Q fixed on disk 3.
    // Stripe 0: A on 0, B on 1, P0 on 2. Stripe 1: D on 0, P1 on 1, C on 2.
    let a = block(0x11);
    let b = block(0x22);
    let c = block(0x33);
    let d = block(0x44);
    let p = block(0xAA);
    let q = block(0xBB);
    let members = manual_members(
        6,
        18,
        &[
            [a.clone(), d.clone()].concat(),
            [b.clone(), p.clone()].concat(),
            [p, c.clone()].concat(),
            [q.clone(), q].concat(),
        ],
    );
    assert_eq!(assemble_all(&members).unwrap(), expected_abcd());
}

#[test]
fn assemble_v090_raid1() {
    let data = pattern(32768, 70);
    let roles = vec![0, 1];
    let spec0 = SbSpec::new(1, 2, 0, roles.clone());
    let spec1 = SbSpec::new(1, 2, 1, roles);
    let member0 = member_v090(&spec0, &data);
    let member1 = member_v090(&spec1, &data);
    let refs = [member1.as_slice(), member0.as_slice()];
    assert_eq!(MdSuperblock::assemble(&refs).unwrap(), data);
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[test]
fn assemble_no_members() {
    assert_eq!(assemble_all(&[]), Err(RaidError::NoMembers));
}

#[test]
fn assemble_missing_member() {
    let logical = pattern(2 * CHUNK * 2, 80);
    let members = build_striped(5, 2, 3, 2, &logical);
    // RAID5 rebuilds one missing member from P, but not two: dropping
    // roles 1 and 2 stays a typed missing-member error for role 1.
    let kept: Vec<&[u8]> = [members[0].as_slice()].into();
    assert_eq!(
        MdSuperblock::assemble(&kept),
        Err(RaidError::MissingMember { role: 1 })
    );
}

#[test]
fn assemble_unsupported_level() {
    let roles = vec![0, 1];
    let spec0 = SbSpec::new(3, 2, 0, roles.clone());
    let spec1 = SbSpec::new(3, 2, 1, roles);
    let member0 = member_v12(&spec0, &pattern(CHUNK, 81));
    let member1 = member_v12(&spec1, &pattern(CHUNK, 82));
    assert_eq!(
        assemble_all(&[member0, member1]),
        Err(RaidError::UnsupportedLevel { level: 3 })
    );
}

#[test]
fn assemble_unsupported_layout() {
    let roles = vec![0, 1, 2];
    let data = pattern(2 * CHUNK, 83);
    let members: Vec<Vec<u8>> = (0..3)
        .map(|disk| {
            let mut spec = SbSpec::new(5, 3, disk, roles.clone());
            spec.layout = 9;
            member_v12(&spec, &data)
        })
        .collect();
    assert_eq!(
        assemble_all(&members),
        Err(RaidError::UnsupportedLayout {
            level: 5,
            layout: 9
        })
    );
}

#[test]
fn assemble_bad_magic() {
    let roles = vec![0, 1];
    let spec0 = SbSpec::new(1, 2, 0, roles.clone());
    let spec1 = SbSpec::new(1, 2, 1, roles);
    let mut member0 = member_v12(&spec0, &pattern(1024, 84));
    let member1 = member_v12(&spec1, &pattern(1024, 85));
    member0[4096..4100].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        MdSuperblock::assemble(&[member0.as_slice(), member1.as_slice()]),
        Err(RaidError::NoSuperblock { member: 0 })
    );
}

#[test]
fn assemble_truncated_member() {
    let roles = vec![0];
    let mut spec = SbSpec::new(1, 1, 0, roles);
    spec.data_size = 4096;
    let member = member_v12(&spec, &pattern(1024, 86));
    assert_eq!(
        assemble_all(&[member]),
        Err(RaidError::TruncatedMember { member: 0 })
    );
}

#[test]
fn assemble_mixed_sets() {
    let roles = vec![0, 1];
    let spec0 = SbSpec::new(1, 2, 0, roles.clone());
    let mut spec1 = SbSpec::new(1, 2, 1, roles);
    spec1.set_uuid = [0x24; 16];
    let member0 = member_v12(&spec0, &pattern(1024, 87));
    let member1 = member_v12(&spec1, &pattern(1024, 88));
    assert_eq!(assemble_all(&[member0, member1]), Err(RaidError::MixedSets));
}

#[test]
fn assemble_zero_chunk() {
    let roles = vec![0, 1, 2];
    let data = pattern(2048, 89);
    let members: Vec<Vec<u8>> = (0..3)
        .map(|disk| {
            let mut spec = SbSpec::new(5, 3, disk, roles.clone());
            spec.chunk = 0;
            member_v12(&spec, &data)
        })
        .collect();
    assert_eq!(assemble_all(&members), Err(RaidError::InvalidChunkSize));
}

#[test]
fn assemble_unequal_member_sizes() {
    let roles = vec![0, 1, 2];
    let members: Vec<Vec<u8>> = (0..3)
        .map(|disk| {
            let spec = SbSpec::new(5, 3, disk, roles.clone());
            member_v12(&spec, &pattern(2048 - disk as usize * 512, 90))
        })
        .collect();
    assert_eq!(assemble_all(&members), Err(RaidError::UnequalMemberSize));
}

#[test]
fn assemble_layout_requires_enough_members() {
    // RAID10 near=2 with three disks cannot be divided evenly.
    let roles = vec![0, 1, 2];
    let data = pattern(2048, 91);
    let members: Vec<Vec<u8>> = (0..3)
        .map(|disk| {
            let mut spec = SbSpec::new(10, 3, disk, roles.clone());
            spec.layout = 0x102;
            member_v12(&spec, &data)
        })
        .collect();
    assert_eq!(
        assemble_all(&members),
        Err(RaidError::UnsupportedLayout {
            level: 10,
            layout: 0x102
        })
    );
}

#[test]
fn assembled_size_is_capped() {
    const { assert!(MAX_ASSEMBLED_BYTES >= 1024 * 1024) };
}

// ---------------------------------------------------------------------------
// GF(2^8)
// ---------------------------------------------------------------------------

#[test]
fn gf_arithmetic() {
    assert_eq!(gf_mul(0, 0x53), 0);
    assert_eq!(gf_mul(1, 0x53), 0x53);
    assert_eq!(gf_mul(0x80, 2), 0x1d);
    assert_eq!(gf_pow2(0), 1);
    assert_eq!(gf_pow2(1), 2);
    assert_eq!(gf_pow2(7), 0x80);
    assert_eq!(gf_pow2(8), 0x1d);
    assert_eq!(gf_pow2(255), 1);
    // Distributivity over XOR and commutativity, sampled.
    for a in [0u8, 1, 2, 3, 0x1d, 0x53, 0x80, 0xff] {
        for b in [0u8, 1, 2, 5, 0x1d, 0xca, 0xff] {
            assert_eq!(gf_mul(a, b), gf_mul(b, a));
            assert_eq!(gf_mul(a, b ^ 5), gf_mul(a, b) ^ gf_mul(a, 5));
        }
    }
    // A nonzero element times its inverse (a^254) is one.
    for a in 1..=255u8 {
        assert_eq!(gf_mul(a, gf_pow(a, 254)), 1, "inverse of {a}");
    }
}

#[test]
fn gf_inverse_and_division() {
    assert_eq!(gf_inv(0), None);
    for value in 1..=255u8 {
        let inverse = gf_inv(value).unwrap();
        assert_eq!(gf_mul(value, inverse), 1, "inverse of {value}");
        assert_eq!(gf_div(value, value), Some(1));
        assert_eq!(gf_div(0, value), Some(0));
    }
    assert_eq!(gf_div(1, 0), None);
}

/// Exponentiation in GF(2^8), for the inverse check.
fn gf_pow(mut base: u8, mut exponent: usize) -> u8 {
    let mut result = 1u8;
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    result
}
// ---------------------------------------------------------------------------
// RAID 5E/5EE
// ---------------------------------------------------------------------------

/// One member of a hand-placed pattern: numbers are data chunks, `P` parity
/// and `S` spare.
fn pattern_row(text: &str) -> Vec<u8> {
    let mut member = Vec::new();
    for token in text.split_whitespace() {
        let fill = match token {
            "P" => 0xAA,
            "S" => 0xEE,
            other => other.parse::<u8>().unwrap(),
        };
        member.extend(block(fill));
    }
    member
}

fn pattern_members(rows: &[&str]) -> Vec<Vec<u8>> {
    rows.iter().map(|row| pattern_row(row)).collect()
}

fn numbered_blocks(first: u8, last: u8) -> Vec<u8> {
    (first..=last).flat_map(block).collect()
}

fn member_refs(members: &[Vec<u8>]) -> Vec<&[u8]> {
    members.iter().map(Vec::as_slice).collect()
}

#[test]
fn raid5e_backward_delayed_matches_reference_pattern() {
    // HP/Compaq delayed parity: a run of four parity chunks rotates
    // backwards between the three members.
    let members = pattern_members(&[
        "1 3 5 7 9 11 13 15",
        "2 4 6 8 P P P P",
        "P P P P 10 12 14 16",
    ]);
    let geometry = Raid5eGeometry::new(Raid5eVariant::BackwardDelayed, CHUNK as u64)
        .with_delay(4)
        .with_parity_start(2);
    assert_eq!(
        assemble_raid5e(&member_refs(&members), geometry).unwrap(),
        numbered_blocks(1, 16)
    );
}

#[test]
fn raid5ee_backward_matches_reference_pattern() {
    // Adaptec 5EE: parity and spare rotate backwards through four members.
    let members = pattern_members(&["1 3 S P", "2 S P 7", "S P 5 8", "P 4 6 S"]);
    let geometry =
        Raid5eGeometry::new(Raid5eVariant::BackwardParity, CHUNK as u64).with_parity_start(3);
    assert_eq!(
        assemble_raid5e(&member_refs(&members), geometry).unwrap(),
        numbered_blocks(1, 8)
    );
}

#[test]
fn raid5ee_forward_matches_reference_pattern() {
    let members = pattern_members(&["1 P S 7", "2 3 P S", "S 4 5 P", "P S 6 8"]);
    let geometry =
        Raid5eGeometry::new(Raid5eVariant::ForwardParity, CHUNK as u64).with_parity_start(3);
    assert_eq!(
        assemble_raid5e(&member_refs(&members), geometry).unwrap(),
        numbered_blocks(1, 8)
    );
}

/// Parity and spare member of a stripe, written from the layout definitions
/// for the round-trip builders below.
fn raid5e_test_parity_spare(
    n: usize,
    stripe: usize,
    geometry: Raid5eGeometry,
) -> (usize, Option<usize>) {
    match geometry.variant {
        Raid5eVariant::BackwardDelayed => {
            let group = stripe / geometry.delay as usize;
            ((geometry.parity_start + n - group % n) % n, None)
        }
        Raid5eVariant::ForwardDelayed => {
            let group = stripe / geometry.delay as usize;
            ((geometry.parity_start + group % n) % n, None)
        }
        Raid5eVariant::BackwardParity => {
            let parity = (geometry.parity_start + n - stripe % n) % n;
            (parity, Some((parity + n - 1) % n))
        }
        Raid5eVariant::ForwardParity => {
            let parity = (geometry.parity_start + stripe % n) % n;
            (parity, Some((parity + n - 1) % n))
        }
    }
}

fn build_raid5e(
    n: usize,
    stripes: usize,
    geometry: Raid5eGeometry,
    logical: &[u8],
) -> Vec<Vec<u8>> {
    let data_per_stripe = if geometry.variant.has_spare() {
        n - 2
    } else {
        n - 1
    };
    assert_eq!(logical.len(), stripes * data_per_stripe * CHUNK);
    let mut members = vec![vec![0xEEu8; stripes * CHUNK]; n];
    for stripe in 0..stripes {
        let (parity, spare) = raid5e_test_parity_spare(n, stripe, geometry);
        let data_roles: Vec<usize> = (0..n)
            .filter(|disk| *disk != parity && Some(*disk) != spare)
            .collect();
        let mut parity_chunk = vec![0u8; CHUNK];
        for (index, role) in data_roles.iter().enumerate() {
            let start = (stripe * data_per_stripe + index) * CHUNK;
            members[*role][stripe * CHUNK..(stripe + 1) * CHUNK]
                .copy_from_slice(&logical[start..start + CHUNK]);
            for (target, byte) in parity_chunk
                .iter_mut()
                .zip(&members[*role][stripe * CHUNK..][..CHUNK])
            {
                *target ^= byte;
            }
        }
        members[parity][stripe * CHUNK..][..CHUNK].copy_from_slice(&parity_chunk);
    }
    members
}

#[test]
fn raid5e_round_trips_and_recovers_one_member() {
    for variant in [
        Raid5eVariant::BackwardDelayed,
        Raid5eVariant::ForwardDelayed,
        Raid5eVariant::BackwardParity,
        Raid5eVariant::ForwardParity,
    ] {
        let n = if variant.has_spare() { 5 } else { 4 };
        let stripes = 6;
        let geometry = Raid5eGeometry::new(variant, CHUNK as u64)
            .with_delay(3)
            .with_parity_start(1);
        let data_per_stripe = if variant.has_spare() { n - 2 } else { n - 1 };
        let logical = pattern(stripes * data_per_stripe * CHUNK, 130 + n as u8);
        let members = build_raid5e(n, stripes, geometry, &logical);
        assert_eq!(
            assemble_raid5e(&member_refs(&members), geometry).unwrap(),
            logical,
            "{variant:?}"
        );
        for drop in 0..n {
            let mut damaged = members.clone();
            damaged[drop] = Vec::new();
            assert_eq!(
                assemble_raid5e(&member_refs(&damaged), geometry).unwrap(),
                logical,
                "{variant:?} dropped {drop}"
            );
        }
        let mut damaged = members.clone();
        damaged[0] = Vec::new();
        damaged[1] = Vec::new();
        assert!(
            assemble_raid5e(&member_refs(&damaged), geometry).is_err(),
            "{variant:?} with two members gone"
        );
    }
}

#[test]
fn raid5e_rejects_bad_geometry() {
    let data = vec![vec![0u8; CHUNK]; 3];
    let refs = member_refs(&data);
    let geometry = Raid5eGeometry::new(Raid5eVariant::BackwardParity, CHUNK as u64);
    assert_eq!(
        assemble_raid5e(&refs, geometry),
        Err(RaidError::InvalidGeometry)
    );
    let geometry = Raid5eGeometry::new(Raid5eVariant::BackwardDelayed, 0);
    assert_eq!(
        assemble_raid5e(&refs, geometry),
        Err(RaidError::InvalidChunkSize)
    );
    let geometry =
        Raid5eGeometry::new(Raid5eVariant::BackwardDelayed, CHUNK as u64).with_parity_start(3);
    assert_eq!(
        assemble_raid5e(&refs, geometry),
        Err(RaidError::InvalidGeometry)
    );
}

// ---------------------------------------------------------------------------
// RAID 1E
// ---------------------------------------------------------------------------

/// Near-copy location, written independently from the kernel layout rules.
fn near_location(near: usize, n: usize, chunk: u64, copy: usize) -> (usize, u64) {
    let base = chunk * near as u64;
    let mut disk = (base % n as u64) as usize;
    let mut stripe = base / n as u64;
    for _ in 0..copy {
        disk += 1;
        if disk >= n {
            disk = 0;
            stripe += 1;
        }
    }
    (disk, stripe)
}

fn build_raid1e(n: usize, stripes: usize, logical: &[u8]) -> Vec<Vec<u8>> {
    let chunks = stripes * n / 2;
    assert_eq!(logical.len(), chunks * CHUNK);
    let mut members = vec![vec![0u8; stripes * CHUNK]; n];
    for index in 0..chunks {
        for copy in 0..2 {
            let (disk, offset) = near_location(2, n, index as u64, copy);
            let start = offset as usize * CHUNK;
            members[disk][start..start + CHUNK].copy_from_slice(&logical[index * CHUNK..][..CHUNK]);
        }
    }
    members
}

#[test]
fn raid1e_odd_members_round_trip_and_mirror() {
    for n in [3usize, 5] {
        let stripes = 5;
        let chunks = stripes * n / 2;
        let logical = pattern(chunks * CHUNK, 140 + n as u8);
        let members = build_raid1e(n, stripes, &logical);
        assert_eq!(
            assemble_raid1e(&member_refs(&members), CHUNK as u64).unwrap(),
            logical,
            "n {n}"
        );
        for drop in 0..n {
            let mut damaged = members.clone();
            damaged[drop] = Vec::new();
            assert_eq!(
                assemble_raid1e(&member_refs(&damaged), CHUNK as u64).unwrap(),
                logical,
                "n {n} dropped {drop}"
            );
        }
    }
}

#[test]
fn raid1e_two_members_is_mirror() {
    let logical = pattern(4 * CHUNK, 150);
    let members = build_raid1e(2, 4, &logical);
    assert_eq!(
        assemble_raid1e(&member_refs(&members), CHUNK as u64).unwrap(),
        logical
    );
    assert_eq!(
        assemble_raid1e(&[&[], members[1].as_slice()], CHUNK as u64).unwrap(),
        logical
    );
}

#[test]
fn raid1e_loses_chunk_when_both_copies_missing() {
    // Three members: logical chunk 0 lives on members 0 and 1.
    let logical = pattern(3 * CHUNK, 151);
    let members = build_raid1e(3, 2, &logical);
    let damaged: [&[u8]; 3] = [&[], &[], members[2].as_slice()];
    assert_eq!(
        assemble_raid1e(&damaged, CHUNK as u64),
        Err(RaidError::MissingMember { role: 0 })
    );
}

#[test]
fn raid1e_rejects_bad_chunk() {
    let members = build_raid1e(3, 2, &pattern(3 * CHUNK, 152));
    let refs = member_refs(&members);
    assert_eq!(assemble_raid1e(&refs, 0), Err(RaidError::InvalidChunkSize));
    assert_eq!(
        assemble_raid1e(&refs, u64::MAX),
        Err(RaidError::InvalidChunkSize)
    );
    assert_eq!(
        assemble_raid1e(&[], CHUNK as u64),
        Err(RaidError::NoMembers)
    );
}

// ---------------------------------------------------------------------------
// Triple parity
// ---------------------------------------------------------------------------

/// Data members followed by P, Q and R, from the documented coefficients.
fn triple_parity_disks(data: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let len = data[0].len();
    let mut p = vec![0u8; len];
    let mut q = vec![0u8; len];
    let mut r = vec![0u8; len];
    for (slot, chunk) in data.iter().enumerate() {
        let qc = gf_pow2(slot);
        let rc = gf_pow2(2 * slot);
        for index in 0..len {
            p[index] ^= chunk[index];
            q[index] ^= gf_mul(chunk[index], qc);
            r[index] ^= gf_mul(chunk[index], rc);
        }
    }
    let mut disks = data.to_vec();
    disks.extend([p, q, r]);
    disks
}

fn combinations(items: usize, count: usize) -> Vec<Vec<usize>> {
    fn walk(
        items: usize,
        count: usize,
        next: usize,
        current: &mut Vec<usize>,
        result: &mut Vec<Vec<usize>>,
    ) {
        if current.len() == count {
            result.push(current.clone());
            return;
        }
        for index in next..items {
            current.push(index);
            walk(items, count, index + 1, current, result);
            current.pop();
        }
    }
    let mut result = Vec::new();
    let mut current = Vec::new();
    walk(items, count, 0, &mut current, &mut result);
    result
}

#[test]
fn triple_parity_recovers_any_three_erasures() {
    for n in [1usize, 2, 3, 5] {
        let layout = TripleParityLayout::new(n).unwrap();
        let data: Vec<Vec<u8>> = (0..n).map(|slot| pattern(256, 160 + slot as u8)).collect();
        let original = triple_parity_disks(&data);
        for count in 1..=3 {
            for missing in combinations(layout.disk_count(), count) {
                let mut chunks: Vec<Option<Vec<u8>>> = original.iter().cloned().map(Some).collect();
                for disk in &missing {
                    chunks[*disk] = None;
                }
                recover_triple_parity_chunk(layout, &mut chunks).unwrap();
                let recovered: Vec<Vec<u8>> =
                    chunks.into_iter().map(|chunk| chunk.unwrap()).collect();
                assert_eq!(recovered, original, "n {n} missing {missing:?}");
            }
        }
    }
}

#[test]
fn triple_parity_assembles_array() {
    let n = 3;
    let stripes = 2;
    let chunk = 512;
    let data: Vec<Vec<u8>> = (0..n)
        .map(|slot| pattern(stripes * chunk, 170 + slot as u8))
        .collect();
    let disks = triple_parity_disks(&data);
    let mut expected = Vec::new();
    for stripe in 0..stripes {
        for slot_data in data.iter().take(n) {
            expected.extend_from_slice(&slot_data[stripe * chunk..][..chunk]);
        }
    }
    let refs: Vec<Option<&[u8]>> = disks.iter().map(|disk| Some(disk.as_slice())).collect();
    assert_eq!(
        assemble_triple_parity(&refs, chunk as u64).unwrap(),
        expected
    );
    // One data member and one parity member missing.
    let mut degraded = refs.clone();
    degraded[1] = None;
    degraded[n + 1] = None;
    assert_eq!(
        assemble_triple_parity(&degraded, chunk as u64).unwrap(),
        expected
    );
}

#[test]
fn triple_parity_rejects_bad_input() {
    assert!(TripleParityLayout::new(0).is_none());
    let layout = TripleParityLayout::new(2).unwrap();
    assert_eq!(layout.disk_count(), 5);
    assert_eq!(layout.q_coefficient(0), Some(1));
    assert_eq!(layout.q_coefficient(1), Some(2));
    assert_eq!(layout.r_coefficient(1), Some(4));
    assert_eq!(layout.q_coefficient(2), None);
    let wide = TripleParityLayout::new(3).unwrap();
    assert_eq!(wide.r_coefficient(2), Some(gf_pow2(4)));

    let mut chunks: Vec<Option<Vec<u8>>> = vec![None; 5];
    assert!(recover_triple_parity_chunk(layout, &mut chunks).is_err());

    let mut chunks: Vec<Option<Vec<u8>>> = (0..5)
        .map(|disk| (disk == 0).then(|| vec![0u8; 16]))
        .collect();
    assert!(matches!(
        recover_triple_parity_chunk(layout, &mut chunks),
        Err(RaidError::MissingMember { .. })
    ));

    let mut chunks: Vec<Option<Vec<u8>>> =
        vec![Some(vec![0u8; 16]), Some(vec![0u8; 8]), None, None, None];
    assert!(recover_triple_parity_chunk(layout, &mut chunks).is_err());

    let mut chunks: Vec<Option<Vec<u8>>> = vec![Some(vec![0u8; 16])];
    assert!(recover_triple_parity_chunk(layout, &mut chunks).is_err());
}

// ---------------------------------------------------------------------------
// Intel Matrix RAID (IMSM)
// ---------------------------------------------------------------------------

const IMSM_SECTOR: usize = 512;
const IMSM_SERIALS: [&str; 4] = ["SATA0", "SATA1", "SATA2", "SATA3"];

#[derive(Clone)]
struct ImSmDiskSpec {
    serial: &'static str,
    total_blocks: u64,
    status: u32,
}

#[derive(Clone)]
struct ImSmVolumeSpec {
    name: &'static str,
    level: u8,
    chunk_blocks: u16,
    order: Vec<u8>,
    data_offset: u64,
    size: u64,
    blocks_per_member: u64,
    num_data_stripes: u64,
}

fn imsm_mpb(disks: &[ImSmDiskSpec], volumes: &[ImSmVolumeSpec], sector: usize) -> Vec<u8> {
    let dev_bytes: usize = volumes
        .iter()
        .map(|volume| 164 + 4 * (volume.order.len() - 1))
        .sum();
    let mpb_size = 0xD8 + disks.len() * 48 + dev_bytes;
    let sectors = mpb_size.div_ceil(sector);
    let mut mpb = vec![0u8; sectors * sector];
    mpb[..IMSM_SIGNATURE.len()].copy_from_slice(IMSM_SIGNATURE);
    mpb[IMSM_SIGNATURE.len()..IMSM_SIGNATURE.len() + 6].copy_from_slice(b"1.2.02");
    put_u32(&mut mpb, 0x24, mpb_size as u32);
    put_u32(&mut mpb, 0x28, 0x1234_5678);
    put_u32(&mut mpb, 0x2c, 7);
    put_u32(&mut mpb, 0x34, 0x8000_0000);
    put_u32(&mut mpb, 0x40, 0x1234_5678);
    mpb[0x38] = disks.len() as u8;
    mpb[0x39] = volumes.len() as u8;
    for (index, disk) in disks.iter().enumerate() {
        let entry = 0xD8 + index * 48;
        let serial = disk.serial.as_bytes();
        mpb[entry..entry + serial.len()].copy_from_slice(serial);
        put_u32(&mut mpb, entry + 16, disk.total_blocks as u32);
        put_u32(&mut mpb, entry + 20, index as u32 + 1);
        put_u32(&mut mpb, entry + 24, disk.status);
        put_u32(&mut mpb, entry + 28, 1);
        put_u32(&mut mpb, entry + 32, (disk.total_blocks >> 32) as u32);
    }
    let mut offset = 0xD8 + disks.len() * 48;
    for volume in volumes {
        let name = volume.name.as_bytes();
        mpb[offset..offset + name.len()].copy_from_slice(name);
        put_u32(&mut mpb, offset + 16, volume.size as u32);
        put_u32(&mut mpb, offset + 20, (volume.size >> 32) as u32);
        put_u32(&mut mpb, offset + 24, 0x4);
        put_u32(&mut mpb, offset + 28, 0);
        let vol = offset + 80;
        mpb[vol + 8] = 0;
        let map = vol + 32;
        put_u32(&mut mpb, map, volume.data_offset as u32);
        put_u32(&mut mpb, map + 4, volume.blocks_per_member as u32);
        put_u32(&mut mpb, map + 8, volume.num_data_stripes as u32);
        put_u16(&mut mpb, map + 12, volume.chunk_blocks);
        mpb[map + 14] = 0;
        mpb[map + 15] = volume.level;
        mpb[map + 16] = volume.order.len() as u8;
        mpb[map + 17] = if volume.level == 1 || volume.level == 10 {
            2
        } else {
            1
        };
        mpb[map + 18] = 0xff;
        mpb[map + 19] = 1;
        put_u32(&mut mpb, map + 20, (volume.data_offset >> 32) as u32);
        put_u32(&mut mpb, map + 24, (volume.blocks_per_member >> 32) as u32);
        put_u32(&mut mpb, map + 28, (volume.num_data_stripes >> 32) as u32);
        for (slot, disk) in volume.order.iter().enumerate() {
            put_u32(&mut mpb, map + 48 + slot * 4, u32::from(*disk));
        }
        offset += 164 + 4 * (volume.order.len() - 1);
    }
    let mut sum = 0u32;
    for word in 0..(mpb_size / 4) {
        sum = sum.wrapping_add(u32::from_le_bytes(
            mpb[word * 4..word * 4 + 4].try_into().unwrap(),
        ));
    }
    put_u32(&mut mpb, 0x20, sum);
    mpb
}

fn imsm_member(
    disks: &[ImSmDiskSpec],
    volumes: &[ImSmVolumeSpec],
    disk: usize,
    data: &[u8],
    sector: usize,
) -> Vec<u8> {
    let total = disks[disk].total_blocks as usize * sector;
    let mut image = vec![0u8; total];
    let data_offset = volumes[0].data_offset as usize * sector;
    assert!(data_offset + data.len() <= total);
    image[data_offset..data_offset + data.len()].copy_from_slice(data);
    let mpb = imsm_mpb(disks, volumes, sector);
    let sectors = mpb.len() / sector;
    let anchor = total - 2 * sector;
    image[anchor..anchor + sector].copy_from_slice(&mpb[..sector]);
    if sectors > 1 {
        let start = total - sector * (sectors + 1);
        image[start..start + (sectors - 1) * sector].copy_from_slice(&mpb[sector..]);
    }
    image
}

/// Member images for one volume: slot data goes to the disk the volume's
/// disk order names for that slot.
fn imsm_members(
    disks: &[ImSmDiskSpec],
    volume: &ImSmVolumeSpec,
    data: &[Vec<u8>],
    sector: usize,
) -> Vec<Vec<u8>> {
    (0..disks.len())
        .map(|disk| {
            let slot = volume
                .order
                .iter()
                .position(|entry| usize::from(*entry) == disk)
                .unwrap_or(0);
            imsm_member(
                disks,
                std::slice::from_ref(volume),
                disk,
                &data[slot],
                sector,
            )
        })
        .collect()
}

/// Write one 32-bit field of the MPB in place, MPB-relative.
fn imsm_write(image: &mut [u8], sector: usize, offset: usize, value: u32) {
    let anchor = image.len() - 2 * sector;
    let mpb_size =
        u32::from_le_bytes(image[anchor + 0x24..anchor + 0x28].try_into().unwrap()) as usize;
    let sectors = mpb_size.div_ceil(sector);
    let start = anchor - (sectors - 1) * sector;
    let absolute = if offset < sector {
        anchor + offset
    } else {
        start + (offset - sector)
    };
    put_u32(image, absolute, value);
}

/// Recompute the MPB checksum after an in-place edit.
fn imsm_fix_checksum(image: &mut [u8], sector: usize) {
    let anchor = image.len() - 2 * sector;
    let mpb_size =
        u32::from_le_bytes(image[anchor + 0x24..anchor + 0x28].try_into().unwrap()) as usize;
    let sectors = mpb_size.div_ceil(sector);
    let start = anchor - (sectors - 1) * sector;
    let mut mpb = Vec::new();
    mpb.extend_from_slice(&image[anchor..anchor + sector]);
    mpb.extend_from_slice(&image[start..start + (sectors - 1) * sector]);
    put_u32(&mut mpb, 0x20, 0);
    let mut sum = 0u32;
    for word in 0..(mpb_size / 4) {
        sum = sum.wrapping_add(u32::from_le_bytes(
            mpb[word * 4..word * 4 + 4].try_into().unwrap(),
        ));
    }
    put_u32(image, anchor + 0x20, sum);
}

/// Place `logical` on the member slots of one IMSM volume, mirroring the md
/// layout the volume maps to.
fn imsm_volume_data(
    level: u8,
    n: usize,
    stripes: usize,
    logical: &[u8],
    chunk: usize,
) -> Vec<Vec<u8>> {
    let mut data = vec![vec![0u8; stripes * chunk]; n];
    match level {
        0 => {
            for (index, source) in logical.chunks(chunk).enumerate() {
                let slot = index % n;
                let offset = index / n * chunk;
                data[slot][offset..offset + chunk].copy_from_slice(source);
            }
        }
        1 => {
            for (index, source) in logical.chunks(chunk).enumerate() {
                for slot_data in data.iter_mut().take(n) {
                    slot_data[index * chunk..][..chunk].copy_from_slice(source);
                }
            }
        }
        5 => {
            for (index, source) in logical.chunks(chunk).enumerate() {
                let stripe = index / (n - 1);
                let data_index = index % (n - 1);
                let role = data_order(5, 0, n, stripe)[data_index];
                data[role][stripe * chunk..][..chunk].copy_from_slice(source);
            }
            for stripe in 0..stripes {
                let order = data_order(5, 0, n, stripe);
                let parity = (0..n).find(|disk| !order.contains(disk)).unwrap();
                let mut parity_chunk = vec![0u8; chunk];
                for role in &order {
                    for (target, source) in parity_chunk
                        .iter_mut()
                        .zip(&data[*role][stripe * chunk..][..chunk])
                    {
                        *target ^= source;
                    }
                }
                data[parity][stripe * chunk..][..chunk].copy_from_slice(&parity_chunk);
            }
        }
        10 => {
            for (index, source) in logical.chunks(chunk).enumerate() {
                for copy in 0..2 {
                    let (disk, offset) = near_location(2, n, index as u64, copy);
                    let start = offset as usize * chunk;
                    data[disk][start..start + chunk].copy_from_slice(source);
                }
            }
        }
        _ => panic!("unsupported test level"),
    }
    data
}

fn striped_disks(n: usize) -> Vec<ImSmDiskSpec> {
    (0..n)
        .map(|index| ImSmDiskSpec {
            serial: IMSM_SERIALS[index],
            total_blocks: 96 + index as u64 * 8,
            status: 0x2,
        })
        .collect()
}

#[test]
fn parse_imsm_fields() {
    let disks = vec![
        ImSmDiskSpec {
            serial: "S0",
            total_blocks: 128,
            status: 0x2,
        },
        ImSmDiskSpec {
            serial: "S1",
            total_blocks: 136,
            status: 0x2,
        },
        ImSmDiskSpec {
            serial: "S2",
            total_blocks: 144,
            status: 0x1,
        },
    ];
    let volumes = vec![
        ImSmVolumeSpec {
            name: "vol0",
            level: 0,
            chunk_blocks: 2,
            order: vec![0, 1],
            data_offset: 64,
            size: 16,
            blocks_per_member: 8,
            num_data_stripes: 4,
        },
        ImSmVolumeSpec {
            name: "vol1",
            level: 5,
            chunk_blocks: 4,
            order: vec![2, 0, 1],
            data_offset: 128,
            size: 24,
            blocks_per_member: 12,
            num_data_stripes: 2,
        },
    ];
    let image = imsm_member(&disks, &volumes, 0, &pattern(4096, 190), IMSM_SECTOR);
    let metadata = ImSmMetadata::parse(&image).unwrap();
    assert_eq!(metadata.sector_size(), 512);
    assert_eq!(metadata.version(), "1.2.02");
    assert_eq!(metadata.family_number(), 0x1234_5678);
    assert_eq!(metadata.orig_family_number(), 0x1234_5678);
    assert_eq!(metadata.array_family(), 0x1234_5678);
    assert_eq!(metadata.generation(), 7);
    assert_eq!(metadata.disks().len(), 3);
    assert_eq!(metadata.disks()[2].serial(), "S2");
    assert_eq!(metadata.disks()[2].total_blocks(), 144);
    assert_eq!(metadata.disks()[2].total_bytes(), Some(144 * 512));
    assert!(metadata.disks()[2].is_spare());
    assert!(metadata.disks()[0].is_configured());
    assert_eq!(metadata.volumes().len(), 2);
    let volume = metadata.volume(1).unwrap();
    assert_eq!(volume.name(), "vol1");
    assert_eq!(volume.raid_level(), 5);
    assert_eq!(volume.md_level(), Some(5));
    assert_eq!(volume.layout(), 0);
    assert_eq!(volume.chunk_size(), 4 * 512);
    assert_eq!(volume.num_members(), 3);
    assert_eq!(volume.num_domains(), 1);
    assert_eq!(volume.disk_order(), &[2, 0, 1]);
    assert_eq!(volume.disk_index(0), Some(2));
    assert_eq!(volume.data_offset(), 128 * 512);
    assert_eq!(volume.size_bytes(), 24 * 512);
    assert_eq!(volume.blocks_per_member(), 12 * 512);
    assert_eq!(volume.num_data_stripes(), 2);
}

#[test]
fn parse_imsm_4k_sector_anchor() {
    let sector = 4096usize;
    let disks = vec![
        ImSmDiskSpec {
            serial: "N0",
            total_blocks: 16,
            status: 0x2,
        },
        ImSmDiskSpec {
            serial: "N1",
            total_blocks: 20,
            status: 0x2,
        },
        ImSmDiskSpec {
            serial: "N2",
            total_blocks: 24,
            status: 0x2,
        },
    ];
    let volume = ImSmVolumeSpec {
        name: "nvme",
        level: 5,
        chunk_blocks: 4,
        order: vec![0, 1, 2],
        data_offset: 8,
        size: 16,
        blocks_per_member: 8,
        num_data_stripes: 2,
    };
    let image = imsm_member(&disks, &[volume], 0, &pattern(8192, 191), sector);
    let metadata = ImSmMetadata::parse(&image).unwrap();
    assert_eq!(metadata.sector_size(), 4096);
    assert_eq!(metadata.disks()[0].total_bytes(), Some(16 * 4096));
    assert_eq!(metadata.volume(0).unwrap().chunk_size(), 4 * 4096);
    assert_eq!(metadata.volume(0).unwrap().data_offset(), 8 * 4096);
    // The generic probe finds the 4K anchor too.
    assert!(matches!(
        probe_metadata(&image),
        Some(RaidMetadata::ImSm(_))
    ));
}

#[test]
fn assemble_imsm_raid5() {
    let n = 4;
    let stripes = 2;
    let logical = pattern(stripes * (n - 1) * CHUNK, 180);
    let disks = striped_disks(n);
    let volume = ImSmVolumeSpec {
        name: "Raid5",
        level: 5,
        chunk_blocks: (CHUNK / IMSM_SECTOR) as u16,
        order: vec![2, 0, 1, 3],
        data_offset: 64,
        size: (logical.len() / IMSM_SECTOR) as u64,
        blocks_per_member: (stripes * CHUNK / IMSM_SECTOR) as u64,
        num_data_stripes: stripes as u64,
    };
    let data = imsm_volume_data(5, n, stripes, &logical, CHUNK);
    let members = imsm_members(&disks, &volume, &data, IMSM_SECTOR);
    let refs: Vec<&[u8]> = members.iter().rev().map(Vec::as_slice).collect();
    assert_eq!(assemble_imsm(&refs, 0).unwrap(), logical);
    // One member gone: RAID5 rebuilds it.
    let refs: Vec<&[u8]> = members[1..].iter().map(Vec::as_slice).collect();
    assert_eq!(assemble_imsm(&refs, 0).unwrap(), logical);
}

#[test]
fn assemble_imsm_raid0() {
    let n = 3;
    let stripes = 2;
    let logical = pattern(stripes * n * CHUNK, 181);
    let disks = striped_disks(n);
    let volume = ImSmVolumeSpec {
        name: "Raid0",
        level: 0,
        chunk_blocks: (CHUNK / IMSM_SECTOR) as u16,
        order: vec![1, 2, 0],
        data_offset: 64,
        size: (logical.len() / IMSM_SECTOR) as u64,
        blocks_per_member: (stripes * CHUNK / IMSM_SECTOR) as u64,
        num_data_stripes: stripes as u64,
    };
    let data = imsm_volume_data(0, n, stripes, &logical, CHUNK);
    let members = imsm_members(&disks, &volume, &data, IMSM_SECTOR);
    let refs: Vec<&[u8]> = members.iter().map(Vec::as_slice).collect();
    assert_eq!(assemble_imsm(&refs, 0).unwrap(), logical);
}

#[test]
fn assemble_imsm_raid1() {
    let n = 2;
    let stripes = 4;
    let logical = pattern(stripes * CHUNK, 182);
    let disks = striped_disks(n);
    let volume = ImSmVolumeSpec {
        name: "Raid1",
        level: 1,
        chunk_blocks: (CHUNK / IMSM_SECTOR) as u16,
        order: vec![0, 1],
        data_offset: 64,
        size: (logical.len() / IMSM_SECTOR) as u64,
        blocks_per_member: (logical.len() / IMSM_SECTOR) as u64,
        num_data_stripes: stripes as u64,
    };
    let data = imsm_volume_data(1, n, stripes, &logical, CHUNK);
    let members = imsm_members(&disks, &volume, &data, IMSM_SECTOR);
    assert_eq!(assemble_imsm(&[members[0].as_slice()], 0).unwrap(), logical);
    assert_eq!(assemble_imsm(&[members[1].as_slice()], 0).unwrap(), logical);
}

#[test]
fn assemble_imsm_raid10() {
    let n = 4;
    let stripes = 2;
    let logical = pattern(stripes * n / 2 * CHUNK, 183);
    let disks = striped_disks(n);
    let volume = ImSmVolumeSpec {
        name: "Raid10",
        level: 10,
        chunk_blocks: (CHUNK / IMSM_SECTOR) as u16,
        order: vec![0, 1, 2, 3],
        data_offset: 64,
        size: (logical.len() / IMSM_SECTOR) as u64,
        blocks_per_member: (stripes * CHUNK / IMSM_SECTOR) as u64,
        num_data_stripes: stripes as u64,
    };
    let data = imsm_volume_data(10, n, stripes, &logical, CHUNK);
    let members = imsm_members(&disks, &volume, &data, IMSM_SECTOR);
    let refs: Vec<&[u8]> = members.iter().map(Vec::as_slice).collect();
    assert_eq!(assemble_imsm(&refs, 0).unwrap(), logical);
    // Either copy of every chunk: one member may go.
    let refs: Vec<&[u8]> = members[1..].iter().map(Vec::as_slice).collect();
    assert_eq!(assemble_imsm(&refs, 0).unwrap(), logical);
}

#[test]
fn assemble_imsm_raid1_odd_members() {
    // IMSM RAID1 over three members is presented as RAID10 near-copies,
    // which is RAID1E for an odd member count.
    let n = 3;
    let stripes = 2;
    let logical = pattern(stripes * n / 2 * CHUNK, 186);
    let disks = striped_disks(n);
    let volume = ImSmVolumeSpec {
        name: "Raid1E",
        level: 1,
        chunk_blocks: (CHUNK / IMSM_SECTOR) as u16,
        order: vec![0, 1, 2],
        data_offset: 64,
        size: (logical.len() / IMSM_SECTOR) as u64,
        blocks_per_member: (stripes * CHUNK / IMSM_SECTOR) as u64,
        num_data_stripes: stripes as u64,
    };
    let data = imsm_volume_data(10, n, stripes, &logical, CHUNK);
    let members = imsm_members(&disks, &volume, &data, IMSM_SECTOR);
    let refs: Vec<&[u8]> = members.iter().map(Vec::as_slice).collect();
    assert_eq!(assemble_imsm(&refs, 0).unwrap(), logical);
    let refs: Vec<&[u8]> = members[1..].iter().map(Vec::as_slice).collect();
    assert_eq!(assemble_imsm(&refs, 0).unwrap(), logical);
}

#[test]
fn assemble_imsm_explicit_disk_order() {
    let n = 4;
    let stripes = 2;
    let logical = pattern(stripes * (n - 1) * CHUNK, 184);
    let disks: Vec<ImSmDiskSpec> = (0..n)
        .map(|index| ImSmDiskSpec {
            serial: IMSM_SERIALS[index],
            total_blocks: 112,
            status: 0x2,
        })
        .collect();
    let volume = ImSmVolumeSpec {
        name: "Raid5",
        level: 5,
        chunk_blocks: (CHUNK / IMSM_SECTOR) as u16,
        order: vec![3, 1, 0, 2],
        data_offset: 64,
        size: (logical.len() / IMSM_SECTOR) as u64,
        blocks_per_member: (stripes * CHUNK / IMSM_SECTOR) as u64,
        num_data_stripes: stripes as u64,
    };
    let data = imsm_volume_data(5, n, stripes, &logical, CHUNK);
    let members = imsm_members(&disks, &volume, &data, IMSM_SECTOR);
    let refs: Vec<&[u8]> = members.iter().map(Vec::as_slice).collect();
    assert_eq!(
        assemble_imsm(&refs, 0),
        Err(RaidError::AmbiguousDiskOrder { member: 0 })
    );
    let metadata = ImSmMetadata::parse(&members[0]).unwrap();
    let indices = [0u8, 1, 2, 3];
    assert_eq!(
        metadata.assemble_volume(0, &refs, Some(&indices)).unwrap(),
        logical
    );
    assert_eq!(
        metadata.assemble_volume(1, &refs, Some(&indices)),
        Err(RaidError::NoSuchVolume { volume: 1 })
    );
}

#[test]
fn imsm_mixed_families_rejected() {
    let n = 3;
    let stripes = 2;
    let logical = pattern(stripes * (n - 1) * CHUNK, 185);
    let disks = striped_disks(n);
    let volume = ImSmVolumeSpec {
        name: "Raid5",
        level: 5,
        chunk_blocks: (CHUNK / IMSM_SECTOR) as u16,
        order: vec![0, 1, 2],
        data_offset: 64,
        size: (logical.len() / IMSM_SECTOR) as u64,
        blocks_per_member: (stripes * CHUNK / IMSM_SECTOR) as u64,
        num_data_stripes: stripes as u64,
    };
    let data = imsm_volume_data(5, n, stripes, &logical, CHUNK);
    let mut members = imsm_members(&disks, &volume, &data, IMSM_SECTOR);
    imsm_write(&mut members[1], IMSM_SECTOR, 0x28, 0xdead_beef);
    imsm_write(&mut members[1], IMSM_SECTOR, 0x40, 0xdead_beef);
    imsm_fix_checksum(&mut members[1], IMSM_SECTOR);
    let refs: Vec<&[u8]> = members.iter().map(Vec::as_slice).collect();
    assert_eq!(assemble_imsm(&refs, 0), Err(RaidError::MixedSets));
}

#[test]
fn parse_imsm_rejects_corruption_and_hostile_tables() {
    let disks = striped_disks(3);
    let volume = ImSmVolumeSpec {
        name: "Raid5",
        level: 5,
        chunk_blocks: 2,
        order: vec![0, 1, 2],
        data_offset: 64,
        size: 8,
        blocks_per_member: 8,
        num_data_stripes: 2,
    };
    let image = imsm_member(&disks, &[volume], 0, &pattern(4096, 192), IMSM_SECTOR);
    assert!(ImSmMetadata::parse(&image).is_some());

    let mut corrupt = image.clone();
    let anchor = corrupt.len() - 2 * IMSM_SECTOR;
    corrupt[anchor + 0x30] ^= 0xff;
    assert!(ImSmMetadata::parse(&corrupt).is_none());

    let mut huge_size = image.clone();
    imsm_write(&mut huge_size, IMSM_SECTOR, 0x24, u32::MAX);
    assert!(ImSmMetadata::parse(&huge_size).is_none());

    let mut many_disks = image.clone();
    imsm_write(&mut many_disks, IMSM_SECTOR, 0x38, 0xff);
    imsm_fix_checksum(&mut many_disks, IMSM_SECTOR);
    assert!(ImSmMetadata::parse(&many_disks).is_none());

    // First volume map starts after the header and three disk entries.
    let map = 0xD8 + 3 * 48 + 80 + 32;
    let mut many_members = image;
    imsm_write(&mut many_members, IMSM_SECTOR, map + 16, 0xff);
    imsm_fix_checksum(&mut many_members, IMSM_SECTOR);
    assert!(ImSmMetadata::parse(&many_members).is_none());
}

#[test]
fn parse_imsm_never_panics_on_prefixes() {
    let disks = striped_disks(3);
    let volume = ImSmVolumeSpec {
        name: "Raid5",
        level: 5,
        chunk_blocks: 2,
        order: vec![0, 1, 2],
        data_offset: 64,
        size: 8,
        blocks_per_member: 8,
        num_data_stripes: 2,
    };
    let image = imsm_member(&disks, &[volume], 0, &pattern(4096, 193), IMSM_SECTOR);
    for len in (0..=image.len()).step_by(11) {
        let _ = ImSmMetadata::parse(&image[..len]);
    }
}

#[test]
fn assemble_imsm_never_panics_on_mutations() {
    let n = 3;
    let stripes = 2;
    let logical = pattern(stripes * (n - 1) * CHUNK, 194);
    let disks = striped_disks(n);
    let volume = ImSmVolumeSpec {
        name: "Raid5",
        level: 5,
        chunk_blocks: (CHUNK / IMSM_SECTOR) as u16,
        order: vec![0, 1, 2],
        data_offset: 64,
        size: (logical.len() / IMSM_SECTOR) as u64,
        blocks_per_member: (stripes * CHUNK / IMSM_SECTOR) as u64,
        num_data_stripes: stripes as u64,
    };
    let data = imsm_volume_data(5, n, stripes, &logical, CHUNK);
    let base: Vec<Vec<u8>> = (0..n)
        .map(|disk| {
            imsm_member(
                &disks,
                std::slice::from_ref(&volume),
                disk,
                &data[disk],
                IMSM_SECTOR,
            )
        })
        .collect();
    let mut rng = Lcg(0x1a5a);
    for _ in 0..300 {
        let mut members = base.clone();
        let mutations = 1 + rng.next() % 6;
        for _ in 0..mutations {
            let member = (rng.next() % members.len() as u64) as usize;
            let offset = (rng.next() % members[member].len() as u64) as usize;
            members[member][offset] = rng.next() as u8;
        }
        let keep = 2 + (rng.next() % 2) as usize;
        let refs: Vec<&[u8]> = members.iter().take(keep).map(Vec::as_slice).collect();
        let _ = assemble_imsm(&refs, 0);
    }
}

#[test]
fn probe_metadata_recognises_md_and_imsm() {
    let md_image = member_v12(&SbSpec::new(1, 2, 0, vec![0, 1]), &pattern(1024, 195));
    assert!(matches!(
        probe_metadata(&md_image),
        Some(RaidMetadata::Md(_))
    ));
    let disks = striped_disks(3);
    let volume = ImSmVolumeSpec {
        name: "Raid5",
        level: 5,
        chunk_blocks: 2,
        order: vec![0, 1, 2],
        data_offset: 64,
        size: 8,
        blocks_per_member: 8,
        num_data_stripes: 2,
    };
    let imsm_image = imsm_member(&disks, &[volume], 0, &pattern(4096, 196), IMSM_SECTOR);
    assert!(matches!(
        probe_metadata(&imsm_image),
        Some(RaidMetadata::ImSm(_))
    ));
    assert!(probe_metadata(&[]).is_none());
}

// ---------------------------------------------------------------------------
// 0.90 metadata assembly
// ---------------------------------------------------------------------------

/// A striped array whose members use 0.90 superblocks.
fn build_striped_v090(
    level: i32,
    layout: u32,
    n: usize,
    stripes: usize,
    logical: &[u8],
) -> Vec<Vec<u8>> {
    assert_eq!(logical.len() % CHUNK, 0);
    let component = stripes * CHUNK;
    let mut member_data = vec![vec![0xAAu8; component]; n];
    let data_disks = if level == 5 { n - 1 } else { n };
    for (index, chunk) in logical.chunks(CHUNK).enumerate() {
        let (disk, offset) = match level {
            0 => (index % n, (index / n) * CHUNK),
            5 => {
                let stripe = index / data_disks;
                let data_index = index % data_disks;
                let order = data_order(5, layout, n, stripe);
                (order[data_index], stripe * CHUNK)
            }
            _ => unreachable!(),
        };
        member_data[disk][offset..offset + CHUNK].copy_from_slice(chunk);
    }
    let roles: Vec<u16> = (0..n as u16).collect();
    (0..n)
        .map(|disk| {
            let mut spec = SbSpec::new(level, n as u32, disk as u32, roles.clone());
            spec.layout = layout;
            member_v090(&spec, &member_data[disk])
        })
        .collect()
}

#[test]
fn assemble_v090_raid5() {
    let logical = pattern(3 * CHUNK * 3, 71);
    let members = build_striped_v090(5, 2, 4, 3, &logical);
    assert_eq!(assemble_all(&members).unwrap(), logical);
}

#[test]
fn assemble_v090_raid0() {
    let logical = pattern(4 * CHUNK * 3, 72);
    let members = build_striped_v090(0, 0, 3, 4, &logical);
    assert_eq!(assemble_all(&members).unwrap(), logical);
}

#[test]
fn assemble_v090_raid1_single_member() {
    let data = pattern(32768, 73);
    let roles = vec![0, 1];
    let spec0 = SbSpec::new(1, 2, 0, roles.clone());
    let spec1 = SbSpec::new(1, 2, 1, roles);
    let member0 = member_v090(&spec0, &data);
    let _member1 = member_v090(&spec1, &data);
    assert_eq!(MdSuperblock::assemble(&[member0.as_slice()]).unwrap(), data);
}

#[test]
fn assemble_v1_raid1_single_member() {
    let data = pattern(4096, 74);
    let roles = vec![0, 1];
    let spec0 = SbSpec::new(1, 2, 0, roles.clone());
    let spec1 = SbSpec::new(1, 2, 1, roles);
    let member0 = member_v12(&spec0, &data);
    let _member1 = member_v12(&spec1, &data);
    assert_eq!(MdSuperblock::assemble(&[member0.as_slice()]).unwrap(), data);
}

#[test]
fn report_describes_an_md_raid_member() {
    let mut spec = SbSpec::new(5, 3, 1, vec![0, 2, 1]);
    spec.name = "host:array";
    let image = member_v12(&spec, &pattern(4096, 1));
    let found = hexcraft::report::describe(&image).unwrap().unwrap();
    assert_eq!(found.kind, "Linux MD RAID superblock");
    assert!(found.text.contains("Level: 5"), "{}", found.text);
    assert!(found.text.contains("host:array"), "{}", found.text);
}
