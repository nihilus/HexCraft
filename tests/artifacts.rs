//! Tests for the Windows Registry artifact extraction.
//!
//! The fixtures are synthetic hives laid out by [`HiveBuilder`], the same
//! approach as `tests/registry.rs`: a base block, one hbin and real nk/vk/lf
//! cells, so each test controls the exact registry structure being read.

use hexcraft::artifacts::{
    ArtifactDefinitionError, ArtifactEntry, ArtifactKind, ArtifactMatchOptions, ArtifactParser,
    ArtifactSourceType, Entity, EntityKind, ExpansionVariables, MAX_ARTIFACT_DEFINITIONS,
    MAX_DEFINITION_PATTERNS, MAX_DEFINITION_TEXT, MAX_ENTITIES_PER_VALUE, MAX_ENTITY_LEN,
    collect_tree_paths, entities_in_text, expand_pattern, extract, extract_all, glob_match,
    match_definitions, match_directory, normalize_path, parse_catalogue, parse_definition,
    parser_for_path,
};
use hexcraft::registry::RegistryHive;

const BASE_BLOCK: usize = 0x1000;
const HBIN_HEADER: usize = 0x20;
const FILETIME: u64 = 133_485_000_000_000_000;

const REG_SZ: u32 = 1;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_QWORD: u32 = 11;

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn utf16z(text: &str) -> Vec<u8> {
    let mut bytes = utf16(text);
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

fn base_block_checksum(base_block: &[u8]) -> u32 {
    base_block[..508]
        .chunks_exact(4)
        .fold(0u32, |checksum, word| {
            checksum ^ u32::from_le_bytes(word.try_into().unwrap())
        })
}

/// Builds hive cells in one hbin. Cell offsets are relative to the hbin start,
/// as in a real hive.
#[derive(Default)]
struct HiveBuilder {
    cells: Vec<u8>,
}

impl HiveBuilder {
    fn new() -> Self {
        Self::default()
    }

    fn data_start(&self, cell: u32) -> usize {
        cell as usize - HBIN_HEADER + 4
    }

    fn alloc(&mut self, data: &[u8]) -> u32 {
        let size = (4 + data.len()).div_ceil(8) * 8;
        let offset = (HBIN_HEADER + self.cells.len()) as u32;
        self.cells
            .extend_from_slice(&(-(size as i32)).to_le_bytes());
        self.cells.extend_from_slice(data);
        self.cells
            .resize(self.cells.len() + size - 4 - data.len(), 0);
        offset
    }

    fn patch_u32(&mut self, cell: u32, field: usize, value: u32) {
        let start = self.data_start(cell) + field;
        self.cells[start..start + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn nk(&mut self, name: &str) -> u32 {
        let name = name.as_bytes();
        let mut data = vec![0u8; 0x4C + name.len()];
        data[..2].copy_from_slice(b"nk");
        data[2..4].copy_from_slice(&0x20u16.to_le_bytes());
        data[0x48..0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
        data[0x4C..].copy_from_slice(name);
        self.alloc(&data)
    }

    fn set_nk_subkeys(&mut self, nk: u32, count: u32, list: u32) {
        self.patch_u32(nk, 0x14, count);
        self.patch_u32(nk, 0x1C, list);
    }

    fn set_nk_values(&mut self, nk: u32, count: u32, list: u32) {
        self.patch_u32(nk, 0x24, count);
        self.patch_u32(nk, 0x28, list);
    }

    fn vk_raw(&mut self, name: &str, value_type: u32, data_size: u32, data_offset: u32) -> u32 {
        let name = name.as_bytes();
        let mut data = vec![0u8; 0x14 + name.len()];
        data[..2].copy_from_slice(b"vk");
        data[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
        data[4..8].copy_from_slice(&data_size.to_le_bytes());
        data[8..12].copy_from_slice(&data_offset.to_le_bytes());
        data[12..16].copy_from_slice(&value_type.to_le_bytes());
        data[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
        data[0x14..].copy_from_slice(name);
        self.alloc(&data)
    }

    fn vk_inline(&mut self, name: &str, value_type: u32, data: &[u8]) -> u32 {
        assert!(data.len() <= 4, "inline data holds at most four bytes");
        let mut raw = [0u8; 4];
        raw[..data.len()].copy_from_slice(data);
        self.vk_raw(
            name,
            value_type,
            0x8000_0000 | data.len() as u32,
            u32::from_le_bytes(raw),
        )
    }

    fn vk_indirect(&mut self, name: &str, value_type: u32, data: &[u8]) -> u32 {
        let offset = self.alloc(data);
        self.vk_raw(name, value_type, data.len() as u32, offset)
    }

    fn u32_list(&mut self, values: &[u32]) -> u32 {
        let data: Vec<u8> = values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        self.alloc(&data)
    }

    fn lf(&mut self, entries: &[u32]) -> u32 {
        let mut data = Vec::with_capacity(4 + entries.len() * 8);
        data.extend_from_slice(b"lf");
        data.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for &entry in entries {
            data.extend_from_slice(&entry.to_le_bytes());
            data.extend_from_slice(&0u32.to_le_bytes());
        }
        self.alloc(&data)
    }

    fn build(&self, root: u32) -> Vec<u8> {
        let mut cells = self.cells.clone();
        let hbin_size = (HBIN_HEADER + cells.len()).div_ceil(BASE_BLOCK) * BASE_BLOCK;
        let remaining = hbin_size - HBIN_HEADER - cells.len();
        if remaining > 0 {
            assert!(
                remaining >= 8,
                "hbin leftover {remaining} cannot hold a free cell"
            );
            cells.extend_from_slice(&(remaining as i32).to_le_bytes());
            cells.resize(hbin_size - HBIN_HEADER, 0);
        }

        let mut hive = vec![0u8; BASE_BLOCK];
        hive[..4].copy_from_slice(b"regf");
        hive[4..8].copy_from_slice(&7u32.to_le_bytes());
        hive[8..12].copy_from_slice(&7u32.to_le_bytes());
        hive[0x0C..0x14].copy_from_slice(&FILETIME.to_le_bytes());
        hive[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        hive[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
        hive[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
        hive[0x24..0x28].copy_from_slice(&root.to_le_bytes());
        hive[0x28..0x2C].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        hive[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
        for (index, unit) in "TESTHIVE".encode_utf16().enumerate() {
            hive[0x30 + index * 2..0x32 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        let checksum = base_block_checksum(&hive);
        hive[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());

        let mut bins = vec![0u8; hbin_size];
        bins[..4].copy_from_slice(b"hbin");
        bins[8..12].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        bins[HBIN_HEADER..HBIN_HEADER + cells.len()].copy_from_slice(&cells);
        hive.extend_from_slice(&bins);
        hive
    }
}

fn sz(hb: &mut HiveBuilder, name: &str, text: &str) -> u32 {
    hb.vk_indirect(name, REG_SZ, &utf16z(text))
}

fn dword(hb: &mut HiveBuilder, name: &str, number: u32) -> u32 {
    hb.vk_inline(name, REG_DWORD, &number.to_le_bytes())
}

fn qword(hb: &mut HiveBuilder, name: &str, number: u64) -> u32 {
    hb.vk_indirect(name, REG_QWORD, &number.to_le_bytes())
}

fn binary(hb: &mut HiveBuilder, name: &str, data: &[u8]) -> u32 {
    hb.vk_indirect(name, REG_BINARY, data)
}

/// A key node with a value list and subkey list, both optional.
fn key(hb: &mut HiveBuilder, name: &str, values: &[u32], children: &[u32]) -> u32 {
    let value_list = if values.is_empty() {
        0
    } else {
        hb.u32_list(values)
    };
    let subkey_list = if children.is_empty() {
        0
    } else {
        hb.lf(children)
    };
    let nk = hb.nk(name);
    hb.set_nk_subkeys(nk, children.len() as u32, subkey_list);
    hb.set_nk_values(nk, values.len() as u32, value_list);
    nk
}

/// Builds `path` below a ROOT key; the deepest key gets the values/children.
fn hive_with_path(
    hb: &mut HiveBuilder,
    path: &[&str],
    values: &[u32],
    children: &[u32],
) -> Vec<u8> {
    let (leaf, parents) = path.split_last().expect("a path has at least one part");
    let mut node = key(hb, leaf, values, children);
    for name in parents.iter().rev() {
        node = key(hb, name, &[], &[node]);
    }
    let root = key(hb, "ROOT", &[], &[node]);
    hb.build(root)
}

fn parse(bytes: &[u8]) -> RegistryHive {
    RegistryHive::parse(bytes).expect("synthetic hive parses")
}

fn filetime(unix: i64) -> u64 {
    ((unix as u64) + 11_644_473_600) * 10_000_000
}

fn u32_list_bytes(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

/// A minimal shell item ID list whose last item ends in the UTF-16LE name.
fn shell_item(name: &str) -> Vec<u8> {
    let mut item = Vec::new();
    item.extend_from_slice(&0u16.to_le_bytes());
    item.extend_from_slice(&utf16z(name));
    let mut data = Vec::new();
    data.extend_from_slice(&((item.len() + 2) as u16).to_le_bytes());
    data.extend_from_slice(&item);
    data.extend_from_slice(&0u16.to_le_bytes());
    data
}

fn user_assist_xp(session: u32, runs: u32, last_run: u64) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&session.to_le_bytes());
    data.extend_from_slice(&runs.to_le_bytes());
    data.extend_from_slice(&last_run.to_le_bytes());
    data
}

fn user_assist_win7(
    session: u32,
    runs: u32,
    focus_count: u32,
    focus_time: u32,
    last_run: u64,
) -> Vec<u8> {
    let mut data = vec![0u8; 72];
    data[0..4].copy_from_slice(&session.to_le_bytes());
    data[4..8].copy_from_slice(&runs.to_le_bytes());
    data[8..12].copy_from_slice(&focus_count.to_le_bytes());
    data[12..16].copy_from_slice(&focus_time.to_le_bytes());
    data[60..68].copy_from_slice(&last_run.to_le_bytes());
    data
}

fn systemtime(year: u16, month: u16, day: u16, hour: u16, minute: u16, second: u16) -> Vec<u8> {
    let mut data = Vec::new();
    for field in [year, month, 0, day, hour, minute, second, 0] {
        data.extend_from_slice(&field.to_le_bytes());
    }
    data
}

#[test]
fn run_mru_follows_mru_list_order() {
    let mut hb = HiveBuilder::new();
    let a = sz(&mut hb, "a", "notepad.exe\\1");
    let b = sz(&mut hb, "b", "cmd.exe\\1");
    let c = sz(&mut hb, "c", "calc.exe\\1");
    let list = sz(&mut hb, "MRUList", "cba");
    let hive = parse(&hive_with_path(
        &mut hb,
        &[
            "Software",
            "Microsoft",
            "Windows",
            "CurrentVersion",
            "Explorer",
            "RunMRU",
        ],
        &[a, b, c, list],
        &[],
    ));

    let entries = extract(&hive, ArtifactKind::RunMru);
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["c", "b", "a"]
    );
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.value.as_str())
            .collect::<Vec<_>>(),
        ["calc.exe", "cmd.exe", "notepad.exe"]
    );
    assert!(
        entries
            .iter()
            .all(|entry| entry.kind == ArtifactKind::RunMru && entry.timestamp.is_none())
    );
    assert!(entries[0].key.ends_with("RunMRU"));
}

#[test]
fn user_assist_decodes_rot13_names_and_reads_both_layouts() {
    let mut hb = HiveBuilder::new();
    let xp = binary(
        &mut hb,
        "P:\\Jvaqbjf\\abgrcnq.rkr",
        &user_assist_xp(1, 5, filetime(1_700_000_000)),
    );
    let win7 = binary(
        &mut hb,
        "HRZR_EHACNGU:pzq.rkr",
        &user_assist_win7(2, 7, 3, 1500, filetime(1_650_000_000)),
    );
    let broken = binary(&mut hb, "F:\\ohefg", &[0u8; 4]);
    let count = key(&mut hb, "Count", &[xp, win7, broken], &[]);
    let guid = key(
        &mut hb,
        "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}",
        &[],
        &[count],
    );
    let hive = parse(&hive_with_path(
        &mut hb,
        &[
            "Software",
            "Microsoft",
            "Windows",
            "CurrentVersion",
            "Explorer",
            "UserAssist",
        ],
        &[],
        &[guid],
    ));

    let entries = extract(&hive, ArtifactKind::UserAssist);
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[0].name, "C:\\Windows\\notepad.exe");
    assert_eq!(entries[0].timestamp, Some(1_700_000_000));
    assert!(
        entries[0].value.contains("session 1"),
        "{}",
        entries[0].value
    );
    assert!(
        entries[0].value.contains("run count 5"),
        "{}",
        entries[0].value
    );

    assert_eq!(entries[1].name, "UEME_RUNPATH:cmd.exe");
    assert_eq!(entries[1].timestamp, Some(1_650_000_000));
    assert!(
        entries[1].value.contains("session 2"),
        "{}",
        entries[1].value
    );
    assert!(
        entries[1].value.contains("run count 7"),
        "{}",
        entries[1].value
    );
    assert!(
        entries[1].value.contains("focus count 3"),
        "{}",
        entries[1].value
    );
    assert!(
        entries[1].value.contains("focus time 1500 ms"),
        "{}",
        entries[1].value
    );

    assert!(
        entries[2].value.starts_with("malformed UserAssist value"),
        "{}",
        entries[2].value
    );
    assert_eq!(entries[2].timestamp, None);
}

#[test]
fn recent_docs_follows_mru_list_ex_and_extracts_display_names() {
    let mut hb = HiveBuilder::new();
    let first = binary(&mut hb, "0", &shell_item("first.txt"));
    let second = binary(&mut hb, "1", &shell_item("second.pdf"));
    let broken = binary(&mut hb, "2", &[0x01]);
    let list = binary(&mut hb, "MRUListEx", &u32_list_bytes(&[1, 0, 0xFFFF_FFFF]));
    let txt = binary(&mut hb, "0", &shell_item("note.txt"));
    let txt_list = binary(&mut hb, "MRUListEx", &u32_list_bytes(&[0, 0xFFFF_FFFF]));
    let txt_key = key(&mut hb, ".txt", &[txt, txt_list], &[]);
    let hive = parse(&hive_with_path(
        &mut hb,
        &[
            "Software",
            "Microsoft",
            "Windows",
            "CurrentVersion",
            "Explorer",
            "RecentDocs",
        ],
        &[first, second, broken, list],
        &[txt_key],
    ));

    let entries = extract(&hive, ArtifactKind::RecentDocs);
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["1", "0", "2", "0"]
    );
    assert_eq!(entries[0].value, "second.pdf");
    assert_eq!(entries[1].value, "first.txt");
    assert!(
        entries[2].value.starts_with("malformed shell item"),
        "{}",
        entries[2].value
    );
    assert_eq!(entries[3].value, "note.txt");
    assert!(entries[3].key.ends_with("RecentDocs\\.txt"));
}

#[test]
fn typed_paths_word_wheel_and_open_save_are_ordered() {
    let mut hb = HiveBuilder::new();
    let url1 = sz(&mut hb, "url1", "C:\\Temp");
    let url2 = sz(&mut hb, "url2", "\\\\server\\share");
    let typed = key(&mut hb, "TypedPaths", &[url1, url2], &[]);

    let wheel0 = binary(&mut hb, "0", &utf16z("hello world"));
    let wheel1 = binary(&mut hb, "1", &utf16z("second search"));
    let wheel_list = binary(&mut hb, "MRUListEx", &u32_list_bytes(&[1, 0, 0xFFFF_FFFF]));
    let wheel = key(
        &mut hb,
        "WordWheelQuery",
        &[wheel0, wheel1, wheel_list],
        &[],
    );

    let open = binary(&mut hb, "0", &shell_item("document.txt"));
    let open_list = binary(&mut hb, "MRUListEx", &u32_list_bytes(&[0, 0xFFFF_FFFF]));
    let open_txt = key(&mut hb, "txt", &[open, open_list], &[]);
    let open_save = key(&mut hb, "OpenSavePidlMRU", &[], &[open_txt]);
    let comdlg = key(&mut hb, "ComDlg32", &[], &[open_save]);

    let explorer = key(&mut hb, "Explorer", &[], &[typed, wheel, comdlg]);
    let current_version = key(&mut hb, "CurrentVersion", &[], &[explorer]);
    let windows = key(&mut hb, "Windows", &[], &[current_version]);
    let microsoft = key(&mut hb, "Microsoft", &[], &[windows]);
    let software = key(&mut hb, "Software", &[], &[microsoft]);
    let root = key(&mut hb, "ROOT", &[], &[software]);
    let hive = parse(&hb.build(root));

    let typed_entries = extract(&hive, ArtifactKind::TypedPaths);
    assert_eq!(
        typed_entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["url1", "url2"]
    );
    assert_eq!(typed_entries[1].value, "\\\\server\\share");

    let wheel_entries = extract(&hive, ArtifactKind::WordWheel);
    assert_eq!(
        wheel_entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["1", "0"]
    );
    assert_eq!(wheel_entries[0].value, "second search");
    assert_eq!(wheel_entries[1].value, "hello world");

    let open_entries = extract(&hive, ArtifactKind::OpenSave);
    assert_eq!(open_entries.len(), 1);
    assert_eq!(open_entries[0].name, "0");
    assert_eq!(open_entries[0].value, "document.txt");

    // Every family under the Explorer key is reachable through extract_all.
    let all = extract_all(&hive);
    for kind in [
        ArtifactKind::TypedPaths,
        ArtifactKind::WordWheel,
        ArtifactKind::OpenSave,
    ] {
        assert!(all.iter().any(|entry| entry.kind == kind), "{kind:?}");
    }
}

#[test]
fn usb_storage_and_mounted_devices() {
    let mut hb = HiveBuilder::new();
    let first_value = binary(&mut hb, "0064", &filetime(1_577_836_800).to_le_bytes());
    let last_value = binary(&mut hb, "0066", &filetime(1_609_459_200).to_le_bytes());
    let group = key(
        &mut hb,
        "{83da6326-97a6-4088-9453-a1923f573b29}",
        &[first_value, last_value],
        &[],
    );
    let properties = key(&mut hb, "Properties", &[], &[group]);
    let friendly = sz(&mut hb, "FriendlyName", "SanDisk Cruzer");
    let parent = sz(&mut hb, "ParentIdPrefix", "8&1234abcd&0");
    let service = sz(&mut hb, "Service", "USBSTOR");
    let class = sz(&mut hb, "Class", "USBSTOR");
    let instance = key(
        &mut hb,
        "4C530001120223109453&0",
        &[friendly, parent, service, class],
        &[properties],
    );
    let device = key(
        &mut hb,
        "Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00",
        &[],
        &[instance],
    );
    let usbstor = key(&mut hb, "USBSTOR", &[], &[device]);
    let enumeration = key(&mut hb, "Enum", &[], &[usbstor]);

    let volume = utf16z("\\??\\Volume{12345678-1234-1234-1234-1234567890ab}");
    let dos = binary(&mut hb, "\\DosDevices\\C:", &volume);
    let mounted = key(&mut hb, "MountedDevices", &[dos], &[]);
    let root = key(&mut hb, "ROOT", &[], &[enumeration, mounted]);
    let hive = parse(&hb.build(root));

    let usb = extract(&hive, ArtifactKind::Usb);
    assert_eq!(usb.len(), 1);
    assert_eq!(usb[0].name, "4C530001120223109453&0");
    assert_eq!(usb[0].timestamp, Some(1_609_459_200));
    for part in [
        "device=Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00",
        "friendly=SanDisk Cruzer",
        "parent=8&1234abcd&0",
        "service=USBSTOR",
        "class=USBSTOR",
        "first=1577836800",
        "last=1609459200",
    ] {
        assert!(
            usb[0].value.contains(part),
            "missing {part} in {}",
            usb[0].value
        );
    }

    let mounted_entries = extract(&hive, ArtifactKind::MountedDevices);
    assert_eq!(mounted_entries.len(), 1);
    assert_eq!(mounted_entries[0].name, "\\DosDevices\\C:");
    assert_eq!(
        mounted_entries[0].value,
        "\\??\\Volume{12345678-1234-1234-1234-1234567890ab}"
    );
}

#[test]
fn amcache_and_network_profiles() {
    let mut hb = HiveBuilder::new();
    let name = sz(&mut hb, "Name", "notepad.exe");
    let path = sz(&mut hb, "LowerCaseLongPath", "c:\\windows\\notepad.exe");
    let file_id = sz(
        &mut hb,
        "FileId",
        "0123456789abcdef0123456789abcdef01234567",
    );
    let size = dword(&mut hb, "Size", 123_456);
    let product = sz(&mut hb, "ProductName", "Microsoft Windows");
    let version = sz(&mut hb, "ProductVersion", "10.0");
    let link_date = qword(&mut hb, "LinkDate", filetime(1_600_000_000));
    let application = key(
        &mut hb,
        "0000notepad",
        &[name, path, file_id, size, product, version, link_date],
        &[],
    );
    let inventory = key(&mut hb, "InventoryApplicationFile", &[], &[application]);

    let profile_name = sz(&mut hb, "ProfileName", "Home WiFi");
    let description = sz(&mut hb, "Description", "My home network");
    let connected = binary(
        &mut hb,
        "DateLastConnected",
        &systemtime(2024, 1, 1, 0, 0, 0),
    );
    let profile = key(
        &mut hb,
        "{11111111-2222-3333-4444-555555555555}",
        &[profile_name, description, connected],
        &[],
    );
    let profiles = key(&mut hb, "Profiles", &[], &[profile]);
    let network_list = key(&mut hb, "NetworkList", &[], &[profiles]);
    let current_version = key(&mut hb, "CurrentVersion", &[], &[network_list]);
    let windows_nt = key(&mut hb, "Windows NT", &[], &[current_version]);
    let microsoft = key(&mut hb, "Microsoft", &[], &[windows_nt]);
    let software = key(&mut hb, "Software", &[], &[microsoft]);
    let root = key(&mut hb, "ROOT", &[], &[inventory, software]);
    let hive = parse(&hb.build(root));

    let amcache = extract(&hive, ArtifactKind::Amcache);
    assert_eq!(amcache.len(), 1);
    assert_eq!(amcache[0].name, "notepad.exe");
    assert_eq!(amcache[0].timestamp, Some(1_600_000_000));
    for part in [
        "path=c:\\windows\\notepad.exe",
        "file id=0123456789abcdef0123456789abcdef01234567",
        "size=123456",
        "product=Microsoft Windows 10.0",
    ] {
        assert!(
            amcache[0].value.contains(part),
            "missing {part} in {}",
            amcache[0].value
        );
    }

    let network = extract(&hive, ArtifactKind::NetworkProfiles);
    assert_eq!(network.len(), 1);
    assert_eq!(network[0].name, "Home WiFi");
    assert_eq!(network[0].value, "description=My home network");
    assert_eq!(network[0].timestamp, Some(1_704_067_200));
}

#[test]
fn missing_keys_are_skipped_and_malformed_values_are_diagnosed() {
    let mut hb = HiveBuilder::new();
    let root = key(&mut hb, "ROOT", &[], &[]);
    let empty = parse(&hb.build(root));
    assert!(extract_all(&empty).is_empty());
    for kind in ArtifactKind::ALL {
        assert!(extract(&empty, kind).is_empty(), "{}", kind.label());
    }

    let mut hb = HiveBuilder::new();
    let short = binary(&mut hb, "short", &[1, 2, 3, 4]);
    let count = key(&mut hb, "Count", &[short], &[]);
    let guid = key(&mut hb, "{GUID}", &[], &[count]);
    let user_assist = key(&mut hb, "UserAssist", &[], &[guid]);

    let empty_pidl = binary(&mut hb, "0", &[]);
    let recent = key(&mut hb, "RecentDocs", &[empty_pidl], &[]);

    let explorer = key(&mut hb, "Explorer", &[], &[user_assist, recent]);
    let current_version = key(&mut hb, "CurrentVersion", &[], &[explorer]);
    let windows = key(&mut hb, "Windows", &[], &[current_version]);
    let microsoft = key(&mut hb, "Microsoft", &[], &[windows]);
    let software = key(&mut hb, "Software", &[], &[microsoft]);

    let bad_mounted = binary(&mut hb, "\\DosDevices\\D:", &[0x41, 0x00, 0x00]);
    let mounted = key(&mut hb, "MountedDevices", &[bad_mounted], &[]);

    let root = key(&mut hb, "ROOT", &[], &[software, mounted]);
    let hive = parse(&hb.build(root));

    let user = extract(&hive, ArtifactKind::UserAssist);
    assert_eq!(user.len(), 1);
    assert!(
        user[0].value.starts_with("malformed UserAssist value"),
        "{}",
        user[0].value
    );
    assert_eq!(user[0].timestamp, None);

    let recent_entries = extract(&hive, ArtifactKind::RecentDocs);
    assert_eq!(recent_entries.len(), 1);
    assert!(
        recent_entries[0].value.starts_with("malformed shell item"),
        "{}",
        recent_entries[0].value
    );

    let mounted_entries = extract(&hive, ArtifactKind::MountedDevices);
    assert_eq!(mounted_entries.len(), 1);
    assert!(
        mounted_entries[0]
            .value
            .starts_with("malformed MountedDevices value"),
        "{}",
        mounted_entries[0].value
    );
}

#[test]
fn entries_display_kind_value_and_timestamp() {
    let entry = ArtifactEntry {
        kind: ArtifactKind::Usb,
        key: "ROOT\\Enum\\USBSTOR".to_string(),
        name: "instance".to_string(),
        value: "friendly=stick".to_string(),
        timestamp: Some(1_600_000_000),
    };
    let text = entry.display();
    assert!(text.contains("[USBSTOR]"), "{text}");
    assert!(
        text.contains("ROOT\\Enum\\USBSTOR\\instance = friendly=stick"),
        "{text}"
    );
    assert!(text.contains("timestamp 1600000000"), "{text}");

    let plain = ArtifactEntry {
        timestamp: None,
        ..entry
    };
    assert!(!plain.display().contains("timestamp"));
}

// ---------------------------------------------------------------------------
// Correlation entities
// ---------------------------------------------------------------------------

#[test]
fn entities_name_paths_users_and_file_names() {
    let entities = entities_in_text(r"C:\Users\Alice\Documents\Report.DOCX");
    assert!(entities.contains(&Entity::new(
        EntityKind::FilePath,
        "c:/users/alice/documents/report.docx"
    )));
    assert!(entities.contains(&Entity::new(EntityKind::User, "alice")));
    assert!(entities.contains(&Entity::new(EntityKind::FileName, "report.docx")));
    // Ordering is by kind, then value.
    let mut ordered = entities.clone();
    ordered.sort();
    assert_eq!(ordered, entities);
}

#[test]
fn paths_normalize_separators_case_and_device_prefixes() {
    assert_eq!(
        normalize_path(r"\\?\C:\Windows\System32\cmd.exe"),
        "c:/windows/system32/cmd.exe"
    );
    assert_eq!(normalize_path(r"\??\Volume{1234}"), "volume{1234}");
    assert_eq!(normalize_path(r"C:\a\\b\"), "c:/a/b");
    assert_eq!(normalize_path("/home/alice/"), "home/alice");
    assert_eq!(normalize_path(r"\\.\"), "");
    assert_eq!(normalize_path(""), "");
}

#[test]
fn entities_name_devices_and_volumes() {
    let entities = entities_in_text(
        r"device=Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00; parent=8&1234; \
          volume=\\?\Volume{12345678-1234-1234-1234-1234567890ab}",
    );
    let devices: Vec<&str> = entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Device)
        .map(|entity| entity.value.as_str())
        .collect();
    assert!(
        devices.contains(&"disk&ven_sandisk&prod_cruzer&rev_1.00"),
        "{devices:?}"
    );
    assert!(
        devices.contains(&"volume{12345678-1234-1234-1234-1234567890ab}"),
        "{devices:?}"
    );

    let dos = entities_in_text(r"\DosDevices\C:");
    assert!(
        dos.iter()
            .any(|entity| entity.kind == EntityKind::Device && entity.value == "dosdevices/c:")
    );
    let harddisk = entities_in_text(r"\Device\HarddiskVolume2\Windows");
    assert!(
        harddisk
            .iter()
            .any(|entity| entity.kind == EntityKind::Device && entity.value == "harddiskvolume2")
    );
}

#[test]
fn artifact_entries_expose_their_entities() {
    let usb = ArtifactEntry {
        kind: ArtifactKind::Usb,
        key: "Enum\\USBSTOR\\Disk&Ven_Test".to_string(),
        name: "0123456789ABCDEF&0".to_string(),
        value: "device=Disk&Ven_Test&Prod_Stick&Rev_1.00; friendly=Test Stick".to_string(),
        timestamp: None,
    };
    let entities = usb.entities();
    assert!(
        entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Device
                && entity.value == "disk&ven_test&prod_stick&rev_1.00")
    );
    assert!(
        entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Device
                && entity.value == "0123456789abcdef&0")
    );

    let amcache = ArtifactEntry {
        kind: ArtifactKind::Amcache,
        key: "InventoryApplicationFile\\0000notepad".to_string(),
        name: "notepad.exe".to_string(),
        value: "path=c:\\windows\\notepad.exe; size=123456".to_string(),
        timestamp: Some(1_600_000_000),
    };
    let entities = amcache.entities();
    assert!(entities.contains(&Entity::new(EntityKind::FilePath, "c:/windows/notepad.exe")));
    assert!(entities.contains(&Entity::new(EntityKind::FileName, "notepad.exe")));

    let mounted = ArtifactEntry {
        kind: ArtifactKind::MountedDevices,
        key: "MountedDevices".to_string(),
        name: "\\DosDevices\\C:".to_string(),
        value: "\\??\\Volume{12345678-1234-1234-1234-1234567890ab}".to_string(),
        timestamp: None,
    };
    let entities = mounted.entities();
    assert!(
        entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Device
                && entity.value == "volume{12345678-1234-1234-1234-1234567890ab}")
    );
}

#[test]
fn entity_extraction_is_bounded_and_survives_hostile_text() {
    let mut hostile = String::new();
    for index in 0..10_000 {
        hostile.push_str(&format!(r"C:\very\long\path\{index}\file{index}.txt; "));
    }
    let entities = entities_in_text(&hostile);
    assert!(entities.len() <= MAX_ENTITIES_PER_VALUE);

    let long_path = format!(r"C:\{}", "a".repeat(100_000));
    let entities = entities_in_text(&long_path);
    assert!(!entities.is_empty());
    assert!(
        entities
            .iter()
            .all(|entity| entity.value.chars().count() <= MAX_ENTITY_LEN)
    );

    // Odd Unicode, NULs and lone separators must not panic or produce junk.
    assert!(entities_in_text("").is_empty());
    assert!(entities_in_text("   \u{0}  ").is_empty());
    let _ = entities_in_text("C:\\\u{0}\u{FFFF}\u{10FFFF}/...\\\u{0}");
    let _ = entities_in_text(&"/".repeat(10_000));
    let _ = entities_in_text(&"\\".repeat(10_000));
    let _ = entities_in_text(&"a.".repeat(10_000));
}

#[test]
fn entity_kinds_have_labels_and_tokens() {
    for kind in [
        EntityKind::FilePath,
        EntityKind::Device,
        EntityKind::User,
        EntityKind::FileName,
    ] {
        assert!(!kind.label().is_empty());
        assert!(!kind.token().is_empty());
    }
    assert_eq!(
        Entity::new(EntityKind::User, "alice").display(),
        "user: alice"
    );
}

// ---------------------------------------------------------------------------
// Forensic Artifacts definitions
// ---------------------------------------------------------------------------

const NTUSER_JSON: &str = r#"{
  "name": "WindowsNTUser",
  "doc": "User hive",
  "provides": ["file"],
  "supported_os": ["Windows"],
  "attributes": {"paths": ["C:/Users/*/NTUSER.DAT"]},
  "sources": [
    {
      "type": "FILE",
      "attributes": {
        "paths": ["%%users.homedir%%/NTUSER.DAT"],
        "globs": ["**/UsrClass.dat"]
      }
    },
    {
      "type": "REGISTRY",
      "attributes": {
        "keys": ["HKEY_USERS/*/Software/Microsoft/Windows/CurrentVersion/RunMRU"]
      }
    }
  ]
}"#;

#[test]
fn definition_json_parses_into_a_typed_model() {
    let definition = parse_definition(NTUSER_JSON).unwrap();
    assert_eq!(definition.name, "WindowsNTUser");
    assert_eq!(definition.doc, "User hive");
    assert_eq!(definition.provides, vec!["file"]);
    assert_eq!(definition.supported_os, vec!["Windows"]);
    assert_eq!(definition.attributes.paths, vec!["C:/Users/*/NTUSER.DAT"]);
    assert_eq!(definition.sources.len(), 2);
    assert_eq!(definition.sources[0].kind, ArtifactSourceType::File);
    assert_eq!(definition.sources[0].globs, vec!["**/UsrClass.dat"]);
    assert_eq!(definition.sources[1].kind, ArtifactSourceType::Registry);
    assert_eq!(definition.sources[1].keys.len(), 1);
    assert_eq!(definition.pattern_count(), 4);

    let singular = parse_definition(
        r#"{"name":"x","attributes":{"path":"a/b","glob":"*.txt","key":"HKLM/x"},
            "sources":[{"type":"registry_key"}]}"#,
    )
    .unwrap();
    assert_eq!(singular.attributes.paths, vec!["a/b"]);
    assert_eq!(singular.attributes.globs, vec!["*.txt"]);
    assert_eq!(singular.attributes.keys, vec!["HKLM/x"]);
    assert_eq!(singular.sources[0].kind, ArtifactSourceType::RegistryKey);

    assert_eq!(
        ArtifactSourceType::from_name("registry_key"),
        ArtifactSourceType::RegistryKey
    );
    assert_eq!(
        ArtifactSourceType::from_name("dir"),
        ArtifactSourceType::Directory
    );
    assert_eq!(ArtifactSourceType::from_name("wmi").label(), "wmi");
}

#[test]
fn catalogue_parses_objects_and_caps_the_definition_count() {
    assert_eq!(parse_catalogue(NTUSER_JSON).unwrap().len(), 1);
    let array = format!("[{NTUSER_JSON}, {{\"name\":\"Second\"}}]");
    assert_eq!(parse_catalogue(&array).unwrap().len(), 2);

    let definitions: Vec<String> = (0..=MAX_ARTIFACT_DEFINITIONS)
        .map(|index| format!("{{\"name\":\"d{index}\"}}"))
        .collect();
    let json = format!("[{}]", definitions.join(","));
    assert!(matches!(
        parse_catalogue(&json),
        Err(ArtifactDefinitionError::TooManyDefinitions(_))
    ));
    let json = format!("[{}]", definitions[..MAX_ARTIFACT_DEFINITIONS].join(","));
    assert_eq!(
        parse_catalogue(&json).unwrap().len(),
        MAX_ARTIFACT_DEFINITIONS
    );
}

#[test]
fn hostile_definitions_are_errors_not_panics() {
    assert!(parse_definition("").is_err());
    assert!(parse_definition("{").is_err());
    assert!(parse_definition("[1]").is_err());
    assert!(parse_definition("{\"name\":5}").is_err());
    assert!(parse_definition(&"[".repeat(1000)).is_err());

    let long = format!("{{\"name\":\"{}\"}}", "a".repeat(MAX_DEFINITION_TEXT * 2));
    assert_eq!(
        parse_definition(&long).unwrap().name.len(),
        MAX_DEFINITION_TEXT
    );

    let patterns: Vec<String> = (0..MAX_DEFINITION_PATTERNS + 10)
        .map(|index| format!("\"p{index}\""))
        .collect();
    let json = format!(
        "{{\"name\":\"x\",\"attributes\":{{\"paths\":[{}]}}}}",
        patterns.join(",")
    );
    assert_eq!(
        parse_definition(&json).unwrap().attributes.paths.len(),
        MAX_DEFINITION_PATTERNS
    );

    // A lone surrogate becomes the replacement character and non-string
    // pattern items are ignored.
    let definition =
        parse_definition("{\"name\":\"\\uD800\",\"attributes\":{\"paths\":[1,true]}}").unwrap();
    assert_eq!(definition.name, "\u{FFFD}");
    assert!(definition.attributes.paths.is_empty());
}

#[test]
fn path_expansion_and_glob_matching() {
    let mut variables = ExpansionVariables::new();
    variables.set("users.homedir", ["C:\\Users\\alice", "C:\\Users\\bob"]);
    assert_eq!(
        expand_pattern("%%users.homedir%%/NTUSER.DAT", &variables, 8),
        vec!["C:\\Users\\alice/NTUSER.DAT", "C:\\Users\\bob/NTUSER.DAT"]
    );
    assert_eq!(
        expand_pattern("%%unknown%%/x", &variables, 8),
        vec!["%%unknown%%/x"]
    );
    assert_eq!(
        expand_pattern("%%users.homedir%%", &variables, 1),
        vec!["C:\\Users\\alice"]
    );
    assert!(expand_pattern("%%users.homedir%%", &variables, 0).is_empty());
    assert_eq!(variables.get("users.homedir").unwrap().len(), 2);
    assert!(!variables.is_empty());
    assert!(ExpansionVariables::new().is_empty());

    assert!(glob_match(
        "C:/Users/*/NTUSER.DAT",
        "c:\\users\\alice\\ntuser.dat"
    ));
    assert!(!glob_match(
        "C:/Users/*/NTUSER.DAT",
        "C:/Users/alice/Desktop/NTUSER.DAT"
    ));
    assert!(glob_match(
        "C:/Users/**/NTUSER.DAT",
        "C:/Users/alice/Desktop/NTUSER.DAT"
    ));
    assert!(glob_match(
        "**/*.evtx",
        "C:/Windows/System32/winevt/Logs/Security.evtx"
    ));
    assert!(glob_match("file?.txt", "file1.txt"));
    assert!(!glob_match("file?.txt", "file10.txt"));
    assert!(!glob_match("a/b", "a"));
    assert!(glob_match("a/**", "a"));
}

#[test]
fn definitions_match_paths_and_map_parsers() {
    let definition = parse_definition(NTUSER_JSON).unwrap();
    let mut variables = ExpansionVariables::new();
    variables.set("users.homedir", ["C:/Users/alice"]);
    let paths = vec![
        "C:/Users/alice/NTUSER.DAT".to_string(),
        "C:/Users/alice/Desktop/UsrClass.dat".to_string(),
        "C:/Windows/System32/winevt/Logs/Security.evtx".to_string(),
    ];
    let matches = match_definitions(
        &[definition],
        &paths,
        &variables,
        &ArtifactMatchOptions::default(),
    );
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0].definition, "WindowsNTUser");
    assert_eq!(matches[0].path, "C:/Users/alice/NTUSER.DAT");
    assert_eq!(matches[0].kind, ArtifactSourceType::File);
    assert_eq!(matches[0].parser, Some(ArtifactParser::Registry));
    assert_eq!(matches[1].path, "C:/Users/alice/Desktop/UsrClass.dat");
    assert_eq!(matches[1].parser, Some(ArtifactParser::Registry));

    assert_eq!(
        parser_for_path("C:\\Windows\\System32\\winevt\\Logs\\Security.evtx"),
        Some(ArtifactParser::Evtx)
    );
    assert_eq!(
        parser_for_path("C:/Windows/AppCompat/Programs/CMD.EXE-1234.pf"),
        Some(ArtifactParser::Prefetch)
    );
    assert_eq!(
        parser_for_path("C:/Users/a/Desktop/x.lnk"),
        Some(ArtifactParser::ShellLink)
    );
    assert_eq!(
        parser_for_path("C:/$Recycle.Bin/S-1-5/$IABC123.txt"),
        Some(ArtifactParser::Recycle)
    );
    assert_eq!(
        parser_for_path("C:/Windows/System32/thumbcache_32.db"),
        Some(ArtifactParser::Thumbcache)
    );
    assert_eq!(
        parser_for_path("C:/Users/a/AppData/Local/Google/Chrome/User Data/Default/History"),
        Some(ArtifactParser::Browser)
    );
    assert_eq!(
        parser_for_path("C:/Windows/System32/config/SYSTEM"),
        Some(ArtifactParser::Registry)
    );
    assert_eq!(parser_for_path("readme.txt"), None);
    assert_eq!(ArtifactParser::Evtx.label(), "evtx");
    assert_eq!(
        parser_for_path("/var/log/auth.log"),
        Some(ArtifactParser::Linux)
    );
    assert_eq!(
        parser_for_path("/etc/systemd/system/ssh.service"),
        Some(ArtifactParser::Linux)
    );
    assert_eq!(
        parser_for_path("/var/lib/docker/overlay2/x/upper/etc/passwd"),
        Some(ArtifactParser::Linux)
    );
    assert_eq!(ArtifactParser::Linux.label(), "linux");
}

#[test]
fn matching_is_capped() {
    let definition = parse_definition(NTUSER_JSON).unwrap();
    let paths = vec!["C:/Users/alice/NTUSER.DAT".to_string()];
    let mut variables = ExpansionVariables::new();
    variables.set("users.homedir", ["C:/Users/alice"]);

    let one_match = ArtifactMatchOptions {
        max_matches: 1,
        ..ArtifactMatchOptions::default()
    };
    assert_eq!(
        match_definitions(
            std::slice::from_ref(&definition),
            &paths,
            &variables,
            &one_match
        )
        .len(),
        1
    );

    let one_pattern = ArtifactMatchOptions {
        max_patterns: 1,
        ..ArtifactMatchOptions::default()
    };
    let matches = match_definitions(
        std::slice::from_ref(&definition),
        &paths,
        &variables,
        &one_pattern,
    );
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].pattern, "C:/Users/*/NTUSER.DAT");

    let no_paths = ArtifactMatchOptions {
        max_paths: 0,
        ..ArtifactMatchOptions::default()
    };
    assert!(
        match_definitions(
            std::slice::from_ref(&definition),
            &paths,
            &variables,
            &no_paths
        )
        .is_empty()
    );

    let no_attempts = ArtifactMatchOptions {
        max_attempts: 0,
        ..ArtifactMatchOptions::default()
    };
    assert!(
        match_definitions(
            std::slice::from_ref(&definition),
            &paths,
            &variables,
            &no_attempts
        )
        .is_empty()
    );

    let variable_only =
        parse_definition(r#"{"name":"u","attributes":{"paths":["%%users.homedir%%/NTUSER.DAT"]}}"#)
            .unwrap();
    let both = vec![
        "C:/Users/alice/NTUSER.DAT".to_string(),
        "C:/Users/bob/NTUSER.DAT".to_string(),
    ];
    variables.set("users.homedir", ["C:/Users/alice", "C:/Users/bob"]);
    let one_expansion = ArtifactMatchOptions {
        max_expanded_paths: 1,
        ..ArtifactMatchOptions::default()
    };
    let matches = match_definitions(&[variable_only], &both, &variables, &one_expansion);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].path, "C:/Users/alice/NTUSER.DAT");
}

#[test]
fn directory_tree_paths_match_definitions() {
    let root = std::env::temp_dir().join(format!(
        "hexcraft-artifact-definitions-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("Users/alice/Desktop")).unwrap();
    std::fs::write(root.join("Users/alice/NTUSER.DAT"), b"x").unwrap();
    std::fs::write(root.join("Users/alice/Desktop/UsrClass.dat"), b"x").unwrap();
    std::fs::write(root.join("top.txt"), b"x").unwrap();

    let paths = collect_tree_paths(&root, 100, 10).unwrap();
    assert_eq!(
        paths,
        vec![
            "Users/alice/Desktop/UsrClass.dat",
            "Users/alice/NTUSER.DAT",
            "top.txt"
        ]
    );
    assert_eq!(collect_tree_paths(&root, 100, 0).unwrap(), vec!["top.txt"]);
    assert_eq!(collect_tree_paths(&root, 1, 10).unwrap().len(), 1);

    let definition =
        parse_definition(r#"{"name":"ntuser","attributes":{"globs":["**/NTUSER.DAT"]}}"#).unwrap();
    let matches = match_directory(
        &[definition],
        &root,
        &ExpansionVariables::new(),
        &ArtifactMatchOptions::default(),
    )
    .unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].path, "Users/alice/NTUSER.DAT");
    assert_eq!(matches[0].parser, Some(ArtifactParser::Registry));

    std::fs::remove_dir_all(&root).unwrap();
}
