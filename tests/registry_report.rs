//! Tests for the registry reports: the flat value report and the automated
//! artifact report.
//!
//! The fixtures are synthetic hives laid out by [`HiveBuilder`] (the same
//! cell-level builder the registry parser tests use): a base block, one hbin
//! and real nk/vk/lf cells, so the tests control exactly what is parsed.

use hexcraft::registry::{RegistryHive, RegistryType};
use hexcraft::registry_report::{
    ArtifactItem, ArtifactReport, ArtifactReportOptions, ForensicArtifact, MAX_STRING_LEN,
    RegistryReport, ReportOptions, Row, Suspicion, TimeRange, suspicious,
};

const HBIN_HEADER: usize = 0x20;
const BASE_BLOCK: usize = 0x1000;
const FILETIME: u64 = 133_485_000_000_000_000;
const ROOT_FILETIME: u64 = 133_485_111_222_333_444;
const SUBKEY_FILETIME: u64 = 133_485_555_666_777_888;
const LEAF_FILETIME: u64 = 133_486_000_111_222_333;

const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_MULTI_SZ: u32 = 7;
const REG_QWORD: u32 = 11;
const REG_NONE: u32 = 0;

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

fn utf16_multi(strings: &[&str]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for text in strings {
        bytes.extend_from_slice(&utf16(text));
        bytes.extend_from_slice(&0u16.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

fn name_bytes(name: &str, compressed: bool) -> Vec<u8> {
    if compressed {
        name.bytes().collect()
    } else {
        utf16(name)
    }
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
        let raw = -(size as i32);
        self.cells.extend_from_slice(&raw.to_le_bytes());
        self.cells.extend_from_slice(data);
        self.cells
            .resize(self.cells.len() + size - 4 - data.len(), 0);
        offset
    }

    fn patch_u32(&mut self, cell: u32, field: usize, value: u32) {
        let start = self.data_start(cell) + field;
        self.cells[start..start + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn patch_u64(&mut self, cell: u32, field: usize, value: u64) {
        let start = self.data_start(cell) + field;
        self.cells[start..start + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn nk(&mut self, name: &str, compressed: bool) -> u32 {
        let name = name_bytes(name, compressed);
        let mut data = vec![0u8; 0x4C + name.len()];
        data[..2].copy_from_slice(b"nk");
        let flags: u16 = if compressed { 0x20 } else { 0 };
        data[2..4].copy_from_slice(&flags.to_le_bytes());
        data[0x48..0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
        data[0x4C..].copy_from_slice(&name);
        self.alloc(&data)
    }

    fn set_nk_last_written(&mut self, nk: u32, filetime: u64) {
        self.patch_u64(nk, 0x04, filetime);
    }

    fn set_nk_parent(&mut self, nk: u32, parent: u32) {
        self.patch_u32(nk, 0x10, parent);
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
        self.build_named(root, "TESTHIVE")
    }

    fn build_named(&self, root: u32, hive_name: &str) -> Vec<u8> {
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
        hive[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
        hive[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
        hive[0x24..0x28].copy_from_slice(&root.to_le_bytes());
        hive[0x28..0x2C].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        hive[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
        for (index, unit) in hive_name.encode_utf16().take(32).enumerate() {
            hive[0x30 + index * 2..0x32 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        let checksum = base_block_checksum(&hive);
        hive[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());

        let mut bins = vec![0u8; hbin_size];
        bins[..4].copy_from_slice(b"hbin");
        bins[4..8].copy_from_slice(&0u32.to_le_bytes());
        bins[8..12].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        bins[HBIN_HEADER..HBIN_HEADER + cells.len()].copy_from_slice(&cells);
        hive.extend_from_slice(&bins);
        hive
    }
}

/// A key tree to build with [`HiveBuilder`]: a name, typed values and subkeys.
#[derive(Clone, Default)]
struct KeySpec {
    name: String,
    values: Vec<(String, u32, Vec<u8>)>,
    subkeys: Vec<KeySpec>,
}

impl KeySpec {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            values: Vec::new(),
            subkeys: Vec::new(),
        }
    }

    fn value(mut self, name: &str, value_type: u32, data: Vec<u8>) -> Self {
        self.values.push((name.to_string(), value_type, data));
        self
    }

    fn subkey(mut self, child: KeySpec) -> Self {
        self.subkeys.push(child);
        self
    }
}

fn build_key(hb: &mut HiveBuilder, spec: &KeySpec) -> u32 {
    let mut value_cells = Vec::new();
    for (name, value_type, data) in &spec.values {
        let cell = if data.len() <= 4 {
            hb.vk_inline(name, *value_type, data)
        } else {
            hb.vk_indirect(name, *value_type, data)
        };
        value_cells.push(cell);
    }
    let value_list = if value_cells.is_empty() {
        0
    } else {
        hb.u32_list(&value_cells)
    };
    let mut subkey_cells = Vec::new();
    for child in &spec.subkeys {
        subkey_cells.push(build_key(hb, child));
    }
    let subkey_list = if subkey_cells.is_empty() {
        0
    } else {
        hb.lf(&subkey_cells)
    };
    let nk = hb.nk(&spec.name, true);
    hb.set_nk_last_written(nk, FILETIME);
    if !value_cells.is_empty() {
        hb.set_nk_values(nk, value_cells.len() as u32, value_list);
    }
    if !subkey_cells.is_empty() {
        hb.set_nk_subkeys(nk, subkey_cells.len() as u32, subkey_list);
    }
    nk
}

fn hive_from_spec(spec: &KeySpec, hive_name: &str) -> Vec<u8> {
    let mut hb = HiveBuilder::new();
    let root = build_key(&mut hb, spec);
    hb.build_named(root, hive_name)
}

/// A RecentDocs-style MRU entry: a UTF-16 file name, its terminator and a stub
/// shell item ID list.
fn recent_doc_bytes(name: &str) -> Vec<u8> {
    let mut bytes = utf16z(name);
    bytes.extend_from_slice(&[0x14, 0x00, 0x1F, 0x50]);
    bytes
}

const INTERFACE_GUID: &str = "{4D36E972-E325-11CE-BFC1-08002BE10318}";
const SHUTDOWN_FILETIME: u64 = 133_485_000_000_000_000;

fn system_hive() -> Vec<u8> {
    let interfaces = KeySpec::new("Interfaces").subkey(
        KeySpec::new(INTERFACE_GUID)
            .value("DhcpIPAddress", REG_SZ, utf16z("192.168.1.20"))
            .value("DefaultGateway", REG_SZ, utf16z("192.168.1.1"))
            .value("NameServer", REG_SZ, utf16z("192.168.1.1"))
            .value("EnableDHCP", REG_DWORD, 1u32.to_le_bytes().to_vec()),
    );
    let services = KeySpec::new("Services")
        .subkey(KeySpec::new("Tcpip").subkey(KeySpec::new("Parameters").subkey(interfaces)))
        .subkey(
            KeySpec::new("EventLog")
                .value(
                    "ImagePath",
                    REG_EXPAND_SZ,
                    utf16z("%SystemRoot%\\System32\\svchost.exe -k LocalService"),
                )
                .value("DisplayName", REG_SZ, utf16z("Windows Event Log"))
                .subkey(KeySpec::new("Parameters").value(
                    "ServiceDll",
                    REG_EXPAND_SZ,
                    utf16z("%SystemRoot%\\System32\\wevtsvc.dll"),
                )),
        );
    let usbstor = KeySpec::new("USBSTOR").subkey(
        KeySpec::new("Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00")
            .value("FriendlyName", REG_SZ, utf16z("SanDisk Cruzer USB Device"))
            .value("DeviceDesc", REG_SZ, utf16z("Disk drive"))
            .subkey(KeySpec::new("0123456789ABCDEF&0").value(
                "ParentIdPrefix",
                REG_SZ,
                utf16z("7&1234567&0"),
            )),
    );
    let control = KeySpec::new("Control")
        .subkey(
            KeySpec::new("ComputerName")
                .subkey(KeySpec::new("ComputerName").value(
                    "ComputerName",
                    REG_SZ,
                    utf16z("DESKTOP-7F3A"),
                ))
                .subkey(KeySpec::new("ActiveComputerName").value(
                    "ComputerName",
                    REG_SZ,
                    utf16z("DESKTOP-OLD"),
                )),
        )
        .subkey(
            KeySpec::new("TimeZoneInformation")
                .value("TimeZoneKeyName", REG_SZ, utf16z("W. Europe Standard Time"))
                .value("Bias", REG_DWORD, ((-60i32) as u32).to_le_bytes().to_vec()),
        )
        .subkey(KeySpec::new("Windows").value(
            "ShutdownTime",
            REG_BINARY,
            SHUTDOWN_FILETIME.to_le_bytes().to_vec(),
        ));
    let spec = KeySpec::new("SYSTEM")
        .subkey(KeySpec::new("Select").value("Current", REG_DWORD, 1u32.to_le_bytes().to_vec()))
        .subkey(
            KeySpec::new("ControlSet001")
                .subkey(control)
                .subkey(services)
                .subkey(KeySpec::new("Enum").subkey(usbstor))
                .subkey(KeySpec::new("MountedDevices").value(
                    "\\DosDevices\\C:",
                    REG_BINARY,
                    utf16("\\??\\Volume{11111111-2222-3333-4444-555555555555}"),
                )),
        );
    hive_from_spec(&spec, "SYSTEM")
}

fn software_hive() -> Vec<u8> {
    let current_version = KeySpec::new("CurrentVersion")
        .value("ProductName", REG_SZ, utf16z("Windows 11 Pro"))
        .value("DisplayVersion", REG_SZ, utf16z("23H2"))
        .value("CurrentBuild", REG_SZ, utf16z("22631"))
        .value(
            "InstallDate",
            REG_DWORD,
            1_700_000_000u32.to_le_bytes().to_vec(),
        )
        .value(
            "InstallTime",
            REG_QWORD,
            133_485_000_000_000_000u64.to_le_bytes().to_vec(),
        )
        .subkey(
            KeySpec::new("ProfileList").subkey(KeySpec::new("S-1-5-21-1000").value(
                "ProfileImagePath",
                REG_EXPAND_SZ,
                utf16z("C:\\Users\\alice"),
            )),
        );
    let microsoft = KeySpec::new("Microsoft")
        .subkey(KeySpec::new("Windows NT").subkey(current_version))
        .subkey(
            KeySpec::new("Windows").subkey(
                KeySpec::new("CurrentVersion").subkey(
                    KeySpec::new("Run")
                        .value(
                            "Updater",
                            REG_SZ,
                            utf16z("\"C:\\Program Files\\Updater\\updater.exe\" /silent"),
                        )
                        .value("OneOff", REG_SZ, utf16z("C:\\Temp\\one-off.cmd")),
                ),
            ),
        );
    hive_from_spec(&KeySpec::new("SOFTWARE").subkey(microsoft), "SOFTWARE")
}

fn ntuser_hive() -> Vec<u8> {
    let explorer = KeySpec::new("Explorer").subkey(
        KeySpec::new("RecentDocs")
            .value("0", REG_BINARY, recent_doc_bytes("quarterly-report.xlsx"))
            .subkey(KeySpec::new("xlsx").value("0", REG_BINARY, recent_doc_bytes("budget.xlsx"))),
    );
    let current_version =
        KeySpec::new("CurrentVersion")
            .subkey(explorer)
            .subkey(KeySpec::new("Run").value(
                "UserInit",
                REG_SZ,
                utf16z("C:\\Users\\alice\\startup.exe"),
            ));
    let spec =
        KeySpec::new("NTUSER").subkey(KeySpec::new("Software").subkey(
            KeySpec::new("Microsoft").subkey(KeySpec::new("Windows").subkey(current_version)),
        ));
    hive_from_spec(&spec, "NTUSER")
}

fn sam_hive() -> Vec<u8> {
    let names = KeySpec::new("Names")
        .subkey(KeySpec::new("alice"))
        .subkey(KeySpec::new("bob"));
    let spec = KeySpec::new("SAM").subkey(
        KeySpec::new("Domains")
            .subkey(KeySpec::new("Account").subkey(KeySpec::new("Users").subkey(names))),
    );
    hive_from_spec(&spec, "SAM")
}

fn all_hives() -> Vec<Vec<u8>> {
    vec![system_hive(), software_hive(), ntuser_hive(), sam_hive()]
}

fn artifact_report_from_all() -> ArtifactReport {
    let hives = all_hives();
    ArtifactReport::from_images(&hives, ArtifactReportOptions::default())
}

fn items_of(report: &ArtifactReport, artifact: ForensicArtifact) -> Vec<&ArtifactItem> {
    report
        .items()
        .iter()
        .filter(|item| item.artifact == artifact)
        .collect()
}

fn first_item(report: &ArtifactReport, artifact: ForensicArtifact) -> &ArtifactItem {
    items_of(report, artifact)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no {artifact:?} item"))
}

fn item_with_value<'a>(
    report: &'a ArtifactReport,
    artifact: ForensicArtifact,
    needle: &str,
) -> &'a ArtifactItem {
    items_of(report, artifact)
        .into_iter()
        .find(|item| item.value.contains(needle))
        .unwrap_or_else(|| panic!("no {artifact:?} item containing {needle:?}"))
}

/// A hive with three keys and fourteen values: every common type, an empty
/// value, a long string, an embedded PE, a URL, a path with an `.exe`
/// extension, a large binary and a value named like an executable.
fn sample_hive() -> Vec<u8> {
    let mut hb = HiveBuilder::new();

    let leaf_nk = hb.nk("Leaf", true);
    hb.set_nk_last_written(leaf_nk, LEAF_FILETIME);
    let sub_list = hb.lf(&[leaf_nk]);

    let sub_value = hb.vk_indirect("SubValue", REG_QWORD, &0x1122334455667788u64.to_le_bytes());
    let sub_values = hb.u32_list(&[sub_value]);
    let sub_nk = hb.nk("SubKey", false);
    hb.set_nk_last_written(sub_nk, SUBKEY_FILETIME);
    hb.set_nk_subkeys(sub_nk, 1, sub_list);
    hb.set_nk_values(sub_nk, 1, sub_values);

    let root_list = hb.lf(&[sub_nk]);

    let default_value = hb.vk_indirect("", REG_SZ, &utf16z("default text"));
    let string_value = hb.vk_indirect("StringValue", REG_SZ, &utf16z("He said \"hi\", ok"));
    let html_value = hb.vk_indirect("HtmlValue", REG_SZ, &utf16z("<script>alert('&')</script>"));
    let dword_value = hb.vk_inline("DwordValue", REG_DWORD, &42u32.to_le_bytes());
    let binary_value = hb.vk_indirect("BinaryValue", REG_BINARY, &[0xDE, 0xAD, 0xBE, 0xEF]);
    let multi_value = hb.vk_indirect("MultiValue", REG_MULTI_SZ, &utf16_multi(&["one", "two"]));
    let empty_value = hb.vk_raw("EmptyValue", REG_NONE, 0, 0);
    let pe_value = hb.vk_indirect("PeValue", REG_BINARY, b"MZ\x90\x00payload");
    let url_value = hb.vk_indirect("UrlValue", REG_SZ, &utf16z("https://example.com/dropper"));
    let path_value = hb.vk_indirect("PathValue", REG_SZ, &utf16z("C:\\Windows\\evil.exe"));
    let big_binary = vec![0x41u8; 5000];
    let big_value = hb.vk_indirect("BigBinary", REG_BINARY, &big_binary);
    let exe_name_value = hb.vk_indirect("dropper.exe", REG_SZ, &utf16z("plain text"));
    let long_value = hb.vk_indirect("LongValue", REG_SZ, &utf16z(&"A".repeat(2000)));

    let root_values = hb.u32_list(&[
        default_value,
        string_value,
        html_value,
        dword_value,
        binary_value,
        multi_value,
        empty_value,
        pe_value,
        url_value,
        path_value,
        big_value,
        exe_name_value,
        long_value,
    ]);

    let root_nk = hb.nk("ROOT", true);
    hb.set_nk_last_written(root_nk, ROOT_FILETIME);
    hb.set_nk_parent(root_nk, u32::MAX);
    hb.set_nk_parent(sub_nk, root_nk);
    hb.set_nk_subkeys(root_nk, 1, root_list);
    hb.set_nk_values(root_nk, 13, root_values);
    hb.build(root_nk)
}

fn parse_sample() -> RegistryHive {
    RegistryHive::parse(&sample_hive()).expect("sample hive parses")
}

fn report(options: ReportOptions) -> RegistryReport {
    RegistryReport::from_hive(&parse_sample(), options)
}

fn row_by_name<'a>(report: &'a RegistryReport, name: &str) -> &'a Row {
    report
        .rows()
        .iter()
        .find(|row| row.value_name == name)
        .unwrap_or_else(|| panic!("no row named {name:?}"))
}

#[test]
fn rows_are_flat_key_value_lines_with_decoded_data() {
    let hive = parse_sample();
    let report = RegistryReport::from_hive(&hive, ReportOptions::default());

    assert_eq!(report.rows().len(), 14);
    let summary = report.summary();
    assert_eq!(summary.hive_name, "TESTHIVE");
    assert_eq!(summary.key_count, 3);
    assert_eq!(summary.value_count, 14);
    assert_eq!(summary.row_count, 14);
    assert!(!summary.truncated);
    assert_eq!(
        summary.time_range,
        Some(TimeRange::new(ROOT_FILETIME, LEAF_FILETIME))
    );
    assert_eq!(summary.type_count(RegistryType::Sz), 7);
    assert_eq!(summary.type_count(RegistryType::Binary), 3);
    assert_eq!(summary.type_count(RegistryType::None), 1);
    assert_eq!(summary.type_count(RegistryType::Dword), 1);
    assert_eq!(summary.type_count(RegistryType::MultiSz), 1);
    assert_eq!(summary.type_count(RegistryType::Qword), 1);

    let string = row_by_name(&report, "StringValue");
    assert_eq!(string.key_path, "ROOT");
    assert_eq!(string.type_name(), "REG_SZ");
    assert_eq!(string.decoded, "He said \"hi\", ok");
    assert_eq!(string.data_size, utf16z("He said \"hi\", ok").len());
    assert_eq!(string.last_written, ROOT_FILETIME);
    assert_eq!(string.timestamp(), "2023-12-31T15:45:22Z");
    assert!(string.slack_bytes.is_none());
    assert!(!string.is_key);

    let default = row_by_name(&report, "");
    assert_eq!(default.display_name(), "(default)");
    assert_eq!(default.decoded, "default text");

    let empty = row_by_name(&report, "EmptyValue");
    assert_eq!(empty.type_name(), "REG_NONE");
    assert_eq!(empty.decoded, "(empty)");
    assert_eq!(empty.data_size, 0);

    assert_eq!(row_by_name(&report, "DwordValue").decoded, "42");
    assert_eq!(row_by_name(&report, "MultiValue").decoded, "one; two");
    assert_eq!(row_by_name(&report, "BinaryValue").decoded, "DEADBEEF");

    let sub = row_by_name(&report, "SubValue");
    assert_eq!(sub.key_path, "ROOT\\SubKey");
    assert_eq!(sub.type_name(), "REG_QWORD");
    assert_eq!(sub.decoded, "1234605616436508552");
    assert_eq!(sub.last_written, SUBKEY_FILETIME);
    assert_eq!(sub.timestamp(), "2024-01-01T04:06:06Z");

    let long = row_by_name(&report, "LongValue");
    assert_eq!(long.data_size, 4002);
    assert!(long.decoded.ends_with('…'));
    assert!(long.decoded.chars().count() <= MAX_STRING_LEN + 1);
}

#[test]
fn filters_select_by_path_name_type_size_and_time() {
    let by_path = report(ReportOptions {
        path_filter: Some("SubKey".to_string()),
        ..Default::default()
    });
    assert_eq!(by_path.rows().len(), 1);
    assert_eq!(by_path.rows()[0].value_name, "SubValue");
    // The summary describes the hive, not the filtered rows.
    assert_eq!(by_path.summary().key_count, 3);
    assert_eq!(by_path.summary().value_count, 14);

    let by_name = report(ReportOptions {
        name_filter: Some("string".to_string()),
        ..Default::default()
    });
    assert_eq!(by_name.rows().len(), 1);
    assert_eq!(by_name.rows()[0].value_name, "StringValue");

    let by_type = report(ReportOptions {
        types: vec![RegistryType::Binary],
        ..Default::default()
    });
    assert_eq!(by_type.rows().len(), 3);
    assert!(
        by_type
            .rows()
            .iter()
            .all(|row| row.value_type == Some(RegistryType::Binary))
    );

    let by_size = report(ReportOptions {
        min_size: Some(5000),
        ..Default::default()
    });
    assert_eq!(by_size.rows().len(), 1);
    assert_eq!(by_size.rows()[0].value_name, "BigBinary");

    let by_time = report(ReportOptions {
        time_range: Some(TimeRange::new(SUBKEY_FILETIME, SUBKEY_FILETIME)),
        ..Default::default()
    });
    assert_eq!(by_time.rows().len(), 1);
    assert_eq!(by_time.rows()[0].value_name, "SubValue");

    // A reversed range is normalized, not empty.
    let reversed = TimeRange::new(SUBKEY_FILETIME, ROOT_FILETIME);
    assert_eq!(reversed, TimeRange::new(ROOT_FILETIME, SUBKEY_FILETIME));
    assert!(reversed.contains(ROOT_FILETIME));
}

#[test]
fn include_keys_adds_one_row_per_key() {
    let with_keys = report(ReportOptions {
        include_keys: true,
        ..Default::default()
    });
    assert_eq!(with_keys.rows().len(), 17);
    let key_rows: Vec<&Row> = with_keys.rows().iter().filter(|row| row.is_key).collect();
    assert_eq!(key_rows.len(), 3);
    assert_eq!(key_rows[0].key_path, "ROOT");
    assert_eq!(key_rows[1].key_path, "ROOT\\SubKey");
    assert_eq!(key_rows[2].key_path, "ROOT\\SubKey\\Leaf");

    let leaf = key_rows[2];
    assert_eq!(leaf.type_name(), "KEY");
    assert_eq!(leaf.display_name(), "(key)");
    assert_eq!(leaf.last_written, LEAF_FILETIME);
    assert_eq!(leaf.timestamp(), "2024-01-01T16:26:51Z");
    assert_eq!(leaf.data_size, 0);

    // Type filters exclude key rows, which have no type.
    let typed = report(ReportOptions {
        include_keys: true,
        types: vec![RegistryType::Sz],
        ..Default::default()
    });
    assert!(typed.rows().iter().all(|row| !row.is_key));

    let both = report(ReportOptions {
        path_filter: Some("SubKey".to_string()),
        include_keys: true,
        ..Default::default()
    });
    assert_eq!(both.rows().len(), 3);
    assert_eq!(
        both.rows()
            .iter()
            .filter(|row| row.is_key)
            .map(|row| row.key_path.as_str())
            .collect::<Vec<_>>(),
        ["ROOT\\SubKey", "ROOT\\SubKey\\Leaf"]
    );
}

#[test]
fn max_rows_caps_the_report_and_marks_it_truncated() {
    let capped = report(ReportOptions {
        max_rows: Some(3),
        ..Default::default()
    });
    assert_eq!(capped.rows().len(), 3);
    assert_eq!(capped.summary().row_count, 3);
    assert!(capped.summary().truncated);

    let none = report(ReportOptions {
        max_rows: Some(0),
        ..Default::default()
    });
    assert!(none.rows().is_empty());
    assert!(none.summary().truncated);

    let full = report(ReportOptions {
        max_rows: Some(usize::MAX),
        ..Default::default()
    });
    assert_eq!(full.rows().len(), 14);
    assert!(!full.summary().truncated);
}

#[test]
fn text_rendering_is_a_table_with_a_summary() {
    let text = report(ReportOptions::default()).to_text();
    assert!(text.starts_with("Registry report: TESTHIVE\n"));
    assert!(text.contains("Keys: 3  Values: 14  Rows: 14"));
    assert!(text.contains("Time range: 2023-12-31T15:45:22Z .. 2024-01-01T16:26:51Z"));
    assert!(text.contains("REG_SZ=7"));
    assert!(text.contains("REG_MULTI_SZ=1"));
    let header = text
        .lines()
        .find(|line| line.starts_with("Key") && line.contains(" | "))
        .expect("table header line");
    assert_eq!(
        header.split(" | ").map(str::trim).collect::<Vec<_>>(),
        [
            "Key",
            "Value",
            "Type",
            "Data",
            "Size",
            "Slack",
            "Last written",
            "Flags"
        ]
    );
    assert!(text.contains("StringValue"));
    assert!(text.contains("(default)"));
    assert!(text.contains("(empty)"));
    assert!(text.contains("one; two"));
    assert!(text.contains("DEADBEEF"));
    assert!(text.contains("2024-01-01T04:06:06Z"));

    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.iter().filter(|line| line.contains(" | ")).count(), 15);
}

#[test]
fn csv_rendering_quotes_and_escapes_fields() {
    let csv = report(ReportOptions::default()).to_csv();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 15);
    assert_eq!(
        lines[0],
        "key_path,value_name,type,value,data_size,slack_bytes,last_written,last_written_iso,suspicious"
    );
    // A comma and a quote force quoting, and the inner quotes are doubled.
    assert!(csv.contains("\"He said \"\"hi\"\", ok\""));
    assert!(csv.contains("ROOT,(default),REG_SZ,default text,"));
    assert!(csv.contains(",REG_NONE,(empty),0,"));
    // A path with a backslash is not quoted; there is no comma or quote.
    assert!(csv.contains("C:\\Windows\\evil.exe"));
    assert!(csv.contains("2023-12-31T15:45:22Z"));
    assert!(csv.contains(&ROOT_FILETIME.to_string()));
}

#[test]
fn html_rendering_escapes_values_and_summarizes() {
    let html = report(ReportOptions::default()).to_html();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("<h1>Registry report: TESTHIVE</h1>"));
    assert!(html.contains("Keys:</b> 3"));
    assert!(html.contains("Values:</b> 14"));
    assert!(html.contains("Time range:</b>"));
    assert!(html.contains("REG_SZ"));
    assert!(html.contains("<td class=\"num\">7</td>"));
    // The script-looking value is inert text in the page.
    assert!(html.contains("&lt;script&gt;alert(&#39;&amp;&#39;)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert"));
    // Quotes in the value are escaped too.
    assert!(html.contains("He said &quot;hi&quot;, ok"));
    assert!(html.contains("</table>\n</body></html>"));
}

#[test]
fn suspicious_values_are_flagged() {
    let hive = parse_sample();
    let flagged = suspicious(&hive);
    assert_eq!(
        flagged
            .iter()
            .map(|row| row.value_name.as_str())
            .collect::<Vec<_>>(),
        [
            "PeValue",
            "UrlValue",
            "PathValue",
            "BigBinary",
            "dropper.exe"
        ]
    );
    assert!(flagged.iter().all(Row::is_suspicious));
    assert_eq!(flagged[0].suspicious, vec![Suspicion::EmbeddedPe]);
    assert!(flagged[1].suspicious.contains(&Suspicion::UrlOrPath));
    assert!(flagged[2].suspicious.contains(&Suspicion::UrlOrPath));
    assert!(
        flagged[2]
            .suspicious
            .contains(&Suspicion::ExecutableExtension)
    );
    assert!(flagged[3].suspicious.contains(&Suspicion::LargeBinary));
    assert!(
        flagged[4]
            .suspicious
            .contains(&Suspicion::ExecutableExtension)
    );
    assert!(flagged[0].suspicion_labels().contains("embedded PE"));
    assert!(flagged.iter().all(|row| row.value_name != "StringValue"));

    // Slack cannot be measured from the public registry model.
    let report = RegistryReport::from_hive(&hive, ReportOptions::default());
    for row in report.rows() {
        assert!(row.slack_bytes.is_none());
        assert!(!row.suspicious.contains(&Suspicion::Slack));
    }
}

#[test]
fn artifact_report_collects_every_family() {
    let report = artifact_report_from_all();
    assert!(report.errors().is_empty(), "{:?}", report.errors());
    let names: Vec<&str> = report
        .hives()
        .iter()
        .map(|hive| hive.name.as_str())
        .collect();
    assert_eq!(names, ["SYSTEM", "SOFTWARE", "NTUSER", "SAM"]);
    assert!(!report.truncated());
    for artifact in ForensicArtifact::ALL {
        assert!(report.count(artifact) > 0, "no {artifact:?} items");
    }

    let computer = item_with_value(&report, ForensicArtifact::ComputerName, "DESKTOP-7F3A");
    assert_eq!(computer.source_hive, "SYSTEM");
    assert_eq!(computer.value_name, "ComputerName");
    assert!(
        computer
            .key_path
            .ends_with("ControlSet001\\Control\\ComputerName\\ComputerName")
    );

    let product = item_with_value(&report, ForensicArtifact::OsVersion, "Windows 11 Pro");
    assert_eq!(product.source_hive, "SOFTWARE");
    assert_eq!(product.value_name, "ProductName");

    let install = item_with_value(&report, ForensicArtifact::OsVersion, "2023-11-14T22:13:20Z");
    assert_eq!(install.value_name, "InstallDate");
    assert_eq!(install.timestamp, Some(133_444_736_000_000_000));

    let zone = item_with_value(
        &report,
        ForensicArtifact::TimeZone,
        "W. Europe Standard Time",
    );
    assert_eq!(zone.value_name, "TimeZoneKeyName");

    let shutdown = first_item(&report, ForensicArtifact::LastShutdown);
    assert_eq!(shutdown.value, "2023-12-31T12:40:00Z");
    assert_eq!(shutdown.timestamp, Some(SHUTDOWN_FILETIME));

    let address = item_with_value(&report, ForensicArtifact::NetworkInterface, "192.168.1.20");
    assert_eq!(address.value_name, "DhcpIPAddress");
    assert!(address.key_path.contains("Interfaces\\{4D36E972"));

    let usb = item_with_value(
        &report,
        ForensicArtifact::UsbStorage,
        "SanDisk Cruzer USB Device",
    );
    assert_eq!(usb.value_name, "FriendlyName");
    assert!(usb.timestamp.is_some());
    assert!(
        items_of(&report, ForensicArtifact::UsbStorage)
            .iter()
            .any(|item| item.value_name == "ParentIdPrefix")
    );

    let mounted = item_with_value(&report, ForensicArtifact::MountedDevice, "Volume{11111111");
    assert_eq!(mounted.value_name, "\\DosDevices\\C:");
    assert_eq!(
        mounted.value,
        "\\??\\Volume{11111111-2222-3333-4444-555555555555}"
    );

    let account = items_of(&report, ForensicArtifact::UserAccount)
        .into_iter()
        .find(|item| item.display_name() == "(key)" && item.value == "alice")
        .expect("alice account");
    assert_eq!(account.source_hive, "SAM");
    assert!(account.key_path.ends_with("Users\\Names\\alice"));

    let profile = item_with_value(&report, ForensicArtifact::UserAccount, "C:\\Users\\alice");
    assert_eq!(profile.value_name, "ProfileImagePath");
    assert_eq!(profile.source_hive, "SOFTWARE");

    let run = item_with_value(&report, ForensicArtifact::RunKey, "updater.exe");
    assert_eq!(run.source_hive, "SOFTWARE");
    assert!(
        items_of(&report, ForensicArtifact::RunKey)
            .iter()
            .any(|item| item.source_hive == "NTUSER")
    );

    let service = item_with_value(&report, ForensicArtifact::Service, "svchost.exe");
    assert_eq!(service.value_name, "ImagePath");
    assert!(
        items_of(&report, ForensicArtifact::Service)
            .iter()
            .any(|item| item.value_name == "ServiceDll")
    );

    let recent = item_with_value(
        &report,
        ForensicArtifact::RecentFile,
        "quarterly-report.xlsx",
    );
    assert_eq!(recent.source_hive, "NTUSER");
    assert_eq!(recent.value_name, "0");
    assert!(recent.timestamp.is_some());

    for item in report.items() {
        for field in [
            &item.source_hive,
            &item.key_path,
            &item.value_name,
            &item.value,
        ] {
            assert!(field.chars().count() <= MAX_STRING_LEN + 1, "{field:?}");
        }
        assert!(!item.source_hive.is_empty());
        assert!(!item.key_path.is_empty());
    }
}

#[test]
fn artifact_text_groups_by_family_with_sources() {
    let text = artifact_report_from_all().to_text();
    assert!(text.starts_with("Registry artifact report\n"));
    assert!(text.contains("Hives: 4"));
    assert!(text.contains("  SYSTEM  keys: "));
    assert!(text.contains("Items: "));
    let computer = text.find("Computer name (").expect("computer section");
    let os = text.find("OS version (").expect("OS section");
    let recent = text.find("Recently used files (").expect("recent section");
    assert!(computer < os && os < recent);
    assert!(text.contains("DESKTOP-7F3A"));
    assert!(text.contains("2023-12-31T12:40:00Z"));
    assert!(text.contains("SanDisk Cruzer USB Device"));
    assert!(!text.contains("(truncated)"));
}

#[test]
fn artifact_jsonl_has_one_record_per_item_and_a_summary() {
    let report = artifact_report_from_all();
    let jsonl = report.to_jsonl();
    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), report.items().len() + 1);
    assert!(
        lines
            .iter()
            .all(|line| line.starts_with('{') && line.ends_with('}'))
    );
    for line in &lines[..lines.len() - 1] {
        assert!(line.contains("\"record\":\"artifact\""));
        assert!(line.contains("\"artifact\":"));
        assert!(line.contains("\"hive\":"));
        assert!(line.contains("\"key\":"));
        assert!(line.contains("\"data\":"));
    }
    let summary = lines.last().expect("summary line");
    assert!(summary.starts_with("{\"record\":\"summary\""));
    assert!(summary.contains("\"truncated\":false"));
    assert!(summary.contains("\"hives\":["));
    assert!(summary.contains("\"name\":\"SYSTEM\""));
    // Quotes and backslashes of a run command are escaped.
    assert!(jsonl.contains(r#"\"C:\\Program Files\\Updater\\updater.exe\" /silent"#));
    // Sanitized values keep every record on one line.
    assert!(!jsonl.contains('\t'));
    assert!(jsonl.ends_with('\n'));
}

#[test]
fn artifact_items_are_capped_per_kind_and_in_total() {
    let hive = RegistryHive::parse(&run_hive(5)).expect("hive parses");

    let per_kind = ArtifactReport::from_hive(
        &hive,
        ArtifactReportOptions {
            max_items: None,
            max_items_per_kind: Some(2),
        },
    );
    assert_eq!(per_kind.items().len(), 2);
    assert_eq!(per_kind.count(ForensicArtifact::RunKey), 2);
    assert!(per_kind.truncated());

    let total = ArtifactReport::from_hive(
        &hive,
        ArtifactReportOptions {
            max_items: Some(3),
            max_items_per_kind: None,
        },
    );
    assert_eq!(total.items().len(), 3);
    assert!(total.truncated());

    let zero = ArtifactReport::from_hive(
        &hive,
        ArtifactReportOptions {
            max_items: Some(0),
            max_items_per_kind: None,
        },
    );
    assert!(zero.items().is_empty());
    assert!(zero.truncated());

    let uncapped = ArtifactReport::from_hive(&hive, ArtifactReportOptions::default());
    assert_eq!(uncapped.items().len(), 5);
    assert!(!uncapped.truncated());
    assert_eq!(uncapped.count(ForensicArtifact::RunKey), 5);
}

#[test]
fn artifact_strings_are_capped() {
    let long_name = "N".repeat(4000);
    let long_value = "V".repeat(4000);
    let run = KeySpec::new("Run").value(&long_name, REG_SZ, utf16z(&long_value));
    let spec = KeySpec::new("ROOT").subkey(
        KeySpec::new("Software")
            .subkey(KeySpec::new("Microsoft").subkey(
                KeySpec::new("Windows").subkey(KeySpec::new("CurrentVersion").subkey(run)),
            )),
    );
    let hive = RegistryHive::parse(&hive_from_spec(&spec, "LONGTEST")).expect("hive parses");
    let report = ArtifactReport::from_hive(&hive, ArtifactReportOptions::default());
    let item = first_item(&report, ForensicArtifact::RunKey);
    assert_eq!(item.value_name.chars().count(), MAX_STRING_LEN + 1);
    assert!(item.value_name.ends_with('…'));
    assert_eq!(item.value.chars().count(), MAX_STRING_LEN + 1);
    assert!(item.value.ends_with('…'));
}

#[test]
fn hostile_hives_do_not_panic_the_artifact_report() {
    let images: [&[u8]; 3] = [b"", b"regf but not really", &[0xFF; 64]];
    let garbage = ArtifactReport::from_images(&images, ArtifactReportOptions::default());
    assert!(garbage.items().is_empty());
    assert_eq!(garbage.errors().len(), 3);
    assert!(garbage.to_text().contains("Errors: 3"));
    assert!(garbage.to_jsonl().contains("\"record\":\"summary\""));

    let hive = system_hive();
    for len in (0..hive.len()).step_by(97) {
        let _ = ArtifactReport::from_images(&[&hive[..len]], ArtifactReportOptions::default());
    }
    for index in (0..hive.len().min(0x1400)).step_by(13) {
        let mut corrupted = hive.clone();
        corrupted[index] ^= 0xA5;
        let _ = ArtifactReport::from_images(&[&corrupted], ArtifactReportOptions::default());
    }
}

#[test]
fn artifact_report_of_an_empty_hive_is_empty() {
    let mut hb = HiveBuilder::new();
    let root = hb.nk("EMPTY", true);
    let bytes = hb.build_named(root, "EMPTYHIVE");
    let hive = RegistryHive::parse(&bytes).expect("hive parses");
    let report = ArtifactReport::from_hive(&hive, ArtifactReportOptions::default());
    assert!(report.items().is_empty());
    assert!(!report.truncated());
    assert_eq!(report.hives().len(), 1);
    assert_eq!(report.hives()[0].name, "EMPTYHIVE");
    assert_eq!(report.hives()[0].key_count, 1);
    assert_eq!(report.hives()[0].value_count, 0);
    assert!(report.to_text().contains("Items: 0"));
    let jsonl = report.to_jsonl();
    assert_eq!(jsonl.lines().count(), 1);
    assert!(jsonl.starts_with("{\"record\":\"summary\""));
}

#[test]
fn add_hive_accumulates_multiple_sources() {
    let system = RegistryHive::parse(&system_hive()).expect("system hive parses");
    let software = RegistryHive::parse(&software_hive()).expect("software hive parses");
    let mut report = ArtifactReport::new(ArtifactReportOptions::default());
    assert!(report.items().is_empty());
    report.add_hive(&system);
    report.add_hive(&software);
    assert_eq!(report.hives().len(), 2);
    assert!(report.items().iter().any(
        |item| item.artifact == ForensicArtifact::ComputerName && item.source_hive == "SYSTEM"
    ));
    assert!(
        report
            .items()
            .iter()
            .any(|item| item.artifact == ForensicArtifact::RunKey
                && item.source_hive == "SOFTWARE")
    );
}

/// A hive whose Run key holds `count` values.
fn run_hive(count: usize) -> Vec<u8> {
    let mut run = KeySpec::new("Run");
    for index in 0..count {
        run = run.value(
            &format!("V{index}"),
            REG_SZ,
            utf16z(&format!("cmd-{index}")),
        );
    }
    let spec = KeySpec::new("ROOT").subkey(
        KeySpec::new("Software")
            .subkey(KeySpec::new("Microsoft").subkey(
                KeySpec::new("Windows").subkey(KeySpec::new("CurrentVersion").subkey(run)),
            )),
    );
    hive_from_spec(&spec, "CAPTEST")
}
