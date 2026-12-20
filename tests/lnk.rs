//! Tests for the Windows Shell Link parser.

use hexcraft::inspector::format_unix_time;
use hexcraft::lnk::{
    ExtraDataKind, FileTime, LINK_CLSID, LinkFlags, LnkError, MAX_EXTRA_BLOCKS, MAX_ID_LIST_ITEMS,
    SIGNATURE_CONSOLE, SIGNATURE_DARWIN, SIGNATURE_ENVIRONMENT_VARIABLE, SIGNATURE_KNOWN_FOLDER,
    SIGNATURE_SPECIAL_FOLDER, SIGNATURE_TRACKER, ShellLink, filetime_to_unix,
};

const FLAGS: u32 = 0x0000_12FF;
const CREATION: i64 = 1_577_836_800; // 2020-01-01 00:00:00 UTC
const ACCESS: i64 = 1_700_000_000; // 2023-11-14 22:13:20 UTC
const FILE_SIZE: u32 = 123_456;

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn utf16z(text: &str) -> Vec<u8> {
    let mut out = utf16le(text);
    out.extend_from_slice(&[0, 0]);
    out
}

fn utf16_fixed(text: &str, len: usize) -> Vec<u8> {
    let mut out = utf16le(text);
    out.truncate(len.saturating_sub(2));
    out.resize(len, 0);
    out
}

fn ansi_fixed(text: &str, len: usize) -> Vec<u8> {
    let mut out = text.as_bytes().to_vec();
    out.truncate(len.saturating_sub(1));
    out.resize(len, 0);
    out
}

fn filetime(unix: i64) -> u64 {
    ((unix as i128 + 11_644_473_600) * 10_000_000) as u64
}

fn string_data(text: &str) -> Vec<u8> {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut out = Vec::new();
    out.extend_from_slice(&(units.len() as u16).to_le_bytes());
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn build_header(flags: u32) -> Vec<u8> {
    let mut header = Vec::new();
    push_u32(&mut header, 0x4C);
    header.extend_from_slice(&LINK_CLSID);
    push_u32(&mut header, flags);
    push_u32(&mut header, 0x20); // FILE_ATTRIBUTE_ARCHIVE
    header.extend_from_slice(&filetime(CREATION).to_le_bytes());
    header.extend_from_slice(&filetime(ACCESS).to_le_bytes());
    header.extend_from_slice(&0u64.to_le_bytes()); // WriteTime: unset
    push_u32(&mut header, FILE_SIZE);
    header.extend_from_slice(&(-1i32).to_le_bytes());
    push_u32(&mut header, 3); // SW_SHOWMAXIMIZED
    header.extend_from_slice(&0x0645u16.to_le_bytes()); // Ctrl+Alt+E
    header.extend_from_slice(&[0; 10]); // Reserved1..3
    assert_eq!(header.len(), 76);
    header
}

fn build_id_list(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(&((item.len() + 2) as u16).to_le_bytes());
        body.extend_from_slice(item);
    }
    body.extend_from_slice(&[0, 0]); // terminal ItemID
    let mut out = Vec::new();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_link_info() -> Vec<u8> {
    // VolumeID: ANSI label "VOL", Unicode label "Volume".
    let mut volume = Vec::new();
    push_u32(&mut volume, 0); // size placeholder
    push_u32(&mut volume, 3); // DRIVE_FIXED
    push_u32(&mut volume, 0x1234_ABCD); // serial
    push_u32(&mut volume, 0x14); // VolumeLabelOffset
    push_u32(&mut volume, 0x18); // VolumeLabelOffsetUnicode
    volume.extend_from_slice(b"VOL\0");
    volume.extend_from_slice(&utf16z("Volume"));
    let volume_size = volume.len() as u32;
    volume[0..4].copy_from_slice(&volume_size.to_le_bytes());

    // CommonNetworkRelativeLink with ANSI and Unicode names.
    let net_ansi = b"\\\\server\\share\0";
    let device_ansi = b"Z:\0";
    let net_unicode = utf16z("\\\\server\\share");
    let device_unicode = utf16z("Z:");
    let mut network = Vec::new();
    push_u32(&mut network, 0); // size placeholder
    push_u32(&mut network, 3); // ValidDevice | ValidNetType
    push_u32(&mut network, 0x18); // NetNameOffset
    push_u32(&mut network, 0); // DeviceNameOffset placeholder
    push_u32(&mut network, 0x0002_0000); // WNNC_NET_LANMAN
    push_u32(&mut network, 0); // NetNameOffsetUnicode placeholder
    network.extend_from_slice(net_ansi);
    let device_offset = network.len() as u32;
    network.extend_from_slice(device_ansi);
    let net_unicode_offset = network.len() as u32;
    network.extend_from_slice(&net_unicode);
    network.extend_from_slice(&device_unicode);
    let network_size = network.len() as u32;
    network[0..4].copy_from_slice(&network_size.to_le_bytes());
    network[12..16].copy_from_slice(&device_offset.to_le_bytes());
    network[20..24].copy_from_slice(&net_unicode_offset.to_le_bytes());

    let local_ansi = b"C:\\Program Files\\App\0";
    let suffix_ansi = b"\\app.exe\0";

    let mut info = Vec::new();
    push_u32(&mut info, 0); // size placeholder
    push_u32(&mut info, 0x24); // header size, with Unicode offsets
    push_u32(&mut info, 3); // volume + network
    push_u32(&mut info, 0); // VolumeIDOffset
    push_u32(&mut info, 0); // LocalBasePathOffset
    push_u32(&mut info, 0); // CommonNetworkRelativeLinkOffset
    push_u32(&mut info, 0); // CommonPathSuffixOffset
    push_u32(&mut info, 0); // LocalBasePathOffsetUnicode
    push_u32(&mut info, 0); // CommonPathSuffixOffsetUnicode
    let volume_offset = info.len() as u32;
    info.extend_from_slice(&volume);
    let local_offset = info.len() as u32;
    info.extend_from_slice(local_ansi);
    let network_offset = info.len() as u32;
    info.extend_from_slice(&network);
    let suffix_offset = info.len() as u32;
    info.extend_from_slice(suffix_ansi);
    let local_unicode_offset = info.len() as u32;
    info.extend_from_slice(&utf16z("C:\\Program Files\\App"));
    let suffix_unicode_offset = info.len() as u32;
    info.extend_from_slice(&utf16z("\\app.exe"));
    let size = info.len() as u32;
    info[0..4].copy_from_slice(&size.to_le_bytes());
    info[12..16].copy_from_slice(&volume_offset.to_le_bytes());
    info[16..20].copy_from_slice(&local_offset.to_le_bytes());
    info[20..24].copy_from_slice(&network_offset.to_le_bytes());
    info[24..28].copy_from_slice(&suffix_offset.to_le_bytes());
    info[28..32].copy_from_slice(&local_unicode_offset.to_le_bytes());
    info[32..36].copy_from_slice(&suffix_unicode_offset.to_le_bytes());
    info
}

/// LinkInfo with only ANSI LocalBasePath and CommonPathSuffix (header 0x1C).
fn link_info_ansi_only() -> Vec<u8> {
    let base = b"C:\\Data\\tool.exe\0";
    let suffix = b"suffix\0";
    let mut info = Vec::new();
    push_u32(&mut info, 0); // size placeholder
    push_u32(&mut info, 0x1C); // header size without Unicode offsets
    push_u32(&mut info, 1); // VolumeIDAndLocalBasePath
    push_u32(&mut info, 0); // VolumeIDOffset
    push_u32(&mut info, 0x1C); // LocalBasePathOffset
    push_u32(&mut info, 0); // CommonNetworkRelativeLinkOffset
    push_u32(&mut info, (0x1C + base.len()) as u32); // CommonPathSuffixOffset
    info.extend_from_slice(base);
    info.extend_from_slice(suffix);
    let size = info.len() as u32;
    info[0..4].copy_from_slice(&size.to_le_bytes());
    info
}

/// LinkInfo with only a CommonNetworkRelativeLink and CommonPathSuffix.
fn link_info_network_only() -> Vec<u8> {
    let net = b"\\\\server\\share\0";
    let suffix = b"\\dir\\file.txt\0";
    let mut network = Vec::new();
    push_u32(&mut network, 0); // size placeholder
    push_u32(&mut network, 0); // no ValidDevice, no ValidNetType
    push_u32(&mut network, 0x14); // NetNameOffset, no Unicode field
    network.extend_from_slice(&[0u8; 8]); // header space up to NetNameOffset
    network.extend_from_slice(net);
    let size = network.len() as u32;
    network[0..4].copy_from_slice(&size.to_le_bytes());

    let mut info = Vec::new();
    push_u32(&mut info, 0); // size placeholder
    push_u32(&mut info, 0x1C); // header size
    push_u32(&mut info, 2); // CommonNetworkRelativeLinkAndPathSuffix
    push_u32(&mut info, 0); // VolumeIDOffset
    push_u32(&mut info, 0); // LocalBasePathOffset
    push_u32(&mut info, 0x1C); // CommonNetworkRelativeLinkOffset
    push_u32(&mut info, (0x1C + network.len()) as u32); // CommonPathSuffixOffset
    info.extend_from_slice(&network);
    info.extend_from_slice(suffix);
    let size = info.len() as u32;
    info[0..4].copy_from_slice(&size.to_le_bytes());
    info
}

/// LinkInfo with a VolumeID that has no ANSI or Unicode label.
fn link_info_volume_only() -> Vec<u8> {
    let mut volume = Vec::new();
    push_u32(&mut volume, 0x10); // VolumeIDSize
    push_u32(&mut volume, 3); // DRIVE_FIXED
    push_u32(&mut volume, 0xCAFE_F00D); // serial
    push_u32(&mut volume, 0); // VolumeLabelOffset

    let mut info = Vec::new();
    push_u32(&mut info, 0); // size placeholder
    push_u32(&mut info, 0x1C); // header size
    push_u32(&mut info, 1); // VolumeIDAndLocalBasePath
    push_u32(&mut info, 0x1C); // VolumeIDOffset
    push_u32(&mut info, 0); // LocalBasePathOffset
    push_u32(&mut info, 0); // CommonNetworkRelativeLinkOffset
    push_u32(&mut info, 0); // CommonPathSuffixOffset
    info.extend_from_slice(&volume);
    let size = info.len() as u32;
    info[0..4].copy_from_slice(&size.to_le_bytes());
    info
}

fn extra_block(signature: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, (8 + data.len()) as u32);
    push_u32(&mut out, signature);
    out.extend_from_slice(data);
    out
}

fn environment_data() -> Vec<u8> {
    let mut data = ansi_fixed("C:\\Windows\\notepad.exe", 260);
    data.extend_from_slice(&utf16_fixed("C:\\Windows\\notepad.exe", 520));
    data
}

fn tracker_data() -> Vec<u8> {
    let mut data = Vec::new();
    push_u32(&mut data, 0x58);
    push_u32(&mut data, 0);
    let mut machine = b"TEST-PC".to_vec();
    machine.resize(16, 0);
    data.extend_from_slice(&machine);
    data.extend(0..32u8);
    data.extend(32..64u8);
    assert_eq!(data.len(), 88);
    data
}

fn console_data() -> Vec<u8> {
    let mut data = vec![0u8; 196];
    data[0..2].copy_from_slice(&0x0007u16.to_le_bytes());
    data[2..4].copy_from_slice(&0x0008u16.to_le_bytes());
    data[4..6].copy_from_slice(&120u16.to_le_bytes());
    data[6..8].copy_from_slice(&9000u16.to_le_bytes());
    data[8..10].copy_from_slice(&120u16.to_le_bytes());
    data[10..12].copy_from_slice(&30u16.to_le_bytes());
    data[24..28].copy_from_slice(&0x000C_0000u32.to_le_bytes());
    data[28..32].copy_from_slice(&0x30u32.to_le_bytes());
    data[32..36].copy_from_slice(&400u32.to_le_bytes());
    let face = utf16le("Consolas");
    data[36..36 + face.len()].copy_from_slice(&face);
    data[100..104].copy_from_slice(&25u32.to_le_bytes());
    data[104..108].copy_from_slice(&1u32.to_le_bytes());
    data[108..112].copy_from_slice(&1u32.to_le_bytes());
    data[112..116].copy_from_slice(&1u32.to_le_bytes());
    data[120..124].copy_from_slice(&50u32.to_le_bytes());
    data[124..128].copy_from_slice(&4u32.to_le_bytes());
    for index in 0..16u32 {
        let value = 0x1122_3344u32.wrapping_add(index);
        let offset = 132 + index as usize * 4;
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    data
}

fn darwin_data() -> Vec<u8> {
    let mut data = ansi_fixed("C:\\darwin\\app.exe", 260);
    data.extend_from_slice(&utf16_fixed("C:\\darwin\\app.exe", 520));
    data
}

fn known_folder_data() -> Vec<u8> {
    let mut data = Vec::new();
    // GUID {12345678-9ABC-DEF0-1122-334455667788} in on-disk order.
    push_u32(&mut data, 0x1234_5678);
    data.extend_from_slice(&0x9ABCu16.to_le_bytes());
    data.extend_from_slice(&0xDEF0u16.to_le_bytes());
    data.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    push_u32(&mut data, 0x60);
    data
}

fn build_extra() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&extra_block(
        SIGNATURE_ENVIRONMENT_VARIABLE,
        &environment_data(),
    ));
    out.extend_from_slice(&extra_block(SIGNATURE_TRACKER, &tracker_data()));
    out.extend_from_slice(&extra_block(SIGNATURE_CONSOLE, &console_data()));
    out.extend_from_slice(&extra_block(SIGNATURE_DARWIN, &darwin_data()));
    out.extend_from_slice(&extra_block(SIGNATURE_KNOWN_FOLDER, &known_folder_data()));
    let mut special = Vec::new();
    push_u32(&mut special, 5);
    push_u32(&mut special, 0x40);
    out.extend_from_slice(&extra_block(SIGNATURE_SPECIAL_FOLDER, &special));
    out.extend_from_slice(&extra_block(0xDEAD_BEEF, &[1, 2, 3, 4, 5, 6, 7, 8]));
    out.extend_from_slice(&[0; 4]); // terminal block
    out
}

struct Sample {
    bytes: Vec<u8>,
    link_info_offset: usize,
    strings_offset: usize,
    extra_offset: usize,
}

fn sample() -> Sample {
    let header = build_header(FLAGS);
    let id_list = build_id_list(&[b"item-one", b"item-two"]);
    let link_info = build_link_info();
    let strings = [
        string_data("My Link"),
        string_data("..\\target.txt"),
        string_data("C:\\Temp"),
        string_data("--flag value"),
        string_data("C:\\icons\\app.ico"),
    ]
    .concat();
    let extra = build_extra();
    let link_info_offset = header.len() + id_list.len();
    let strings_offset = link_info_offset + link_info.len();
    let extra_offset = strings_offset + strings.len();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&header);
    bytes.extend_from_slice(&id_list);
    bytes.extend_from_slice(&link_info);
    bytes.extend_from_slice(&strings);
    bytes.extend_from_slice(&extra);
    Sample {
        bytes,
        link_info_offset,
        strings_offset,
        extra_offset,
    }
}

#[test]
fn parses_a_full_shell_link() {
    let sample = sample();
    let link = ShellLink::parse(&sample.bytes).expect("valid link");

    // Header.
    assert_eq!(link.header.flags.bits(), FLAGS);
    assert!(link.header.flags.contains(LinkFlags::HAS_ARGUMENTS));
    assert!(!link.header.flags.contains(LinkFlags::RUN_AS_USER));
    assert!(link.is_unicode());
    assert_eq!(link.header.file_attributes, 0x20);
    assert_eq!(link.header.creation_time.raw, filetime(CREATION));
    assert_eq!(link.header.creation_time.unix, Some(CREATION));
    assert_eq!(
        link.header.creation_time.formatted(),
        format_unix_time(CREATION)
    );
    assert_eq!(link.header.access_time.unix, Some(ACCESS));
    assert_eq!(link.header.write_time, FileTime::from_raw(0));
    assert_eq!(link.header.write_time.unix, None);
    assert_eq!(link.header.write_time.formatted(), "not set");
    assert_eq!(link.header.file_size, FILE_SIZE);
    assert_eq!(link.header.icon_index, -1);
    assert_eq!(link.header.show_command, 3);
    assert_eq!(link.header.hotkey.key, 0x45);
    assert!(link.header.hotkey.has_control());
    assert!(link.header.hotkey.has_alt());
    assert!(!link.header.hotkey.has_shift());

    // StringData, and the typed accessors over it.
    assert_eq!(link.strings.name.as_deref(), Some("My Link"));
    assert_eq!(
        link.strings.relative_path.as_deref(),
        Some("..\\target.txt")
    );
    assert_eq!(link.strings.working_dir.as_deref(), Some("C:\\Temp"));
    assert_eq!(link.strings.arguments.as_deref(), Some("--flag value"));
    assert_eq!(
        link.strings.icon_location.as_deref(),
        Some("C:\\icons\\app.ico")
    );
    assert!(link.has_name());
    assert_eq!(link.name(), Some("My Link"));
    assert!(link.has_relative_path());
    assert_eq!(link.relative_path(), Some("..\\target.txt"));
    assert!(link.has_working_dir());
    assert_eq!(link.working_dir(), Some("C:\\Temp"));
    assert!(link.has_arguments());
    assert_eq!(link.arguments(), Some("--flag value"));
    assert!(link.has_icon_location());
    assert_eq!(link.icon_location(), Some("C:\\icons\\app.ico"));

    // LinkTargetIDList.
    let id_list = link.id_list.as_ref().expect("id list");
    assert_eq!(id_list.item_count(), 2);
    assert_eq!(id_list.items[0], b"item-one");
    assert_eq!(id_list.items[1], b"item-two");
    let full_id_list = build_id_list(&[b"item-one", b"item-two"]);
    assert_eq!(id_list.raw, full_id_list[2..]);

    // LinkInfo.
    let info = link.link_info.as_ref().expect("link info");
    assert_eq!(info.flags, 3);
    assert!(info.has_volume_id());
    assert!(info.has_common_network_relative_link());
    let volume = info.volume_id.as_ref().expect("volume");
    assert_eq!(volume.drive_type, 3);
    assert_eq!(volume.drive_serial_number, 0x1234_ABCD);
    assert_eq!(volume.volume_label.as_deref(), Some("VOL"));
    assert_eq!(volume.volume_label_unicode.as_deref(), Some("Volume"));
    assert_eq!(
        info.local_base_path.as_deref(),
        Some("C:\\Program Files\\App")
    );
    assert_eq!(
        info.local_base_path_unicode.as_deref(),
        Some("C:\\Program Files\\App")
    );
    assert_eq!(info.common_path_suffix.as_deref(), Some("\\app.exe"));
    assert_eq!(
        info.common_path_suffix_unicode.as_deref(),
        Some("\\app.exe")
    );
    let network = info
        .common_network_relative_link
        .as_ref()
        .expect("network link");
    assert_eq!(network.flags, 3);
    assert_eq!(network.net_name.as_deref(), Some("\\\\server\\share"));
    assert_eq!(network.device_name.as_deref(), Some("Z:"));
    assert_eq!(network.network_provider_type, Some(0x0002_0000));
    assert_eq!(
        network.net_name_unicode.as_deref(),
        Some("\\\\server\\share")
    );
    assert_eq!(network.device_name_unicode.as_deref(), Some("Z:"));

    // ExtraData.
    assert_eq!(link.extra_data.len(), 7);
    match &link
        .extra_block(SIGNATURE_ENVIRONMENT_VARIABLE)
        .expect("environment")
        .kind
    {
        ExtraDataKind::EnvironmentVariable(data) => {
            assert_eq!(data.target_ansi, "C:\\Windows\\notepad.exe");
            assert_eq!(data.target_unicode, "C:\\Windows\\notepad.exe");
        }
        other => panic!("expected EnvironmentVariable, got {other:?}"),
    }
    match &link.extra_block(SIGNATURE_TRACKER).expect("tracker").kind {
        ExtraDataKind::Tracker(tracker) => {
            assert_eq!(tracker.length, 0x58);
            assert_eq!(tracker.version, 0);
            assert_eq!(tracker.machine_id, "TEST-PC");
            assert_eq!(tracker.droid[0], 0);
            assert_eq!(tracker.droid[31], 31);
            assert_eq!(tracker.droid_birth[0], 32);
            assert_eq!(tracker.droid_birth[31], 63);
        }
        other => panic!("expected Tracker, got {other:?}"),
    }
    match &link.extra_block(SIGNATURE_CONSOLE).expect("console").kind {
        ExtraDataKind::Console(console) => {
            assert_eq!(console.fill_attributes, 0x0007);
            assert_eq!(console.popup_fill_attributes, 0x0008);
            assert_eq!(console.screen_buffer_size, (120, 9000));
            assert_eq!(console.window_size, (120, 30));
            assert_eq!(console.font_weight, 400);
            assert_eq!(console.face_name, "Consolas");
            assert_eq!(console.cursor_size, 25);
            assert!(console.full_screen);
            assert!(console.quick_edit);
            assert!(console.insert_mode);
            assert!(!console.auto_position);
            assert_eq!(console.history_buffer_size, 50);
            assert_eq!(console.number_of_history_buffers, 4);
            assert!(!console.history_no_dup);
            assert_eq!(console.color_table[0], 0x1122_3344);
            assert_eq!(console.color_table[2], 0x1122_3346);
            assert_eq!(console.color_table[15], 0x1122_3353);
        }
        other => panic!("expected Console, got {other:?}"),
    }
    match &link.extra_block(SIGNATURE_DARWIN).expect("darwin").kind {
        ExtraDataKind::Darwin(data) => {
            assert_eq!(data.darwin_ansi, "C:\\darwin\\app.exe");
            assert_eq!(data.darwin_unicode, "C:\\darwin\\app.exe");
        }
        other => panic!("expected Darwin, got {other:?}"),
    }
    match &link
        .extra_block(SIGNATURE_SPECIAL_FOLDER)
        .expect("special folder")
        .kind
    {
        ExtraDataKind::SpecialFolder(folder) => {
            assert_eq!(folder.folder_id, 5);
            assert_eq!(folder.offset, 0x40);
        }
        other => panic!("expected SpecialFolder, got {other:?}"),
    }
    match &link
        .extra_block(SIGNATURE_KNOWN_FOLDER)
        .expect("known folder")
        .kind
    {
        ExtraDataKind::KnownFolder(folder) => {
            assert_eq!(
                folder.folder_id_string(),
                "{12345678-9ABC-DEF0-1122-334455667788}"
            );
            assert_eq!(folder.offset, 0x60);
        }
        other => panic!("expected KnownFolder, got {other:?}"),
    }
    let unknown = link
        .extra_data
        .iter()
        .find(|block| block.signature == 0xDEAD_BEEF)
        .expect("unknown block");
    assert_eq!(unknown.size, 16);
    assert_eq!(
        unknown.kind,
        ExtraDataKind::Unknown(vec![1, 2, 3, 4, 5, 6, 7, 8])
    );
}

#[test]
fn parses_ansi_only_link_info() {
    let mut bytes = build_header(LinkFlags::HAS_LINK_INFO.bits());
    bytes.extend_from_slice(&link_info_ansi_only());
    let link = ShellLink::parse(&bytes).expect("ansi link info");
    let info = link.link_info.expect("link info");

    assert_eq!(info.flags, 1);
    assert!(info.has_volume_id());
    assert!(!info.has_common_network_relative_link());
    assert_eq!(info.local_base_path.as_deref(), Some("C:\\Data\\tool.exe"));
    assert_eq!(info.common_path_suffix.as_deref(), Some("suffix"));
    assert!(info.local_base_path_unicode.is_none());
    assert!(info.common_path_suffix_unicode.is_none());
    assert!(info.volume_id.is_none());
    assert!(info.common_network_relative_link.is_none());
}

#[test]
fn parses_network_only_link_info() {
    let mut bytes = build_header(LinkFlags::HAS_LINK_INFO.bits());
    bytes.extend_from_slice(&link_info_network_only());
    let link = ShellLink::parse(&bytes).expect("network link info");
    let info = link.link_info.expect("link info");

    assert!(info.has_common_network_relative_link());
    assert!(info.local_base_path.is_none());
    assert_eq!(info.common_path_suffix.as_deref(), Some("\\dir\\file.txt"));
    let network = info.common_network_relative_link.expect("network link");
    assert_eq!(network.flags, 0);
    assert_eq!(network.net_name.as_deref(), Some("\\\\server\\share"));
    assert_eq!(network.device_name, None);
    assert_eq!(network.network_provider_type, None);
    assert_eq!(network.net_name_unicode, None);
    assert_eq!(network.device_name_unicode, None);
}

#[test]
fn parses_a_volume_without_labels() {
    let mut bytes = build_header(LinkFlags::HAS_LINK_INFO.bits());
    bytes.extend_from_slice(&link_info_volume_only());
    let link = ShellLink::parse(&bytes).expect("volume link info");
    let volume = link
        .link_info
        .expect("link info")
        .volume_id
        .expect("volume id");
    assert_eq!(volume.drive_type, 3);
    assert_eq!(volume.drive_serial_number, 0xCAFE_F00D);
    assert_eq!(volume.volume_label, None);
    assert_eq!(volume.volume_label_unicode, None);
}

#[test]
fn ansi_arguments_and_icon_location() {
    let flags = LinkFlags::HAS_ARGUMENTS.bits() | LinkFlags::HAS_ICON_LOCATION.bits();
    let mut bytes = build_header(flags);
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(b"-abc");
    bytes.extend_from_slice(&5u16.to_le_bytes());
    bytes.extend_from_slice(b"a.ico");
    let link = ShellLink::parse(&bytes).expect("ansi strings");
    assert_eq!(link.arguments(), Some("-abc"));
    assert_eq!(link.icon_location(), Some("a.ico"));
}

#[test]
fn truncated_known_folder_block_is_an_error() {
    let mut bytes = build_header(0);
    bytes.extend_from_slice(&extra_block(SIGNATURE_KNOWN_FOLDER, &[0u8; 12]));
    bytes.extend_from_slice(&[0; 4]);
    assert!(matches!(
        ShellLink::parse(&bytes),
        Err(LnkError::Truncated {
            context: "KnownFolderDataBlock",
            ..
        })
    ));
}

#[test]
fn truncated_extra_data_payloads_are_errors() {
    for signature in [
        SIGNATURE_ENVIRONMENT_VARIABLE,
        SIGNATURE_TRACKER,
        SIGNATURE_CONSOLE,
    ] {
        let mut bytes = build_header(0);
        bytes.extend_from_slice(&extra_block(signature, &[0u8; 4]));
        bytes.extend_from_slice(&[0; 4]);
        assert!(
            matches!(ShellLink::parse(&bytes), Err(LnkError::Truncated { .. })),
            "signature {signature:#X}"
        );
    }
}

#[test]
fn an_eight_byte_unknown_block_has_no_payload() {
    let mut bytes = build_header(0);
    bytes.extend_from_slice(&extra_block(0xDEAD_BEEF, &[]));
    bytes.extend_from_slice(&[0; 4]);
    let link = ShellLink::parse(&bytes).expect("empty block");
    assert_eq!(link.extra_data.len(), 1);
    assert_eq!(link.extra_data[0].size, 8);
    assert_eq!(link.extra_data[0].kind, ExtraDataKind::Unknown(Vec::new()));
}

#[test]
fn hostile_link_info_offsets_do_not_panic() {
    let mut info = link_info_ansi_only();
    for offset in [12, 16, 20, 24] {
        info[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    }
    let mut bytes = build_header(LinkFlags::HAS_LINK_INFO.bits());
    bytes.extend_from_slice(&info);
    assert!(matches!(
        ShellLink::parse(&bytes),
        Err(LnkError::BadLinkInfo(_))
    ));
}

#[test]
fn caps_the_id_list_item_count() {
    let items: Vec<Vec<u8>> = (0..MAX_ID_LIST_ITEMS + 1).map(|_| vec![0xAA]).collect();
    let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
    let mut bytes = build_header(LinkFlags::HAS_LINK_TARGET_ID_LIST.bits());
    bytes.extend_from_slice(&build_id_list(&refs));
    assert_eq!(
        ShellLink::parse(&bytes).unwrap_err(),
        LnkError::TooManyIdListItems
    );
}

#[test]
fn caps_the_extra_data_block_count() {
    let mut bytes = build_header(0);
    for _ in 0..MAX_EXTRA_BLOCKS + 1 {
        bytes.extend_from_slice(&extra_block(0xA000_00FF, &[]));
    }
    bytes.extend_from_slice(&[0; 4]);
    assert_eq!(
        ShellLink::parse(&bytes).unwrap_err(),
        LnkError::TooManyExtraBlocks
    );
}

#[test]
fn header_only_link_parses() {
    let bytes = build_header(0);
    let link = ShellLink::parse(&bytes).expect("header only");
    assert!(link.id_list.is_none());
    assert!(link.link_info.is_none());
    assert_eq!(link.strings, Default::default());
    assert!(link.extra_data.is_empty());
    assert!(!link.has_arguments());
    assert_eq!(link.arguments(), None);
    assert_eq!(link.header.creation_time.unix, Some(CREATION));
}

#[test]
fn ansi_strings_when_unicode_flag_is_clear() {
    let mut bytes = build_header(LinkFlags::HAS_NAME.bits());
    bytes.extend_from_slice(&3u16.to_le_bytes());
    bytes.extend_from_slice(b"abc");
    let link = ShellLink::parse(&bytes).expect("ansi link");
    assert_eq!(link.strings.name.as_deref(), Some("abc"));
    assert!(!link.is_unicode());
}

#[test]
fn filetime_conversion() {
    assert_eq!(filetime_to_unix(0), None);
    assert_eq!(filetime_to_unix(filetime(0)), Some(0));
    assert_eq!(filetime_to_unix(filetime(-86_400)), Some(-86_400));
    assert_eq!(filetime_to_unix(filetime(ACCESS)), Some(ACCESS));
    let extreme = FileTime::from_raw(u64::MAX);
    assert!(extreme.unix.is_some());
    assert!(extreme.formatted().starts_with("out of range"));
}

#[test]
fn empty_input_is_an_error() {
    assert!(matches!(
        ShellLink::parse(&[]),
        Err(LnkError::Truncated { .. })
    ));
}

#[test]
fn bad_header_size() {
    let mut sample = sample();
    sample.bytes[0..4].copy_from_slice(&0x4Du32.to_le_bytes());
    assert_eq!(
        ShellLink::parse(&sample.bytes).unwrap_err(),
        LnkError::BadHeaderSize(0x4D)
    );
}

#[test]
fn wrong_clsid() {
    let mut sample = sample();
    sample.bytes[4] ^= 0xFF;
    assert_eq!(
        ShellLink::parse(&sample.bytes).unwrap_err(),
        LnkError::BadClsid
    );
}

#[test]
fn truncated_header() {
    let sample = sample();
    assert!(matches!(
        ShellLink::parse(&sample.bytes[..40]),
        Err(LnkError::Truncated { .. })
    ));
}

#[test]
fn truncated_string() {
    let sample = sample();
    // Stop right after the NAME_STRING count: the string itself is missing.
    let bytes = &sample.bytes[..sample.strings_offset + 2];
    assert!(matches!(
        ShellLink::parse(bytes),
        Err(LnkError::Truncated {
            context: "NameString",
            ..
        })
    ));
}

#[test]
fn huge_string_count() {
    let mut sample = sample();
    sample.bytes[sample.strings_offset..sample.strings_offset + 2]
        .copy_from_slice(&0xFFFFu16.to_le_bytes());
    assert!(matches!(
        ShellLink::parse(&sample.bytes),
        Err(LnkError::Truncated {
            context: "NameString",
            ..
        })
    ));
}

#[test]
fn missing_extra_data_terminator() {
    let sample = sample();
    let without_terminator = &sample.bytes[..sample.bytes.len() - 4];
    assert_eq!(
        ShellLink::parse(without_terminator).unwrap_err(),
        LnkError::MissingTerminator
    );
}

#[test]
fn bad_extra_block_size() {
    let mut sample = sample();
    sample.bytes[sample.extra_offset..sample.extra_offset + 4].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(
        ShellLink::parse(&sample.bytes).unwrap_err(),
        LnkError::BadExtraBlockSize(4)
    );
}

#[test]
fn id_list_size_beyond_input() {
    let mut sample = sample();
    sample.bytes[76..78].copy_from_slice(&0xFFFFu16.to_le_bytes());
    assert!(matches!(
        ShellLink::parse(&sample.bytes),
        Err(LnkError::Truncated {
            context: "IDList",
            ..
        })
    ));
}

#[test]
fn link_info_size_beyond_input() {
    let mut sample = sample();
    sample.bytes[sample.link_info_offset..sample.link_info_offset + 4]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        ShellLink::parse(&sample.bytes),
        Err(LnkError::Truncated {
            context: "LinkInfo",
            ..
        })
    ));
}

#[test]
fn link_info_size_too_small() {
    let mut sample = sample();
    sample.bytes[sample.link_info_offset..sample.link_info_offset + 4]
        .copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(
        ShellLink::parse(&sample.bytes).unwrap_err(),
        LnkError::BadLinkInfo("LinkInfoSize below 0x1C")
    );
}

#[test]
fn every_prefix_is_handled_without_panicking() {
    let sample = sample();
    for len in 0..sample.bytes.len() {
        let _ = ShellLink::parse(&sample.bytes[..len]);
    }
}

#[test]
fn single_byte_corruption_never_panics() {
    let sample = sample();
    for index in 0..sample.bytes.len() {
        let mut bytes = sample.bytes.clone();
        bytes[index] ^= 0xFF;
        let _ = ShellLink::parse(&bytes);
    }
}

/// The worked example of MS-SHLLINK section 3.1, a link to `C:\test\a.txt`.
const SPECIFICATION_EXAMPLE: &str = "\
    4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 \
    00 00 00 46 9B 00 08 00 20 00 00 00 D0 E9 EE F2 \
    15 15 C9 01 D0 E9 EE F2 15 15 C9 01 D0 E9 EE F2 \
    15 15 C9 01 00 00 00 00 00 00 00 00 01 00 00 00 \
    00 00 00 00 00 00 00 00 00 00 00 00 BD 00 14 00 \
    1F 50 E0 4F D0 20 EA 3A 69 10 A2 D8 08 00 2B 30 \
    30 9D 19 00 2F 43 3A 5C 00 00 00 00 00 00 00 00 \
    00 00 00 00 00 00 00 00 00 00 00 46 00 31 00 00 \
    00 00 00 2C 39 69 A3 10 00 74 65 73 74 00 00 32 \
    00 07 00 04 00 EF BE 2C 39 65 A3 2C 39 69 A3 26 \
    00 00 00 03 1E 00 00 00 00 F5 1E 00 00 00 00 00 \
    00 00 00 00 00 74 00 65 00 73 00 74 00 00 00 14 \
    00 48 00 32 00 00 00 00 00 2C 39 69 A3 20 00 61 \
    2E 74 78 74 00 34 00 07 00 04 00 EF BE 2C 39 69 \
    A3 2C 39 69 A3 26 00 00 00 2D 6E 00 00 00 00 96 \
    01 00 00 00 00 00 00 00 00 00 00 61 00 2E 00 74 \
    00 78 00 74 00 00 00 14 00 00 00 3C 00 00 00 1C \
    00 00 00 01 00 00 00 1C 00 00 00 2D 00 00 00 00 \
    00 00 00 3B 00 00 00 11 00 00 00 03 00 00 00 81 \
    8A 7A 30 10 00 00 00 00 43 3A 5C 74 65 73 74 5C \
    61 2E 74 78 74 00 00 07 00 2E 00 5C 00 61 00 2E \
    00 74 00 78 00 74 00 07 00 43 00 3A 00 5C 00 74 \
    00 65 00 73 00 74 00 60 00 00 00 03 00 00 A0 58 \
    00 00 00 00 00 00 00 63 68 72 69 73 2D 78 70 73 \
    00 00 00 00 00 00 00 40 78 C7 94 47 FA C7 46 B3 \
    56 5C 2D C6 B6 D1 15 EC 46 CD 7B 22 7F DD 11 94 \
    99 00 13 72 16 87 4A 40 78 C7 94 47 FA C7 46 B3 \
    56 5C 2D C6 B6 D1 15 EC 46 CD 7B 22 7F DD 11 94 \
    99 00 13 72 16 87 4A 00 00 00 00";

#[test]
fn parses_the_example_of_the_specification() {
    let bytes = hexcraft::encoding::parse_hex(SPECIFICATION_EXAMPLE).expect("hex");
    assert_eq!(bytes.len(), 0x1CB);
    let link = ShellLink::parse(&bytes).expect("specification example");
    assert_eq!(link.relative_path(), Some(".\\a.txt"));
    assert_eq!(link.working_dir(), Some("C:\\test"));
    let ExtraDataKind::Tracker(tracker) = &link.extra_data[0].kind else {
        panic!("{:?}", link.extra_data[0]);
    };
    assert_eq!(tracker.machine_id, "chris-xps");
}
