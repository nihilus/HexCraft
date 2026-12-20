//! Windows Registry forensic artifacts.
//!
//! [`RegistryHive`] parses a hive into its key tree; this module reads the
//! well-known keys that hold user and device activity out of that tree:
//! RunMRU, UserAssist, RecentDocs, TypedPaths, WordWheelQuery and
//! OpenSavePidlMRU from a user hive (NTUSER.DAT), USBSTOR and MountedDevices
//! from a SYSTEM hive, Amcache from Amcache.hve and the NetworkList profiles
//! from SOFTWARE.
//!
//! Every finding is an [`ArtifactEntry`]: the artifact kind, the key it came
//! from, the value name, a display value and an optional timestamp in Unix
//! seconds (converted from FILETIME or SYSTEMTIME). Shell item names are best
//! effort: the trailing UTF-16LE text of the item ID list is used.
//!
//! The hive is untrusted input. Missing keys and values are skipped, short or
//! malformed binary values become an entry with a diagnostic text, and each
//! kind is capped at [`MAX_ENTRIES_PER_KIND`].
//!
//! An entry also exposes the correlation [`Entity`]s it names - a file path,
//! a file name, a device or a user - so artifacts from different sources can
//! be matched by the keys [`entities_in_text`] extracts.
//!
//! The module also reads Forensic Artifacts JSON definition catalogues
//! ([`parse_definition`], [`parse_catalogue`]), matches their path, glob and
//! key patterns against a directory tree or a path list
//! ([`match_definitions`], [`match_directory`]) and maps matched paths to the
//! crate parser that reads them ([`parser_for_path`]).

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::Path;

use crate::encoding::TextEncoding;
use crate::registry::{Key, RegistryHive, Value};

/// Entries one artifact kind may produce; a hostile hive cannot make the
/// extraction grow without bound.
pub const MAX_ENTRIES_PER_KIND: usize = 4096;

const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
/// Seconds from 1601-01-01 to 1970-01-01.
const FILETIME_UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;
const SECONDS_PER_DAY: i64 = 86_400;

const RUN_MRU_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU";
const USER_ASSIST_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist";
const RECENT_DOCS_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs";
const TYPED_PATHS_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths";
const WORD_WHEEL_KEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery";
const OPEN_SAVE_KEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSavePidlMRU";
const USB_STOR_KEY: &str = "Enum\\USBSTOR";
const MOUNTED_DEVICES_KEY: &str = "MountedDevices";
const AMCACHE_KEY: &str = "InventoryApplicationFile";
const NETWORK_LIST_KEY: &str =
    "Software\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles";

/// Property set that holds the device install, connect and removal times.
const DEVICE_PROPERTIES_GUID: &str = "{83da6326-97a6-4088-9453-a1923f573b29}";
const USB_FIRST_CONNECT: &str = "0064";
const USB_LAST_CONNECT: &str = "0066";

/// Windows XP UserAssist: session, run count, last run FILETIME.
const XP_USER_ASSIST_SIZE: usize = 16;
/// Windows 7 and later UserAssist: 72 bytes, last run FILETIME at offset 60.
const WIN7_USER_ASSIST_SIZE: usize = 72;

/// Items read from one shell item ID list before giving up.
const MAX_SHELL_ITEMS: usize = 4096;
const MRU_LIST_END: u32 = 0xFFFF_FFFF;

/// The registry artifact families this module knows how to extract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactKind {
    RunMru,
    UserAssist,
    RecentDocs,
    TypedPaths,
    WordWheel,
    OpenSave,
    Usb,
    MountedDevices,
    Amcache,
    NetworkProfiles,
}

impl ArtifactKind {
    /// Every kind, in the order [`extract_all`] returns them.
    pub const ALL: [ArtifactKind; 10] = [
        Self::RunMru,
        Self::UserAssist,
        Self::RecentDocs,
        Self::TypedPaths,
        Self::WordWheel,
        Self::OpenSave,
        Self::Usb,
        Self::MountedDevices,
        Self::Amcache,
        Self::NetworkProfiles,
    ];

    /// The name shown to the user.
    pub fn label(self) -> &'static str {
        match self {
            Self::RunMru => "RunMRU",
            Self::UserAssist => "UserAssist",
            Self::RecentDocs => "RecentDocs",
            Self::TypedPaths => "TypedPaths",
            Self::WordWheel => "WordWheelQuery",
            Self::OpenSave => "OpenSavePidlMRU",
            Self::Usb => "USBSTOR",
            Self::MountedDevices => "MountedDevices",
            Self::Amcache => "Amcache",
            Self::NetworkProfiles => "NetworkList",
        }
    }
}

/// One extracted artifact value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactEntry {
    pub kind: ArtifactKind,
    /// Full path of the registry key the value lives in.
    pub key: String,
    /// Value name, or the decoded name for UserAssist.
    pub name: String,
    /// Human-readable value: command, path, shell item name, summary.
    pub value: String,
    /// Unix seconds, when the value carries a time.
    pub timestamp: Option<i64>,
}

impl ArtifactEntry {
    /// One line for a list or report.
    pub fn display(&self) -> String {
        let mut text = format!(
            "[{}] {}\\{} = {}",
            self.kind.label(),
            self.key,
            self.name,
            self.value
        );
        if let Some(timestamp) = self.timestamp {
            text.push_str(&format!(" (timestamp {timestamp})"));
        }
        text
    }
}

/// Extract one artifact family from a parsed hive. A hive without the
/// family's keys yields no entries.
pub fn extract(hive: &RegistryHive, kind: ArtifactKind) -> Vec<ArtifactEntry> {
    let mut entries = match kind {
        ArtifactKind::RunMru => extract_run_mru(hive),
        ArtifactKind::UserAssist => extract_user_assist(hive),
        ArtifactKind::RecentDocs => extract_recent_docs(hive),
        ArtifactKind::TypedPaths => extract_typed_paths(hive),
        ArtifactKind::WordWheel => extract_word_wheel(hive),
        ArtifactKind::OpenSave => extract_open_save(hive),
        ArtifactKind::Usb => extract_usb(hive),
        ArtifactKind::MountedDevices => extract_mounted_devices(hive),
        ArtifactKind::Amcache => extract_amcache(hive),
        ArtifactKind::NetworkProfiles => extract_network_profiles(hive),
    };
    entries.truncate(MAX_ENTRIES_PER_KIND);
    entries
}

/// Extract every known artifact family, in [`ArtifactKind::ALL`] order.
pub fn extract_all(hive: &RegistryHive) -> Vec<ArtifactEntry> {
    ArtifactKind::ALL
        .into_iter()
        .flat_map(|kind| extract(hive, kind))
        .collect()
}

fn entry(
    kind: ArtifactKind,
    key: &Key,
    name: impl Into<String>,
    value: impl Into<String>,
    timestamp: Option<i64>,
) -> ArtifactEntry {
    ArtifactEntry {
        kind,
        key: key.path.clone(),
        name: name.into(),
        value: value.into(),
        timestamp,
    }
}

fn extract_run_mru(hive: &RegistryHive) -> Vec<ArtifactEntry> {
    let Some(key) = hive.find_key(RUN_MRU_KEY) else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    if let Some(list) = key.value("MRUList").and_then(Value::as_string) {
        for letter in list
            .chars()
            .filter(|letter| !letter.is_whitespace() && *letter != '\0')
        {
            let name = letter.to_string();
            if !names.iter().any(|seen| seen.eq_ignore_ascii_case(&name)) {
                names.push(name);
            }
        }
    }
    let mut unlisted: Vec<&Value> = key
        .values
        .iter()
        .filter(|value| is_mru_letter(&value.name))
        .filter(|value| {
            !names
                .iter()
                .any(|seen| seen.eq_ignore_ascii_case(&value.name))
        })
        .collect();
    unlisted.sort_by_key(|value| value.name.to_ascii_lowercase());
    names.extend(unlisted.into_iter().map(|value| value.name.clone()));

    let mut entries = Vec::new();
    for name in names {
        let Some(value) = key.value(&name) else {
            continue;
        };
        let Some(text) = value.as_string() else {
            continue;
        };
        entries.push(entry(
            ArtifactKind::RunMru,
            key,
            value.name.clone(),
            clean_run_command(&text),
            None,
        ));
    }
    entries
}

/// RunMRU stores each command with a trailing `\1` marker.
fn clean_run_command(text: &str) -> String {
    let text = text.trim_end_matches('\0');
    let text = text.strip_suffix("\\1").unwrap_or(text);
    text.trim_end_matches('\u{1}').to_string()
}

fn is_mru_letter(name: &str) -> bool {
    let mut chars = name.chars();
    matches!((chars.next(), chars.next()), (Some(letter), None) if letter.is_ascii_alphabetic())
}

fn extract_user_assist(hive: &RegistryHive) -> Vec<ArtifactEntry> {
    let Some(key) = hive.find_key(USER_ASSIST_KEY) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for guid in &key.subkeys {
        let Some(count) = guid
            .subkeys
            .iter()
            .find(|subkey| subkey.name.eq_ignore_ascii_case("Count"))
        else {
            continue;
        };
        for value in &count.values {
            let name = rot13(&value.name);
            entries.push(parse_user_assist(count, &name, value));
        }
    }
    entries
}

fn parse_user_assist(key: &Key, name: &str, value: &Value) -> ArtifactEntry {
    let data = value.data();
    let kind = ArtifactKind::UserAssist;
    if data.len() >= WIN7_USER_ASSIST_SIZE {
        let session = u32_at(data, 0).unwrap_or_default();
        let runs = u32_at(data, 4).unwrap_or_default();
        let focus_count = u32_at(data, 8).unwrap_or_default();
        let focus_time = u32_at(data, 12).unwrap_or_default();
        let timestamp = u64_at(data, 60).and_then(filetime_to_unix);
        entry(
            kind,
            key,
            name,
            format!(
                "session {session}, run count {runs}, focus count {focus_count}, focus time {focus_time} ms"
            ),
            timestamp,
        )
    } else if data.len() >= XP_USER_ASSIST_SIZE {
        let session = u32_at(data, 0).unwrap_or_default();
        let runs = u32_at(data, 4).unwrap_or_default();
        let timestamp = u64_at(data, 8).and_then(filetime_to_unix);
        entry(
            kind,
            key,
            name,
            format!("session {session}, run count {runs}"),
            timestamp,
        )
    } else {
        entry(
            kind,
            key,
            name,
            format!(
                "malformed UserAssist value: {} bytes, expected 16 or 72",
                data.len()
            ),
            None,
        )
    }
}

fn extract_recent_docs(hive: &RegistryHive) -> Vec<ArtifactEntry> {
    let Some(key) = hive.find_key(RECENT_DOCS_KEY) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    collect_recent_docs(key, &mut entries);
    entries
}

fn collect_recent_docs(key: &Key, entries: &mut Vec<ArtifactEntry>) {
    push_pidl_entries(ArtifactKind::RecentDocs, key, entries);
    for subkey in &key.subkeys {
        collect_recent_docs(subkey, entries);
    }
}

fn extract_open_save(hive: &RegistryHive) -> Vec<ArtifactEntry> {
    let Some(key) = hive.find_key(OPEN_SAVE_KEY) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    push_pidl_entries(ArtifactKind::OpenSave, key, &mut entries);
    for subkey in &key.subkeys {
        push_pidl_entries(ArtifactKind::OpenSave, subkey, &mut entries);
    }
    entries
}

fn push_pidl_entries(kind: ArtifactKind, key: &Key, entries: &mut Vec<ArtifactEntry>) {
    for value in ordered_numbered_values(key) {
        let data = value.data();
        let text = if data.len() < 4 {
            format!("malformed shell item: {} byte value", data.len())
        } else {
            shell_item_name(data).unwrap_or_else(|| "(no UTF-16LE display name)".to_string())
        };
        entries.push(entry(kind, key, value.name.clone(), text, None));
    }
}

fn extract_typed_paths(hive: &RegistryHive) -> Vec<ArtifactEntry> {
    let Some(key) = hive.find_key(TYPED_PATHS_KEY) else {
        return Vec::new();
    };
    let mut values = ordered_numbered_values(key);
    let mut others: Vec<&Value> = key
        .values
        .iter()
        .filter(|value| value.name.parse::<u32>().is_err())
        .collect();
    others.sort_by_key(|value| natural_key(&value.name));
    values.extend(others);

    let mut entries = Vec::new();
    for value in values {
        let Some(text) = value.as_string() else {
            continue;
        };
        if text.is_empty() {
            continue;
        }
        entries.push(entry(
            ArtifactKind::TypedPaths,
            key,
            value.name.clone(),
            text,
            None,
        ));
    }
    entries
}

fn extract_word_wheel(hive: &RegistryHive) -> Vec<ArtifactEntry> {
    let Some(key) = hive.find_key(WORD_WHEEL_KEY) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for value in ordered_numbered_values(key) {
        match text_from_value(value) {
            Some(text) if !text.is_empty() => entries.push(entry(
                ArtifactKind::WordWheel,
                key,
                value.name.clone(),
                text,
                None,
            )),
            Some(_) => {}
            None => entries.push(entry(
                ArtifactKind::WordWheel,
                key,
                value.name.clone(),
                format!("malformed value: {} bytes", value.data().len()),
                None,
            )),
        }
    }
    entries
}

fn extract_usb(hive: &RegistryHive) -> Vec<ArtifactEntry> {
    let Some(key) = hive.find_key(USB_STOR_KEY) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for device in &key.subkeys {
        for instance in &device.subkeys {
            entries.push(usb_entry(device, instance));
        }
    }
    entries
}

fn usb_entry(device: &Key, instance: &Key) -> ArtifactEntry {
    let friendly =
        value_text(instance, "FriendlyName").or_else(|| value_text(device, "FriendlyName"));
    let parent =
        value_text(instance, "ParentIdPrefix").or_else(|| value_text(device, "ParentIdPrefix"));
    let service = value_text(instance, "Service").or_else(|| value_text(device, "Service"));
    let class = value_text(instance, "Class").or_else(|| value_text(device, "Class"));
    let first = device_property(instance, USB_FIRST_CONNECT).and_then(filetime_to_unix);
    let last = device_property(instance, USB_LAST_CONNECT).and_then(filetime_to_unix);

    let mut parts = vec![format!("device={}", device.name)];
    if let Some(friendly) = friendly {
        parts.push(format!("friendly={friendly}"));
    }
    if let Some(parent) = parent {
        parts.push(format!("parent={parent}"));
    }
    if let Some(service) = service {
        parts.push(format!("service={service}"));
    }
    if let Some(class) = class {
        parts.push(format!("class={class}"));
    }
    if let Some(first) = first {
        parts.push(format!("first={first}"));
    }
    if let Some(last) = last {
        parts.push(format!("last={last}"));
    }
    ArtifactEntry {
        kind: ArtifactKind::Usb,
        key: instance.path.clone(),
        name: instance.name.clone(),
        value: parts.join("; "),
        timestamp: last.or(first),
    }
}

fn device_property(instance: &Key, id: &str) -> Option<u64> {
    let properties = instance
        .subkeys
        .iter()
        .find(|subkey| subkey.name.eq_ignore_ascii_case("Properties"))?;
    let known = properties
        .subkeys
        .iter()
        .find(|subkey| subkey.name.eq_ignore_ascii_case(DEVICE_PROPERTIES_GUID));
    let value = match known {
        Some(group) => group.value(id),
        None => properties.subkeys.iter().find_map(|group| group.value(id)),
    }?;
    u64_at(value.data(), 0)
}

fn extract_mounted_devices(hive: &RegistryHive) -> Vec<ArtifactEntry> {
    let Some(key) = hive.find_key(MOUNTED_DEVICES_KEY) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for value in &key.values {
        if !value
            .name
            .to_ascii_lowercase()
            .starts_with("\\dosdevices\\")
        {
            continue;
        }
        let text = TextEncoding::Utf16Le.decode(value.data());
        let text = text.trim_end_matches('\0');
        if text.is_empty() || text.contains(char::REPLACEMENT_CHARACTER) {
            entries.push(entry(
                ArtifactKind::MountedDevices,
                key,
                value.name.clone(),
                format!(
                    "malformed MountedDevices value: {} bytes",
                    value.data().len()
                ),
                None,
            ));
        } else {
            entries.push(entry(
                ArtifactKind::MountedDevices,
                key,
                value.name.clone(),
                text,
                None,
            ));
        }
    }
    entries
}

fn extract_amcache(hive: &RegistryHive) -> Vec<ArtifactEntry> {
    let Some(key) = hive.find_key(AMCACHE_KEY) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for application in &key.subkeys {
        let name = value_text(application, "Name");
        let path = value_text(application, "LowerCaseLongPath");
        let file_id = value_text(application, "FileId");
        let product_name = value_text(application, "ProductName");
        let product_version = value_text(application, "ProductVersion");
        let size = application.value("Size").and_then(value_number);
        let compile = compile_time(application);
        let compile_text = ["LinkDate", "CompileTime", "FileTime"]
            .iter()
            .find_map(|name| {
                application
                    .value(name)
                    .and_then(Value::as_string)
                    .filter(|text| !text.is_empty())
            });
        if name.is_none()
            && path.is_none()
            && file_id.is_none()
            && size.is_none()
            && product_name.is_none()
            && compile.is_none()
            && compile_text.is_none()
        {
            continue;
        }
        let mut parts = Vec::new();
        if let Some(path) = &path {
            parts.push(format!("path={path}"));
        }
        if let Some(file_id) = &file_id {
            parts.push(format!("file id={file_id}"));
        }
        if let Some(size) = size {
            parts.push(format!("size={size}"));
        }
        let product = match (product_name, product_version) {
            (Some(name), Some(version)) => Some(format!("{name} {version}")),
            (Some(name), None) => Some(name),
            (None, Some(version)) => Some(version),
            (None, None) => None,
        };
        if let Some(product) = product {
            parts.push(format!("product={product}"));
        }
        if let Some(text) = compile_text {
            parts.push(format!("compile={text}"));
        }
        let display_name = name.unwrap_or_else(|| application.name.clone());
        let value = if parts.is_empty() {
            application.name.clone()
        } else {
            parts.join("; ")
        };
        entries.push(ArtifactEntry {
            kind: ArtifactKind::Amcache,
            key: application.path.clone(),
            name: display_name,
            value,
            timestamp: compile,
        });
    }
    entries
}

fn compile_time(key: &Key) -> Option<i64> {
    ["LinkDate", "CompileTime", "FileTime"]
        .iter()
        .find_map(|name| {
            let value = key.value(name)?;
            if value.as_string().is_some() {
                return None;
            }
            u64_at(value.data(), 0).and_then(filetime_to_unix)
        })
}

fn extract_network_profiles(hive: &RegistryHive) -> Vec<ArtifactEntry> {
    let Some(key) = hive.find_key(NETWORK_LIST_KEY) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for profile in &key.subkeys {
        let name = value_text(profile, "ProfileName").unwrap_or_else(|| profile.name.clone());
        let description = value_text(profile, "Description");
        let timestamp = profile
            .value("DateLastConnected")
            .and_then(|value| connection_time(value.data()));
        let value = match description {
            Some(description) => format!("description={description}"),
            None => format!("profile={}", profile.name),
        };
        entries.push(ArtifactEntry {
            kind: ArtifactKind::NetworkProfiles,
            key: profile.path.clone(),
            name,
            value,
            timestamp,
        });
    }
    entries
}

fn value_text(key: &Key, name: &str) -> Option<String> {
    let text = key.value(name)?.as_string()?;
    (!text.is_empty()).then_some(text)
}

fn value_number(value: &Value) -> Option<u64> {
    if let Some(text) = value.as_string() {
        return text.trim().parse().ok();
    }
    if let Some(number) = value.as_u64() {
        return Some(number);
    }
    if let Some(number) = value.as_u32() {
        return Some(u64::from(number));
    }
    let data = value.data();
    if data.len() >= 8 {
        return u64_at(data, 0);
    }
    if data.len() >= 4 {
        return u32_at(data, 0).map(u64::from);
    }
    None
}

/// The u32 indexes of a `MRUListEx` value, in order, up to the terminator.
fn mru_list_ex(key: &Key) -> Vec<u32> {
    let Some(value) = key.value("MRUListEx") else {
        return Vec::new();
    };
    let mut order = Vec::new();
    for chunk in value.data().chunks_exact(4) {
        let index = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if index == MRU_LIST_END {
            break;
        }
        if !order.contains(&index) {
            order.push(index);
        }
    }
    order
}

/// Numbered values in `MRUListEx` order, then the rest by number.
fn ordered_numbered_values(key: &Key) -> Vec<&Value> {
    let order = mru_list_ex(key);
    let mut numbered: Vec<(u32, &Value)> = key
        .values
        .iter()
        .filter_map(|value| value.name.parse::<u32>().ok().map(|index| (index, value)))
        .collect();
    numbered.sort_by_key(|&(index, _)| index);
    let mut ordered = Vec::with_capacity(numbered.len());
    for index in order {
        if let Some(position) = numbered.iter().position(|&(number, _)| number == index) {
            let (_, value) = numbered.remove(position);
            ordered.push(value);
        }
    }
    ordered.extend(numbered.into_iter().map(|(_, value)| value));
    ordered
}

fn natural_key(name: &str) -> (u64, String) {
    let digits: String = name
        .chars()
        .rev()
        .take_while(|character| character.is_ascii_digit())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    (
        digits.parse().unwrap_or(u64::MAX),
        name.to_ascii_lowercase(),
    )
}

fn text_from_value(value: &Value) -> Option<String> {
    if let Some(text) = value.as_string() {
        return Some(text);
    }
    let data = value.data();
    let end = data
        .chunks_exact(2)
        .position(|pair| pair[0] == 0 && pair[1] == 0)
        .map(|index| index * 2)
        .unwrap_or(data.len() & !1);
    if end == 0 {
        return None;
    }
    Some(TextEncoding::Utf16Le.decode(&data[..end]))
}

/// The item data slices of a shell item ID list, up to the zero terminator.
fn shell_items(data: &[u8]) -> Vec<&[u8]> {
    let mut items = Vec::new();
    let mut offset = 0;
    while offset + 2 <= data.len() && items.len() < MAX_SHELL_ITEMS {
        let size = u16::from_le_bytes([data[offset], data[offset + 1]]) as usize;
        if size < 2 || offset + size > data.len() {
            break;
        }
        items.push(&data[offset + 2..offset + size]);
        offset += size;
    }
    items
}

fn shell_item_name(data: &[u8]) -> Option<String> {
    let items = shell_items(data);
    for item in items.iter().rev() {
        if let Some(name) = utf16_tail(item) {
            return Some(name);
        }
    }
    utf16_tail(data)
}

/// The trailing printable UTF-16LE run of `data`, with trailing NULs dropped.
fn utf16_tail(data: &[u8]) -> Option<String> {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut end = units.len();
    while end > 0 && units[end - 1] == 0 {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && is_text_unit(units[start - 1]) {
        start -= 1;
    }
    if end - start < 2 {
        return None;
    }
    let text = String::from_utf16_lossy(&units[start..end]);
    (!text.is_empty()).then_some(text)
}

fn is_text_unit(unit: u16) -> bool {
    unit >= 0x20 && unit != 0x7F && unit != 0xFFFF && !(0xD800..=0xDFFF).contains(&unit)
}

fn rot13(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            'a'..='m' | 'A'..='M' => char::from_u32(character as u32 + 13).unwrap_or(character),
            'n'..='z' | 'N'..='Z' => char::from_u32(character as u32 - 13).unwrap_or(character),
            _ => character,
        })
        .collect()
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes = data.get(offset..end)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let bytes = data.get(offset..end)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn filetime_to_unix(filetime: u64) -> Option<i64> {
    if filetime == 0 {
        return None;
    }
    let seconds = filetime / FILETIME_TICKS_PER_SECOND;
    Some(seconds as i64 - FILETIME_UNIX_EPOCH_SECONDS as i64)
}

/// A time from a SYSTEMTIME (16 bytes) or, failing that, a FILETIME (8 bytes).
fn connection_time(data: &[u8]) -> Option<i64> {
    if let Some(timestamp) = systemtime_to_unix(data) {
        return Some(timestamp);
    }
    u64_at(data, 0).and_then(filetime_to_unix)
}

fn systemtime_to_unix(data: &[u8]) -> Option<i64> {
    if data.len() < 16 {
        return None;
    }
    let field = |offset: usize| u16::from_le_bytes([data[offset], data[offset + 1]]);
    let year = field(0);
    let month = field(2);
    let day = field(6);
    let hour = field(8);
    let minute = field(10);
    let second = field(12);
    if !(1601..=30827).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year as i64, month as u32, day as u32);
    Some(
        days * SECONDS_PER_DAY
            + i64::from(hour) * 3600
            + i64::from(minute) * 60
            + i64::from(second),
    )
}

fn is_leap_year(year: u16) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_in_month(year: u16, month: u16) -> u16 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`), so no calendar dependency is needed.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (i64::from(month) + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

// ---------------------------------------------------------------------------
// Correlation entities
// ---------------------------------------------------------------------------

/// Upper bound on the entities one text yields.
pub const MAX_ENTITIES_PER_VALUE: usize = 8;

/// Longest entity value kept, in characters; the rest is truncated.
pub const MAX_ENTITY_LEN: usize = 512;

/// Path-like tokens read from one text before scanning stops.
const MAX_PATH_TOKENS: usize = 256;

/// Bytes of one text that are scanned; a longer text is cut first.
const MAX_SCAN_BYTES: usize = 1 << 20;

/// Raw entities collected before deduplication and the final cap, so that
/// strong kinds survive sorting.
const MAX_COLLECTED_ENTITIES: usize = MAX_ENTITIES_PER_VALUE * 4;

/// What an [`Entity`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntityKind {
    /// A file, directory or registry key path.
    FilePath,
    /// A device or volume.
    Device,
    /// A user account.
    User,
    /// The last component of a file path.
    FileName,
}

impl EntityKind {
    /// The name shown in reports.
    pub fn label(self) -> &'static str {
        match self {
            EntityKind::FilePath => "file path",
            EntityKind::Device => "device",
            EntityKind::User => "user",
            EntityKind::FileName => "file name",
        }
    }

    /// The lowercase token used in JSON reports.
    pub fn token(self) -> &'static str {
        match self {
            EntityKind::FilePath => "file-path",
            EntityKind::Device => "device",
            EntityKind::User => "user",
            EntityKind::FileName => "file-name",
        }
    }
}

/// One correlation key: something several artifacts can refer to in common.
///
/// The value is normalized - lowercase, `/`-separated for paths - and at most
/// [`MAX_ENTITY_LEN`] characters. Entities order by kind, then value, so a
/// list of them is deterministic.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entity {
    pub kind: EntityKind,
    pub value: String,
}

impl Entity {
    pub fn new(kind: EntityKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }

    /// One line for a report.
    pub fn display(&self) -> String {
        format!("{}: {}", self.kind.label(), self.value)
    }
}

/// Every correlation entity named in `text`.
pub fn entities_in_text(text: &str) -> Vec<Entity> {
    entities_in_texts([text])
}

/// Every correlation entity named in any of `texts`, deduplicated, ordered by
/// kind then value and capped at [`MAX_ENTITIES_PER_VALUE`].
///
/// The scanner is bounded: it reads at most one mebibyte of each text and a
/// few hundred path-like tokens, so hostile input costs linear time and
/// bounded memory, and it never panics.
pub fn entities_in_texts<'a>(texts: impl IntoIterator<Item = &'a str>) -> Vec<Entity> {
    let mut entities = Vec::new();
    for text in texts {
        collect_text_entities(text, &mut entities);
        if entities.len() >= MAX_COLLECTED_ENTITIES {
            break;
        }
    }
    finish_entities(entities)
}

/// Normalize a path-like text for matching: lowercase, `\` to `/`, empty
/// components dropped, `.` components and a leading `?`/`??` device prefix
/// removed, truncated to [`MAX_ENTITY_LEN`] characters.
pub fn normalize_path(text: &str) -> String {
    let mut components: Vec<String> = Vec::new();
    for component in text.split(['/', '\\']) {
        let component = component.trim_matches(|character: char| {
            character == '\0' || character == '"' || character == '\''
        });
        if component.is_empty() || component == "." {
            continue;
        }
        if components.is_empty() && matches!(component, "?" | "??") {
            continue;
        }
        components.push(component.to_lowercase());
    }
    truncate_chars(&components.join("/"), MAX_ENTITY_LEN)
}

impl ArtifactEntry {
    /// The correlation entities this entry names: paths, file names, devices
    /// and users from its name and value, plus the device instance the
    /// USBSTOR and MountedDevices entries identify.
    pub fn entities(&self) -> Vec<Entity> {
        let mut entities = Vec::new();
        collect_text_entities(&self.name, &mut entities);
        collect_text_entities(&self.value, &mut entities);
        if matches!(self.kind, ArtifactKind::Usb | ArtifactKind::MountedDevices) {
            push_entity(
                &mut entities,
                EntityKind::Device,
                &normalize_path(&self.name),
            );
        }
        finish_entities(entities)
    }
}

/// Collect the entities of one text into `entities`.
fn collect_text_entities(text: &str, entities: &mut Vec<Entity>) {
    let text = cut_text(text, MAX_SCAN_BYTES);
    collect_paths(text, entities);
    collect_devices(text, entities);
    collect_file_names(text, entities);
}

fn finish_entities(mut entities: Vec<Entity>) -> Vec<Entity> {
    entities.sort();
    entities.dedup();
    entities.truncate(MAX_ENTITIES_PER_VALUE);
    entities
}

fn push_entity(entities: &mut Vec<Entity>, kind: EntityKind, value: &str) {
    if entities.len() >= MAX_COLLECTED_ENTITIES {
        return;
    }
    let value = truncate_chars(value, MAX_ENTITY_LEN);
    if value.is_empty() {
        return;
    }
    entities.push(Entity { kind, value });
}

/// `text` cut to at most `max` bytes on a character boundary.
fn cut_text(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn truncate_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((index, _)) => text[..index].to_string(),
        None => text.to_string(),
    }
}

fn collect_paths(text: &str, entities: &mut Vec<Entity>) {
    for token in path_tokens(text) {
        let path = normalize_path(token);
        if path.is_empty() {
            continue;
        }
        if let Some(user) = user_from_path(&path) {
            push_entity(entities, EntityKind::User, &user);
        }
        if let Some(name) = file_name_of(&path) {
            push_entity(entities, EntityKind::FileName, &name);
        }
        push_entity(entities, EntityKind::FilePath, &path);
    }
}

/// The path-like tokens of `text`, as slices into it.
fn path_tokens(text: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < text.len() && tokens.len() < MAX_PATH_TOKENS {
        let Some(character) = text[index..].chars().next() else {
            break;
        };
        if !is_path_start(text, index) {
            index += character.len_utf8();
            continue;
        }
        let end = path_end(text, index);
        if end > index {
            let token = trim_path_end(&text[index..end]);
            if !token.is_empty() {
                tokens.push(token);
            }
        }
        index = end.max(index + character.len_utf8());
    }
    tokens
}

fn is_path_start(text: &str, index: usize) -> bool {
    let bytes = text.as_bytes();
    let Some(&byte) = bytes.get(index) else {
        return false;
    };
    match byte {
        b'A'..=b'Z' | b'a'..=b'z' => {
            let boundary = match index.checked_sub(1).and_then(|before| bytes.get(before)) {
                None => true,
                Some(previous) => !previous.is_ascii_alphanumeric(),
            };
            boundary
                && matches!(bytes.get(index + 1), Some(b':'))
                && matches!(bytes.get(index + 2), Some(b'\\' | b'/'))
        }
        b'\\' => matches!(
            bytes.get(index + 1),
            Some(b'\\' | b'?' | b'.' | b'A'..=b'Z' | b'a'..=b'z')
        ),
        b'/' => {
            let single = !matches!(bytes.get(index + 1), Some(b'/'));
            let boundary = match index.checked_sub(1).and_then(|before| bytes.get(before)) {
                None => true,
                Some(previous) => matches!(
                    previous,
                    b' ' | b'\t'
                        | b'\n'
                        | b'\r'
                        | b'('
                        | b'['
                        | b'{'
                        | b'='
                        | b'"'
                        | b'\''
                        | b','
                        | b';'
                ),
            };
            single && boundary
        }
        _ => is_relative_path_start(text, index),
    }
}

/// A word at a word boundary whose run contains a `\`, such as the registry
/// path in `USBSTOR: Enum\USBSTOR\Disk`.
fn is_relative_path_start(text: &str, index: usize) -> bool {
    let bytes = text.as_bytes();
    let Some(&byte) = bytes.get(index) else {
        return false;
    };
    if !(byte.is_ascii_alphanumeric() || byte == b'_') {
        return false;
    }
    let boundary = match index.checked_sub(1).and_then(|before| bytes.get(before)) {
        None => true,
        Some(previous) => {
            !previous.is_ascii_alphanumeric()
                && !matches!(previous, b'_' | b'.' | b'-' | b'&' | b'}' | b')' | b']')
        }
    };
    if !boundary {
        return false;
    }
    let run = &text[index..];
    let end = run
        .find(|character: char| {
            matches!(
                character,
                ' ' | '\t' | '\n' | '\r' | '"' | '\'' | '<' | '>' | '|' | ';' | ','
            )
        })
        .unwrap_or(run.len());
    run[..end].contains('\\')
}

/// The end of the token starting at `start`: the first delimiter or the end
/// of the text.
fn path_end(text: &str, start: usize) -> usize {
    let mut end = start;
    for (offset, character) in text[start..].char_indices() {
        if matches!(
            character,
            ' ' | '\t' | '\n' | '\r' | '"' | '\'' | '<' | '>' | '|' | ';' | ',' | '\0'
        ) {
            break;
        }
        end = start + offset + character.len_utf8();
    }
    end
}

/// Drop trailing punctuation from a path token, keeping balanced brackets.
fn trim_path_end(text: &str) -> &str {
    let mut end = text.len();
    let mut opens = [0usize; 3];
    let mut closes = [0usize; 3];
    for character in text.chars() {
        match character {
            '(' => opens[0] += 1,
            ')' => closes[0] += 1,
            '[' => opens[1] += 1,
            ']' => closes[1] += 1,
            '{' => opens[2] += 1,
            '}' => closes[2] += 1,
            _ => {}
        }
    }
    while let Some(character) = text[..end].chars().next_back() {
        let trim = match character {
            '.' | ',' | ';' | '"' | '\'' => true,
            ')' => closes[0] > opens[0],
            ']' => closes[1] > opens[1],
            '}' => closes[2] > opens[2],
            _ => false,
        };
        if !trim {
            break;
        }
        match character {
            ')' => closes[0] -= 1,
            ']' => closes[1] -= 1,
            '}' => closes[2] -= 1,
            _ => {}
        }
        end -= character.len_utf8();
    }
    &text[..end]
}

fn user_from_path(path: &str) -> Option<String> {
    let components: Vec<&str> = path.split('/').collect();
    for (index, component) in components.iter().enumerate() {
        if !matches!(*component, "users" | "documents and settings" | "home") {
            continue;
        }
        let Some(user) = components.get(index + 1) else {
            continue;
        };
        if user.is_empty() || matches!(*user, "public" | "default" | "default user" | "all users") {
            continue;
        }
        return Some((*user).to_string());
    }
    None
}

fn file_name_of(path: &str) -> Option<String> {
    let name = path.rsplit('/').next()?;
    has_extension(name).then(|| name.to_string())
}

/// Whether `name` ends in a plausible file extension: a dot, then two to
/// eight ASCII letters.
fn has_extension(name: &str) -> bool {
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && (2..=8).contains(&extension.len())
        && extension.bytes().all(|byte| byte.is_ascii_alphabetic())
}

fn collect_file_names(text: &str, entities: &mut Vec<Entity>) {
    for word in text.split(|character: char| {
        !(character.is_alphanumeric() || matches!(character, '.' | '_' | '-'))
    }) {
        let word = word.trim_matches(|character: char| matches!(character, '.' | '_' | '-'));
        if !has_extension(word) {
            continue;
        }
        push_entity(entities, EntityKind::FileName, &word.to_lowercase());
    }
}

fn collect_devices(text: &str, entities: &mut Vec<Entity>) {
    // Every pattern is ASCII, so ASCII lowercasing keeps byte offsets valid.
    let lower = text.to_ascii_lowercase();
    for (start, _) in lower.match_indices("volume{") {
        let rest = &lower[start..];
        if let Some(end) = rest.find('}') {
            push_entity(entities, EntityKind::Device, &normalize_path(&rest[..=end]));
        }
    }
    for (start, _) in lower.match_indices("harddiskvolume") {
        let rest = &lower[start + "harddiskvolume".len()..];
        let digits: String = rest
            .chars()
            .take_while(|character| character.is_ascii_digit())
            .collect();
        if !digits.is_empty() {
            push_entity(
                entities,
                EntityKind::Device,
                &format!("harddiskvolume{digits}"),
            );
        }
    }
    for (start, _) in lower.match_indices("dosdevices\\") {
        push_device_run(entities, &lower[start..]);
    }
    for (start, _) in lower.match_indices("device=") {
        push_device_run(entities, &lower[start + "device=".len()..]);
    }
    for (start, _) in lower.match_indices("disk&ven_") {
        push_device_run(entities, &lower[start..]);
    }
}

/// One device value: `text` up to the next field separator.
fn push_device_run(entities: &mut Vec<Entity>, text: &str) {
    let end = text
        .find(|character: char| {
            matches!(character, ';' | ' ' | '\t' | '\n' | '\r' | ',' | '"' | '\'')
        })
        .unwrap_or(text.len());
    push_entity(entities, EntityKind::Device, &normalize_path(&text[..end]));
}

// ---------------------------------------------------------------------------
// Forensic Artifacts definitions
// ---------------------------------------------------------------------------

/// Definitions one catalogue may hold.
pub const MAX_ARTIFACT_DEFINITIONS: usize = 1024;
/// Attribute patterns one definition may hold, across all its sources.
pub const MAX_DEFINITION_PATTERNS: usize = 256;
/// Sources one definition may declare besides its own attributes.
pub const MAX_DEFINITION_SOURCES: usize = 64;
/// Longest definition text kept, such as a name, pattern or variable value.
pub const MAX_DEFINITION_TEXT: usize = 4096;
/// Expanded paths one pattern may produce.
pub const MAX_EXPANDED_PATHS: usize = 4096;
/// Matches one matching run keeps.
pub const MAX_ARTIFACT_MATCHES: usize = 100_000;
/// Path comparisons one matching run performs.
pub const MAX_MATCH_ATTEMPTS: usize = 5_000_000;
/// Deepest directory tree walked for matching.
pub const MAX_TREE_DEPTH: usize = 64;

/// The source type of an attribute set, such as `FILE` or `REGISTRY`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ArtifactSourceType {
    #[default]
    File,
    Directory,
    Registry,
    RegistryKey,
    /// Any other type string the format defines, kept as written.
    Other(String),
}

impl ArtifactSourceType {
    /// The typed form of a `type` field, matched case-insensitively.
    pub fn from_name(name: &str) -> Self {
        match name.to_ascii_uppercase().as_str() {
            "FILE" => Self::File,
            "DIR" | "DIRECTORY" => Self::Directory,
            "REGISTRY" => Self::Registry,
            "REGISTRY_KEY" => Self::RegistryKey,
            _ => Self::Other(truncate_chars(name, MAX_DEFINITION_TEXT)),
        }
    }

    /// The name shown in reports.
    pub fn label(&self) -> &str {
        match self {
            Self::File => "FILE",
            Self::Directory => "DIR",
            Self::Registry => "REGISTRY",
            Self::RegistryKey => "REGISTRY_KEY",
            Self::Other(name) => name,
        }
    }
}

/// One attribute set of a definition: its type and the patterns to match.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactSource {
    pub kind: ArtifactSourceType,
    /// `path`/`paths` patterns.
    pub paths: Vec<String>,
    /// `glob`/`globs` patterns.
    pub globs: Vec<String>,
    /// `key`/`keys` patterns, registry keys included.
    pub keys: Vec<String>,
}

impl ArtifactSource {
    /// An empty attribute set of `kind`.
    pub fn new(kind: ArtifactSourceType) -> Self {
        Self {
            kind,
            ..Self::default()
        }
    }

    /// Every pattern with its field name, paths first.
    pub fn patterns(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.paths
            .iter()
            .map(|path| ("path", path.as_str()))
            .chain(self.globs.iter().map(|glob| ("glob", glob.as_str())))
            .chain(self.keys.iter().map(|key| ("key", key.as_str())))
    }

    /// Number of patterns in the set.
    pub fn len(&self) -> usize {
        self.paths
            .len()
            .saturating_add(self.globs.len())
            .saturating_add(self.keys.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Keep at most `max` patterns, dropping keys first, and return how many
    /// are kept.
    fn truncate(&mut self, max: usize) -> usize {
        let mut left = max;
        for list in [&mut self.paths, &mut self.globs, &mut self.keys] {
            list.truncate(left);
            left -= list.len();
        }
        max - left
    }

    fn push(&mut self, field: PatternField, text: &str) {
        if self.len() >= MAX_DEFINITION_PATTERNS {
            return;
        }
        let text = truncate_chars(text, MAX_DEFINITION_TEXT);
        if text.is_empty() {
            return;
        }
        match field {
            PatternField::Path => self.paths.push(text),
            PatternField::Glob => self.globs.push(text),
            PatternField::Key => self.keys.push(text),
        }
    }
}

/// Which pattern list an attribute field fills.
#[derive(Clone, Copy)]
enum PatternField {
    Path,
    Glob,
    Key,
}

/// One parsed Forensic Artifacts definition.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactDefinition {
    /// The `name` field.
    pub name: String,
    /// The `doc` or `description` field.
    pub doc: String,
    /// What the artifact provides, such as `file` or `registry`.
    pub provides: Vec<String>,
    /// Operating systems the artifact applies to.
    pub supported_os: Vec<String>,
    /// The definition's own attributes.
    pub attributes: ArtifactSource,
    /// Additional sources, each with its own type and attributes.
    pub sources: Vec<ArtifactSource>,
}

impl ArtifactDefinition {
    /// A definition with `name` and nothing else.
    pub fn new(name: impl Into<String>) -> Self {
        let name: String = name.into();
        Self {
            name: truncate_chars(&name, MAX_DEFINITION_TEXT),
            ..Self::default()
        }
    }

    /// The definition's own attributes followed by its sources.
    pub fn all_sources(&self) -> impl Iterator<Item = &ArtifactSource> {
        std::iter::once(&self.attributes).chain(self.sources.iter())
    }

    /// Total patterns across every attribute set.
    pub fn pattern_count(&self) -> usize {
        self.all_sources().map(ArtifactSource::len).sum()
    }

    /// Trim the patterns of all attribute sets to the catalogue cap.
    fn cap_patterns(&mut self) {
        let mut left = MAX_DEFINITION_PATTERNS;
        let sources = std::iter::once(&mut self.attributes).chain(self.sources.iter_mut());
        for source in sources {
            left = left.saturating_sub(source.truncate(left));
        }
    }
}

/// Why a definition catalogue could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactDefinitionError {
    /// The JSON is malformed.
    Json(String),
    /// A field is missing or has the wrong type.
    Invalid(String),
    /// The catalogue holds more definitions than are accepted.
    TooManyDefinitions(usize),
}

impl fmt::Display for ArtifactDefinitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(reason) => write!(f, "invalid definition JSON: {reason}"),
            Self::Invalid(reason) => write!(f, "invalid definition: {reason}"),
            Self::TooManyDefinitions(count) => write!(
                f,
                "the catalogue holds {count} definitions, more than {MAX_ARTIFACT_DEFINITIONS}"
            ),
        }
    }
}

impl std::error::Error for ArtifactDefinitionError {}

/// Parse one Forensic Artifacts definition from JSON.
pub fn parse_definition(text: &str) -> Result<ArtifactDefinition, ArtifactDefinitionError> {
    let json = parse_json(text).map_err(ArtifactDefinitionError::Json)?;
    definition_from_json(&json)
}

/// Parse a catalogue: one definition object or an array of them, capped at
/// [`MAX_ARTIFACT_DEFINITIONS`].
pub fn parse_catalogue(text: &str) -> Result<Vec<ArtifactDefinition>, ArtifactDefinitionError> {
    let json = parse_json(text).map_err(ArtifactDefinitionError::Json)?;
    match &json {
        Json::Array(items) => {
            if items.len() > MAX_ARTIFACT_DEFINITIONS {
                return Err(ArtifactDefinitionError::TooManyDefinitions(items.len()));
            }
            items.iter().map(definition_from_json).collect()
        }
        other => Ok(vec![definition_from_json(other)?]),
    }
}

fn definition_from_json(json: &Json) -> Result<ArtifactDefinition, ArtifactDefinitionError> {
    if !matches!(json, Json::Object(_)) {
        return Err(ArtifactDefinitionError::Invalid(
            "a definition must be a JSON object".to_string(),
        ));
    }
    let name = json
        .get("name")
        .and_then(Json::as_str)
        .ok_or_else(|| ArtifactDefinitionError::Invalid("a definition needs a name".to_string()))?;
    let mut definition = ArtifactDefinition::new(name);
    definition.doc = json
        .get("doc")
        .or_else(|| json.get("description"))
        .and_then(Json::as_str)
        .map(|text| truncate_chars(text, MAX_DEFINITION_TEXT))
        .unwrap_or_default();
    definition.provides = string_list(json.get("provides"));
    definition.supported_os = string_list(json.get("supported_os"));
    if let Some(attributes) = json.get("attributes") {
        read_attributes(attributes, None, &mut definition.attributes);
    }
    if let Some(sources) = json.get("sources").and_then(Json::as_array) {
        for source in sources.iter().take(MAX_DEFINITION_SOURCES) {
            let kind = source.get("type").and_then(Json::as_str);
            let mut parsed = match kind {
                Some(kind) => ArtifactSource::new(ArtifactSourceType::from_name(kind)),
                None => ArtifactSource::default(),
            };
            if let Some(attributes) = source.get("attributes") {
                read_attributes(attributes, kind, &mut parsed);
            }
            definition.sources.push(parsed);
        }
    }
    definition.cap_patterns();
    Ok(definition)
}

/// Read `type`, `path(s)`, `glob(s)` and `key(s)` from one attributes object
/// into `target`.
fn read_attributes(json: &Json, inherited: Option<&str>, target: &mut ArtifactSource) {
    if let Some(kind) = json.get("type").and_then(Json::as_str).or(inherited) {
        target.kind = ArtifactSourceType::from_name(kind);
    }
    read_patterns(
        json.get("path").or_else(|| json.get("paths")),
        PatternField::Path,
        target,
    );
    read_patterns(
        json.get("glob").or_else(|| json.get("globs")),
        PatternField::Glob,
        target,
    );
    read_patterns(
        json.get("key").or_else(|| json.get("keys")),
        PatternField::Key,
        target,
    );
}

/// A string or an array of strings from `value`, capped.
fn string_list(value: Option<&Json>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(value) = value else {
        return out;
    };
    match value {
        Json::String(text) => out.push(truncate_chars(text, MAX_DEFINITION_TEXT)),
        Json::Array(items) => {
            for item in items.iter().take(MAX_DEFINITION_PATTERNS) {
                if let Json::String(text) = item {
                    out.push(truncate_chars(text, MAX_DEFINITION_TEXT));
                }
            }
        }
        _ => {}
    }
    out
}

/// A pattern field as a string or array of strings.
fn read_patterns(value: Option<&Json>, field: PatternField, target: &mut ArtifactSource) {
    let Some(value) = value else {
        return;
    };
    match value {
        Json::String(text) => target.push(field, text),
        Json::Array(items) => {
            for item in items {
                if target.len() >= MAX_DEFINITION_PATTERNS {
                    break;
                }
                if let Json::String(text) = item {
                    target.push(field, text);
                }
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// A small JSON reader for definition catalogues
// ---------------------------------------------------------------------------

/// One JSON value of a definition catalogue. Scalars carry no payload: the
/// definition model only reads strings, arrays and objects.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Json {
    Scalar,
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, name: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(value) => Some(value),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(values) => Some(values),
            _ => None,
        }
    }
}

/// Deepest JSON nesting accepted, so a hostile definition cannot exhaust the
/// stack.
const MAX_JSON_DEPTH: usize = 64;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {:?} at byte {}", byte as char, self.pos))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.skip_whitespace();
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nested too deeply".to_string());
        }
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b't') => self.literal("true", Json::Scalar),
            Some(b'f') => self.literal("false", Json::Scalar),
            Some(b'n') => self.literal("null", Json::Scalar),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(other) => Err(format!(
                "unexpected byte {:?} at byte {}",
                other as char, self.pos
            )),
            None => Err("unexpected end of JSON".to_string()),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self
            .bytes
            .get(self.pos..)
            .is_some_and(|rest| rest.starts_with(word.as_bytes()))
        {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("expected {word:?} at byte {}", self.pos))
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.expect(b'{')?;
        self.depth += 1;
        let mut fields = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Object(fields));
        }
        loop {
            self.skip_whitespace();
            let key = self.string()?;
            self.skip_whitespace();
            self.expect(b':')?;
            let value = self.value()?;
            fields.push((key, value));
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Object(fields));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }

    fn array(&mut self) -> Result<Json, String> {
        self.expect(b'[')?;
        self.depth += 1;
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Array(values));
        }
        loop {
            values.push(self.value()?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Array(values));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or("unterminated string")?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escape = self.peek().ok_or("unterminated escape")?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&first) {
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                    self.expect(b'u')?;
                                    let second = self.hex4()?;
                                    0x10000
                                        + (((first as u32) - 0xD800) << 10)
                                        + ((second as u32).saturating_sub(0xDC00))
                                } else {
                                    0xFFFD
                                }
                            } else {
                                first as u32
                            };
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        }
                        other => return Err(format!("bad escape {:?}", other as char)),
                    }
                }
                other if other < 0x80 => out.push(other as char),
                _ => {
                    // Re-decode the multi-byte sequence from its first byte.
                    self.pos -= 1;
                    let rest = std::str::from_utf8(self.bytes.get(self.pos..).unwrap_or_default())
                        .map_err(|_| "invalid UTF-8 in string")?;
                    let character = rest.chars().next().ok_or("unterminated string")?;
                    out.push(character);
                    self.pos += character.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let end = self.pos.checked_add(4).ok_or("truncated \\u escape")?;
        let digits = self
            .bytes
            .get(self.pos..end)
            .ok_or("truncated \\u escape")?;
        let text = std::str::from_utf8(digits).map_err(|_| "bad \\u escape")?;
        let value = u16::from_str_radix(text, 16).map_err(|_| "bad \\u escape")?;
        self.pos = end;
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(
            self.peek(),
            Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
        ) {
            self.pos += 1;
        }
        let text = self.bytes.get(start..self.pos).ok_or("bad number")?;
        let text = std::str::from_utf8(text).map_err(|_| "bad number")?;
        if text.is_empty() || text == "-" {
            return Err("empty number".to_string());
        }
        Ok(Json::Scalar)
    }
}

/// Parse one JSON value from `text`, rejecting trailing data.
fn parse_json(text: &str) -> Result<Json, String> {
    let mut parser = JsonParser::new(text);
    let value = parser.value()?;
    parser.skip_whitespace();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing data at byte {}", parser.pos));
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// Path expansion and matching
// ---------------------------------------------------------------------------

/// Values for the `%%name%%` variables of path patterns, such as
/// `users.homedir`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpansionVariables {
    values: BTreeMap<String, Vec<String>>,
}

impl ExpansionVariables {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set, replacing any earlier values, one variable's expansion values.
    /// Values are capped at [`MAX_DEFINITION_TEXT`] bytes and
    /// [`MAX_EXPANDED_PATHS`] entries.
    pub fn set<I>(&mut self, name: impl Into<String>, values: I)
    where
        I: IntoIterator,
        I::Item: Into<String>,
    {
        let name: String = name.into();
        let values: Vec<String> = values
            .into_iter()
            .take(MAX_EXPANDED_PATHS)
            .map(|value| {
                let value: String = value.into();
                truncate_chars(&value, MAX_DEFINITION_TEXT)
            })
            .collect();
        self.values.insert(name, values);
    }

    /// One variable's values.
    pub fn get(&self, name: &str) -> Option<&[String]> {
        self.values.get(name).map(Vec::as_slice)
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// Expand the `%%name%%` variables of `pattern`, at most `limit` results.
///
/// Values combine in the order they were set, so the result is deterministic.
/// An unknown variable stays as its literal token, every result is capped at
/// [`MAX_DEFINITION_TEXT`] bytes and the count at [`MAX_EXPANDED_PATHS`].
pub fn expand_pattern(pattern: &str, variables: &ExpansionVariables, limit: usize) -> Vec<String> {
    let limit = limit.min(MAX_EXPANDED_PATHS);
    if limit == 0 {
        return Vec::new();
    }
    let pattern = cut_text(pattern, MAX_DEFINITION_TEXT);
    let mut results = vec![String::new()];
    let mut rest = pattern;
    while let Some(start) = rest.find("%%") {
        let literal = &rest[..start];
        let after = &rest[start + 2..];
        let Some(end) = after.find("%%") else {
            break;
        };
        let name = &after[..end];
        for result in &mut results {
            push_capped(result, literal);
        }
        let values = variables.get(name);
        let mut combined = Vec::new();
        'combine: for base in &results {
            match values {
                Some(values) if !values.is_empty() => {
                    for value in values {
                        let mut text = base.clone();
                        push_capped(&mut text, value);
                        combined.push(text);
                        if combined.len() >= limit {
                            break 'combine;
                        }
                    }
                }
                _ => {
                    let mut text = base.clone();
                    push_capped(&mut text, "%%");
                    push_capped(&mut text, name);
                    push_capped(&mut text, "%%");
                    combined.push(text);
                    if combined.len() >= limit {
                        break 'combine;
                    }
                }
            }
        }
        results = combined;
        rest = &after[end + 2..];
    }
    for result in &mut results {
        push_capped(result, rest);
    }
    results.truncate(limit);
    results
}

/// Append `text` to `out`, stopping at [`MAX_DEFINITION_TEXT`] bytes on a
/// character boundary.
fn push_capped(out: &mut String, text: &str) {
    let room = MAX_DEFINITION_TEXT.saturating_sub(out.len());
    if room == 0 {
        return;
    }
    if text.len() <= room {
        out.push_str(text);
    } else {
        out.push_str(cut_text(text, room));
    }
}

/// Match a `/`-separated path against a glob.
///
/// `*` matches any run inside one path component, `?` one byte of it, and a
/// whole `**` component matches any number of components. Both sides are
/// normalized first with [`normalize_path`], so case and separators do not
/// matter.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pattern = normalize_path(pattern);
    let path = normalize_path(path);
    let pattern_parts: Vec<&str> = pattern.split('/').collect();
    let path_parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    // dp[j]: the pattern so far matches the first j path components.
    let mut dp = vec![false; path_parts.len() + 1];
    dp[0] = true;
    for part in pattern_parts {
        let mut next = vec![false; path_parts.len() + 1];
        if part == "**" {
            let mut reachable = false;
            for index in 0..=path_parts.len() {
                reachable |= dp[index];
                next[index] = reachable;
            }
        } else {
            for index in 1..=path_parts.len() {
                next[index] = dp[index - 1]
                    && component_match(part.as_bytes(), path_parts[index - 1].as_bytes());
            }
        }
        dp = next;
    }
    dp[path_parts.len()]
}

/// Glob-match one path component: `*` any run, `?` one byte.
fn component_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pattern_at, mut text_at) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while text_at < text.len() {
        match pattern.get(pattern_at) {
            Some(b'?') => {
                pattern_at += 1;
                text_at += 1;
            }
            Some(&byte) if byte == text[text_at] => {
                pattern_at += 1;
                text_at += 1;
            }
            Some(b'*') => {
                star = Some(pattern_at);
                mark = text_at;
                pattern_at += 1;
            }
            _ => {
                let Some(start) = star else {
                    return false;
                };
                pattern_at = start + 1;
                mark += 1;
                text_at = mark;
            }
        }
    }
    while pattern.get(pattern_at) == Some(&b'*') {
        pattern_at += 1;
    }
    pattern_at == pattern.len()
}

/// How a matching run bounds its work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactMatchOptions {
    /// Definitions read.
    pub max_definitions: usize,
    /// Input paths read.
    pub max_paths: usize,
    /// Expanded patterns one definition may match with.
    pub max_patterns: usize,
    /// Expanded paths one pattern may produce.
    pub max_expanded_paths: usize,
    /// Path comparisons one run may perform.
    pub max_attempts: usize,
    /// Matches kept.
    pub max_matches: usize,
}

impl Default for ArtifactMatchOptions {
    fn default() -> Self {
        Self {
            max_definitions: MAX_ARTIFACT_DEFINITIONS,
            max_paths: MAX_ARTIFACT_MATCHES,
            max_patterns: MAX_DEFINITION_PATTERNS,
            max_expanded_paths: MAX_EXPANDED_PATHS,
            max_attempts: MAX_MATCH_ATTEMPTS,
            max_matches: MAX_ARTIFACT_MATCHES,
        }
    }
}

/// One definition pattern that matched one path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactMatch {
    /// The definition's name.
    pub definition: String,
    /// The source type of the attribute set the pattern came from.
    pub kind: ArtifactSourceType,
    /// The expanded pattern that matched.
    pub pattern: String,
    /// The path it matched, as the caller gave it.
    pub path: String,
    /// The crate parser that reads the path, when one is known.
    pub parser: Option<ArtifactParser>,
}

/// A crate parser that can read a matched artifact path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArtifactParser {
    Registry,
    Evtx,
    Prefetch,
    ShellLink,
    Usn,
    Recycle,
    Browser,
    Thumbcache,
    Email,
    Pdf,
    Zip,
    Tar,
    Ole,
    Compress,
    Pst,
    Memory,
    Filesystem,
    Pe,
    /// A Linux artifact: auth or audit log, history, crontab, systemd unit
    /// or container layer.
    Linux,
}

impl ArtifactParser {
    /// The parser's name.
    pub fn label(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::Evtx => "evtx",
            Self::Prefetch => "prefetch",
            Self::ShellLink => "lnk",
            Self::Usn => "usn",
            Self::Recycle => "recycle",
            Self::Browser => "browser",
            Self::Thumbcache => "thumbcache",
            Self::Email => "email",
            Self::Pdf => "pdf",
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::Ole => "ole",
            Self::Compress => "compress",
            Self::Pst => "pst",
            Self::Memory => "memory",
            Self::Filesystem => "filesystem",
            Self::Pe => "pe",
            Self::Linux => "linux",
        }
    }
}

/// The parser that reads `path`, chosen from its lowercased file name and
/// extension.
pub fn parser_for_path(path: &str) -> Option<ArtifactParser> {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit(['/', '\\']).next().unwrap_or("");
    let extension = name.rsplit_once('.').map(|(_, extension)| extension);
    match name {
        "ntuser.dat" | "usrclass.dat" | "system" | "software" | "security" | "sam"
        | "amcache.hve" => Some(ArtifactParser::Registry),
        "$mft" | "$boot" | "$logfile" | "$bitmap" | "$attrdef" | "$secure" | "$upcase" => {
            Some(ArtifactParser::Filesystem)
        }
        "$usnjrnl" | "usnjrnl" | "$j" => Some(ArtifactParser::Usn),
        "hiberfil.sys" | "pagefile.sys" | "swapfile.sys" | "memory.dmp" => {
            Some(ArtifactParser::Memory)
        }
        _ => match extension {
            Some("evtx") => Some(ArtifactParser::Evtx),
            Some("pf") => Some(ArtifactParser::Prefetch),
            Some("lnk") => Some(ArtifactParser::ShellLink),
            Some("eml" | "msg") => Some(ArtifactParser::Email),
            Some("pdf") => Some(ArtifactParser::Pdf),
            Some("zip" | "docx" | "xlsx" | "pptx" | "jar") => Some(ArtifactParser::Zip),
            Some("tar") => Some(ArtifactParser::Tar),
            Some("gz" | "zlib" | "tgz") => Some(ArtifactParser::Compress),
            Some("ole" | "doc" | "xls" | "ppt") => Some(ArtifactParser::Ole),
            Some("pst" | "ost") => Some(ArtifactParser::Pst),
            Some("exe" | "dll" | "sys") => Some(ArtifactParser::Pe),
            _ if lower.contains("/$recycle.bin/") => Some(ArtifactParser::Recycle),
            _ if name.starts_with("thumbcache_") => Some(ArtifactParser::Thumbcache),
            _ if matches!(
                name,
                "places.sqlite" | "history" | "cookies" | "web data" | "login data"
            ) =>
            {
                Some(ArtifactParser::Browser)
            }
            _ if name.ends_with("_history")
                || name == "auth.log"
                || name == "secure"
                || name.starts_with("audit.log")
                || name.ends_with(".service")
                || name.ends_with(".timer")
                || name.ends_with(".socket")
                || lower.contains("/var/log/")
                || lower.contains("/etc/cron")
                || lower.contains("/spool/cron")
                || lower.contains("/overlay2/")
                || lower.contains("/var/lib/containers/")
                || lower.contains("/var/lib/docker/") =>
            {
                Some(ArtifactParser::Linux)
            }
            _ => None,
        },
    }
}

/// Match every definition against `paths`.
///
/// Patterns are expanded with `variables`, both sides of each comparison are
/// normalized, and work is bounded by `options`: at most its definitions,
/// paths, expanded patterns per definition, expanded paths per pattern,
/// comparisons and matches are used. Each definition matches a path at most
/// once, with its first matching pattern.
pub fn match_definitions(
    definitions: &[ArtifactDefinition],
    paths: &[String],
    variables: &ExpansionVariables,
    options: &ArtifactMatchOptions,
) -> Vec<ArtifactMatch> {
    let max_definitions = options.max_definitions.min(MAX_ARTIFACT_DEFINITIONS);
    let max_paths = options.max_paths.min(MAX_ARTIFACT_MATCHES);
    let max_patterns = options.max_patterns.min(MAX_DEFINITION_PATTERNS);
    let max_expanded = options.max_expanded_paths.min(MAX_EXPANDED_PATHS);
    let max_attempts = options.max_attempts.min(MAX_MATCH_ATTEMPTS);
    let max_matches = options.max_matches.min(MAX_ARTIFACT_MATCHES);

    let normalized: Vec<String> = paths
        .iter()
        .take(max_paths)
        .map(|path| normalize_path(path))
        .collect();
    let mut matches = Vec::new();
    let mut attempts = 0usize;
    for definition in definitions.iter().take(max_definitions) {
        if matches.len() >= max_matches {
            break;
        }
        let mut patterns: Vec<(ArtifactSourceType, String)> = Vec::new();
        'collect: for source in definition.all_sources() {
            for (_, pattern) in source.patterns() {
                for expanded in expand_pattern(pattern, variables, max_expanded) {
                    patterns.push((source.kind.clone(), expanded));
                    if patterns.len() >= max_patterns {
                        break 'collect;
                    }
                }
            }
        }
        for (index, path) in normalized.iter().enumerate() {
            if matches.len() >= max_matches {
                break;
            }
            for (kind, pattern) in &patterns {
                if attempts >= max_attempts {
                    return matches;
                }
                attempts += 1;
                if glob_match(pattern, path) {
                    matches.push(ArtifactMatch {
                        definition: definition.name.clone(),
                        kind: kind.clone(),
                        pattern: pattern.clone(),
                        path: paths[index].clone(),
                        parser: parser_for_path(&paths[index]),
                    });
                    break;
                }
            }
        }
    }
    matches
}

/// [`match_definitions`] for one definition.
pub fn match_definition(
    definition: &ArtifactDefinition,
    paths: &[String],
    variables: &ExpansionVariables,
    options: &ArtifactMatchOptions,
) -> Vec<ArtifactMatch> {
    match_definitions(std::slice::from_ref(definition), paths, variables, options)
}

/// Collect the file paths below `root`, `/`-separated, relative to it and
/// sorted.
///
/// Directories are read up to `max_depth` levels deep, symbolic links are
/// skipped so a cycle cannot run away, unreadable subdirectories are skipped
/// and at most `max_entries` paths are kept. Only a failure to read `root`
/// itself is an error.
pub fn collect_tree_paths(
    root: &Path,
    max_entries: usize,
    max_depth: usize,
) -> io::Result<Vec<String>> {
    let mut paths = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((directory, depth)) = stack.pop() {
        if paths.len() >= max_entries {
            break;
        }
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if directory.as_path() == root => return Err(error),
            Err(_) => continue,
        };
        for entry in entries {
            if paths.len() >= max_entries {
                break;
            }
            let Ok(entry) = entry else {
                continue;
            };
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            if file_type.is_dir() {
                if depth < max_depth {
                    stack.push((path, depth + 1));
                }
            } else if file_type.is_file()
                && let Ok(relative) = path.strip_prefix(root)
            {
                paths.push(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    paths.sort();
    paths.truncate(max_entries);
    Ok(paths)
}

/// Match definitions against a directory tree: collect its paths (up to
/// `options.max_paths`, [`MAX_TREE_DEPTH`] deep) and match them.
pub fn match_directory(
    definitions: &[ArtifactDefinition],
    root: &Path,
    variables: &ExpansionVariables,
    options: &ArtifactMatchOptions,
) -> io::Result<Vec<ArtifactMatch>> {
    let paths = collect_tree_paths(root, options.max_paths, MAX_TREE_DEPTH)?;
    Ok(match_definitions(definitions, &paths, variables, options))
}
