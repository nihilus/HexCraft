//! A readable account of a file, from the parser its content calls for.

use crate::ar::Archive as ArArchive;
use crate::cloud::{CloudExtract, DropboxInfo, IcloudMetadata, OnedriveConfig};
use crate::docker::{DockerRoot, Repositories};
use crate::dpapi;
use crate::elf::Elf;
use crate::email::Mailbox;
use crate::esedb::EseDb;
use crate::evtx::{Evtx, parse_evt};
use crate::exif::Exif;
use crate::fsevents::{FsEventsLog, flag_names, is_fsevents};
use crate::jumplist::{CUSTOM_MAGIC, JumpList};
use crate::kape::{ModuleDefinition, TargetDefinition};
use crate::ldm::{LDM_DATABASE_SIZE, Ldm, PRIVHEAD_OFFSET, TOCBLOCK_OFFSET};
use crate::luks::LuksVolume;
use crate::lvm::{LABEL_ID, LABEL_OFFSET, Lvm, MDA_MAGIC, MetadataNode};
use crate::macho::ThinMachO;
use crate::mobile::{
    AndroidBackup, InstagramConversation, InstagramProfile, IosBackupInfo, IosManifest,
    IosMessages, IosVoicemails, MobileReport,
};
use crate::ole;
use crate::pcap::Capture;
use crate::pdf::Pdf;
use crate::pe::Pe;
use crate::plist::Plist;
use crate::pst::{self, Pst};
use crate::raid::{MD_MAGIC, MdSuperblock};
use crate::registry::{RegistryHive, RegistryLog};
use crate::registry_report::{RegistryReport, ReportOptions};
use crate::schtask::{ScheduledTask, is_task_xml};
use crate::shimdb::{ShimDatabase, is_sdb};
use crate::sqlite::Sqlite;
use crate::tar::Archive as TarArchive;
use crate::ubi;
use crate::ubifs;
use crate::wmi::WmiRepository;
use crate::zip::ZipArchive;
use std::fmt::Write as _;

/// Items listed before the rest are only counted.
const LISTED_MAX: usize = 1000;

/// Characters of one Instagram message body shown on a report line.
const MESSAGE_PREVIEW_MAX: usize = 120;

/// Bytes inspected when a probe looks for text markers.
const PROBE_BYTES: usize = 256 * 1024;

/// Bytes of one TAR header block.
const TAR_BLOCK: usize = 512;

/// `file_type` value in a registry base block that marks a transaction log.
const REGISTRY_LOG_FILE_TYPE: [u8; 4] = 6u32.to_le_bytes();

const EXIF_PREFIX: &[u8] = b"Exif\0\0";
const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1A\n";

/// What a [`describe`] parser found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Description {
    /// The kind of file, for a heading.
    pub kind: &'static str,
    pub text: String,
}

/// Reads a file into text, listing at most the given number of items.
type Parser = fn(&[u8], usize) -> Result<String, String>;
/// Whether a file is of a kind that no leading signature tells.
type Probe = fn(&[u8]) -> bool;

const PROBES: &[(Probe, &str, Parser)] = &[
    // XML has no magic of its own.
    (is_xml_plist, "Property list", plist),
    (is_task_xml, "Scheduled task", task),
    (is_fsevents, "FSEvents log", fsevents),
    (is_sdb, "Shim database", sdb),
    (
        is_jumplist_auto,
        "AutomaticDestinations Jump List",
        jump_list,
    ),
    (is_ldm, "LDM database", ldm_database),
    (is_lvm, "LVM2 physical volume", lvm_volume),
    (is_md_raid, "Linux MD RAID superblock", md_raid),
    (is_wmi, "WMI repository", wmi_repository),
    // After WMI: a WMI repository is itself an ESE database whose
    // catalog tables the WMI probe recognises first.
    (is_esedb, "ESE database", esedb_database),
    (is_dpapi_blob, "DPAPI blob", dpapi_blob),
    (is_docker_image_tar, "Docker image tar", docker_image_tar),
    (
        is_docker_repositories,
        "Docker repositories.json",
        docker_repositories,
    ),
    (is_dropbox_info, "Dropbox info.json", dropbox_info),
    (
        is_onedrive_config,
        "OneDrive configuration",
        onedrive_config,
    ),
    (is_kape_target, "KAPE target", kape_target),
    (is_kape_module, "KAPE module", kape_module),
    (is_exif, "EXIF metadata", exif_metadata),
    (is_pe, "PE executable/object", pe_object),
    (is_tar, "TAR/CPIO archive", tar_archive),
    (is_legacy_evt, "Legacy EVT log", evt_log),
    (is_vhd, "VHD image", disk_image),
];

/// Probes for formats that share a magic with a generic parser, checked
/// before [`SIGNATURES`] so the specific reader wins.
const SPECIFIC_PROBES: &[(Probe, &str, Parser)] = &[
    (is_registry_log, "Registry transaction log", registry_log),
    (is_ios_manifest, "iOS backup Manifest.db", ios_manifest),
    (
        is_ios_voicemail_db,
        "iOS Voicemail (voicemail.db)",
        ios_voicemail,
    ),
    (is_ios_messages_db, "iOS Messages (sms.db)", ios_messages),
    (
        is_instagram_conversation,
        "Instagram conversation",
        instagram_conversation,
    ),
    (is_instagram_profile, "Instagram profile", instagram_profile),
    (
        is_ios_backup_manifest,
        "iOS backup Manifest.plist",
        ios_backup_manifest,
    ),
    (
        is_icloud_metadata,
        "iCloud CloudDocs metadata",
        icloud_metadata,
    ),
];

/// Magic bytes at the start, what they announce and who reads it.
const SIGNATURES: &[(&[u8], &str, Parser)] = &[
    (b"bplist0", "Property list", plist),
    (b"\xD4\xC3\xB2\xA1", "Packet capture", capture),
    (b"\xA1\xB2\xC3\xD4", "Packet capture", capture),
    (b"\x4D\x3C\xB2\xA1", "Packet capture", capture),
    (b"\xA1\xB2\x3C\x4D", "Packet capture", capture),
    (b"\x0A\x0D\x0D\x0A", "Packet capture", capture),
    (b"SQLite format 3\0", "SQLite database", sqlite),
    (b"From ", "Mail", mail),
    (b"From: ", "Mail", mail),
    (b"Received: ", "Mail", mail),
    (b"Return-Path: ", "Mail", mail),
    (b"Delivered-To: ", "Mail", mail),
    (b"MIME-Version: ", "Mail", mail),
    (b"LUKS\xBA\xBE", "LUKS volume", luks),
    (&pst::MAGIC, "Outlook PST/OST", pst_store),
    (&CUSTOM_MAGIC, "CustomDestinations Jump List", jump_list),
    (b"UBI#", "UBI image", ubi_parser),
    (b"\x31\x18\x10\x06", "UBIFS image", ubifs_parser),
    (b"ANDROID BACKUP\n", "Android ADB backup", android_backup),
    (b"regf", "Registry hive", registry_hive),
    (b"PK\x03\x04", "ZIP archive", zip_archive),
    (b"PK\x05\x06", "ZIP archive", zip_archive),
    (b"PK\x07\x08", "ZIP archive", zip_archive),
    (b"ElfFile\x00", "Windows EVTX log", evtx_log),
    (b"%PDF-", "PDF document", pdf_document),
    (b"!<arch>\n", "AR archive", ar_archive),
    (b"\x7fELF", "ELF object", elf_object),
    (b"\xFE\xED\xFA\xCE", "Mach-O object", macho_object),
    (b"\xFE\xED\xFA\xCF", "Mach-O object", macho_object),
    (b"\xCE\xFA\xED\xFE", "Mach-O object", macho_object),
    (b"\xCF\xFA\xED\xFE", "Mach-O object", macho_object),
    (b"EVF\x09\x0d\x0a\xff\x00", "EWF/E01 image", disk_image),
    (b"QFI\xfb", "QCOW2 image", disk_image),
    (b"KDMV", "VMDK image", disk_image),
    (b"vhdxfile", "VHDX image", disk_image),
];

/// Parse `bytes` with the parser their signature calls for. `None` when no
/// parser knows the signature; `Err` when the one that does cannot read them.
pub fn describe(bytes: &[u8]) -> Option<Result<Description, String>> {
    describe_up_to(bytes, LISTED_MAX)
}

/// [`describe`] listing at most `listed_max` items.
pub fn describe_up_to(bytes: &[u8], listed_max: usize) -> Option<Result<Description, String>> {
    let (kind, parser) = SPECIFIC_PROBES
        .iter()
        .find(|(probe, _, _)| probe(bytes))
        .map(|&(_, kind, parser)| (kind, parser))
        .or_else(|| {
            SIGNATURES
                .iter()
                .find(|(magic, _, _)| bytes.starts_with(magic))
                .map(|&(_, kind, parser)| (kind, parser))
        })
        .or_else(|| {
            PROBES
                .iter()
                .find(|(probe, _, _)| probe(bytes))
                .map(|&(_, kind, parser)| (kind, parser))
        })?;
    Some(parser(bytes, listed_max).map(|text| Description { kind, text }))
}

fn is_xml_plist(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(512)];
    head.starts_with(b"<?xml") && head.windows(6).any(|window| window == b"<plist")
}

/// One line per item up to `listed_max`, then how many more there are.
fn list<T>(out: &mut String, items: &[T], listed_max: usize, line: impl Fn(&T) -> String) {
    for item in items.iter().take(listed_max) {
        let _ = writeln!(out, "  {}", line(item));
    }
    if items.len() > listed_max {
        let _ = writeln!(out, "  … {} more", items.len() - listed_max);
    }
}

fn task(bytes: &[u8], _: usize) -> Result<String, String> {
    let task = ScheduledTask::parse(bytes).map_err(|error| error.to_string())?;
    Ok(task.to_text())
}

fn fsevents(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let log = FsEventsLog::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Records: {}\n", log.records.len());
    for warning in &log.warnings {
        let _ = writeln!(out, "warning: {warning}");
    }
    out.push_str("Event id, flags, inode, path:\n");
    list(&mut out, &log.records, listed_max, |record| {
        let node = record
            .node_id
            .map_or_else(String::new, |node| format!("node {node}  "));
        // A path cannot forge further lines.
        let path: String = record
            .path
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        format!(
            "{}  {}  {node}{path}",
            record.event_id,
            flag_names(record.flags)
        )
    });
    Ok(out)
}

fn sdb(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let database = ShimDatabase::parse(bytes).map_err(|error| error.to_string())?;
    Ok(database.to_text(listed_max))
}

fn plist(bytes: &[u8], _: usize) -> Result<String, String> {
    let plist = Plist::parse(bytes).map_err(|error| error.to_string())?;
    Ok(plist.to_text())
}

fn capture(bytes: &[u8], _: usize) -> Result<String, String> {
    let capture = Capture::parse(bytes).map_err(|error| error.to_string())?;
    Ok(capture.summary())
}

fn sqlite(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let database = Sqlite::parse(bytes).map_err(|error| error.to_string())?;
    let tables = database.tables();
    let mut out = format!("Schema objects: {}\n", tables.len());
    list(&mut out, &tables, listed_max, |table| {
        table.sql.clone().unwrap_or_else(|| table.name.clone())
    });
    Ok(out)
}

fn mail(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let mailbox = Mailbox::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Messages: {}\n", mailbox.messages.len());
    list(&mut out, &mailbox.messages, listed_max, |message| {
        format!(
            "{}  {}  {}  ({} attachments)",
            message.date,
            message.from,
            message.subject,
            message.attachments.len()
        )
    });
    Ok(out)
}

fn luks(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let volume = LuksVolume::open(bytes).map_err(|error| error.to_string())?;
    let mut out = format!(
        "LUKS version {}\nCipher: {} {}\nPayload offset: {}\nSector size: {}\n",
        volume.version(),
        volume.cipher(),
        volume.mode(),
        volume.payload_offset(),
        volume.sector_size()
    );
    out.push_str("Key slots:\n");
    list(&mut out, &volume.key_slots(), listed_max, |slot| {
        format!(
            "{}: {}  {} {}  {} iterations",
            slot.id,
            if slot.active { "active" } else { "inactive" },
            slot.kdf,
            slot.hash,
            slot.iterations
        )
    });
    Ok(out)
}

fn utf16le_contains(bytes: &[u8], needle: &str) -> bool {
    let target: Vec<u8> = needle
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    if target.is_empty() {
        return false;
    }
    bytes.windows(target.len()).any(|window| window == target)
}

fn is_jumplist_auto(bytes: &[u8]) -> bool {
    bytes.starts_with(&ole::SIGNATURE)
        && utf16le_contains(&bytes[..bytes.len().min(64 * 1024)], "DestList")
}

fn is_ldm(bytes: &[u8]) -> bool {
    let has = |offset: usize, magic: &[u8]| {
        offset
            .checked_add(magic.len())
            .and_then(|end| bytes.get(offset..end))
            == Some(magic)
    };
    const PRIVHEAD: &[u8] = b"PRIVHEAD";
    const TOCBLOCK: &[u8] = b"TOCBLOCK";
    let region_start = bytes.len().saturating_sub(LDM_DATABASE_SIZE);
    has(0, PRIVHEAD)
        || has(PRIVHEAD_OFFSET, PRIVHEAD)
        || has(TOCBLOCK_OFFSET, TOCBLOCK)
        || has(6 * 512, PRIVHEAD)
        || has(region_start.saturating_add(PRIVHEAD_OFFSET), PRIVHEAD)
        || has(region_start.saturating_add(TOCBLOCK_OFFSET), TOCBLOCK)
        || has(bytes.len().saturating_sub(512), PRIVHEAD)
}

fn is_lvm(bytes: &[u8]) -> bool {
    bytes.get(LABEL_OFFSET..LABEL_OFFSET + LABEL_ID.len()) == Some(LABEL_ID)
        || bytes.get(..MDA_MAGIC.len()) == Some(MDA_MAGIC)
        || bytes.starts_with(b"lvm2 {")
}

fn is_md_raid(bytes: &[u8]) -> bool {
    let magic = MD_MAGIC.to_le_bytes();
    bytes.get(..4) == Some(&magic[..])
        || bytes.get(4096..4100) == Some(&magic[..])
        || (bytes.len() >= 4 && bytes[bytes.len() - 4..] == magic)
}

fn is_wmi(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(256 * 1024)];
    bytes.get(4..8) == Some(&[0xEF, 0xCD, 0xAB, 0x89])
        && (utf16le_contains(head, "objects") || contains_ci(head, b"objects"))
}

fn pst_store(bytes: &[u8], _: usize) -> Result<String, String> {
    let store = Pst::parse(bytes).map_err(|error| error.to_string())?;
    Ok(format!(
        "File: {}\nVersion: {}\nEncoding: {}\nDeclared size: {} bytes\nNodes: {}\nBlocks: {}",
        if store.is_ost() { "OST" } else { "PST" },
        store.version(),
        if store.is_unicode() {
            "Unicode"
        } else {
            "ANSI"
        },
        store.file_size(),
        store.nodes().len(),
        store.blocks().len()
    ))
}

fn jump_list(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let jump = JumpList::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!(
        "Kind: {:?}\nEntries: {}\n",
        jump.kind(),
        jump.entries().len()
    );
    list(
        &mut out,
        jump.entries(),
        listed_max,
        |entry: &crate::jumplist::JumpEntry| {
            format!(
                "#{} {}{}{}",
                entry.mru_rank,
                entry.name,
                if entry.pinned { " [pinned]" } else { "" },
                entry
                    .target
                    .as_deref()
                    .map(|target| format!(" -> {target}"))
                    .unwrap_or_default()
            )
        },
    );
    for warning in jump.warnings() {
        let _ = writeln!(out, "warning: {warning}");
    }
    Ok(out)
}

fn ldm_database(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let db = Ldm::parse(bytes, 512).map_err(|error| error.to_string())?;
    let mut out = format!(
        "Disks: {}\nPartitions: {}\nVolumes: {}\n",
        db.disks().len(),
        db.partitions().len(),
        db.volumes().len()
    );
    out.push_str("Volumes:\n");
    let volumes = db.volumes();
    list(&mut out, &volumes, listed_max, |volume| {
        format!(
            "{}  {}  {}  {} sectors",
            volume.name, volume.volume_type, volume.state, volume.size
        )
    });
    Ok(out)
}

fn lvm_volume(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    if bytes.starts_with(b"lvm2 {") {
        let root = MetadataNode::parse(bytes).map_err(|error| error.to_string())?;
        let nodes: Vec<_> = root.nodes().collect();
        let mut out = format!("Metadata nodes: {}\n", nodes.len());
        list(&mut out, &nodes, listed_max, |(name, _)| {
            (*name).to_string()
        });
        return Ok(out);
    }
    let pv = Lvm::parse(bytes).map_err(|error| error.to_string())?;
    let vg = pv.volume_group();
    let mut out = format!(
        "PV UUID: {}\nVolume group: {} ({})\nExtent size: {} sectors\n",
        pv.pv_uuid(),
        vg.name,
        vg.id,
        vg.extent_size
    );
    out.push_str("Logical volumes:\n");
    list(&mut out, pv.logical_volumes(), listed_max, |lv| {
        format!("{}  {} segment(s)", lv.name, lv.segment_count)
    });
    Ok(out)
}

fn md_raid(bytes: &[u8], _: usize) -> Result<String, String> {
    let sb = MdSuperblock::parse(bytes).ok_or("no MD superblock found")?;
    Ok(format!(
        "Superblock: {}\nLevel: {}\nRAID disks: {}\nChunk: {} bytes\nSet: {}\nEvents: {}\n",
        sb.format().label(),
        sb.level(),
        sb.raid_disks(),
        sb.chunk_size(),
        sb.set_name(),
        sb.events()
    ))
}

fn wmi_repository(bytes: &[u8], _: usize) -> Result<String, String> {
    let repo = WmiRepository::parse(bytes).map_err(|error| error.to_string())?;
    Ok(repo.summary())
}

fn is_dpapi_blob(bytes: &[u8]) -> bool {
    const PROVIDER: [u8; 16] = [
        0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97,
        0xeb,
    ];
    bytes.len() >= 20 && bytes[0..4] == [0x01, 0x00, 0x00, 0x00] && bytes[4..20] == PROVIDER
}

fn dpapi_blob(bytes: &[u8], _: usize) -> Result<String, String> {
    let blob = dpapi::DpapiBlob::parse(bytes).map_err(|error| error.to_string())?;
    Ok(format!(
        "Master key GUID: {}\nFlags: 0x{:08x}\nDescription: {}",
        blob.master_key_guid, blob.flags, blob.description
    ))
}

fn ubi_parser(bytes: &[u8], _: usize) -> Result<String, String> {
    let reader = ubi::Reader::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Volumes: {}\n", reader.records().len());
    for record in reader.records() {
        let _ = writeln!(out, "  {} (type {})", record.name, record.vol_type);
    }
    Ok(out)
}

fn ubifs_parser(bytes: &[u8], _: usize) -> Result<String, String> {
    let scan = ubifs::scan(bytes);
    let Some(sb) = scan.superblock else {
        return Err("not a UBIFS image (no superblock node)".to_string());
    };
    let mut out = format!(
        "Superblock: leb_size {} leb_cnt {} fmt_version {}\n",
        sb.leb_size, sb.leb_cnt, sb.fmt_version
    );
    let _ = writeln!(
        out,
        "Inodes: {}  Data nodes: {}  Directory entries: {}",
        scan.inode_count,
        scan.data_node_count,
        scan.dents.len()
    );
    for dent in scan.dents.iter().take(20) {
        let _ = writeln!(
            out,
            "  {} (inode {}, type {})",
            dent.name, dent.inode, dent.node_type
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Shared helpers for the content probes
// ---------------------------------------------------------------------------

fn probe_head(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.len().min(PROBE_BYTES)]
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// A string from untrusted input, with control characters made harmless so
/// it cannot forge extra report lines.
fn single_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn is_plist(bytes: &[u8]) -> bool {
    bytes.starts_with(b"bplist0") || is_xml_plist(bytes)
}

/// Keys of an INI-like text, lower-cased, in file order.
fn ini_keys(bytes: &[u8]) -> Vec<String> {
    let sample = probe_head(bytes);
    if sample.contains(&0) {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(sample);
    let mut keys = Vec::new();
    for line in text.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty()
            || line.starts_with(';')
            || line.starts_with('#')
            || line.starts_with('[')
        {
            continue;
        }
        if let Some((key, _)) = line.split_once('=') {
            let key = key.trim().to_ascii_lowercase();
            if !key.is_empty() {
                keys.push(key);
            }
        }
    }
    keys
}

/// Keys inside one `[Section]` of an INI-like text, lower-cased, in file
/// order.
fn ini_section_keys(bytes: &[u8], wanted: &str) -> Vec<String> {
    let sample = probe_head(bytes);
    if sample.contains(&0) {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(sample);
    let mut current = String::new();
    let mut keys = Vec::new();
    for line in text.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            current = name.trim().to_ascii_lowercase();
            continue;
        }
        if current == wanted
            && let Some((key, _)) = line.split_once('=')
        {
            let key = key.trim().to_ascii_lowercase();
            if !key.is_empty() {
                keys.push(key);
            }
        }
    }
    keys
}

// ---------------------------------------------------------------------------
// Cloud storage
// ---------------------------------------------------------------------------

fn cloud_extract(extract: &CloudExtract, listed_max: usize) -> String {
    let mut out = format!("Artifacts: {}\n", extract.artifacts.len());
    list(&mut out, &extract.artifacts, listed_max, |artifact| {
        let mut line = format!(
            "{}  {}  {}",
            artifact.provider.label(),
            artifact.kind.label(),
            single_line(&artifact.detail)
        );
        if let Some(account) = &artifact.account {
            let _ = write!(line, "  account={}", single_line(account));
        }
        if let Some(path) = &artifact.path {
            let _ = write!(line, "  path={}", single_line(path));
        }
        if let Some(timestamp) = artifact.timestamp {
            let _ = write!(line, "  time={timestamp}");
        }
        line
    });
    for warning in &extract.warnings {
        let _ = writeln!(out, "warning: {}", single_line(warning));
    }
    if extract.truncated {
        out.push_str("truncated\n");
    }
    out
}

fn is_dropbox_info(bytes: &[u8]) -> bool {
    let sample = probe_head(bytes);
    let trimmed = sample.trim_ascii_start();
    if trimmed.first() != Some(&b'{') {
        return false;
    }
    let has_account = contains_ci(sample, b"\"personal\"") || contains_ci(sample, b"\"business\"");
    let has_field = contains_ci(sample, b"\"path\"")
        || contains_ci(sample, b"\"host\"")
        || contains_ci(sample, b"\"host_id\"");
    has_account
        && has_field
        && DropboxInfo::parse(bytes).is_ok_and(|info| !info.accounts().is_empty())
}

fn dropbox_info(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let info = DropboxInfo::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Accounts: {}\n", info.accounts().len());
    out.push_str(&cloud_extract(&info.artifacts(), listed_max));
    Ok(out)
}

fn is_onedrive_config(bytes: &[u8]) -> bool {
    let sample = probe_head(bytes);
    if sample.trim_ascii_start().first() == Some(&b'{') {
        if sample.contains(&0) {
            return false;
        }
        let has_scope =
            contains_ci(sample, b"\"account\"") || contains_ci(sample, b"\"useremail\"");
        let has_marker = contains_ci(sample, b"\"email\"")
            || contains_ci(sample, b"\"cid\"")
            || contains_ci(sample, b"\"userfolder\"")
            || contains_ci(sample, b"\"syncroot\"")
            || contains_ci(sample, b"\"libraryfolder\"")
            || contains_ci(sample, b"\"clientpolicy\"");
        return has_scope && has_marker;
    }
    let keys = ini_keys(bytes);
    let markers = [
        "useremail",
        "userfolder",
        "syncrootpath",
        "libraryfolder",
        "clientpolicy",
    ];
    markers
        .iter()
        .filter(|marker| keys.iter().any(|key| key == *marker))
        .count()
        >= 2
}

fn onedrive_config(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let config = OnedriveConfig::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Entries: {}\n", config.entries().len());
    if let Some(account) = config.account() {
        let _ = writeln!(out, "Account: {}", single_line(&account));
    }
    out.push_str(&cloud_extract(&config.artifacts(), listed_max));
    Ok(out)
}

fn is_icloud_metadata(bytes: &[u8]) -> bool {
    if !is_plist(bytes) {
        return false;
    }
    let sample = probe_head(bytes);
    contains_ci(sample, b"com~apple~CloudDocs")
        || (contains_ci(sample, b"CloudDocs")
            && (contains_ci(sample, b"containerIdentifier") || contains_ci(sample, b"NSURL")))
}

fn icloud_metadata(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let metadata = IcloudMetadata::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Entries: {}\n", metadata.entries().len());
    if let Some(account) = metadata.account() {
        let _ = writeln!(out, "Account: {}", single_line(&account));
    }
    list(&mut out, metadata.entries(), listed_max, |entry| {
        format!(
            "{} = {}",
            single_line(&entry.key),
            single_line(&entry.value)
        )
    });
    if metadata.truncated() {
        out.push_str("truncated\n");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Docker
// ---------------------------------------------------------------------------

fn tar_octal(field: &[u8]) -> Option<usize> {
    let start = field
        .iter()
        .position(|&byte| byte != 0 && byte != b' ')
        .unwrap_or(field.len());
    let end = field
        .iter()
        .rposition(|&byte| byte != 0 && byte != b' ')
        .map_or(start, |index| index + 1);
    let digits = &field[start..end];
    let mut value = 0usize;
    for &byte in digits {
        if !(b'0'..=b'7').contains(&byte) {
            return None;
        }
        value = value
            .checked_mul(8)?
            .checked_add(usize::from(byte - b'0'))?;
    }
    Some(value)
}

/// The data of one member of a TAR archive, read from its headers without
/// copying earlier members.
fn tar_member_data<'a>(bytes: &'a [u8], wanted: &str, max_entries: usize) -> Option<&'a [u8]> {
    let mut offset = 0usize;
    let mut entries = 0usize;
    while offset + TAR_BLOCK <= bytes.len() && entries < max_entries {
        let header = &bytes[offset..offset + TAR_BLOCK];
        if header.iter().all(|&byte| byte == 0) {
            break;
        }
        if header.get(257..262) != Some(b"ustar".as_slice()) {
            break;
        }
        let size = tar_octal(&header[124..136])?;
        let typeflag = header[156];
        if !matches!(typeflag, b'x' | b'X' | b'g' | b'L' | b'K') {
            entries += 1;
            let name_end = header[..100]
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(100);
            if &header[..name_end] == wanted.as_bytes() {
                let start = offset.checked_add(TAR_BLOCK)?;
                let end = start.checked_add(size)?;
                return bytes.get(start..end);
            }
        }
        let padded = size
            .checked_add(TAR_BLOCK - 1)
            .map(|size| size / TAR_BLOCK * TAR_BLOCK)?;
        offset = offset.checked_add(TAR_BLOCK)?.checked_add(padded)?;
    }
    None
}

fn is_docker_image_tar(bytes: &[u8]) -> bool {
    if bytes.get(257..262) != Some(b"ustar".as_slice()) {
        return false;
    }
    if let Some(manifest) = tar_member_data(bytes, "manifest.json", 64) {
        let sample = &manifest[..manifest.len().min(PROBE_BYTES)];
        if sample.trim_ascii_start().first() == Some(&b'[')
            && contains_ci(sample, b"\"Config\"")
            && contains_ci(sample, b"\"Layers\"")
        {
            return true;
        }
    }
    if let Some(layout) = tar_member_data(bytes, "oci-layout", 64) {
        let sample = &layout[..layout.len().min(PROBE_BYTES)];
        let has_index = tar_member_data(bytes, "index.json", 64).is_some_and(|index| {
            contains_ci(&index[..index.len().min(PROBE_BYTES)], b"\"manifests\"")
        });
        if contains_ci(sample, b"imageLayoutVersion") && has_index {
            return true;
        }
    }
    false
}

fn docker_image_tar(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let root = DockerRoot::open_tar(bytes).map_err(|error| error.to_string())?;
    let images = root.images();
    let mut out = format!("Images: {}\n", images.len());
    list(&mut out, images, listed_max, |image| {
        let tags = if image.tags.is_empty() {
            "-".to_string()
        } else {
            single_line(&image.tags.join(", "))
        };
        format!(
            "{}  {}  {} layers",
            image.id,
            tags,
            root.layers(&image.id).len()
        )
    });
    Ok(out)
}

fn is_docker_repositories(bytes: &[u8]) -> bool {
    let sample = probe_head(bytes);
    if sample.trim_ascii_start().first() != Some(&b'{') {
        return false;
    }
    contains_ci(sample, b"\"Repositories\"")
        && Repositories::parse(bytes).is_some_and(|repositories| !repositories.is_empty())
}

fn docker_repositories(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let repositories =
        Repositories::parse(bytes).ok_or_else(|| "not a Docker repositories.json".to_string())?;
    let mut lines = Vec::new();
    for (repository, tags) in repositories.repos() {
        for (tag, id) in tags {
            lines.push(format!("{}:{}  {}", repository, tag, id));
        }
    }
    let mut out = format!("Repositories: {}\n", repositories.repos().len());
    list(&mut out, &lines, listed_max, |line| single_line(line));
    Ok(out)
}

// ---------------------------------------------------------------------------
// Mobile backups
// ---------------------------------------------------------------------------

fn android_backup(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let backup = AndroidBackup::parse(bytes).map_err(|error| error.to_string())?;
    let header = backup.header();
    let files = backup.files();
    let report = MobileReport::from_files(&files);
    let mut out = format!(
        "Version: {}\nCompressed: {}\nEncryption: {}\n\
         Files: {}  Bytes: {}  Contacts: {}  Messages: {}  Media: {}\nDomains:\n",
        header.version,
        header.compressed,
        header.encryption,
        report.files,
        report.bytes,
        report.contacts,
        report.messages,
        report.media
    );
    list(&mut out, &report.domains, listed_max, |domain| {
        format!(
            "{}: {} files, {} bytes (contacts {}, messages {}, media {})",
            single_line(&domain.domain),
            domain.files,
            domain.bytes,
            domain.contacts,
            domain.messages,
            domain.media
        )
    });
    out.push_str("Files:\n");
    list(&mut out, &files, listed_max, |file| {
        format!(
            "{}/{}  {} bytes{}",
            single_line(&file.domain),
            single_line(&file.path),
            file.size,
            if file.is_directory() {
                "  (directory)"
            } else {
                ""
            }
        )
    });
    Ok(out)
}

fn is_ios_manifest(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"SQLite format 3\0") {
        return false;
    }
    let sample = probe_head(bytes);
    let table = contains_ci(sample, b"TABLE Files") || contains_ci(sample, b"TABLE \"Files\"");
    table && contains_ci(sample, b"fileID") && contains_ci(sample, b"relativePath")
}

fn ios_manifest(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let manifest = IosManifest::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Entries: {}\n", manifest.len());
    list(&mut out, manifest.entries(), listed_max, |entry| {
        format!(
            "{}  {}  flags {}  {} bytes  id={}",
            single_line(&entry.domain),
            single_line(&entry.path),
            entry.flags,
            entry.size().unwrap_or(0),
            single_line(&entry.file_id)
        )
    });
    Ok(out)
}

fn is_ios_messages_db(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"SQLite format 3\0") {
        return false;
    }
    let Ok(database) = Sqlite::parse(bytes) else {
        return false;
    };
    let tables = database.tables();
    let Some(message) = tables
        .iter()
        .find(|table| table.name.eq_ignore_ascii_case("message"))
    else {
        return false;
    };
    if !tables
        .iter()
        .any(|table| table.name.eq_ignore_ascii_case("handle"))
    {
        return false;
    }
    let layout = message
        .sql
        .as_deref()
        .map(crate::sqlite::table_columns)
        .unwrap_or_default();
    ["text", "date", "is_from_me", "handle_id"]
        .iter()
        .all(|column| layout.iter().any(|name| name == column))
}

fn ios_messages(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let messages = IosMessages::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Messages: {}\n", messages.len());
    out.push_str("Conversations:\n");
    let counterparts = messages.counterparts();
    list(&mut out, &counterparts, listed_max, |(handle, count)| {
        format!("{}  {count} message(s)", single_line(handle))
    });
    if let Some((first, last)) = messages.date_range() {
        let _ = writeln!(out, "First: {first}\nLast: {last}");
    }
    Ok(out)
}

fn is_ios_voicemail_db(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"SQLite format 3\0") {
        return false;
    }
    let Ok(database) = Sqlite::parse(bytes) else {
        return false;
    };
    let tables = database.tables();
    let Some(voicemail) = tables
        .iter()
        .find(|table| table.name.eq_ignore_ascii_case("voicemail"))
    else {
        return false;
    };
    let layout = voicemail
        .sql
        .as_deref()
        .map(crate::sqlite::table_columns)
        .unwrap_or_default();
    ["date", "sender", "duration"]
        .iter()
        .all(|column| layout.iter().any(|name| name == column))
}

fn ios_voicemail(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let voicemails = IosVoicemails::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Voicemails: {}\n", voicemails.len());
    out.push_str("Callers:\n");
    let callers = voicemails.callers();
    list(&mut out, &callers, listed_max, |(caller, count)| {
        format!("{}  {count} voicemail(s)", single_line(caller))
    });
    if let Some((first, last)) = voicemails.date_range() {
        let _ = writeln!(out, "First: {first}\nLast: {last}");
    }
    out.push_str("Voicemails:\n");
    list(&mut out, voicemails.voicemails(), listed_max, |voicemail| {
        format!(
            "{}  {}  {}",
            voicemail
                .date_unix
                .map_or_else(|| "-".to_string(), |date| date.to_string()),
            single_line(&voicemail.caller()),
            voicemail
                .duration_seconds
                .map_or_else(|| "-".to_string(), |duration| format!("{duration} seconds"))
        )
    });
    Ok(out)
}

fn is_instagram_conversation(bytes: &[u8]) -> bool {
    let sample = probe_head(bytes);
    if sample.trim_ascii_start().first() != Some(&b'{') {
        return false;
    }
    contains_ci(sample, b"\"participants\"")
        && contains_ci(sample, b"\"messages\"")
        && InstagramConversation::parse(bytes).is_ok()
}

/// One message body on a single report line, cut at
/// [`MESSAGE_PREVIEW_MAX`] characters; an empty body reads as `-`.
fn message_preview(text: &str) -> String {
    let line = single_line(text);
    if line.is_empty() {
        return "-".to_string();
    }
    let mut preview: String = line.chars().take(MESSAGE_PREVIEW_MAX).collect();
    if line.chars().count() > MESSAGE_PREVIEW_MAX {
        preview.push('…');
    }
    preview
}

fn instagram_conversation(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let conversation = InstagramConversation::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Messages: {}\n", conversation.len());
    if let Some(title) = &conversation.title
        && !title.is_empty()
    {
        let _ = writeln!(out, "Title: {}", single_line(title));
    }
    out.push_str("Participants:\n");
    list(&mut out, &conversation.participants, listed_max, |name| {
        single_line(name)
    });
    if let Some((first, last)) = conversation.date_range() {
        let _ = writeln!(out, "First: {first}\nLast: {last}");
    }
    out.push_str("Messages:\n");
    list(&mut out, &conversation.messages, listed_max, |message| {
        format!(
            "{}  {}  {}",
            message
                .date_unix
                .map_or_else(|| "-".to_string(), |date| date.to_string()),
            single_line(&message.sender()),
            message_preview(&message.body_text())
        )
    });
    Ok(out)
}

fn is_instagram_profile(bytes: &[u8]) -> bool {
    let sample = probe_head(bytes);
    if sample.trim_ascii_start().first() != Some(&b'{') {
        return false;
    }
    (contains_ci(sample, b"\"profile_user\"")
        || contains_ci(sample, b"\"ig_profile_picture\"")
        || contains_ci(sample, b"\"profile_information\"")
        || (contains_ci(sample, b"\"string_map_data\"")
            && contains_ci(sample, b"\"media_map_data\"")))
        && InstagramProfile::parse(bytes).is_ok()
}

fn instagram_profile(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let profile = InstagramProfile::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = String::new();
    if let Some(username) = &profile.username
        && !username.is_empty()
    {
        let _ = writeln!(out, "Username: {}", single_line(username));
    }
    if let Some(name) = &profile.name
        && !name.is_empty()
    {
        let _ = writeln!(out, "Name: {}", single_line(name));
    }
    if let Some(bio) = &profile.bio
        && !bio.is_empty()
    {
        let _ = writeln!(out, "Bio: {}", single_line(bio));
    }
    if !profile.links.is_empty() {
        out.push_str("Links:\n");
        list(&mut out, &profile.links, listed_max, |link| {
            single_line(link)
        });
    }
    if let Some(photo) = &profile.profile_photo {
        match photo.creation_timestamp {
            Some(timestamp) => {
                let _ = writeln!(
                    out,
                    "Profile photo: {} ({timestamp})",
                    single_line(&photo.uri)
                );
            }
            None => {
                let _ = writeln!(out, "Profile photo: {}", single_line(&photo.uri));
            }
        }
    }
    if !profile.profile_photos.is_empty() {
        let _ = writeln!(out, "Profile photos: {}", profile.profile_photos.len());
        list(&mut out, &profile.profile_photos, listed_max, |photo| {
            format!(
                "{}  {}",
                photo
                    .creation_timestamp
                    .map_or_else(|| "-".to_string(), |timestamp| timestamp.to_string()),
                single_line(&photo.uri)
            )
        });
    }
    Ok(out)
}

fn is_ios_backup_manifest(bytes: &[u8]) -> bool {
    if !is_plist(bytes) {
        return false;
    }
    let sample = probe_head(bytes);
    let has_identifier =
        contains_ci(sample, b"Target Identifier") || contains_ci(sample, b"Unique Identifier");
    let has_metadata = contains_ci(sample, b"Product Version")
        || contains_ci(sample, b"Device Name")
        || contains_ci(sample, b"IsEncrypted");
    has_identifier && has_metadata
}

fn ios_backup_manifest(bytes: &[u8], _: usize) -> Result<String, String> {
    let info = IosBackupInfo::parse(bytes, None, None).map_err(|error| error.to_string())?;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Device name: {}",
        single_line(info.device_name.as_deref().unwrap_or("-"))
    );
    let _ = writeln!(
        out,
        "Product version: {}",
        single_line(info.product_version.as_deref().unwrap_or("-"))
    );
    let _ = writeln!(
        out,
        "Build version: {}",
        single_line(info.build_version.as_deref().unwrap_or("-"))
    );
    let _ = writeln!(
        out,
        "UDID: {}",
        single_line(info.udid.as_deref().unwrap_or("-"))
    );
    let _ = writeln!(
        out,
        "Serial number: {}",
        single_line(info.serial_number.as_deref().unwrap_or("-"))
    );
    let _ = writeln!(
        out,
        "Phone number: {}",
        single_line(info.phone_number.as_deref().unwrap_or("-"))
    );
    let _ = writeln!(out, "Passcode set: {}", info.passcode_set);
    let _ = writeln!(out, "Encrypted: {}", info.encrypted);
    if let Some(date) = info.last_backup_date {
        let _ = writeln!(out, "Last backup date: {date}");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Registry hive and transaction log
// ---------------------------------------------------------------------------

fn is_registry_log(bytes: &[u8]) -> bool {
    bytes.starts_with(b"regf") && bytes.get(0x1C..0x20) == Some(&REGISTRY_LOG_FILE_TYPE[..])
}

fn registry_log(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let log = RegistryLog::parse(bytes).map_err(|error| error.to_string())?;
    let header = &log.header;
    let mut out = format!(
        "Sequence: {} / {}\nVersion: {}.{}\nHive bins size: {}\nEntries: {}\n",
        header.sequence1,
        header.sequence2,
        header.major_version,
        header.minor_version,
        header.hive_bins_size,
        log.entries.len()
    );
    list(&mut out, &log.entries, listed_max, |entry| {
        format!(
            "sequence {}  flags 0x{:08x}  {} pages{}",
            entry.sequence_number,
            entry.flags,
            entry.pages.len(),
            if entry.hashes_ok() {
                ""
            } else {
                "  (hash mismatch)"
            }
        )
    });
    for warning in &log.warnings {
        let _ = writeln!(out, "warning: {}", single_line(warning));
    }
    Ok(out)
}

fn zip_archive(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let archive = ZipArchive::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Entries: {}\n", archive.entries().len());
    list(&mut out, archive.entries(), listed_max, |entry| {
        format!("{} ({} bytes)", entry.name, entry.uncompressed_size)
    });
    Ok(out)
}

fn evtx_log(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let log = Evtx::parse(bytes).map_err(|error| error.to_string())?;
    let records = log.records();
    let mut out = format!(
        "Chunks: {}\nRecords: {}\n",
        log.chunks().len(),
        records.len()
    );
    list(&mut out, &records, listed_max, |record| {
        format!(
            "{} {}",
            record
                .event_id
                .map_or_else(|| "no event id".to_string(), |id| id.to_string()),
            record.provider.clone().unwrap_or_default()
        )
    });
    Ok(out)
}

fn evt_log(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let log = parse_evt(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Records: {}\n", log.records.len());
    for warning in &log.warnings {
        let _ = writeln!(out, "warning: {warning}");
    }
    list(&mut out, &log.records, listed_max, |record| {
        format!("record {}", record.record_number)
    });
    Ok(out)
}

fn pdf_document(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let pdf = Pdf::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!(
        "Version: {}\nPages: {}\nObjects: {}\nEncrypted: {}\nLinearized: {}\nEmbedded files: {}\nWarnings: {}\n",
        pdf.version(),
        pdf.page_count(),
        pdf.objects().len(),
        pdf.is_encrypted(),
        pdf.is_linearized(),
        pdf.embedded_files().len(),
        pdf.warnings().len()
    );
    list(&mut out, pdf.objects(), listed_max, |object| {
        format!(
            "{} {}: {}",
            object.number,
            object.generation,
            object.summary()
        )
    });
    Ok(out)
}

fn tar_archive(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let archive = TarArchive::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!(
        "Kind: {}\nEntries: {}\n",
        archive.kind(),
        archive.entries().len()
    );
    for warning in archive.warnings() {
        let _ = writeln!(out, "warning: {warning}");
    }
    list(&mut out, archive.entries(), listed_max, |entry| {
        format!("{} ({} bytes)", entry.path, entry.size)
    });
    Ok(out)
}

fn ar_archive(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let archive = ArArchive::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!("Members: {}\n", archive.members.len());
    list(&mut out, &archive.members, listed_max, |member| {
        format!("{} ({} bytes)", member.name, member.data.len())
    });
    Ok(out)
}

fn elf_object(bytes: &[u8], _: usize) -> Result<String, String> {
    let elf = Elf::parse(bytes).map_err(|error| error.to_string())?;
    Ok(format!(
        "Class: {}\nType: {}\nMachine: {}\nEntry: {:#x}\nSections: {}\nProgram headers: {}",
        elf.class_name(),
        elf.file_type_name(),
        elf.machine_name(),
        elf.entry(),
        elf.sections().len(),
        elf.program_header_count()
    ))
}

fn pe_object(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let pe = Pe::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!(
        "Machine: {}\nSubsystem: {}\nEntry point: {:#x}\nSections: {}\nImports: {}\nExports: {}",
        pe.machine_name(),
        pe.subsystem_name(),
        pe.entry_point(),
        pe.sections().len(),
        pe.imports().len(),
        pe.exports().len()
    );
    list(&mut out, pe.sections(), listed_max, |section| {
        section.name.clone()
    });
    Ok(out)
}

fn macho_object(bytes: &[u8], _: usize) -> Result<String, String> {
    let macho = ThinMachO::parse(bytes).map_err(|error| error.to_string())?;
    Ok(format!(
        "CPU: {}\n64-bit: {}\nLoad commands: {}\nSegments: {}\nSections: {}",
        macho.cpu_name(),
        macho.is_64(),
        macho.commands().len(),
        macho.segments().len(),
        macho.sections().len()
    ))
}

fn esedb_database(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let db = EseDb::parse(bytes).map_err(|error| error.to_string())?;
    let tables = db.tables();
    let mut out = format!("Tables: {}\n", tables.len());
    list(&mut out, &tables, listed_max, |table| {
        format!("{} ({} columns)", table.name, table.columns.len())
    });
    Ok(out)
}

fn disk_image(bytes: &[u8], _: usize) -> Result<String, String> {
    Ok(format!("Size: {} bytes\n", bytes.len()))
}

fn registry_hive(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let hive = RegistryHive::parse(bytes).map_err(|error| error.to_string())?;
    let options = ReportOptions {
        max_rows: Some(listed_max),
        ..ReportOptions::default()
    };
    let report = RegistryReport::from_hive(&hive, options);
    let mut out = String::new();
    for warning in &hive.warnings {
        let _ = writeln!(out, "warning: {}", single_line(warning));
    }
    let _ = writeln!(out, "Hive bins: {}", hive.hbins.len());
    out.push_str(&report.to_text());
    Ok(out)
}

// ---------------------------------------------------------------------------
// KAPE definitions
// ---------------------------------------------------------------------------

fn is_kape_target(bytes: &[u8]) -> bool {
    let keys = ini_section_keys(bytes, "target");
    keys.iter().any(|key| key == "paths")
        && (keys.iter().any(|key| key == "filemask") || keys.iter().any(|key| key == "recursive"))
}

fn kape_target(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    let target = TargetDefinition::parse("", text).map_err(|error| error.to_string())?;
    let mut out = String::new();
    if !target.description.is_empty() {
        let _ = writeln!(out, "Description: {}", single_line(&target.description));
    }
    if !target.author.is_empty() {
        let _ = writeln!(out, "Author: {}", single_line(&target.author));
    }
    if !target.category.is_empty() {
        let _ = writeln!(out, "Category: {}", single_line(&target.category));
    }
    let _ = writeln!(out, "Recursive: {}", target.recursive);
    let _ = writeln!(out, "Paths: {}", target.paths.len());
    list(&mut out, &target.paths, listed_max, |path| {
        single_line(path)
    });
    let _ = writeln!(out, "File masks: {}", target.file_masks.len());
    list(&mut out, &target.file_masks, listed_max, |mask| {
        single_line(mask)
    });
    if !target.comment.is_empty() {
        let _ = writeln!(out, "Comment: {}", single_line(&target.comment));
    }
    Ok(out)
}

fn is_kape_module(bytes: &[u8]) -> bool {
    let keys = ini_section_keys(bytes, "module");
    keys.iter().any(|key| key == "binaries") || keys.iter().any(|key| key == "cmdline")
}

fn kape_module(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    let module = ModuleDefinition::parse("", text).map_err(|error| error.to_string())?;
    let mut out = String::new();
    if !module.description.is_empty() {
        let _ = writeln!(out, "Description: {}", single_line(&module.description));
    }
    if !module.author.is_empty() {
        let _ = writeln!(out, "Author: {}", single_line(&module.author));
    }
    if !module.category.is_empty() {
        let _ = writeln!(out, "Category: {}", single_line(&module.category));
    }
    let _ = writeln!(out, "Binaries: {}", module.binaries.len());
    list(&mut out, &module.binaries, listed_max, |binary| {
        single_line(binary)
    });
    if !module.cmdline.is_empty() {
        let _ = writeln!(out, "Cmdline: {}", single_line(&module.cmdline));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// EXIF metadata
// ---------------------------------------------------------------------------

fn is_tiff_header(bytes: &[u8]) -> bool {
    bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*")
}

fn is_heif(bytes: &[u8]) -> bool {
    bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && matches!(
            &bytes[8..12],
            b"heic"
                | b"heix"
                | b"hevc"
                | b"hevx"
                | b"heim"
                | b"heis"
                | b"mif1"
                | b"msf1"
                | b"avif"
                | b"avis"
        )
}

fn jpeg_has_exif(bytes: &[u8]) -> bool {
    let mut pos = 2usize;
    while pos < bytes.len() {
        if bytes[pos] != 0xFF {
            return false;
        }
        while bytes.get(pos) == Some(&0xFF) {
            pos += 1;
        }
        let Some(&marker) = bytes.get(pos) else {
            return false;
        };
        pos += 1;
        match marker {
            0x00 | 0x01 | 0xD0..=0xD7 => continue,
            0xD9 | 0xDA => return false,
            _ => {}
        }
        let length = match bytes.get(pos..pos.saturating_add(2)) {
            Some(&[a, b]) => usize::from(u16::from_be_bytes([a, b])),
            _ => return false,
        };
        if length < 2 {
            return false;
        }
        let Some(end) = pos.checked_add(length) else {
            return false;
        };
        let Some(payload) = bytes.get(pos + 2..end) else {
            return false;
        };
        if marker == 0xE1 && payload.starts_with(EXIF_PREFIX) {
            return true;
        }
        pos = end;
    }
    false
}

fn png_has_exif(bytes: &[u8]) -> bool {
    let mut pos = PNG_SIGNATURE.len();
    loop {
        let Some(header) = bytes.get(pos..pos.saturating_add(8)) else {
            return false;
        };
        let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let kind = &header[4..8];
        let Some(data_end) = pos
            .checked_add(8)
            .and_then(|start| start.checked_add(length))
        else {
            return false;
        };
        let Some(chunk_end) = data_end.checked_add(4) else {
            return false;
        };
        if chunk_end > bytes.len() {
            return false;
        }
        if kind == b"eXIf" {
            return true;
        }
        if kind == b"IEND" {
            return false;
        }
        pos = chunk_end;
    }
}

fn webp_has_exif(bytes: &[u8]) -> bool {
    let mut pos = 12usize;
    while pos + 8 <= bytes.len() {
        let kind = &bytes[pos..pos + 4];
        let size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let Some(data_end) = pos.checked_add(8).and_then(|start| start.checked_add(size)) else {
            return false;
        };
        if data_end > bytes.len() {
            return false;
        }
        if kind == b"EXIF" {
            return true;
        }
        let Some(padded) = size.checked_add(size & 1) else {
            return false;
        };
        let Some(next) = pos
            .checked_add(8)
            .and_then(|start| start.checked_add(padded))
        else {
            return false;
        };
        pos = next;
    }
    false
}

fn is_pe(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"MZ") || bytes.len() < 0x40 {
        return false;
    }
    let pe_offset = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]);
    bytes
        .get(pe_offset as usize..pe_offset as usize + 4)
        .is_some_and(|sig| sig == b"PE\x00\x00")
}

fn is_tar(bytes: &[u8]) -> bool {
    bytes.len() >= TAR_BLOCK + 8
        && (&bytes[257..262] == b"ustar"
            || matches!(&bytes[..6], b"070701" | b"070702" | b"070707"))
}

fn is_legacy_evt(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[4..8] == b"LfLe"
}

fn is_vhd(bytes: &[u8]) -> bool {
    bytes.len() >= 512 + 8 && &bytes[512..520] == b"conectix"
}

fn is_esedb(bytes: &[u8]) -> bool {
    // Signature at offset 4, format version 0x620 at 8 and a page size
    // at 236: the page-size check keeps formats whose bytes at offset 4
    // coincide with the signature (WMI repositories) out of this probe.
    bytes.len() >= 240
        && bytes[4..8] == [0xEF, 0xCD, 0xAB, 0x89]
        && u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) == 0x620
        && matches!(
            u32::from_le_bytes([bytes[236], bytes[237], bytes[238], bytes[239]]),
            2048 | 4096 | 8192 | 16384 | 32768
        )
}

fn is_exif(bytes: &[u8]) -> bool {
    if is_tiff_header(bytes) {
        return true;
    }
    if bytes.starts_with(&[0xFF, 0xD8]) {
        return jpeg_has_exif(bytes);
    }
    if bytes.starts_with(PNG_SIGNATURE) {
        return png_has_exif(bytes);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return webp_has_exif(bytes);
    }
    is_heif(bytes) && Exif::parse(bytes).is_ok()
}

fn exif_metadata(bytes: &[u8], listed_max: usize) -> Result<String, String> {
    let exif = Exif::parse(bytes).map_err(|error| error.to_string())?;
    let mut out = format!(
        "Container: {}\nTags: {}\n",
        exif.container().name(),
        exif.tags().len()
    );
    if let Some(model) = exif.camera_model() {
        let _ = writeln!(out, "Camera model: {}", single_line(model));
    }
    if let Some(date) = exif.date_time_original() {
        let _ = writeln!(out, "Date/time: {}", single_line(date));
    }
    if let Some(gps) = exif.gps() {
        let _ = writeln!(out, "GPS: {}", single_line(&gps.format()));
    }
    list(&mut out, exif.tags(), listed_max, |tag| {
        format!(
            "{}  {} = {}",
            tag.ifd.name(),
            tag.name,
            single_line(&tag.value)
        )
    });
    if let Some(thumbnail) = exif.thumbnail() {
        let _ = writeln!(out, "Thumbnail: {} bytes", thumbnail.len());
    }
    if let Some(maker_note) = exif.maker_note() {
        let _ = writeln!(
            out,
            "Maker note: {}  {} bytes",
            maker_note.maker.name(),
            maker_note.length
        );
    }
    for summary in exif.maker_note_summary() {
        let _ = writeln!(
            out,
            "Maker note entries: {} {}",
            summary.vendor.name(),
            summary.entries
        );
    }
    if let Some(xmp) = exif.xmp() {
        let _ = writeln!(out, "XMP: {} bytes", xmp.len());
    }
    if let Some(iptc) = exif.iptc() {
        let _ = writeln!(out, "IPTC datasets: {}", iptc.datasets().len());
        list(&mut out, iptc.datasets(), listed_max, |dataset| {
            format!("{} = {}", dataset.name, single_line(&dataset.value))
        });
    }
    Ok(out)
}
