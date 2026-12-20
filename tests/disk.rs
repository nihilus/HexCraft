//! Tests for read-only sector access, using regular files as disk images.

use std::path::{Path, PathBuf};

use hexcraft::disk::{DiskSource, MAX_READ_BYTES};

/// A path under the system temp directory, removed on drop.
struct TempPath {
    path: PathBuf,
}

impl TempPath {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-disk-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&path);
        Self { path }
    }

    fn with_bytes(name: &str, bytes: &[u8]) -> Self {
        let temp = Self::new(name);
        std::fs::write(&temp.path, bytes).unwrap();
        temp
    }

    fn sparse(name: &str, len: u64) -> Self {
        let temp = Self::new(name);
        let file = std::fs::File::create(&temp.path).unwrap();
        file.set_len(len).unwrap();
        temp
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.path);
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn opens_a_regular_image_and_reads_sectors() {
    let bytes = pattern(3 * 512 + 100);
    let image = TempPath::with_bytes("regular-image", &bytes);
    let mut source = DiskSource::open(image.path()).unwrap();

    assert!(!source.is_device());
    assert!(!source.media_read_only());
    assert_eq!(source.path(), image.path());
    assert_eq!(source.sector_size(), 512);
    assert_eq!(source.physical_sector_size(), 512);
    assert_eq!(source.size_bytes(), Some(bytes.len() as u64));
    assert_eq!(source.sector_count(), Some(4)); // three full sectors and a tail

    let mut buf = [0u8; 16];
    assert_eq!(source.read_at(0, &mut buf).unwrap(), 16);
    assert_eq!(buf, bytes[..16]);

    let mut buf = [0u8; 32];
    assert_eq!(source.read_at(612, &mut buf).unwrap(), 32);
    assert_eq!(buf, bytes[612..644]);

    let mut sector = [0u8; 512];
    assert_eq!(source.read_sector(2, &mut sector).unwrap(), 512);
    assert_eq!(sector, bytes[1024..1536]);
}

#[test]
fn explicit_sector_size_models_a_4k_image() {
    let bytes = pattern(2 * 4096 + 7);
    let image = TempPath::with_bytes("4k-image", &bytes);
    let mut source = DiskSource::open_with_sector_size(image.path(), 4096).unwrap();

    assert_eq!(source.sector_size(), 4096);
    assert_eq!(source.physical_sector_size(), 4096);
    assert_eq!(source.sector_count(), Some(3));

    let sectors = source.sector_view(0, 10);
    assert_eq!(sectors.len(), 3);
    assert_eq!(sectors[0].number, 0);
    assert_eq!(sectors[0].bytes, 0..4096);
    assert_eq!(sectors[1].number, 1);
    assert_eq!(sectors[1].bytes, 4096..8192);
    assert_eq!(sectors[2].number, 2);
    assert_eq!(sectors[2].bytes, 8192..8199);

    let mut buf = [0u8; 4096];
    assert_eq!(source.read_sector(1, &mut buf).unwrap(), 4096);
    assert_eq!(buf, bytes[4096..8192]);
}

#[test]
fn reads_are_short_at_the_end_and_zero_past_it() {
    let image = TempPath::with_bytes("short-reads", &[0xAB; 1000]);
    let mut source = DiskSource::open(image.path()).unwrap();

    let mut buf = [0u8; 2048];
    assert_eq!(source.read_at(0, &mut buf).unwrap(), 1000);
    assert!(buf[..1000].iter().all(|&byte| byte == 0xAB));

    let mut buf = [0u8; 64];
    assert_eq!(source.read_at(990, &mut buf).unwrap(), 10);
    assert!(buf[..10].iter().all(|&byte| byte == 0xAB));

    assert_eq!(source.read_at(1000, &mut buf).unwrap(), 0);
    assert_eq!(source.read_at(u64::MAX, &mut buf).unwrap(), 0);
    assert_eq!(source.read_at(u64::MAX - 8, &mut buf).unwrap(), 0);
}

#[test]
fn one_read_is_capped() {
    let image = TempPath::sparse("capped-read", MAX_READ_BYTES as u64 + 1);
    let mut source = DiskSource::open(image.path()).unwrap();

    let mut buf = vec![0u8; MAX_READ_BYTES + 64];
    assert_eq!(source.read_at(0, &mut buf).unwrap(), MAX_READ_BYTES);

    let mut tail = [0u8; 8];
    assert_eq!(source.read_at(MAX_READ_BYTES as u64, &mut tail).unwrap(), 1);
}

#[test]
fn sector_view_clamps_to_the_source() {
    let image = TempPath::with_bytes("sector-view", &[0u8; 1000]);
    let source = DiskSource::open(image.path()).unwrap();

    let all = source.sector_view(0, u64::MAX);
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].bytes, 0..512);
    assert_eq!(all[1].bytes, 512..1000);

    let last = source.sector_view(1, 5);
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].number, 1);
    assert_eq!(last[0].bytes, 512..1000);

    assert!(source.sector_view(2, 5).is_empty());
    assert!(source.sector_view(u64::MAX, 5).is_empty());
}

#[test]
fn rejects_directories() {
    let dir = TempPath::new("directory");
    std::fs::create_dir(dir.path()).unwrap();
    let error = DiskSource::open(dir.path()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[cfg(unix)]
#[test]
fn rejects_fifos() {
    let fifo = TempPath::new("fifo");
    let Ok(status) = std::process::Command::new("mkfifo")
        .arg(fifo.path())
        .status()
    else {
        return; // mkfifo is not available here
    };
    if !status.success() {
        return;
    }
    let error = DiskSource::open(fifo.path()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[cfg(unix)]
#[test]
fn rejects_sockets() {
    use std::os::unix::net::UnixListener;
    let socket = TempPath::new("socket");
    let listener = UnixListener::bind(socket.path()).unwrap();
    let error = DiskSource::open(socket.path()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    drop(listener);
}

#[cfg(unix)]
#[test]
fn character_device_reports_no_size_and_bounds_reads() {
    use std::os::unix::fs::FileTypeExt;
    let path = Path::new("/dev/null");
    let is_char = std::fs::metadata(path)
        .map(|meta| meta.file_type().is_char_device())
        .unwrap_or(false);
    if !is_char {
        return;
    }
    let mut source = DiskSource::open(path).unwrap();
    assert!(source.is_device());
    assert_eq!(source.size_bytes(), None);
    assert_eq!(source.sector_count(), None);
    assert_eq!(source.sector_view(0, 3).len(), 3);

    let mut buf = [0u8; 16];
    assert_eq!(source.read_at(0, &mut buf).unwrap(), 0);
    let error = source.read_at(u64::MAX, &mut buf).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    // An unsized source cannot be seeked from its end.
    use std::io::Seek;
    let error = source.seek(std::io::SeekFrom::End(0)).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn missing_path_and_zero_sector_size_are_errors() {
    let missing = TempPath::new("missing");
    let error = DiskSource::open(missing.path()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);

    let image = TempPath::with_bytes("zero-sector", b"xyz");
    let error = DiskSource::open_with_sector_size(image.path(), 0).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn identify_hpa_dco_detects_active_hpa() {
    let mut id = vec![0u8; 512];
    // word 82: HPA supported (bit 10)
    id[82 * 2..82 * 2 + 2].copy_from_slice(&(1u16 << 10).to_le_bytes());
    // word 83: LBA48 supported (bit 10)
    id[83 * 2..83 * 2 + 2].copy_from_slice(&(1u16 << 10).to_le_bytes());
    // word 86: HPA enabled (bit 10)
    id[86 * 2..86 * 2 + 2].copy_from_slice(&(1u16 << 10).to_le_bytes());
    // word 60-61: user max 28-bit = 1000
    id[60 * 2..60 * 2 + 2].copy_from_slice(&1000u16.to_le_bytes());
    id[61 * 2..61 * 2 + 2].copy_from_slice(&0u16.to_le_bytes());
    // word 100-103: user max 48-bit = 1000
    id[100 * 2..100 * 2 + 2].copy_from_slice(&1000u16.to_le_bytes());

    let info = hexcraft::disk::parse_identify_hpa_dco(&id, Some(1200), None).unwrap();
    assert!(info.hpa_supported);
    assert!(info.hpa_enabled);
    assert!(info.hpa_active());
    assert_eq!(info.user_max_lba, 1000);
    assert_eq!(info.native_max_lba, Some(1200));
    assert_eq!(info.hpa_hidden_sectors(), 200);
    assert!(!info.dco_active());
}

#[test]
fn identify_hpa_dco_detects_dco() {
    let mut id = vec![0u8; 512];
    id[82 * 2..82 * 2 + 2].copy_from_slice(&(1u16 << 10).to_le_bytes());
    id[83 * 2..83 * 2 + 2].copy_from_slice(&(1u16 << 10).to_le_bytes());
    id[86 * 2..86 * 2 + 2].copy_from_slice(&(1u16 << 10).to_le_bytes());
    id[60 * 2..60 * 2 + 2].copy_from_slice(&1000u16.to_le_bytes());
    let info = hexcraft::disk::parse_identify_hpa_dco(&id, Some(2000), Some(1500)).unwrap();
    assert!(info.hpa_active());
    assert!(info.dco_active());
    assert_eq!(info.dco_hidden_sectors(), 500);
}

#[test]
fn identify_rejects_short_buffer() {
    assert!(hexcraft::disk::parse_identify_hpa_dco(&[0u8; 100], None, None).is_none());
}

#[test]
fn ata_cdbs_have_expected_opcodes() {
    let id = hexcraft::disk::ata_identify_cdb();
    assert_eq!(id[0], 0x85);
    assert_eq!(id[14], 0xEC);
    let rnmax = hexcraft::disk::ata_read_native_max_cdb(false);
    assert_eq!(rnmax[14], 0xF8);
    let rnmax_ext = hexcraft::disk::ata_read_native_max_cdb(true);
    assert_eq!(rnmax_ext[14], 0x27);
}

/// Write a little-endian 32-bit value into identify words `word..word+2`.
fn write_u32_words(id: &mut [u8], word: usize, value: u32) {
    id[word * 2..word * 2 + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn identify_parses_dco_support() {
    let mut id = vec![0u8; 512];
    // word 83 bit 11: DCO feature set supported
    id[83 * 2..83 * 2 + 2].copy_from_slice(&(1u16 << 11).to_le_bytes());
    let info = hexcraft::disk::parse_identify_hpa_dco(&id, None, None).unwrap();
    assert!(info.dco_supported);
    assert!(!info.hpa_supported);

    let info = hexcraft::disk::parse_identify_hpa_dco(&[0u8; 512], None, None).unwrap();
    assert!(!info.dco_supported);
}

#[test]
fn set_max_address_taskfile_encodes_28_bit_lba() {
    let lba = 0x0ABC_DEF0u64;
    let taskfile = hexcraft::disk::ata_set_max_address_taskfile(lba, false).unwrap();
    assert_eq!(taskfile.command, 0xF9); // SET MAX ADDRESS
    assert!(!taskfile.extended);
    assert_eq!(taskfile.lba_low, 0xF0);
    assert_eq!(taskfile.lba_mid, 0xDE);
    assert_eq!(taskfile.lba_high, 0xBC);
    assert_eq!(taskfile.device & 0x0F, 0x0A); // LBA bits 24-27
    assert_eq!(taskfile.device & 0x40, 0x40); // LBA addressing
    assert_eq!(taskfile.sector_count, 0); // temporary limit
    assert_eq!(taskfile.lba(), lba);
}

#[test]
fn set_max_address_taskfile_encodes_48_bit_lba() {
    let lba = 0x1234_5678_9ABCu64;
    let taskfile = hexcraft::disk::ata_set_max_address_taskfile(lba, true).unwrap();
    assert_eq!(taskfile.command, 0x37); // SET MAX ADDRESS EXT
    assert!(taskfile.extended);
    assert_eq!(taskfile.lba_low, 0xBC);
    assert_eq!(taskfile.lba_mid, 0x9A);
    assert_eq!(taskfile.lba_high, 0x78);
    assert_eq!(taskfile.lba_low_ext, 0x56);
    assert_eq!(taskfile.lba_mid_ext, 0x34);
    assert_eq!(taskfile.lba_high_ext, 0x12);
    assert_eq!(taskfile.device, 0x40);
    assert_eq!(taskfile.lba(), lba);
}

#[test]
fn set_max_address_rejects_lbas_that_do_not_fit() {
    assert!(hexcraft::disk::ata_set_max_address_taskfile((1 << 28) - 1, false).is_some());
    assert!(hexcraft::disk::ata_set_max_address_taskfile(1 << 28, false).is_none());
    assert!(hexcraft::disk::ata_set_max_address_taskfile(u64::MAX, false).is_none());

    assert!(hexcraft::disk::ata_set_max_address_taskfile((1 << 48) - 1, true).is_some());
    assert!(hexcraft::disk::ata_set_max_address_taskfile(1 << 48, true).is_none());
    assert!(hexcraft::disk::ata_set_max_address_taskfile(u64::MAX, true).is_none());
}

#[test]
fn set_max_address_cdb_carries_the_taskfile() {
    let lba = 0x1234_5678_9ABCu64;
    let cdb = hexcraft::disk::ata_set_max_address_cdb(lba, true).unwrap();
    assert_eq!(cdb[0], 0x85);
    assert_eq!(cdb[1], (3 << 1) | 1); // non-data, EXTEND
    assert_eq!(cdb[2], 0); // no data phase
    assert_eq!(cdb[7], 0x56); // LBA 31:24
    assert_eq!(cdb[8], 0xBC); // LBA 7:0
    assert_eq!(cdb[9], 0x34); // LBA 39:32
    assert_eq!(cdb[10], 0x9A); // LBA 15:8
    assert_eq!(cdb[11], 0x12); // LBA 47:40
    assert_eq!(cdb[12], 0x78); // LBA 23:16
    assert_eq!(cdb[13], 0x40);
    assert_eq!(cdb[14], 0x37);

    let cdb = hexcraft::disk::ata_set_max_address_cdb(0x0ABC_DEF0, false).unwrap();
    assert_eq!(cdb[1], 3 << 1); // non-data, no EXTEND
    assert_eq!(cdb[7], 0); // no extended registers for a 28-bit command
    assert_eq!(cdb[8], 0xF0);
    assert_eq!(cdb[10], 0xDE);
    assert_eq!(cdb[12], 0xBC);
    assert_eq!(cdb[13], 0x4A);
    assert_eq!(cdb[14], 0xF9);
    assert!(hexcraft::disk::ata_set_max_address_cdb(1 << 28, false).is_none());
}

#[test]
fn dco_taskfiles_and_cdbs_select_the_subcommand() {
    let restore = hexcraft::disk::ata_dco_restore_taskfile();
    assert_eq!(restore.command, 0xB1); // DEVICE CONFIGURATION
    assert_eq!(restore.features, 0xC0); // RESTORE
    assert_eq!(restore.lba(), 0);
    assert_eq!(restore.sector_count, 0);
    assert_eq!(restore.device, 0);

    let freeze = hexcraft::disk::ata_dco_freeze_lock_taskfile();
    assert_eq!(freeze.command, 0xB1);
    assert_eq!(freeze.features, 0xC1); // FREEZE LOCK

    let cdb = hexcraft::disk::ata_dco_restore_cdb();
    assert_eq!(cdb[0], 0x85);
    assert_eq!(cdb[1], 3 << 1); // non-data
    assert_eq!(cdb[2], 0);
    assert_eq!(cdb[4], 0xC0);
    assert_eq!(cdb[14], 0xB1);

    let cdb = hexcraft::disk::ata_dco_freeze_lock_cdb();
    assert_eq!(cdb[4], 0xC1);
    assert_eq!(cdb[14], 0xB1);
}

/// Descriptor-format sense data with one ATA status return descriptor.
fn sense_with_ata_descriptor(payload: &[u8; 12]) -> Vec<u8> {
    let mut sense = vec![0u8; 8 + 2 + 12];
    sense[0] = 0x72; // current, descriptor format
    sense[1] = 0x01; // recovered error
    sense[2] = 0x1D;
    sense[7] = (2 + 12) as u8; // additional sense length
    sense[8] = 0x09; // ATA status return descriptor
    sense[9] = 12;
    sense[10..22].copy_from_slice(payload);
    sense
}

#[test]
fn status_return_descriptor_is_parsed() {
    let mut payload = [0u8; 12];
    payload[0] = 0x01; // extended
    payload[4] = 0x56;
    payload[5] = 0xBC;
    payload[6] = 0x34;
    payload[7] = 0x9A;
    payload[8] = 0x12;
    payload[9] = 0x78;
    payload[10] = 0x40;
    payload[11] = 0x50; // status: ready
    let taskfile =
        hexcraft::disk::AtaTaskfile::from_status_return(&sense_with_ata_descriptor(&payload))
            .unwrap();
    assert!(taskfile.extended);
    assert_eq!(taskfile.command, 0x50);
    assert_eq!(taskfile.lba(), 0x1234_5678_9ABC);

    // A 28-bit status return takes LBA 27:24 from the device register.
    let mut payload = [0u8; 12];
    payload[5] = 0xF0;
    payload[7] = 0xDE;
    payload[9] = 0xBC;
    payload[10] = 0x4A;
    payload[11] = 0x50;
    let taskfile =
        hexcraft::disk::AtaTaskfile::from_status_return(&sense_with_ata_descriptor(&payload))
            .unwrap();
    assert!(!taskfile.extended);
    assert_eq!(taskfile.lba(), 0x0ABC_DEF0);

    // Fixed-format or empty sense data holds no ATA descriptor.
    assert!(hexcraft::disk::AtaTaskfile::from_status_return(&[]).is_none());
    assert!(hexcraft::disk::AtaTaskfile::from_status_return(&[0x70; 18]).is_none());
}

#[test]
fn native_max_cdb_is_a_non_data_command() {
    let cdb = hexcraft::disk::ata_read_native_max_cdb(false);
    assert_eq!(cdb[1], 3 << 1); // non-data
    assert_eq!(cdb[2], 0x20); // CK_COND to read the registers back
    assert_eq!(cdb[13], 0x40);
    assert_eq!(cdb[14], 0xF8);

    let cdb = hexcraft::disk::ata_read_native_max_cdb(true);
    assert_eq!(cdb[1], (3 << 1) | 1); // 48-bit: EXTEND set
    assert_eq!(cdb[14], 0x27);
}

#[test]
fn identify_cdb_is_a_one_sector_pio_read() {
    let cdb = hexcraft::disk::ata_identify_cdb();
    assert_eq!(cdb[1], 4 << 1); // PIO data-in
    assert_eq!(cdb[2] & 0x03, 0x02); // transfer length in the sector count
    assert_eq!(cdb[2] & 0x08, 0x08); // from the device
    assert_eq!(cdb[6], 1); // one sector
}

#[test]
fn audit_summarises_hpa_and_dco() {
    let mut id = vec![0u8; 512];
    id[82 * 2..82 * 2 + 2].copy_from_slice(&(1u16 << 10).to_le_bytes()); // HPA
    id[83 * 2..83 * 2 + 2].copy_from_slice(&((1u16 << 10) | (1u16 << 11)).to_le_bytes());
    id[86 * 2..86 * 2 + 2].copy_from_slice(&(1u16 << 10).to_le_bytes()); // HPA enabled
    write_u32_words(&mut id, 60, 1000);
    let info = hexcraft::disk::parse_identify_hpa_dco(&id, Some(1200), Some(900)).unwrap();
    let audit = hexcraft::disk::HpaDcoAudit::from_info(info);
    assert!(audit.hpa_detected());
    assert!(audit.dco_detected());
    assert_eq!(audit.hpa_hidden_sectors, 200);
    assert_eq!(audit.dco_hidden_sectors, 300);
    assert_eq!(
        audit.summary(),
        "HPA hides 200 sectors (visible 1000, native 1200); \
         DCO hides 300 sectors (limit 900)"
    );
}

#[test]
fn audit_reports_a_clean_drive() {
    let mut id = vec![0u8; 512];
    write_u32_words(&mut id, 60, 500);
    let info = hexcraft::disk::parse_identify_hpa_dco(&id, Some(500), None).unwrap();
    let audit = hexcraft::disk::HpaDcoAudit::from_info(info);
    assert!(!audit.hpa_detected());
    assert!(!audit.dco_detected());
    assert_eq!(audit.summary(), "no HPA or DCO (500 sectors visible)");
}

#[test]
fn audit_notes_enabled_security() {
    let mut id = vec![0u8; 512];
    write_u32_words(&mut id, 60, 500);
    id[82 * 2..82 * 2 + 2].copy_from_slice(&(1u16 << 1).to_le_bytes()); // security
    id[85 * 2..85 * 2 + 2].copy_from_slice(&(1u16 << 1).to_le_bytes()); // enabled
    let info = hexcraft::disk::parse_identify_hpa_dco(&id, None, None).unwrap();
    let audit = hexcraft::disk::HpaDcoAudit::from_info(info);
    assert!(audit.security_enabled);
    assert_eq!(
        audit.summary(),
        "no HPA or DCO (500 sectors visible); \
         ATA security is enabled, so SET MAX may need the password"
    );
}

#[test]
fn sg_io_on_a_regular_file_is_unsupported() {
    let image = TempPath::with_bytes("sg-io", &[0u8; 512]);
    let file = std::fs::File::open(image.path()).unwrap();
    let mut data = [0u8; 512];
    // IDENTIFY is read-only, so this is safe even where a device would answer.
    let error =
        hexcraft::disk::ata_sg_io(&file, &hexcraft::disk::ata_identify_cdb(), &mut data, 1000)
            .unwrap_err();
    match error {
        hexcraft::disk::AtaSgIoError::UnsupportedPlatform => {}
        hexcraft::disk::AtaSgIoError::Unsupported(_) => {}
        other => panic!("expected an unsupported error, got {other:?}"),
    }
    assert_eq!(data, [0u8; 512]);
}

#[test]
fn audit_hpa_dco_on_a_regular_file_is_unsupported() {
    let image = TempPath::with_bytes("audit-unsupported", &[0u8; 512]);
    let file = std::fs::File::open(image.path()).unwrap();
    let error = hexcraft::disk::audit_hpa_dco(&file).unwrap_err();
    match error {
        hexcraft::disk::AtaSgIoError::UnsupportedPlatform => {}
        hexcraft::disk::AtaSgIoError::Unsupported(_) => {}
        other => panic!("expected an unsupported error, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn sg_io_on_a_character_device_without_scsi_is_unsupported() {
    let path = Path::new("/dev/null");
    if !path.exists() {
        return;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let mut data = [0u8; 512];
    // IDENTIFY is read-only; /dev/null has no SG_IO implementation.
    let error =
        hexcraft::disk::ata_sg_io(&file, &hexcraft::disk::ata_identify_cdb(), &mut data, 1000)
            .unwrap_err();
    match error {
        hexcraft::disk::AtaSgIoError::UnsupportedPlatform => {}
        hexcraft::disk::AtaSgIoError::Unsupported(_) => {}
        other => panic!("expected an unsupported error, got {other:?}"),
    }
}

#[test]
fn overlay_replaces_source_bytes() {
    use hexcraft::superimpose::{OverlaySet, SectorOverlay};

    let temp = TempPath::with_bytes(
        "overlay",
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
    );
    let mut source = DiskSource::open(temp.path()).unwrap();
    let mut overlay = OverlaySet::new();
    overlay
        .add(SectorOverlay::new(4..8, vec![0xAA; 4], "patch"))
        .unwrap();
    source.set_overlay(overlay);

    let mut buf = [0u8; 16];
    assert_eq!(source.read_at(0, &mut buf).unwrap(), 16);
    assert_eq!(
        buf,
        [
            1, 2, 3, 4, 0xAA, 0xAA, 0xAA, 0xAA, 9, 10, 11, 12, 13, 14, 15, 16
        ]
    );

    // A read that starts inside the overlay and leaves it.
    let mut part = [0u8; 4];
    source.read_at(6, &mut part).unwrap();
    assert_eq!(part, [0xAA, 0xAA, 9, 10]);

    // A read after the overlay is untouched.
    let mut later = [0u8; 4];
    source.read_at(8, &mut later).unwrap();
    assert_eq!(later, [9, 10, 11, 12]);

    assert_eq!(source.overlay().len(), 1);
    source.clear_overlay();
    let mut again = [0u8; 4];
    source.read_at(4, &mut again).unwrap();
    assert_eq!(again, [5, 6, 7, 8]);
}

#[test]
fn disk_source_reads_and_seeks_like_a_file() {
    use std::io::{Read, Seek, SeekFrom};

    let bytes = pattern(2000);
    let image = TempPath::with_bytes("read-seek", &bytes);
    let mut source = DiskSource::open(image.path()).unwrap();

    let mut head = [0u8; 10];
    source.read_exact(&mut head).unwrap();
    assert_eq!(head, bytes[..10]);
    assert_eq!(source.stream_position().unwrap(), 10);

    source.seek(SeekFrom::Start(1000)).unwrap();
    let mut middle = [0u8; 20];
    source.read_exact(&mut middle).unwrap();
    assert_eq!(middle, bytes[1000..1020]);

    source.seek(SeekFrom::End(-4)).unwrap();
    let mut tail = [0u8; 4];
    source.read_exact(&mut tail).unwrap();
    assert_eq!(tail, bytes[1996..]);

    // Reads past the end are short and then zero, like a file.
    source.seek(SeekFrom::Start(1990)).unwrap();
    let mut rest = [0u8; 64];
    assert_eq!(source.read(&mut rest).unwrap(), 10);
    assert_eq!(source.read(&mut rest).unwrap(), 0);

    // Seeking past the end is allowed; seeking before the start is not.
    source.seek(SeekFrom::Start(5000)).unwrap();
    assert!(source.seek(SeekFrom::Current(-6000)).is_err());
}

#[test]
fn reads_beyond_four_gib_with_8k_sectors() {
    const SECTOR: u64 = 8192;
    const OFFSET: u64 = 4 * 1024 * 1024 * 1024 + 3 * SECTOR + 123;
    const LEN: u64 = OFFSET + SECTOR;
    const MARKER: &[u8] = b"marker-beyond-4gib";

    let temp = TempPath::new("beyond-4gib");
    let Ok(file) = std::fs::File::create(&temp.path) else {
        return;
    };
    // A sparse file: only the marker's blocks are allocated.
    if file.set_len(LEN).is_err() {
        return;
    }
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = file;
        if file.seek(SeekFrom::Start(OFFSET)).is_err() {
            return;
        }
        file.write_all(MARKER).unwrap();
    }

    let mut source = DiskSource::open_with_sector_size(temp.path(), SECTOR as u32).unwrap();
    assert_eq!(source.sector_size(), SECTOR as u32);
    assert_eq!(source.physical_sector_size(), SECTOR as u32);
    assert_eq!(source.size_bytes(), Some(LEN));
    assert_eq!(source.sector_count(), Some(LEN.div_ceil(SECTOR)));

    let sector = OFFSET / SECTOR;
    let view = source.sector_view(sector, 2);
    assert_eq!(view.len(), 2);
    assert_eq!(view[0].number, sector);
    assert_eq!(view[0].bytes, sector * SECTOR..(sector + 1) * SECTOR);
    assert_eq!(view[1].bytes, (sector + 1) * SECTOR..LEN);

    let mut buf = [0u8; 32];
    let read = source.read_at(OFFSET, &mut buf).unwrap();
    assert_eq!(read, 32);
    assert_eq!(&buf[..MARKER.len()], MARKER);

    // A read crossing a sector boundary before the marker sees zeros first.
    let mut cross = [0u8; 16];
    assert_eq!(source.read_at(OFFSET - 8, &mut cross).unwrap(), 16);
    assert_eq!(&cross[..8], &[0u8; 8]);
    assert_eq!(&cross[8..], &MARKER[..8]);
}

#[test]
fn reads_a_whole_8_gib_sparse_image_with_a_bounded_buffer() {
    const LEN: u64 = 8 * 1024 * 1024 * 1024;
    const EDGE: u64 = 512;

    let temp = TempPath::new("whole-8gib");
    let Ok(file) = std::fs::File::create(&temp.path) else {
        return;
    };
    // A sparse file: only the two marked blocks are allocated. Skip where the
    // filesystem cannot create one.
    if file.set_len(LEN).is_err() {
        return;
    }
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = file;
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(b"head").unwrap();
        file.seek(SeekFrom::Start(LEN - EDGE)).unwrap();
        file.write_all(b"tail").unwrap();
    }

    let mut source = DiskSource::open(temp.path()).unwrap();
    assert_eq!(source.size_bytes(), Some(LEN));

    // Walk the whole image with one bounded buffer; nothing ever holds it.
    let mut buffer = vec![0u8; MAX_READ_BYTES];
    let mut offset = 0u64;
    let mut head = [0u8; 4];
    let mut tail = [0u8; 4];
    while offset < LEN {
        let read = source.read_at(offset, &mut buffer).unwrap();
        assert!(read > 0, "a read inside the image is never empty");
        assert!(read <= MAX_READ_BYTES);
        if offset == 0 {
            head.copy_from_slice(&buffer[..4]);
        }
        if offset + read as u64 == LEN {
            let start = (LEN - EDGE - offset) as usize;
            tail.copy_from_slice(&buffer[start..start + 4]);
        }
        offset += read as u64;
    }
    assert_eq!(offset, LEN);
    assert_eq!(&head, b"head");
    assert_eq!(&tail, b"tail");
}

#[test]
fn sizes_beyond_two_terabytes() {
    const SECTOR: u64 = 8192;
    const LEN: u64 = 2 * 1024 * 1024 * 1024 * 1024 + 3 * SECTOR + 7;

    let temp = TempPath::new("beyond-2tib");
    let Ok(file) = std::fs::File::create(&temp.path) else {
        return;
    };
    // Some filesystems cannot hold a 2 TiB file; skip there.
    if file.set_len(LEN).is_err() {
        return;
    }
    drop(file);
    if std::fs::metadata(&temp.path)
        .map(|meta| meta.len())
        .unwrap_or(0)
        != LEN
    {
        return;
    }

    let source = DiskSource::open_with_sector_size(temp.path(), SECTOR as u32).unwrap();
    assert_eq!(source.size_bytes(), Some(LEN));
    assert_eq!(source.sector_count(), Some(LEN.div_ceil(SECTOR)));
    let last = LEN / SECTOR;
    assert_eq!(last * SECTOR, 2 * 1024 * 1024 * 1024 * 1024 + 3 * SECTOR);
    let view = source.sector_view(last, 2);
    assert_eq!(view.len(), 1);
    assert_eq!(view[0].number, last);
    assert_eq!(view[0].bytes, last * SECTOR..LEN);
}

#[test]
fn removal_without_apply_is_refused_before_any_command() {
    let image = TempPath::with_bytes("hpa-refuse", &[0u8; 512]);
    let file = std::fs::File::open(image.path()).unwrap();

    for error in [
        hexcraft::disk::remove_hpa(&file, false).unwrap_err(),
        hexcraft::disk::restore_dco(&file, false).unwrap_err(),
    ] {
        assert!(matches!(error, hexcraft::disk::HpaDcoError::NotApplied));
    }
}

#[test]
fn removal_refuses_a_regular_file() {
    let image = TempPath::with_bytes("hpa-file", &[0u8; 512]);
    let file = std::fs::File::open(image.path()).unwrap();

    for error in [
        hexcraft::disk::remove_hpa(&file, true).unwrap_err(),
        hexcraft::disk::restore_dco(&file, true).unwrap_err(),
    ] {
        assert!(matches!(error, hexcraft::disk::HpaDcoError::NotADevice));
    }
}

#[test]
fn identify_security_state_is_parsed() {
    let mut id = vec![0u8; 512];
    id[128 * 2..128 * 2 + 2].copy_from_slice(&0b1111u16.to_le_bytes());
    let security = hexcraft::disk::parse_identify_security(&id).unwrap();
    assert!(security.supported);
    assert!(security.enabled);
    assert!(security.locked);
    assert!(security.frozen);

    let security = hexcraft::disk::parse_identify_security(&[0u8; 512]).unwrap();
    assert!(!security.frozen);
    assert!(hexcraft::disk::parse_identify_security(&[0u8; 100]).is_none());
}

/// A 512-byte IDENTIFY buffer with a visible maximum and optional HPA.
fn identify_with_max(user_max: u64, hpa: bool, lba48: bool) -> Vec<u8> {
    let mut id = vec![0u8; 512];
    if hpa {
        id[82 * 2..82 * 2 + 2].copy_from_slice(&(1u16 << 10).to_le_bytes());
        id[86 * 2..86 * 2 + 2].copy_from_slice(&(1u16 << 10).to_le_bytes());
    }
    if lba48 {
        id[83 * 2..83 * 2 + 2].copy_from_slice(&(1u16 << 10).to_le_bytes());
        id[100 * 2..100 * 2 + 8].copy_from_slice(&user_max.to_le_bytes());
    } else {
        write_u32_words(&mut id, 60, user_max as u32);
    }
    id
}

#[test]
fn removal_outcome_confirms_a_grown_size() {
    let before_id = identify_with_max(1000, true, true);
    let after_id = identify_with_max(1200, true, true);
    let before = hexcraft::disk::parse_identify_hpa_dco(&before_id, Some(1200), None).unwrap();
    let after = hexcraft::disk::parse_identify_hpa_dco(&after_id, Some(1200), None).unwrap();
    let outcome = hexcraft::disk::HpaDcoOutcome::from_info(before, after);

    assert!(outcome.changed);
    assert!(outcome.confirmed());
    assert_eq!(outcome.gained_sectors(), 200);
    assert!(outcome.hpa_removed());
    assert_eq!(outcome.before.user_max_lba, 1000);
    assert_eq!(outcome.after.user_max_lba, 1200);
}

#[test]
fn removal_outcome_reports_an_unchanged_drive() {
    let id = identify_with_max(1000, true, true);
    let info = hexcraft::disk::parse_identify_hpa_dco(&id, Some(1200), None).unwrap();
    let outcome = hexcraft::disk::HpaDcoOutcome::from_info(info, info);

    assert!(!outcome.changed);
    assert!(!outcome.confirmed());
    assert_eq!(outcome.gained_sectors(), 0);
    assert!(!outcome.hpa_removed());
    assert!(!outcome.dco_removed());
}

#[test]
fn removal_outcome_confirms_a_removed_dco() {
    let id = identify_with_max(1200, true, true);
    let before = hexcraft::disk::parse_identify_hpa_dco(&id, Some(2000), Some(1200)).unwrap();
    let after = hexcraft::disk::parse_identify_hpa_dco(&id, Some(2000), None).unwrap();
    let outcome = hexcraft::disk::HpaDcoOutcome::from_info(before, after);

    assert!(outcome.dco_removed());
    assert!(!outcome.changed); // the visible size did not grow
}

/// A rejected SG_IO command carrying ATA status-return registers.
fn rejected(registers: Option<hexcraft::disk::AtaTaskfile>) -> hexcraft::disk::AtaSgIoError {
    hexcraft::disk::AtaSgIoError::Rejected {
        scsi_status: 0x02,
        host_status: 0,
        driver_status: 0x08,
        registers,
    }
}

/// ATA registers as the status return descriptor delivers them: status in
/// `command`, the error register in `features`.
fn status_return(status: u8, error: u8) -> hexcraft::disk::AtaTaskfile {
    hexcraft::disk::AtaTaskfile {
        command: status,
        features: error,
        ..hexcraft::disk::AtaTaskfile::default()
    }
}

#[test]
fn failed_commands_map_to_typed_removal_errors() {
    use hexcraft::disk::{HpaDcoCommand, HpaDcoError};

    let aborted = status_return(0x51, 0x04); // ready, error, ABRT
    assert!(matches!(
        HpaDcoError::from_sg_io(rejected(Some(aborted)), HpaDcoCommand::DcoRestore, false),
        HpaDcoError::DcoFrozen
    ));
    assert!(matches!(
        HpaDcoError::from_sg_io(rejected(Some(aborted)), HpaDcoCommand::SetMaxAddress, false),
        HpaDcoError::CommandAborted
    ));
    assert!(matches!(
        HpaDcoError::from_sg_io(rejected(Some(aborted)), HpaDcoCommand::SetMaxAddress, true),
        HpaDcoError::SecurityFrozen
    ));

    let invalid = status_return(0x51, 0x10); // IDNF: LBA outside the drive
    assert!(matches!(
        HpaDcoError::from_sg_io(rejected(Some(invalid)), HpaDcoCommand::SetMaxAddress, false),
        HpaDcoError::InvalidLba
    ));

    let busy = status_return(0x80, 0x00); // BSY
    assert!(matches!(
        HpaDcoError::from_sg_io(rejected(Some(busy)), HpaDcoCommand::DcoRestore, false),
        HpaDcoError::DeviceBusy
    ));
    let scsi_busy = hexcraft::disk::AtaSgIoError::Rejected {
        scsi_status: 0x08, // BUSY
        host_status: 0,
        driver_status: 0,
        registers: None,
    };
    assert!(matches!(
        HpaDcoError::from_sg_io(scsi_busy, HpaDcoCommand::SetMaxAddress, false),
        HpaDcoError::DeviceBusy
    ));

    // Without registers or a known cause the transport error is kept.
    assert!(matches!(
        HpaDcoError::from_sg_io(rejected(None), HpaDcoCommand::SetMaxAddress, false),
        HpaDcoError::SgIo(_)
    ));
    assert!(matches!(
        HpaDcoError::from_sg_io(
            hexcraft::disk::AtaSgIoError::Unsupported(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "fake",
            )),
            HpaDcoCommand::SetMaxAddress,
            false,
        ),
        HpaDcoError::SgIo(hexcraft::disk::AtaSgIoError::Unsupported(_))
    ));
}

#[test]
fn blkro_ioctl_requests_are_constructed() {
    const BLOCK_IOCTL_TYPE: u32 = 0x12;
    fn request(number: u32) -> u32 {
        (BLOCK_IOCTL_TYPE << 8) | number
    }
    assert_eq!(hexcraft::disk::BLKROSET, request(93));
    assert_eq!(hexcraft::disk::BLKROGET, request(94));
    assert_ne!(hexcraft::disk::BLKROSET, hexcraft::disk::BLKROGET);
}

#[test]
fn write_protection_ioctls_refuse_regular_files() {
    let image = TempPath::with_bytes("blkro", &[0u8; 16]);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(image.path())
        .unwrap();

    for error in [
        hexcraft::disk::set_device_read_only(&file, true).unwrap_err(),
        hexcraft::disk::device_read_only(&file).unwrap_err(),
    ] {
        match error {
            hexcraft::disk::AtaSgIoError::Unsupported(_)
            | hexcraft::disk::AtaSgIoError::UnsupportedPlatform => {}
            other => panic!("expected an unsupported error, got {other:?}"),
        }
    }

    // Opening a guard on a regular file hits the same refusal.
    let file = std::fs::File::open(image.path()).unwrap();
    match hexcraft::disk::AuditWriteGuard::open(file) {
        Err(hexcraft::disk::AtaSgIoError::Unsupported(_))
        | Err(hexcraft::disk::AtaSgIoError::UnsupportedPlatform) => {}
        Ok(_) => panic!("a regular file must not be write-protectable"),
        Err(other) => panic!("expected an unsupported error, got {other:?}"),
    }
}

#[test]
fn audit_write_guard_refuses_and_logs_writes() {
    use hexcraft::disk::{AuditWriteGuard, MAX_WRITE_ATTEMPTS, WriteAttempt};

    let image = TempPath::with_bytes("write-guard", b"0123456789");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(image.path())
        .unwrap();
    let mut guard = AuditWriteGuard::new(file);

    assert!(!guard.is_read_only());
    assert!(!guard.set_protected(true));
    assert!(guard.is_read_only());

    // Empty writes are no-ops and are not logged.
    assert_eq!(guard.write_at(1, b"").unwrap(), 0);
    assert!(guard.log().is_empty());

    let error = guard.write_at(4, b"abcd").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    let error = guard.write_all_at(u64::MAX, b"xy").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        guard.log().attempts(),
        &[
            WriteAttempt {
                offset: 4,
                length: 4
            },
            WriteAttempt {
                offset: u64::MAX,
                length: 2
            },
        ]
    );

    // Refused writes leave the file untouched.
    assert_eq!(std::fs::read(image.path()).unwrap(), b"0123456789");

    assert!(guard.set_protected(false));
    assert_eq!(guard.write_at(0, b"AB").unwrap(), 2);
    guard.write_all_at(8, b"YZ").unwrap();
    assert_eq!(std::fs::read(image.path()).unwrap(), b"AB234567YZ");

    // The log keeps a bounded number of attempts and counts the rest.
    guard.clear_log();
    guard.set_protected(true);
    for _ in 0..MAX_WRITE_ATTEMPTS + 3 {
        let _ = guard.write_at(0, b"z");
    }
    assert_eq!(guard.log().len(), MAX_WRITE_ATTEMPTS);
    assert_eq!(guard.log().dropped(), 3);
    guard.clear_log();
    assert!(guard.log().is_empty());
    assert_eq!(guard.log().dropped(), 0);
}
