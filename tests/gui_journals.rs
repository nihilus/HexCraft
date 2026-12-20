//! Tests for the GUI volume journal viewer and cancellable background tasks.

use eframe::egui;
use hexcraft::app::{
    HexCraftApp, JOURNAL_SOURCE_CHOICES, TaskProgress, activity_offset_kind,
    journal_activity_source, volume_activity_rows, volume_journal_summary_lines,
};
use hexcraft::filesystem::{
    ActivityOffset, ActivitySource, JournalVolumeKind, MftViewEntry, VolumeJournals,
};
use hexcraft::forensics::CancelToken;

// ---------------------------------------------------------------------------
// Minimal ext4 image with a jbd2 journal to replay
// ---------------------------------------------------------------------------

const EXT_BLOCK: usize = 1024;
const EXT_BLOCKS: usize = 64;
const EXT_JOURNAL_LCN: u32 = 20;

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_be16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn put_be32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn put_be64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

fn put_ext_dir_entry(
    image: &mut [u8],
    offset: usize,
    inode: u32,
    rec_len: u16,
    name: &[u8],
    file_type: u8,
) {
    put_u32(image, offset, inode);
    put_u16(image, offset + 4, rec_len);
    image[offset + 6] = name.len() as u8;
    image[offset + 7] = file_type;
    image[offset + 8..offset + 8 + name.len()].copy_from_slice(name);
}

fn put_ext_inode(
    image: &mut [u8],
    offset: usize,
    mode: u16,
    size: u32,
    blocks: u16,
    data_block: u32,
) {
    put_u16(image, offset, mode);
    put_u32(image, offset + 4, size);
    put_u32(image, offset + 8, 1_700_000_000);
    put_u32(image, offset + 12, 1_700_000_001);
    put_u32(image, offset + 16, 1_700_000_002);
    put_u16(image, offset + 26, 1);
    put_u32(image, offset + 32, 0x0008_0000);
    put_u16(image, offset + 128, 32);
    put_u32(image, offset + 144, 1_699_000_000);

    let tree = offset + 40;
    put_u16(image, tree, 0xF30A);
    put_u16(image, tree + 2, 1);
    put_u16(image, tree + 4, 4);
    put_u16(image, tree + 6, 0);
    put_u32(image, tree + 12, 0);
    put_u16(image, tree + 16, blocks);
    put_u32(image, tree + 20, data_block);
}

fn ext_journal_image() -> Vec<u8> {
    let mut image = vec![0u8; EXT_BLOCKS * EXT_BLOCK];
    let sb = 1024;
    put_u32(&mut image, sb, 16);
    put_u32(&mut image, sb + 4, EXT_BLOCKS as u32);
    put_u32(&mut image, sb + 12, 50);
    put_u32(&mut image, sb + 16, 12);
    put_u32(&mut image, sb + 20, 1);
    put_u32(&mut image, sb + 24, 0);
    put_u32(&mut image, sb + 32, 8192);
    put_u32(&mut image, sb + 40, 16);
    put_u32(&mut image, sb + 44, 1_600_000_000);
    put_u32(&mut image, sb + 48, 1_700_000_000);
    put_u16(&mut image, sb + 52, 3);
    put_u16(&mut image, sb + 56, 0xEF53);
    put_u16(&mut image, sb + 58, 1);
    put_u32(&mut image, sb + 76, 1);
    put_u32(&mut image, sb + 84, 11);
    put_u16(&mut image, sb + 88, 256);
    put_u32(&mut image, sb + 92, 0x4);
    put_u32(&mut image, sb + 96, 0x42);
    image[sb + 104..sb + 120].copy_from_slice(&[0x11; 16]);
    image[sb + 120..sb + 128].copy_from_slice(b"TESTEXT4");
    put_u32(&mut image, sb + 224, 8);

    let group = 2 * EXT_BLOCK;
    put_u32(&mut image, group, 3);
    put_u32(&mut image, group + 4, 4);
    put_u32(&mut image, group + 8, 5);
    put_u16(&mut image, group + 12, 50);
    put_u16(&mut image, group + 14, 12);
    put_u16(&mut image, group + 16, 1);

    let table = 5 * EXT_BLOCK;
    put_ext_inode(&mut image, table + 256, 0x41ED, 1024, 1, 9);
    put_ext_inode(&mut image, table + 512, 0x81A4, 5, 1, 10);
    put_ext_inode(
        &mut image,
        table + 7 * 256,
        0x8180,
        8 * EXT_BLOCK as u32,
        8,
        EXT_JOURNAL_LCN,
    );

    let dir = 9 * EXT_BLOCK;
    put_ext_dir_entry(&mut image, dir, 2, 12, b".", 2);
    put_ext_dir_entry(&mut image, dir + 12, 2, 12, b"..", 2);
    put_ext_dir_entry(&mut image, dir + 24, 3, 1000, b"FILE.TXT", 1);
    image[10 * EXT_BLOCK..10 * EXT_BLOCK + 5].copy_from_slice(b"hello");

    write_ext_journal(&mut image);
    image
}

fn write_ext_journal(image: &mut [u8]) {
    let base = EXT_JOURNAL_LCN as usize * EXT_BLOCK;
    put_be32(image, base, 0xC03B_3998);
    put_be32(image, base + 4, 4);
    put_be32(image, base + 8, 1);
    put_be32(image, base + 0x0C, EXT_BLOCK as u32);
    put_be32(image, base + 0x10, 8);
    put_be32(image, base + 0x14, 1);
    put_be32(image, base + 0x18, 1);
    put_be32(image, base + 0x1C, 2);

    // Descriptor in journal block 2, its data in block 3, commit in block 4.
    let descriptor = base + 2 * EXT_BLOCK;
    put_be32(image, descriptor, 0xC03B_3998);
    put_be32(image, descriptor + 4, 1);
    put_be32(image, descriptor + 8, 1);
    put_be32(image, descriptor + 12, 9);
    put_be16(image, descriptor + 18, 0x000A); // SAME_UUID | LAST_TAG

    let data = base + 3 * EXT_BLOCK;
    put_ext_dir_entry(image, data, 2, 12, b".", 2);
    put_ext_dir_entry(image, data + 12, 2, 12, b"..", 2);
    put_ext_dir_entry(image, data + 24, 3, 20, b"FILE.TXT", 1);
    put_ext_dir_entry(image, data + 44, 6, 980, b"GONE.TXT", 1);

    let commit = base + 4 * EXT_BLOCK;
    put_be32(image, commit, 0xC03B_3998);
    put_be32(image, commit + 4, 2);
    put_be32(image, commit + 8, 1);
    put_be64(image, commit + 0x30, 1_700_000_500);
}

fn collect_elided(shape: &egui::Shape, out: &mut Vec<String>) {
    match shape {
        egui::Shape::Vec(shapes) => {
            for shape in shapes {
                collect_elided(shape, out);
            }
        }
        egui::Shape::Text(text) if text.galley.elided => out.push(text.galley.text().to_owned()),
        _ => {}
    }
}

fn draw_frames(app: &mut HexCraftApp, frames: usize) {
    let ctx = egui::Context::default();
    for _ in 0..frames {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 800.0),
            )),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| app.draw(ui));
        output.textures_delta.clear();
        let mut elided = Vec::new();
        for clipped in &output.shapes {
            collect_elided(&clipped.shape, &mut elided);
        }
        assert!(elided.is_empty(), "clipped text: {elided:?}");
    }
}

/// An MBR disk whose second slot holds `volume` from sector 4.
fn mbr_disk(volume: &[u8]) -> Vec<u8> {
    let sector = 512usize;
    let mut disk = vec![0u8; 4 * sector];
    let entry = 446 + 16;
    disk[entry + 4] = 0x83;
    disk[entry + 8..entry + 12].copy_from_slice(&4u32.to_le_bytes());
    disk[entry + 12..entry + 16].copy_from_slice(&((volume.len() / sector) as u32).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;
    disk.extend_from_slice(volume);
    disk
}

#[test]
fn volume_journals_view_lists_a_partition() {
    let image = ext_journal_image();
    let disk = mbr_disk(&image);
    let mut app = HexCraftApp::default();
    app.load_volume_journals_from_bytes(&disk, 512);
    assert_eq!(
        app.journal_volumes.len(),
        1,
        "{}",
        app.journal_volume_message
    );
    assert_eq!(app.journal_volumes[0].partition, Some(2));
    assert_eq!(app.journal_volumes[0].offset, 4 * 512);
    assert!(
        app.journal_volume_message
            .contains("partition 2 volume at offset 0x800"),
        "{}",
        app.journal_volume_message
    );
    assert!(!app.journal_volume_rows.is_empty());
    assert!(
        app.journal_volume_rows
            .iter()
            .all(|row| row.text.starts_with("[partition 2] ")),
        "{:?}",
        app.journal_volume_rows
    );

    // Opening a partition table document from the menu detects and loads it.
    let mut app = HexCraftApp::default();
    app.new_document(disk);
    app.open_volume_journals();
    assert_eq!(
        app.journal_volumes.len(),
        1,
        "{}",
        app.journal_volume_message
    );
    assert_eq!(app.journal_volumes[0].partition, Some(2));
}

fn collect_texts(shape: &egui::Shape, out: &mut Vec<String>) {
    match shape {
        egui::Shape::Vec(shapes) => {
            for shape in shapes {
                collect_texts(shape, out);
            }
        }
        egui::Shape::Text(text) => out.push(text.galley.text().to_owned()),
        _ => {}
    }
}

#[test]
fn volume_journals_view_reads_the_current_document() {
    let image = ext_journal_image();
    let mut app = HexCraftApp::default();
    app.new_document(image.clone());

    app.open_volume_journals();
    assert!(app.dialogs.volume_journals);
    assert_eq!(app.journal_volumes.len(), 1);
    let volume = &app.journal_volumes[0];
    assert_eq!(volume.offset, 0);
    assert_eq!(volume.length, image.len());
    assert_eq!(volume.partition, None);
    assert_eq!(volume.journals.kind, JournalVolumeKind::Ext);

    let message = app.journal_volume_message.clone();
    assert!(message.contains("ext"), "{message}");
    assert!(message.contains("offset 0x0"), "{message}");
    assert!(message.contains("bytes"), "{message}");
    assert!(message.contains("ext journal (jbd2)"), "{message}");
    let ext_activity = volume
        .journals
        .activity_by_source(ActivitySource::ExtJournal)
        .len();
    assert_eq!(ext_activity, 1);
    assert!(
        message.contains(&format!(
            "activity: {} record(s) from all sources",
            volume.journals.activity.len()
        )),
        "{message}"
    );

    assert!(!app.journal_volume_rows.is_empty());
    let ext_row = app
        .journal_volume_rows
        .iter()
        .find(|row| row.source == "ext journal")
        .expect("an ext journal activity row");
    assert!(ext_row.text.contains("GONE.TXT"), "{}", ext_row.text);
    assert!(ext_row.text.contains("@ 0x00002400"), "{}", ext_row.text);
    assert!(ext_row.text.contains("(image)"), "{}", ext_row.text);

    // Drawing the open dialog works headlessly.
    draw_frames(&mut app, 2);
}

#[test]
fn volume_journals_view_filters_by_activity_source() {
    let mut app = HexCraftApp::default();
    app.new_document(ext_journal_image());
    app.load_volume_journals_from_document();
    assert_eq!(JOURNAL_SOURCE_CHOICES.len(), 5);
    let all_rows = app.journal_volume_rows.len();
    assert!(all_rows >= 2, "{}", app.journal_volume_message);

    app.journal_source = 1; // $LogFile: this ext image has none
    assert_eq!(app.journal_activity_filter(), Some(ActivitySource::LogFile));
    app.refresh_volume_journal_rows();
    assert!(app.journal_volume_rows.is_empty());
    assert!(
        app.journal_volume_message
            .contains("activity: 0 record(s) from $LogFile"),
        "{}",
        app.journal_volume_message
    );

    app.journal_source = 4; // ext journal
    app.refresh_volume_journal_rows();
    assert_eq!(app.journal_volume_rows.len(), 1);
    assert!(
        app.journal_volume_message
            .contains("activity: 1 record(s) from ext journal"),
        "{}",
        app.journal_volume_message
    );

    app.journal_source = 99;
    app.refresh_volume_journal_rows();
    assert_eq!(app.journal_volume_rows.len(), all_rows);
    assert_eq!(app.journal_activity_filter(), None);
}

#[test]
fn volume_journals_view_reads_a_path_with_a_start_offset() {
    let directory =
        std::env::temp_dir().join(format!("hexcraft-gui-journals-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("disk.img");
    let image = ext_journal_image();
    let prefix = 512usize;
    let mut disk = vec![0xCCu8; prefix];
    disk.extend_from_slice(&image);
    std::fs::write(&path, &disk).unwrap();

    let mut app = HexCraftApp::default();
    app.journal_path = path.display().to_string();
    app.journal_start = "0x200".to_string();
    app.journal_length = image.len().to_string();
    app.load_volume_journals();

    assert_eq!(
        app.journal_volumes.len(),
        1,
        "{}",
        app.journal_volume_message
    );
    assert_eq!(app.journal_volumes[0].offset, prefix);
    assert!(
        app.journal_volume_message.contains("offset 0x200"),
        "{}",
        app.journal_volume_message
    );
    assert!(app.journal_volume_rows.len() >= 2);

    // A file with no NTFS or ext journal reports that instead of failing.
    let other = directory.join("other.bin");
    std::fs::write(&other, vec![0u8; 4096]).unwrap();
    app.journal_path = other.display().to_string();
    app.journal_start.clear();
    app.journal_length.clear();
    app.load_volume_journals();
    assert!(app.journal_volumes.is_empty());
    assert!(app.journal_volume_rows.is_empty());
    assert!(
        app.journal_volume_message
            .contains("No NTFS or ext volume with journals found"),
        "{}",
        app.journal_volume_message
    );

    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn volume_journal_helpers_summarize_and_filter_records() {
    let mft = vec![MftViewEntry {
        mft_index: 44,
        path: "/live.txt".to_string(),
        name: "live.txt".to_string(),
        is_dir: false,
        deleted: false,
        size: 12,
        created: None,
        modified: Some(1_700_000_000),
        accessed: None,
        offset: Some(0x1000),
    }];
    let journals = VolumeJournals::from_parts(JournalVolumeKind::Ntfs, mft, None, None);

    let rows = volume_activity_rows(&journals, None);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].source, "MFT");
    assert!(rows[0].text.contains("live.txt"), "{}", rows[0].text);
    assert!(rows[0].text.contains("@ 0x00001000"), "{}", rows[0].text);
    assert!(rows[0].text.contains("(image)"), "{}", rows[0].text);

    assert!(volume_activity_rows(&journals, Some(ActivitySource::Usn)).is_empty());
    assert_eq!(
        volume_activity_rows(&journals, Some(ActivitySource::Mft)).len(),
        1
    );

    let lines =
        volume_journal_summary_lines(Some(2), 0x400, 4096, &journals, Some(ActivitySource::Mft));
    let summary = lines.join("\n");
    assert!(
        summary.contains("partition 2 volume at offset 0x400"),
        "{summary}"
    );
    assert!(summary.contains("NTFS"), "{summary}");
    assert!(summary.contains("4096 bytes (4 KiB)"), "{summary}");
    assert!(
        summary.contains("$LogFile: not found or unreadable"),
        "{summary}"
    );
    assert!(
        summary.contains("$UsnJrnl: not found or unreadable"),
        "{summary}"
    );
    assert!(
        summary.contains("activity: 1 record(s) from MFT"),
        "{summary}"
    );

    assert_eq!(journal_activity_source(0), None);
    assert_eq!(journal_activity_source(1), Some(ActivitySource::LogFile));
    assert_eq!(journal_activity_source(2), Some(ActivitySource::Usn));
    assert_eq!(journal_activity_source(3), Some(ActivitySource::Mft));
    assert_eq!(journal_activity_source(4), Some(ActivitySource::ExtJournal));
    assert_eq!(journal_activity_source(5), None);

    assert_eq!(activity_offset_kind(ActivityOffset::Image(0)), "image");
    assert_eq!(
        activity_offset_kind(ActivityOffset::UsnStream(0)),
        "usn_stream"
    );
    assert_eq!(activity_offset_kind(ActivityOffset::Mft(0)), "mft");
}

#[test]
fn task_progress_clamps_and_reports_fractions() {
    let progress = TaskProgress::new();
    assert_eq!(progress.fraction(), None);
    progress.set_fraction(0.25);
    assert_eq!(progress.fraction(), Some(0.25));
    progress.set_fraction(2.0);
    assert_eq!(progress.fraction(), Some(1.0));
    progress.set_fraction(-1.0);
    assert_eq!(progress.fraction(), Some(0.0));
    progress.set_fraction(f32::NAN);
    assert_eq!(progress.fraction(), Some(0.0));
    let clone = progress.clone();
    clone.set_fraction(0.75);
    assert_eq!(progress.fraction(), Some(0.75));
}

#[test]
fn background_forensics_jobs_are_cancellable_and_draw_progress() {
    // A cancellable task exposes its token synchronously after starting.
    let mut app = HexCraftApp::default();
    app.new_document(b"abc".to_vec());
    app.scan_for_files();
    assert!(app.task_running());
    assert!(app.task_cancellable());
    assert_eq!(app.busy_label(), Some("Scanning for files…"));
    assert!(app.cancel_task());
    assert!(app.task_cancel_requested());
    app.finish_task();
    assert!(!app.task_running());
    assert!(!app.cancel_task());

    // A token cancelled before work starts stops carving immediately.
    let token = CancelToken::new();
    token.cancel();
    let carved = hexcraft::forensics::carve_with(b"\x89PNG\r\n\x1a\n", Some(&token));
    assert!(carved.is_empty());

    // Carving and extracting carved files both work as background tasks.
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&[0; 17]);
    png.extend_from_slice(b"\0\0\0\0IEND\xAE\x42\x60\x82");
    let directory =
        std::env::temp_dir().join(format!("hexcraft-gui-extract-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let mut app = HexCraftApp::default();
    app.new_document(png.clone());
    app.scan_for_files();
    app.finish_task();
    assert_eq!(app.forensics_carved.len(), 1, "{}", app.status);
    app.start_extract_carved(&directory);
    assert!(app.task_running());
    assert!(app.task_cancellable());
    app.finish_task();
    let written = std::fs::read_dir(&directory)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(std::fs::read(written.path()).unwrap(), png);
    let _ = std::fs::remove_dir_all(&directory);

    // While a long acquisition runs, the window draws its progress bar and a
    // Cancel button that signals the task's CancelToken.
    let base = std::env::temp_dir().join(format!("hexcraft-gui-clone-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let large_source = base.join("large.bin");
    let large_file = std::fs::File::create(&large_source).unwrap();
    large_file.set_len(32 * 1024 * 1024).unwrap();
    drop(large_file);

    let mut app = HexCraftApp::default();
    app.forensics_source = large_source.display().to_string();
    app.forensics_image = base.join("running.dd").display().to_string();
    app.forensics_max = (32 * 1024 * 1024u64).to_string();
    app.dialogs.forensics = true;
    app.acquire_image();
    assert!(app.task_running());
    assert!(app.task_cancellable());
    let ctx = egui::Context::default();
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.draw(ui));
    output.textures_delta.clear();
    let mut texts = Vec::new();
    for clipped in &output.shapes {
        collect_texts(&clipped.shape, &mut texts);
    }
    if app.task_running() {
        assert!(
            texts.iter().any(|text| text == "Cancel"),
            "no Cancel button among {texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|text| text.contains("Acquiring Raw image")),
            "no acquisition label among {texts:?}"
        );
    }
    assert!(app.cancel_task());
    assert!(app.task_cancel_requested());
    app.finish_task();
    assert!(app.status.contains("cancelled"), "{}", app.status);
    let _ = std::fs::remove_file(&large_source);
    let _ = std::fs::remove_file(base.join("running.dd"));

    // Clone and rescue are wired to the same background runner.
    let source = base.join("source.bin");
    std::fs::write(&source, b"evidence").unwrap();

    let mut app = HexCraftApp::default();
    app.forensics_source = source.display().to_string();
    app.forensics_image = base.join("clone.dd").display().to_string();
    app.clone_image();
    assert!(app.task_running());
    assert!(app.task_cancellable());
    app.finish_task();
    assert_eq!(std::fs::read(base.join("clone.dd")).unwrap(), b"evidence");

    app.forensics_image = base.join("rescue.dd").display().to_string();
    app.rescue_image();
    assert!(app.task_running());
    assert!(app.task_cancellable());
    app.finish_task();
    assert_eq!(std::fs::read(base.join("rescue.dd")).unwrap(), b"evidence");
    let _ = std::fs::remove_dir_all(&base);
}
