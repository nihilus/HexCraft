//! Tests for the window-free helpers in `hexcraft::app`: offset parsing, hex
//! detection, find/replace state, and the tab editing model.

use hexcraft::app::{
    CASE_TREE_MAX_EVENTS, CASE_TREE_MAX_EVIDENCE, CONVERTIBLE_IMAGE_FORMATS, CalendarDay,
    CaseTreeRow, DEVICE_LIMIT_CHOICES, FindMode, FindState, HexCraftApp, HitFilter, HitFilterField,
    INDEX_CHUNK_BYTES, IndexBudget, IndexProgress, IndexedHit, MANUAL_MAX_QUERY,
    MANUAL_MAX_RESULTS, MANUAL_SECTIONS, MAX_CALENDAR_DAYS, MAX_DEVICE_BYTES, MAX_GALLERY_COLUMNS,
    MAX_PREVIEW_BYTES, MAX_TREE_DEPTH, MENU_ACTIONS, OCR_PAGE_SEG_MODES, ParserTreeRow,
    PreviewKind, SEARCH_CANCELLED, SPARKLINE_WIDTH, Tab, WHOLE_FILE_LIMIT_CHOICES,
    WHOLE_FILE_MAX_BYTES, block_rows_text, bmp_pixels, calendar_days, calendar_level,
    case_hunt_events, case_tree, class_percentages, clipped_text, collect_files,
    device_limit_label, disassemble_at, disassembly_line, effective_device_limit,
    entropy_sparkline, filter_hits, filter_recovery, format_bytes, gallery_columns,
    gallery_jump_target, hash_classification_rows, hex_offset, hunt_source_for,
    indexed_hit_summary, indexed_hits_csv, indexed_search, indexed_search_cancellable,
    indexed_search_document, ingest_progress_label, logical_hits_csv, logical_rows, looks_like_hex,
    manual_sections, memory_rows, ntfs_tree, ocr_rows, offset_in_text, parse_block,
    parse_block_rows, parse_offset, parser_tree, partition_tree, password_candidates, path_tree,
    pdf_page_count, png_pixels, preview_bytes, print_failure_message, print_preview_label,
    print_targets, processor_chain_label, processor_graph, processor_operation, psm_label,
    remote_address, restorable_files, restorable_path, restores_session, safe_file_name,
    search_manual, sector_label, shortcut_hint, sigma_filter_for, sigma_match_offsets,
    sigma_match_rows, tag_color, tag_text_color, template_rows, text_chunks, timeline_calendar,
    timeline_to_case_events, timestamp_label, top_digrams, ui_colors, unique_path,
    video_frame_rows, vss_tree, whole_file_limit_label, workflow_results_section,
    write_attempt_line,
};
use hexcraft::case::{
    Case, EventKind as CaseEventKind, Evidence, EvidenceKind, Examiner, ExaminerRole,
    PasswordEntry, TimelineEvent,
};
use hexcraft::document::Document;
use hexcraft::encoding::TextEncoding;
use hexcraft::events::{
    Event as ExtractedEvent, EventKind as ExtractedEventKind, EventSource, Timeline,
};
use hexcraft::gallery::{GalleryItem, GallerySource};
use hexcraft::preferences::{Session, SessionFile};
use hexcraft::search::Pattern;

// ----- parse_offset -------------------------------------------------------

#[test]
fn parse_offset_reads_decimal_and_hex_forms() {
    assert_eq!(parse_offset("10", 0), Some(10));
    assert_eq!(parse_offset("0x10", 0), Some(16));
    assert_eq!(parse_offset("0X10", 0), Some(16));
    assert_eq!(parse_offset("1A", 0), Some(26));
    assert_eq!(parse_offset("dead", 0), Some(0xDEAD));
    // All-digit input is decimal, never bare hex.
    assert_eq!(parse_offset("10", 100), Some(10));
    // Surrounding whitespace is trimmed.
    assert_eq!(parse_offset(" 10 ", 0), Some(10));
}

#[test]
fn parse_offset_moves_relative_to_the_base() {
    assert_eq!(parse_offset("+5", 100), Some(105));
    assert_eq!(parse_offset("-5", 100), Some(95));
    assert_eq!(parse_offset("+0x10", 4), Some(20));
    assert_eq!(parse_offset("-1A", 100), Some(74));
    // A relative move before the start of the document saturates at 0.
    assert_eq!(parse_offset("-5", 0), Some(0));
    assert_eq!(parse_offset("-5", 3), Some(0));
}

#[test]
fn parse_offset_rejects_empty_and_garbage() {
    assert_eq!(parse_offset("", 0), None);
    assert_eq!(parse_offset("   ", 0), None);
    assert_eq!(parse_offset("zz", 0), None);
    assert_eq!(parse_offset("12g", 0), None);
    assert_eq!(parse_offset("0x", 0), None);
    assert_eq!(parse_offset("0xZZ", 0), None);
    assert_eq!(parse_offset("+", 0), None);
    assert_eq!(parse_offset("-", 0), None);
    assert_eq!(parse_offset("1 0", 0), None);
}

// ----- looks_like_hex -----------------------------------------------------

#[test]
fn looks_like_hex_accepts_spaced_and_prefixed_pairs() {
    assert!(looks_like_hex("DE AD BE EF"));
    assert!(looks_like_hex("deadbeef"));
    assert!(looks_like_hex("0xDE,0xAD"));
    assert!(looks_like_hex("DE-AD:BE_EF"));
    assert!(looks_like_hex("12 34\r\n56\t78"));
}

#[test]
fn looks_like_hex_rejects_odd_counts_non_hex_and_empty() {
    assert!(!looks_like_hex(""));
    assert!(!looks_like_hex(" "));
    assert!(!looks_like_hex("A"));
    assert!(!looks_like_hex("ABC"));
    assert!(!looks_like_hex("GG"));
    assert!(!looks_like_hex("hello"));
    assert!(!looks_like_hex("DE AD!"));
    assert!(!looks_like_hex("Hello, world"));
}

// ----- FindState ---------------------------------------------------------

fn find_state(mode: FindMode, input: &str, encoding: TextEncoding) -> FindState {
    FindState {
        input: input.to_string(),
        mode,
        encoding,
        ..FindState::default()
    }
}

#[test]
fn find_pattern_in_hex_mode() {
    let state = find_state(FindMode::Hex, "DE AD", TextEncoding::Utf8);
    assert_eq!(
        state.pattern().unwrap(),
        Pattern::from_hex("DE AD").unwrap()
    );

    let state = find_state(FindMode::Hex, "DE ??", TextEncoding::Utf8);
    assert_eq!(
        state.pattern().unwrap(),
        Pattern::from_hex("DE ??").unwrap()
    );

    let state = find_state(FindMode::Hex, "ABC", TextEncoding::Utf8);
    let error = state.pattern().unwrap_err();
    assert!(error.contains("odd number of hex digits"), "{error}");

    let state = find_state(FindMode::Hex, "GG", TextEncoding::Utf8);
    let error = state.pattern().unwrap_err();
    assert!(error.contains("invalid character"), "{error}");

    let state = find_state(FindMode::Hex, "", TextEncoding::Utf8);
    let error = state.pattern().unwrap_err();
    assert!(error.contains("empty"), "{error}");
}

#[test]
fn find_pattern_in_text_mode_uses_the_chosen_encoding() {
    let state = find_state(FindMode::Text, "hello", TextEncoding::Utf8);
    assert_eq!(
        state.pattern().unwrap(),
        Pattern::from_text("hello", TextEncoding::Utf8, false)
    );

    let state = find_state(FindMode::Text, "hi", TextEncoding::Utf16Le);
    assert_eq!(
        state.pattern().unwrap(),
        Pattern::from_text("hi", TextEncoding::Utf16Le, false)
    );

    let mut state = find_state(FindMode::Text, "AB", TextEncoding::Ebcdic);
    state.case_insensitive = true;
    assert_eq!(
        state.pattern().unwrap(),
        Pattern::from_text("AB", TextEncoding::Ebcdic, true)
    );

    let state = find_state(FindMode::Text, "", TextEncoding::Utf8);
    assert_eq!(state.pattern().unwrap_err(), "the pattern is empty");
}

#[test]
fn replacement_bytes_in_hex_mode() {
    let mut state = find_state(FindMode::Hex, "", TextEncoding::Utf8);
    state.replacement = "DE AD".to_string();
    assert_eq!(state.replacement_bytes().unwrap(), vec![0xDE, 0xAD]);

    state.replacement = "0xDE,0xAD".to_string();
    assert_eq!(state.replacement_bytes().unwrap(), vec![0xDE, 0xAD]);

    // An empty replacement is an empty byte vector, not an error.
    state.replacement = String::new();
    assert_eq!(state.replacement_bytes().unwrap(), Vec::<u8>::new());

    state.replacement = "ABC".to_string();
    assert!(state.replacement_bytes().is_err());

    state.replacement = "GG".to_string();
    assert!(state.replacement_bytes().is_err());
}

#[test]
fn replacement_bytes_in_text_mode_encodes_with_the_charset() {
    let mut state = find_state(FindMode::Text, "", TextEncoding::Utf8);
    state.replacement = "hi".to_string();
    assert_eq!(state.replacement_bytes().unwrap(), b"hi".to_vec());

    state.encoding = TextEncoding::Utf16Le;
    assert_eq!(state.replacement_bytes().unwrap(), vec![b'h', 0, b'i', 0]);

    state.encoding = TextEncoding::Ebcdic;
    state.replacement = "AB".to_string();
    assert_eq!(
        state.replacement_bytes().unwrap(),
        TextEncoding::Ebcdic.encode("AB")
    );

    // An empty replacement stays empty in every mode and charset.
    state.replacement = String::new();
    assert_eq!(state.replacement_bytes().unwrap(), Vec::<u8>::new());
}

// ----- Tab editing model -------------------------------------------------

fn tab(bytes: &[u8]) -> Tab {
    Tab::new(Document::from_bytes(bytes.to_vec()))
}

#[test]
fn set_cursor_clamps_to_the_last_byte() {
    let mut t = tab(&[1, 2, 3, 4]);
    t.set_cursor(100, false);
    assert_eq!(t.cursor, 3);

    t.set_cursor(1, false);
    assert_eq!(t.cursor, 1);

    t.cursor = 99;
    t.anchor = Some(99);
    t.clamp_cursor();
    assert_eq!(t.cursor, 3);
    assert_eq!(t.anchor, Some(3));

    let mut empty = tab(&[]);
    empty.set_cursor(5, false);
    assert_eq!(empty.cursor, 0);
}

#[test]
fn select_all_then_delete_empties_the_document() {
    let mut t = tab(b"abcd");
    t.select_all();
    assert!(t.has_selection());
    assert_eq!(t.selection_span(), 0..4);
    assert_eq!(t.selection_bytes(), b"abcd");

    t.delete_selection();
    assert_eq!(t.doc.bytes(), b"");
    assert_eq!(t.cursor, 0);
    assert_eq!(t.anchor, None);
    assert!(!t.has_selection());

    // Select-all on an empty document changes nothing.
    t.select_all();
    assert!(!t.has_selection());
    assert_eq!(t.cursor, 0);
}

#[test]
fn nibble_typing_completes_a_byte_and_advances() {
    let mut t = tab(&[0x00, 0x00]);
    t.type_hex_digit(0xA);
    assert_eq!(t.doc.bytes(), &[0xA0, 0x00]);
    assert_eq!(t.pending_nibble, Some(0xA));
    assert_eq!(t.cursor, 0);

    t.type_hex_digit(0xB);
    assert_eq!(t.doc.bytes(), &[0xAB, 0x00]);
    assert_eq!(t.pending_nibble, None);
    assert_eq!(t.cursor, 1);

    // On the last byte the cursor stays put after the second nibble.
    t.type_hex_digit(0xC);
    t.type_hex_digit(0xD);
    assert_eq!(t.doc.bytes(), &[0xAB, 0xCD]);
    assert_eq!(t.cursor, 1);
}

#[test]
fn insert_mode_appends_instead_of_overwriting() {
    let mut overwrite = tab(&[1, 2, 3]);
    overwrite.set_cursor(1, false);
    overwrite.write_bytes(&[9, 8]);
    assert_eq!(overwrite.doc.bytes(), &[1, 9, 8]);
    // The cursor stays on a valid byte, so it clamps to the new last offset.
    assert_eq!(overwrite.cursor, 2);

    let mut insert = tab(&[1, 2, 3]);
    insert.set_cursor(1, false);
    insert.insert_mode = true;
    insert.write_bytes(&[9, 8]);
    assert_eq!(insert.doc.bytes(), &[1, 9, 8, 2, 3]);
    assert_eq!(insert.cursor, 3);
}

#[test]
fn undo_restores_the_edited_bytes() {
    let mut t = tab(&[0x00, 0x00]);
    t.type_hex_digit(0xA);
    t.type_hex_digit(0xB);
    assert_eq!(t.doc.bytes(), &[0xAB, 0x00]);
    t.undo();
    assert_eq!(t.doc.bytes(), &[0x00, 0x00]);
    assert_eq!(t.cursor, 0);
    assert!(t.doc.can_redo());

    let mut t = tab(&[1, 2, 3]);
    t.set_cursor(1, false);
    t.write_bytes(&[9]);
    assert_eq!(t.doc.bytes(), &[1, 9, 3]);
    t.undo();
    assert_eq!(t.doc.bytes(), &[1, 2, 3]);
    assert_eq!(t.cursor, 1);
}

#[test]
fn backspace_at_offset_zero_is_a_no_op() {
    let mut t = tab(&[1, 2, 3]);
    t.set_cursor(0, false);
    t.backspace();
    assert_eq!(t.doc.bytes(), &[1, 2, 3]);
    assert_eq!(t.cursor, 0);
    assert!(!t.doc.can_undo());

    t.set_cursor(2, false);
    t.backspace();
    assert_eq!(t.doc.bytes(), &[1, 3]);
    assert_eq!(t.cursor, 1);
}

#[test]
fn write_bytes_over_a_selection_replaces_it() {
    let mut t = tab(&[1, 2, 3, 4, 5]);
    t.set_cursor(1, false);
    t.set_cursor(3, true);
    assert!(t.has_selection());
    assert_eq!(t.selection_span(), 1..4);

    t.write_bytes(&[0xAA, 0xBB]);
    assert_eq!(t.doc.bytes(), &[1, 0xAA, 0xBB, 5]);
    assert_eq!(t.cursor, 1);
    assert_eq!(t.anchor, None);
    assert!(!t.has_selection());
}

#[test]
fn preferences_roundtrip_through_the_app() {
    use eframe::egui;
    use hexcraft::app::{BYTES_PER_ROW_CHOICES, GROUP_CHOICES, HexCraftApp};

    let mut app = HexCraftApp::default();
    app.settings.bytes_per_row = 32;
    app.settings.group_size = 4;
    app.settings.charset = TextEncoding::Ebcdic;
    app.settings.show_ascii = false;
    app.settings.reverse_groups = true;
    app.theme = egui::ThemePreference::Dark;
    app.dialogs.inspector = true;
    app.recent
        .push(std::path::PathBuf::from("/tmp/example.bin"));

    assert!(BYTES_PER_ROW_CHOICES.contains(&32));
    assert!(GROUP_CHOICES.contains(&4));

    let preferences = app.preferences();
    let mut other = HexCraftApp::default();
    other.apply_preferences(&preferences);
    assert_eq!(other.settings.bytes_per_row, 32);
    assert_eq!(other.settings.group_size, 4);
    assert_eq!(other.settings.charset, TextEncoding::Ebcdic);
    assert!(!other.settings.show_ascii);
    assert!(other.settings.reverse_groups);
    assert_eq!(other.theme, egui::ThemePreference::Dark);
    assert!(other.dialogs.inspector);
    assert_eq!(
        other.recent,
        vec![std::path::PathBuf::from("/tmp/example.bin")]
    );

    // Values this build no longer supports fall back to the defaults.
    let mut stale = preferences.clone();
    stale.bytes_per_row = 999;
    stale.group_size = 999;
    stale.charset = "No Such Charset".into();
    stale.theme = "neon".into();
    let mut other = HexCraftApp::default();
    other.apply_preferences(&stale);
    assert_eq!(other.settings.bytes_per_row, 16);
    assert_eq!(other.settings.group_size, 1);
    assert_eq!(other.settings.charset, TextEncoding::Utf8);
    assert_eq!(other.theme, egui::ThemePreference::System);
}

// ----- parser tree --------------------------------------------------------

#[test]
fn path_tree_nests_entries_by_path_component() {
    let row = |path: &str, detail: &str, offset: Option<usize>| ParserTreeRow {
        path: path.into(),
        detail: detail.into(),
        offset,
    };
    let tree = path_tree(&[
        row("/dir/a.txt", "5 bytes", Some(100)),
        row("/dir/sub/b.txt", "7 bytes", Some(200)),
        row("/c.txt", "1 byte", None),
        // The same path again updates the node instead of duplicating it.
        row("dir/a.txt", "6 bytes", Some(101)),
        // A path without a component adds nothing.
        row("///", "ignored", None),
    ]);

    assert_eq!(tree.len(), 2);
    assert_eq!(tree[0].label, "dir");
    assert_eq!(tree[0].children.len(), 2);
    assert_eq!(tree[0].children[0].label, "a.txt");
    assert_eq!(tree[0].children[0].detail, "6 bytes");
    assert_eq!(tree[0].children[0].offset, Some(101));
    assert_eq!(tree[0].children[1].label, "sub");
    assert_eq!(tree[0].children[1].children[0].label, "b.txt");
    assert_eq!(tree[0].children[1].children[0].offset, Some(200));
    assert_eq!(tree[1].label, "c.txt");
}

#[test]
fn path_tree_caps_hostile_depth() {
    let deep = vec!["x"; 500].join("/");
    let tree = path_tree(&[ParserTreeRow {
        path: deep,
        detail: String::new(),
        offset: None,
    }]);
    let mut depth = 0;
    let mut level = &tree;
    while let Some(node) = level.first() {
        depth += 1;
        level = &node.children;
    }
    assert_eq!(depth, MAX_TREE_DEPTH);
}

#[test]
fn vss_tree_lists_stores_and_shadow_copies() {
    let copy = hexcraft::vss::ShadowCopy {
        original_offset: 0x20_000,
        original_length: 0x10_000,
        block_size: 0x4000,
        ..Default::default()
    };
    let store = hexcraft::vss::VssStore {
        offset: 0x1000,
        shadow_copies: vec![copy],
        ..Default::default()
    };

    let nodes = vss_tree(&[store]);
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].offset, Some(0x1000));
    assert_eq!(nodes[0].children.len(), 1);
    let shadow = &nodes[0].children[0];
    assert_eq!(shadow.offset, Some(0x20_000));
    assert!(shadow.detail.contains("65536 bytes"), "{}", shadow.detail);
    assert!(shadow.detail.contains("4 block(s)"), "{}", shadow.detail);
}

#[test]
fn ntfs_tree_nests_directory_entries() {
    let entry = |path: &str, name: &str, is_dir: bool, size: u64, mft: u64| hexcraft::ntfs::Entry {
        mft_index: mft,
        path: path.into(),
        name: name.into(),
        is_dir,
        links: 1,
        size,
        namespace: 1,
        created: None,
        modified: None,
        mft_modified: None,
        accessed: None,
        timestamp_sources: Default::default(),
        object_id: None,
    };
    let volume = hexcraft::ntfs::VolumeInfo {
        serial_number: 0x1234_5678,
        bytes_per_sector: 512,
        sectors_per_cluster: 8,
        cluster_size: 4096,
        total_sectors: 2048,
        mft_lcn: 4,
        mft_mirror_lcn: 8,
        mft_record_size: 1024,
        index_record_size: 4096,
        volume_name: Some("Demo".into()),
    };

    let node = ntfs_tree(
        &volume,
        &[
            entry("/", "", true, 0, 5),
            entry("/a.txt", "a.txt", false, 10, 6),
            entry("/dir/b.txt", "b.txt", false, 20, 7),
        ],
    );
    assert_eq!(node.label, "NTFS: Demo");
    assert!(node.detail.contains("12345678"), "{}", node.detail);
    assert_eq!(node.children.len(), 2);
    assert_eq!(node.children[0].label, "a.txt");
    assert!(node.children[0].detail.contains("MFT 6"));
    assert_eq!(node.children[1].label, "dir");
    assert_eq!(node.children[1].children[0].label, "b.txt");
}

// A 1.44 MB floppy-style FAT12 volume with one file, as the filesystem
// parser's own tests lay it out.
fn put_u16(image: &mut [u8], offset: usize, value: u16) {
    image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(image: &mut [u8], offset: usize, value: u32) {
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn fat12_image() -> Vec<u8> {
    let bytes_per_sector = 512usize;
    let total_sectors = 2880usize;
    let fat_sectors = 9u16;
    let root_entries = 224u16;
    let root_dir_sectors = usize::from(root_entries) * 32 / bytes_per_sector;
    let mut image = vec![0u8; total_sectors * bytes_per_sector];

    image[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    image[3..11].copy_from_slice(b"MSDOS5.0");
    put_u16(&mut image, 11, bytes_per_sector as u16);
    image[13] = 1;
    put_u16(&mut image, 14, 1);
    image[16] = 2;
    put_u16(&mut image, 17, root_entries);
    put_u16(&mut image, 19, total_sectors as u16);
    image[21] = 0xF0;
    put_u16(&mut image, 22, fat_sectors);
    put_u16(&mut image, 24, 18);
    put_u16(&mut image, 26, 2);
    image[38] = 0x29;
    put_u32(&mut image, 39, 0x0BAD_F00D);
    image[43..54].copy_from_slice(b"FLOPPY     ");
    image[54..62].copy_from_slice(b"FAT12   ");
    image[510] = 0x55;
    image[511] = 0xAA;

    // FAT12 packs two 12-bit entries in three bytes: 0/1 then 2/3.
    for copy in 0..2 {
        let base = (1 + copy * usize::from(fat_sectors)) * bytes_per_sector;
        image[base..base + 3].copy_from_slice(&[0xF0, 0xFF, 0xFF]);
        image[base + 3..base + 5].copy_from_slice(&[0xFF, 0xFF]);
    }

    let root = (1 + 2 * usize::from(fat_sectors)) * bytes_per_sector;
    let entry = root;
    image[entry..entry + 11].copy_from_slice(b"A       TXT");
    image[entry + 11] = 0x20;
    // 2024-05-06 07:08:10, so the entry yields a timeline event.
    put_u16(&mut image, entry + 22, (7 << 11) | (8 << 5) | (10 / 2));
    put_u16(&mut image, entry + 24, ((2024 - 1980) << 9) | (5 << 5) | 6);
    put_u16(&mut image, entry + 26, 2);
    put_u32(&mut image, entry + 28, 5);

    let data = root + root_dir_sectors * bytes_per_sector;
    image[data..data + 5].copy_from_slice(b"fat12");
    image
}

#[test]
fn parser_tree_opens_a_fat_volume_with_offsets() {
    let image = fat12_image();
    let tree = parser_tree(&image);
    assert_eq!(tree.len(), 1);
    assert_eq!(tree[0].label, "Filesystem: FAT12");
    assert_eq!(tree[0].children.len(), 1);
    let file = &tree[0].children[0];
    assert_eq!(file.label, "A.TXT");
    // The file's data starts at cluster 2, after the root directory.
    assert_eq!(file.offset, Some(16_896));
    assert!(file.detail.contains("5 bytes"), "{}", file.detail);
    // Nothing to show for an image whose structure is unknown.
    assert!(parser_tree(&[0u8; 64]).is_empty());
}

#[test]
fn partition_tree_lists_partitions() {
    let table = hexcraft::partition::PartitionTable {
        scheme: hexcraft::partition::Scheme::Mbr,
        sector_size: 512,
        partitions: vec![hexcraft::partition::Partition {
            index: 1,
            scheme: hexcraft::partition::Scheme::Mbr,
            type_id: 0x0B,
            type_guid: None,
            unique_guid: None,
            name: String::new(),
            start_lba: 2048,
            sector_count: 4096,
            bootable: false,
            attributes: 0,
            flags: 0,
        }],
        warnings: Vec::new(),
        errors: Vec::new(),
    };
    let node = partition_tree(&table).expect("one partition makes a node");
    assert_eq!(node.label, "Partitions (MBR)");
    assert_eq!(node.children.len(), 1);
    assert_eq!(node.children[0].offset, Some(2048 * 512));
    assert!(partition_tree(&hexcraft::partition::PartitionTable::default()).is_none());
}

#[test]
fn parser_tree_reaches_a_filesystem_inside_a_partition() {
    // An MBR with one FAT12 partition at LBA 1.
    let fat = fat12_image();
    let mut image = vec![0u8; 512 + fat.len()];
    image[512..].copy_from_slice(&fat);
    let entry = 446;
    image[entry + 4] = 0x0B;
    put_u32(&mut image, entry + 8, 1);
    put_u32(&mut image, entry + 12, (fat.len() / 512) as u32);
    image[510] = 0x55;
    image[511] = 0xAA;

    let tree = parser_tree(&image);
    assert_eq!(tree.len(), 1);
    assert_eq!(tree[0].label, "Partitions (MBR)");
    let volume = &tree[0].children[0].children[0];
    assert_eq!(volume.label, "Filesystem: FAT12");
    let file = &volume.children[0];
    assert_eq!(file.label, "A.TXT");
    // Offsets are relative to the whole document, not the partition.
    assert_eq!(file.offset, Some(512 + 16_896));
}

#[test]
fn fat_volume_events_reach_the_case() {
    let mut app = HexCraftApp::default();
    app.new_document(fat12_image());
    app.extract_events_from_document();

    let case = app.case.as_ref().expect("extraction creates a case");
    assert!(
        case.events.iter().any(|event| event.subject == "A.TXT"
            && event.kind == CaseEventKind::Modified
            && event.source == "Filesystem"),
        "{:?}",
        case.events
    );
}

#[test]
fn timeline_events_become_case_events() {
    let mut timeline = Timeline::new();
    timeline.add(ExtractedEvent::new(
        1_700_000_000,
        EventSource::Filesystem,
        ExtractedEventKind::Modified,
        "C:\\a.txt",
        "written",
    ));
    timeline.add(ExtractedEvent::new(
        1_700_000_100,
        EventSource::Registry,
        ExtractedEventKind::Deleted,
        "HKCU\\x",
        "key deleted",
    ));

    let events = timeline_to_case_events(&timeline);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].timestamp, 1_700_000_000);
    assert_eq!(events[0].source, "Filesystem");
    assert_eq!(events[0].kind, CaseEventKind::Modified);
    assert_eq!(events[0].subject, "C:\\a.txt");
    assert_eq!(events[0].detail, "written");
    assert_eq!(events[1].source, "Registry");
    assert_eq!(events[1].kind, CaseEventKind::Other);
}

// ----- indexed search -----------------------------------------------------

#[test]
fn text_chunks_split_at_line_and_char_boundaries() {
    let text = "one\ntwo\nthree\n";
    let chunks = text_chunks(text, 5);
    let mut offset = 0;
    for (start, chunk) in &chunks {
        assert_eq!(*start, offset);
        assert!(!chunk.is_empty());
        assert!(chunk.len() <= 5, "{chunk:?}");
        offset += chunk.len();
    }
    assert_eq!(offset, text.len());

    // A multi-byte character is never split.
    let unicode = "ééééé";
    let mut offset = 0;
    for (start, chunk) in text_chunks(unicode, 3) {
        assert_eq!(start, offset);
        assert!(unicode.contains(chunk));
        offset += chunk.len();
    }
    assert_eq!(offset, unicode.len());
    assert!(text_chunks("", 16).is_empty());
}

#[test]
fn indexed_search_returns_offsets_and_snippets() {
    let text = "alpha beta gamma\nthe quick brown fox\ndelta quick dog\n";
    let rows = indexed_search(text, "quick dog", 4).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].offset, text.find("quick").unwrap());
    assert_eq!(rows[0].length, "quick".len());
    assert!(rows[0].snippet.contains("quick"), "{}", rows[0].snippet);
    assert!(rows[0].score > 0.0);
}

#[test]
fn indexed_search_maps_hits_back_to_their_chunk() {
    // The filler pushes the needle past the first chunk, so the hit's offset
    // must include the chunk's base offset.
    let text = format!("{}\nneedle here\n", "filler ".repeat(20_000));
    let rows = indexed_search(&text, "needle", 6).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].offset, text.find("needle").unwrap());
    // The hit is in a later chunk, not the first one.
    assert!(rows[0].document > 0);
    assert!(rows[0].snippet.contains("needle"));
}

#[test]
fn indexed_search_reports_query_errors() {
    let error = indexed_search("alpha beta", "", 4).unwrap_err();
    assert!(error.contains("empty"), "{error}");
    let error = indexed_search("alpha beta", "(", 4).unwrap_err();
    assert!(error.contains("query"), "{error}");
    // A term that is not in the text matches nothing.
    assert!(indexed_search("alpha beta", "gamma", 4).unwrap().is_empty());
    assert!(indexed_search("", "alpha", 4).unwrap().is_empty());
}

#[test]
fn indexed_hits_csv_quotes_snippets() {
    let rows = vec![
        IndexedHit {
            document: 0,
            name: "chunk 0".into(),
            offset: 10,
            length: 4,
            snippet: "a, \"b\"".into(),
            score: 1.5,
            terms: vec!["alpha".into()],
        },
        IndexedHit {
            document: 1,
            name: "chunk 1".into(),
            offset: 20,
            length: 2,
            snippet: "plain".into(),
            score: 0.25,
            terms: vec!["beta".into()],
        },
    ];
    let csv = indexed_hits_csv(&rows);
    assert_eq!(
        csv,
        "offset,length,score,snippet\n10,4,1.5000,\"a, \"\"b\"\"\"\n20,2,0.2500,plain\n"
    );
}

// ----- theme-aware colours ------------------------------------------------

#[test]
fn ui_colors_follow_the_visuals() {
    use eframe::egui;

    let light = egui::Visuals::light();
    let dark = egui::Visuals::dark();
    let light_colors = ui_colors(&light);
    let dark_colors = ui_colors(&dark);

    // Warning and error come straight from the active visuals.
    assert_eq!(light_colors.warning, light.warn_fg_color);
    assert_eq!(light_colors.error, light.error_fg_color);
    assert_eq!(dark_colors.warning, dark.warn_fg_color);
    assert_eq!(dark_colors.error, dark.error_fg_color);

    // The success green is picked per background, so the themes differ.
    assert_ne!(light_colors.success, dark_colors.success);
    for colors in [light_colors, dark_colors] {
        assert_ne!(colors.warning, colors.error);
        assert_ne!(colors.warning, colors.success);
        assert_ne!(colors.error, colors.success);
    }
}

#[test]
fn cell_colors_adapt_to_the_theme() {
    use eframe::egui;
    use hexcraft::hex_view::{cell_colors, modified_text_color};

    let light = egui::Visuals::light();
    let dark = egui::Visuals::dark();

    // A search hit is a light yellow wash with dark text in the light theme
    // and keeps the olive background in the dark theme.
    let light_hit = cell_colors(&light, false, false, true);
    let dark_hit = cell_colors(&dark, false, false, true);
    assert_ne!(light_hit.background, dark_hit.background);
    let background = light_hit.background;
    assert!(
        background.r() > 200 && background.g() > 200 && background.b() < 200,
        "{background:?}"
    );
    let text = light_hit.text.expect("light hits need a text colour");
    assert!(
        text.r() < 100 && text.g() < 100 && text.b() < 100,
        "{text:?}"
    );
    assert_eq!(dark_hit.background, egui::Color32::from_rgb(90, 70, 0));

    // Cursor and selection both use the theme's selection colour but stay
    // distinguishable, with a text colour of their own.
    let cursor = cell_colors(&dark, true, false, false);
    let selected = cell_colors(&dark, false, true, false);
    assert_eq!(cursor.background, dark.selection.bg_fill);
    assert_ne!(cursor.background, selected.background);
    assert!(cursor.text.is_some());
    assert!(selected.text.is_some());

    // Nothing highlighted: transparent, default text.
    let plain = cell_colors(&light, false, false, false);
    assert_eq!(plain.background, egui::Color32::TRANSPARENT);
    assert_eq!(plain.text, None);

    // The modified-byte colour differs per theme and never collides with the
    // search-hit background it is drawn next to.
    let light_modified = modified_text_color(&light);
    let dark_modified = modified_text_color(&dark);
    assert_eq!(dark_modified, dark.hyperlink_color);
    assert_ne!(light_modified, dark_modified);
    assert_ne!(light_modified, light_hit.background);
    assert_ne!(dark_modified, dark_hit.background);
}

/// Draw one frame of an app set to `theme` on `ctx`, and tell whether the
/// root `Ui` ended up with dark visuals.
fn draw_themed_frame(
    ctx: &eframe::egui::Context,
    theme: eframe::egui::ThemePreference,
) -> (HexCraftApp, bool) {
    let mut app = HexCraftApp::default();
    app.theme = theme;
    let mut dark = false;
    let mut output = ctx.run_ui(eframe::egui::RawInput::default(), |ui| {
        app.draw(ui);
        dark = ui.visuals().dark_mode;
    });
    output.textures_delta.clear();
    (app, dark)
}

/// The menu bar, toolbar, tabs and hex view are drawn straight onto the
/// window, so the window's clear colour is their background.
#[test]
fn window_background_follows_the_chosen_theme() {
    use eframe::egui;

    for (theme, visuals) in [
        (egui::ThemePreference::Light, egui::Visuals::light()),
        (egui::ThemePreference::Dark, egui::Visuals::dark()),
    ] {
        let mut app = HexCraftApp::default();
        app.theme = theme;
        let ctx = egui::Context::default();
        let (app, _) = draw_themed_frame(&ctx, theme);

        let clear = eframe::App::clear_color(&app, &ctx.global_style().visuals);
        assert_eq!(
            clear,
            visuals.panel_fill.to_normalized_gamma_f32(),
            "{theme:?}"
        );
    }
}

/// The root `Ui` is created before the preference is applied; its text must
/// not lag a frame behind the window background.
#[test]
fn chosen_theme_applies_to_the_frame_that_draws_it() {
    use eframe::egui;

    for (before, chosen) in [
        (egui::Theme::Dark, egui::ThemePreference::Light),
        (egui::Theme::Light, egui::ThemePreference::Dark),
    ] {
        let ctx = egui::Context::default();
        ctx.set_theme(before);
        let (_, dark) = draw_themed_frame(&ctx, chosen);
        assert_eq!(dark, chosen == egui::ThemePreference::Dark, "{chosen:?}");
    }
}

/// winit reports no system theme on Linux, so the one read from the desktop
/// stands in for it; an explicit choice still wins.
#[test]
fn the_desktop_theme_is_used_only_while_the_system_is_followed() {
    use eframe::egui::{Theme, ThemePreference};

    for (chosen, desktop, winit, dark) in [
        (ThemePreference::System, Some(Theme::Light), None, false),
        (ThemePreference::System, Some(Theme::Dark), None, true),
        (ThemePreference::Dark, Some(Theme::Light), None, true),
        (ThemePreference::Light, Some(Theme::Dark), None, false),
        // Windows and macOS: nothing is read, winit's value stays.
        (ThemePreference::System, None, Some(Theme::Light), false),
    ] {
        let ctx = eframe::egui::Context::default();
        let mut app = HexCraftApp::default();
        app.theme = chosen;
        app.system_theme = desktop;
        let input = eframe::egui::RawInput {
            system_theme: winit,
            ..Default::default()
        };
        let mut drawn_dark = None;
        let mut output = ctx.run_ui(input, |ui| {
            app.draw(ui);
            drawn_dark = Some(ui.visuals().dark_mode);
        });
        output.textures_delta.clear();
        assert_eq!(drawn_dark, Some(dark), "{chosen:?} {desktop:?} {winit:?}");
    }
}

/// One frame of the window on a light desktop: how often the desktop was
/// read, and the labelled widgets with their centres.
fn window_frame(
    ctx: &eframe::egui::Context,
    app: &mut HexCraftApp,
    events: Vec<eframe::egui::Event>,
) -> (usize, Vec<(String, eframe::egui::Pos2)>) {
    use eframe::egui;

    ctx.enable_accesskit();
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 800.0),
        )),
        events,
        ..Default::default()
    };
    let mut reads = 0;
    let mut output = ctx.run_ui(input, |ui| {
        app.draw_window(ui, || {
            reads += 1;
            Some(egui::Theme::Light)
        });
    });
    output.textures_delta.clear();
    let widgets = output
        .platform_output
        .accesskit_update
        .map(|update| update.nodes)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(_, node)| {
            let label = node.label().or_else(|| node.value())?.to_owned();
            let bounds = node.bounds()?;
            let centre = egui::pos2(
                (bounds.x0 + bounds.x1) as f32 / 2.0,
                (bounds.y0 + bounds.y1) as f32 / 2.0,
            );
            Some((label, centre))
        })
        .collect();
    (reads, widgets)
}

/// Clicks the widget whose label starts with `label`; returns the desktop reads.
fn click(ctx: &eframe::egui::Context, app: &mut HexCraftApp, label: &str) -> usize {
    use eframe::egui;

    let (_, widgets) = window_frame(ctx, app, Vec::new());
    let pos = widgets
        .iter()
        .find(|(name, _)| name.starts_with(label))
        .unwrap_or_else(|| panic!("no {label:?} in {widgets:?}"))
        .1;
    [true, false]
        .into_iter()
        .map(|pressed| {
            let button = egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            window_frame(ctx, app, vec![egui::Event::PointerMoved(pos), button]).0
        })
        .sum()
}

#[test]
fn regaining_focus_rereads_the_followed_desktop_theme() {
    use eframe::egui::{Event, Theme, ThemePreference};

    let ctx = eframe::egui::Context::default();
    let mut app = HexCraftApp::default();
    app.system_theme = Some(Theme::Dark);
    for events in [Vec::new(), vec![Event::WindowFocused(false)]] {
        assert_eq!(window_frame(&ctx, &mut app, events).0, 0);
    }

    let focused = vec![Event::WindowFocused(true)];
    assert_eq!(window_frame(&ctx, &mut app, focused.clone()).0, 1);
    assert_eq!(app.system_theme, Some(Theme::Light));
    assert_eq!(ctx.theme(), Theme::Light);

    app.theme = ThemePreference::Dark;
    assert_eq!(window_frame(&ctx, &mut app, focused).0, 0);
}

#[test]
fn choosing_to_follow_the_system_rereads_the_desktop_theme() {
    use eframe::egui::{Theme, ThemePreference};

    let ctx = eframe::egui::Context::default();
    let mut app = HexCraftApp::default();
    app.theme = ThemePreference::Dark;
    let mut reads = 0;
    for label in ["View", "Theme", "Follow operating system"] {
        reads += click(&ctx, &mut app, label);
    }
    assert_eq!(app.theme, ThemePreference::System);
    assert_eq!(reads, 1);
    assert_eq!(app.system_theme, Some(Theme::Light));

    window_frame(&ctx, &mut app, Vec::new());
    assert_eq!(ctx.theme(), Theme::Light);
}

/// WCAG 2 contrast ratio of two opaque colours.
fn contrast_ratio(a: eframe::egui::Color32, b: eframe::egui::Color32) -> f32 {
    let luminance = |color: eframe::egui::Color32| {
        let linear = eframe::egui::Rgba::from(color);
        0.2126 * linear.r() + 0.7152 * linear.g() + 0.0722 * linear.b()
    };
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

#[test]
fn light_theme_coloured_text_is_readable() {
    use eframe::egui;

    let ctx = egui::Context::default();
    draw_themed_frame(&ctx, egui::ThemePreference::Light);
    let visuals = ctx.global_style().visuals.clone();
    let colors = ui_colors(&visuals);

    for (name, color) in [
        ("warning", colors.warning),
        ("error", colors.error),
        ("success", colors.success),
        ("link", visuals.hyperlink_color),
    ] {
        for background in [visuals.panel_fill, visuals.window_fill] {
            let ratio = contrast_ratio(color, background);
            assert!(ratio >= 4.5, "{name} {color:?}: {ratio:.2}:1");
        }
    }
}

#[test]
fn close_dialogs_closes_windows_but_keeps_the_inspector() {
    let mut app = HexCraftApp::default();
    app.dialogs.find = true;
    app.dialogs.case = true;
    app.dialogs.inspector = true;
    app.dialogs.case_tree = true;

    assert!(app.close_dialogs());
    assert!(!app.dialogs.find);
    assert!(!app.dialogs.case);
    assert!(app.dialogs.inspector);
    assert!(app.dialogs.case_tree);
    // Nothing left to close.
    assert!(!app.close_dialogs());
}

#[test]
fn indexed_search_stops_when_cancelled() {
    use std::sync::atomic::AtomicBool;

    let text = "alpha beta gamma\n".repeat(1000);
    let cancelled = AtomicBool::new(true);
    let error = indexed_search_cancellable(&text, "alpha", 4, &cancelled).unwrap_err();
    assert_eq!(error, SEARCH_CANCELLED);

    let running = AtomicBool::new(false);
    let hits = indexed_search_cancellable(&text, "alpha", 4, &running).unwrap();
    assert!(!hits.is_empty());
}

/// A sparse file of `size` bytes with `markers` written at their offsets.
fn sparse_file(name: &str, size: usize, markers: &[(usize, &[u8])]) -> std::path::PathBuf {
    use std::io::{Seek, SeekFrom, Write};

    let path = std::env::temp_dir().join(format!("hexcraft-{name}-{}.bin", std::process::id()));
    let mut file = std::fs::File::create(&path).unwrap();
    file.set_len(size as u64).unwrap();
    for (offset, bytes) in markers {
        file.seek(SeekFrom::Start(*offset as u64)).unwrap();
        file.write_all(bytes).unwrap();
    }
    file.flush().unwrap();
    path
}

const BIG_DOCUMENT: usize = 100 * 1024 * 1024;
const EARLY_MARKER: usize = 512 * 1024;
const LATE_MARKER: usize = BIG_DOCUMENT - 1000;

fn big_document(name: &str) -> (std::path::PathBuf, Document) {
    let path = sparse_file(
        name,
        BIG_DOCUMENT,
        &[(EARLY_MARKER, b"earlyterm"), (LATE_MARKER, b"lateterm")],
    );
    let doc = Document::open_paged(&path, 256 * 1024).unwrap();
    (path, doc)
}

#[test]
fn indexed_search_document_indexes_only_the_budget() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let (path, doc) = big_document("index-budget");
    let cancel = AtomicBool::new(false);
    let seen = AtomicUsize::new(0);
    let small = IndexBudget {
        max_bytes: 1024 * 1024,
        ..IndexBudget::default()
    };
    let rows = indexed_search_document(
        &doc,
        TextEncoding::Utf8,
        "lateterm",
        4,
        small,
        &cancel,
        |done| seen.store(done, Ordering::Relaxed),
    )
    .unwrap();
    assert!(rows.is_empty(), "a term past the budget is not indexed");
    assert_eq!(seen.load(Ordering::Relaxed), small.max_bytes);

    let rows = indexed_search_document(
        &doc,
        TextEncoding::Utf8,
        "earlyterm",
        4,
        small,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].offset, EARLY_MARKER);
    let _ = std::fs::remove_file(path);
}

#[test]
fn indexed_search_document_finds_a_term_in_the_last_chunk() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let (path, doc) = big_document("index-whole");
    let cancel = AtomicBool::new(false);
    let seen = AtomicUsize::new(0);
    let rows = indexed_search_document(
        &doc,
        TextEncoding::Utf8,
        "lateterm",
        4,
        IndexBudget {
            max_bytes: 0,
            ..IndexBudget::default()
        },
        &cancel,
        |done| seen.store(done, Ordering::Relaxed),
    )
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].offset, LATE_MARKER);
    assert_eq!(rows[0].length, "lateterm".len());
    assert!(rows[0].snippet.contains("lateterm"), "{}", rows[0].snippet);
    assert_eq!(seen.load(Ordering::Relaxed), BIG_DOCUMENT);
    let _ = std::fs::remove_file(path);
}

#[test]
fn indexed_search_document_cancels_between_chunks() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let (path, doc) = big_document("index-cancel");
    let cancel = AtomicBool::new(false);
    let seen = AtomicUsize::new(0);
    let error = indexed_search_document(
        &doc,
        TextEncoding::Utf8,
        "lateterm",
        4,
        IndexBudget {
            max_bytes: 0,
            ..IndexBudget::default()
        },
        &cancel,
        |done| {
            seen.store(done, Ordering::Relaxed);
            if done >= 2 * INDEX_CHUNK_BYTES {
                cancel.store(true, Ordering::Relaxed);
            }
        },
    )
    .unwrap_err();
    assert_eq!(error, SEARCH_CANCELLED);
    let stopped = seen.load(Ordering::Relaxed);
    assert!(stopped >= 2 * INDEX_CHUNK_BYTES);
    assert!(stopped < BIG_DOCUMENT, "stopped after {stopped} bytes");
    let _ = std::fs::remove_file(path);
}

#[test]
fn index_progress_reports_bytes_and_fraction() {
    let progress = IndexProgress::new(200);
    assert_eq!(progress.label(), "Indexing 0 of 200 bytes…");
    assert_eq!(progress.fraction(), 0.0);
    progress.record(100);
    assert_eq!(progress.done(), 100);
    assert_eq!(progress.total(), 200);
    assert_eq!(progress.fraction(), 0.5);
    assert_eq!(progress.label(), "Indexing 100 of 200 bytes…");
    progress.record(200);
    assert_eq!(progress.fraction(), 1.0);
    assert_eq!(progress.label(), "Searching…");
    assert_eq!(IndexProgress::new(0).fraction(), 1.0);
}

#[test]
fn background_indexed_search_covers_documents_past_the_old_cap() {
    // The old indexed search read at most 32 MiB; the page-cached document is
    // larger and the hit sits past that old cap.
    let size = 33 * 1024 * 1024;
    let marker = size - 1000;
    let path = sparse_file("index-app", size, &[(marker, b"beyondterm")]);
    let mut app = HexCraftApp::default();
    app.paged_file_bytes = 1024;
    app.open_path(path.clone());
    assert!(app.tabs[app.active].doc.is_paged());
    app.indexed_query = "beyondterm".into();
    app.start_indexed_search();
    app.finish_indexed_search();
    assert_eq!(app.indexed_hits.len(), 1, "{}", app.indexed_message);
    assert_eq!(app.indexed_hits[0].offset, marker);
    let _ = std::fs::remove_file(path);
}

#[test]
fn background_indexed_search_finishes_with_hits() {
    let mut app = HexCraftApp::default();
    app.new_document(b"alpha beta\nalpha gamma\n".to_vec());
    app.indexed_query = "alpha".into();

    app.start_indexed_search();
    app.finish_indexed_search();
    assert!(!app.indexed_hits.is_empty(), "{}", app.indexed_message);
    assert!(app.busy_label().is_none());
}

#[test]
fn indexed_hit_summary_reports_the_read_range() {
    assert_eq!(indexed_hit_summary(0, 100, 100), "0 hit(s)");
    assert_eq!(indexed_hit_summary(3, 100, 100), "3 hit(s)");
    assert_eq!(
        indexed_hit_summary(3, 100, 200),
        "3 hit(s) in the first 100 of 200 bytes"
    );
}

// ----- gallery, calendar and preview --------------------------------------

fn gallery_item(offset: usize, length: usize) -> GalleryItem {
    GalleryItem {
        offset,
        length,
        format: "PNG".into(),
        width: Some(16),
        height: Some(8),
        source: GallerySource::EmbeddedImage,
    }
}

#[test]
fn gallery_columns_stay_within_the_cap() {
    assert_eq!(gallery_columns(0.0, 100.0), 1);
    assert_eq!(gallery_columns(-50.0, 100.0), 1);
    assert_eq!(gallery_columns(f32::NAN, 100.0), 1);
    assert_eq!(gallery_columns(100.0, 0.0), 1);
    assert_eq!(gallery_columns(250.0, 100.0), 2);
    assert_eq!(gallery_columns(10_000.0, 100.0), MAX_GALLERY_COLUMNS);
}

#[test]
fn gallery_jump_prefers_a_typed_offset_then_the_selection() {
    let items = [gallery_item(0x40, 8), gallery_item(0x80, 16)];
    assert_eq!(
        gallery_jump_target("0x100", 0, Some(1), &items),
        Some(0x100)
    );
    assert_eq!(gallery_jump_target("+4", 0x40, Some(1), &items), Some(0x44));
    assert_eq!(gallery_jump_target("", 0x40, Some(1), &items), Some(0x80));
    assert_eq!(gallery_jump_target("", 0x40, None, &items), None);
    assert_eq!(gallery_jump_target("zz", 0x40, Some(7), &items), None);
}

fn minimal_png(width: u32, height: u32) -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&width.to_be_bytes());
    png.extend_from_slice(&height.to_be_bytes());
    png.extend_from_slice(&[8, 0, 0, 0, 0]);
    png.extend_from_slice(&[0u8; 4]);
    png
}

#[test]
fn preview_reads_text() {
    let preview = preview_bytes(b"hello\nworld\t!");
    assert_eq!(preview.kind, PreviewKind::Text);
    assert_eq!(preview.body, "hello\nworld\t!");
    assert!(preview.label.contains("Text"), "{}", preview.label);
    assert!(preview.label.contains("13 bytes"), "{}", preview.label);
}

#[test]
fn preview_recognises_image_magic() {
    let preview = preview_bytes(&minimal_png(3, 2));
    assert_eq!(preview.kind, PreviewKind::Image);
    assert!(preview.label.contains("PNG"), "{}", preview.label);
    assert!(preview.label.contains("3x2"), "{}", preview.label);
    assert!(
        preview.body.starts_with("00000000  89 50 4E 47"),
        "{}",
        preview.body
    );

    // GIF dimensions are little-endian.
    let mut gif = b"GIF89a".to_vec();
    gif.extend_from_slice(&7u16.to_le_bytes());
    gif.extend_from_slice(&5u16.to_le_bytes());
    gif.extend_from_slice(&[0u8; 8]);
    let preview = preview_bytes(&gif);
    assert_eq!(preview.kind, PreviewKind::Image);
    assert!(
        preview.label.contains("GIF image, 7x5"),
        "{}",
        preview.label
    );
}

#[test]
fn preview_falls_back_to_hex() {
    let bytes = [0u8, 1, 2, 0xFF, 0xFE, 0x00, 0x10];
    let preview = preview_bytes(&bytes);
    assert_eq!(preview.kind, PreviewKind::Hex);
    assert!(preview.label.contains("Binary"), "{}", preview.label);
    assert!(
        preview.body.contains("00 01 02 FF FE 00 10"),
        "{}",
        preview.body
    );
    assert!(preview.body.starts_with("00000000  "), "{}", preview.body);
}

#[test]
fn preview_is_empty_for_no_bytes() {
    let preview = preview_bytes(&[]);
    assert_eq!(preview.kind, PreviewKind::Empty);
    assert_eq!(preview.kind.label(), "Empty");
    assert!(preview.body.is_empty());
}

#[test]
fn preview_caps_long_input() {
    let bytes = vec![b'A'; MAX_PREVIEW_BYTES * 2];
    let preview = preview_bytes(&bytes);
    assert_eq!(preview.kind, PreviewKind::Text);
    assert_eq!(preview.body.len(), MAX_PREVIEW_BYTES);
    assert!(preview.label.contains("first"), "{}", preview.label);
    assert!(
        preview.label.contains(&(MAX_PREVIEW_BYTES * 2).to_string()),
        "{}",
        preview.label
    );
}

#[test]
fn gallery_preview_reads_the_selected_item_or_the_cursor() {
    let mut app = HexCraftApp::default();
    app.new_document(b"preview me".to_vec());

    let preview = app.gallery_preview(None).expect("a document is open");
    assert_eq!(preview.kind, PreviewKind::Text);
    assert_eq!(preview.body, "preview me");

    app.gallery_items = vec![gallery_item(0, 7)];
    let preview = app.gallery_preview(Some(0)).expect("item bytes exist");
    assert_eq!(preview.body, "preview");

    // A stale item outside the document falls back to the cursor preview.
    app.gallery_items = vec![gallery_item(1_000, 10)];
    let preview = app.gallery_preview(Some(0)).expect("fallback bytes exist");
    assert_eq!(preview.body, "preview me");
}

fn daily(date: &str, count: usize) -> (String, usize) {
    (date.to_string(), count)
}

#[test]
fn calendar_aligns_days_to_monday_weeks() {
    // 1970-01-01 was a Thursday, so the first week starts with three pads.
    let days = calendar_days(&[daily("1970-01-01", 1), daily("1970-01-02", 3)]);
    assert_eq!(days.len(), 7);
    for (index, day) in days.iter().enumerate() {
        assert_eq!(usize::from(day.weekday), index);
    }
    assert!(days[..3].iter().all(|day| day.date.is_empty()));
    assert_eq!(days[3].date, "1970-01-01");
    assert_eq!(days[3].count, 1);
    // 1 of a maximum of 3 scales up to level 2; the busiest day is 4.
    assert_eq!(days[3].level, 2);
    assert_eq!(days[4].level, 4);

    // A range that starts on a Monday needs no padding.
    let days = calendar_days(&[daily("2024-01-01", 2)]);
    assert_eq!(days.len(), 7);
    assert_eq!(days[0].date, "2024-01-01");
    assert_eq!(days[0].weekday, 0);
    assert!(calendar_days(&[]).is_empty());
}

/// A day without events still has its square, or later days change weekday row.
#[test]
fn calendar_keeps_quiet_days_in_their_weekday_row() {
    // 2024-01-01 was a Monday.
    let days = calendar_days(&[daily("2024-01-01", 1), daily("2024-01-04", 2)]);
    let dates: Vec<&str> = days.iter().take(4).map(|day| day.date.as_str()).collect();
    assert_eq!(
        dates,
        ["2024-01-01", "2024-01-02", "2024-01-03", "2024-01-04"]
    );
    assert_eq!((days[1].count, days[1].level), (0, 0));
    assert_eq!(days[3].weekday, 3);
    assert_eq!(days.len(), 7);
}

/// The cap is a span of days, so one old event cannot stretch the map.
#[test]
fn calendar_span_is_capped() {
    let days = calendar_days(&[daily("1970-01-01", 1), daily("2024-01-01", 1)]);
    assert!(days.len() <= MAX_CALENDAR_DAYS + 12, "{}", days.len());
    assert_eq!(days.iter().filter(|day| day.count > 0).count(), 1);
}

#[test]
fn calendar_levels_scale_to_the_busiest_day() {
    assert_eq!(calendar_level(0, 10), 0);
    assert_eq!(calendar_level(5, 0), 0);
    assert_eq!(calendar_level(1, 100), 1);
    assert_eq!(calendar_level(50, 100), 2);
    assert_eq!(calendar_level(100, 100), 4);
    assert_eq!(calendar_level(usize::MAX, usize::MAX), 4);
}

#[test]
fn calendar_skips_bad_dates_and_sums_duplicates() {
    let days = calendar_days(&[
        daily("not-a-date", 9),
        daily("2024-02-29", 2),
        daily("2024-02-29", 5),
        daily("2024-13-01", 1),
    ]);
    let real: Vec<&CalendarDay> = days.iter().filter(|day| !day.date.is_empty()).collect();
    assert_eq!(real.len(), 1);
    assert_eq!(real[0].date, "2024-02-29");
    assert_eq!(real[0].count, 7);
    assert_eq!(real[0].level, 4);
}

#[test]
fn calendar_keeps_the_most_recent_days() {
    let mut timeline = Timeline::new();
    let total = MAX_CALENDAR_DAYS + 30;
    for index in 0..total {
        timeline.add(ExtractedEvent::new(
            1_700_000_000 + index as i64 * 86_400,
            EventSource::Filesystem,
            ExtractedEventKind::Modified,
            "file",
            "written",
        ));
    }
    let days = timeline_calendar(&timeline);
    let real: Vec<&CalendarDay> = days.iter().filter(|day| !day.date.is_empty()).collect();
    assert_eq!(real.len(), MAX_CALENDAR_DAYS);
    assert!(real.iter().all(|day| day.count == 1));
    // Ordered by date, so the last kept day is the newest event's day.
    assert!(real.first().unwrap().date.as_str() < real.last().unwrap().date.as_str());
}

// ----- hit-list filtering -------------------------------------------------

fn indexed_hit(offset: usize, score: f64, name: &str, terms: &[&str]) -> IndexedHit {
    IndexedHit {
        document: 0,
        name: name.into(),
        offset,
        length: 1,
        snippet: format!("snippet at {offset}"),
        score,
        terms: terms.iter().map(|term| term.to_string()).collect(),
    }
}

#[test]
fn filter_hits_narrows_by_every_field() {
    let hits = vec![
        indexed_hit(10, 0.5, "chunk 0", &["alpha"]),
        indexed_hit(20, 1.5, "chunk 1", &["beta", "gamma"]),
        indexed_hit(30, 2.5, "other", &["alpha", "beta"]),
    ];
    let offsets = |filter: &HitFilter| {
        filter_hits(&hits, filter)
            .iter()
            .map(|hit| hit.offset)
            .collect::<Vec<_>>()
    };

    assert_eq!(filter_hits(&hits, &HitFilter::default()).len(), 3);
    assert_eq!(
        offsets(&HitFilter {
            term: "BETA".into(),
            ..Default::default()
        }),
        vec![20, 30]
    );
    assert_eq!(
        offsets(&HitFilter {
            min_score: "1".into(),
            max_score: "2".into(),
            ..Default::default()
        }),
        vec![20]
    );
    // Offsets accept the same forms as everywhere else: 0x14 = 20, 0x1E = 30.
    assert_eq!(
        offsets(&HitFilter {
            from_offset: "0x14".into(),
            to_offset: "30".into(),
            ..Default::default()
        }),
        vec![20, 30]
    );
    assert_eq!(
        offsets(&HitFilter {
            name: "Chunk".into(),
            ..Default::default()
        }),
        vec![10, 20]
    );
    // Every field applies together.
    assert_eq!(
        offsets(&HitFilter {
            term: "beta".into(),
            min_score: "2".into(),
            from_offset: "0x1E".into(),
            name: "other".into(),
            ..Default::default()
        }),
        vec![30]
    );

    // Export takes the filtered rows, not the whole hit list.
    let filtered = filter_hits(
        &hits,
        &HitFilter {
            term: "beta".into(),
            ..Default::default()
        },
    );
    assert_eq!(indexed_hits_csv(&filtered).lines().count(), 3);
}

#[test]
fn hit_filter_reports_unparsable_fields() {
    let filter = HitFilter {
        min_score: "abc".into(),
        from_offset: "zz".into(),
        ..Default::default()
    };
    assert_eq!(filter.error(HitFilterField::MinScore), Some("not a number"));
    assert_eq!(
        filter.error(HitFilterField::FromOffset),
        Some("not an offset")
    );
    assert_eq!(filter.error(HitFilterField::MaxScore), None);
    assert_eq!(filter.error(HitFilterField::ToOffset), None);
    assert!(!filter.is_empty());
    assert!(HitFilter::default().is_empty());

    // A field that does not parse is reported, not applied.
    let hits = vec![indexed_hit(5, 1.0, "a", &[])];
    assert_eq!(filter_hits(&hits, &filter).len(), 1);

    // Fields are edited through their accessors.
    let mut edited = HitFilter::default();
    edited.field_mut(HitFilterField::MaxScore).push('2');
    assert_eq!(edited.field(HitFilterField::MaxScore), "2");
    assert_eq!(edited.error(HitFilterField::MaxScore), None);
}

// ----- case tree and tag colours ------------------------------------------

fn evidence_row(id: &str) -> Evidence {
    Evidence {
        id: id.into(),
        name: format!("{id}.img"),
        source: std::path::PathBuf::from(format!("/evidence/{id}.img")),
        size: 1,
        acquired: 0,
        hashes: Vec::new(),
        kind: EvidenceKind::File,
        read_only: true,
        tags: Default::default(),
        notes: String::new(),
    }
}

fn sample_case() -> Case {
    let mut case = Case::new("Demo case", "markus", 1_700_000_000);
    let mut evidence = evidence_row("E-1");
    evidence.name = "disk.img".into();
    evidence.source = std::path::PathBuf::from("/evidence/disk.img");
    evidence.size = 4096;
    evidence.hashes = vec![(
        hexcraft::checksums::Algorithm::Md5,
        "0123456789abcdef0123456789abcdef".into(),
    )];
    evidence.kind = EvidenceKind::Image;
    evidence.tags.insert("seized".into());
    case.add_evidence(evidence);
    case.add_event(TimelineEvent::new(
        1_700_000_200,
        "filesystem",
        CaseEventKind::Modified,
        "/var/log/app.log",
        "modified at 0x200",
    ));
    case.add_event(TimelineEvent::new(
        1_700_000_300,
        "registry",
        CaseEventKind::Changed,
        "HKLM\\Software\\X",
        "key changed",
    ));
    case.add_examiner(Examiner::new("X-1", "Ada", ExaminerRole::Lead));
    case.add_password(PasswordEntry::new(
        "P-1",
        "router admin",
        "admin",
        "hunter2",
        "config",
    ));
    case
}

#[test]
fn case_tree_groups_the_case_model() {
    let case = sample_case();
    let sections = case_tree(&case);
    let titles: Vec<&str> = sections
        .iter()
        .map(|section| section.title.as_str())
        .collect();
    assert!(titles.contains(&"Case"));
    assert!(titles.iter().any(|title| title.starts_with("Evidence")));
    assert!(
        titles
            .iter()
            .any(|title| title.starts_with("Timeline · filesystem"))
    );
    assert!(
        titles
            .iter()
            .any(|title| title.starts_with("Timeline · registry"))
    );
    assert!(titles.iter().any(|title| title.starts_with("Passwords")));
    assert!(titles.iter().any(|title| title.starts_with("Examiners")));
    assert!(titles.iter().any(|title| title.starts_with("Audit log")));

    let rows: Vec<&CaseTreeRow> = sections.iter().flat_map(|section| &section.rows).collect();
    // Evidence carries its tags, hashes and the id the case dialog selects.
    let evidence = rows
        .iter()
        .find(|row| row.id == "evidence:E-1")
        .expect("evidence row");
    assert_eq!(evidence.tags, vec!["seized".to_string()]);
    assert!(
        evidence.hashes.iter().any(|hash| hash.starts_with("MD5")),
        "{:?}",
        evidence.hashes
    );
    assert_eq!(evidence.evidence.as_deref(), Some("E-1"));

    // An event that names an offset can be jumped to; one that does not cannot.
    let event = rows
        .iter()
        .find(|row| row.label.contains("app.log"))
        .expect("filesystem event row");
    assert_eq!(event.offset, Some(0x200));
    let registry = rows
        .iter()
        .find(|row| row.label.contains("HKLM"))
        .expect("registry event row");
    assert_eq!(registry.offset, None);

    // The password row says the secret is hidden and never contains it.
    let password = rows
        .iter()
        .find(|row| row.id == "password:P-1")
        .expect("password row");
    let text = format!("{password:?}");
    assert!(!text.contains("hunter2"), "{text}");
    assert!(text.contains("secret hidden"), "{text}");
}

#[test]
fn case_tree_caps_long_event_lists() {
    let mut case = Case::new("big", "", 0);
    for number in 0..(CASE_TREE_MAX_EVENTS + 25) {
        case.add_event(TimelineEvent::new(
            number as i64,
            "filesystem",
            CaseEventKind::Other,
            format!("file {number}"),
            String::new(),
        ));
    }
    let sections = case_tree(&case);
    let timeline = sections
        .iter()
        .find(|section| section.title.starts_with("Timeline"))
        .expect("timeline section");
    assert_eq!(timeline.rows.len(), CASE_TREE_MAX_EVENTS + 1);
    assert!(timeline.rows.last().unwrap().label.contains("25 more"));
}

#[test]
fn case_tree_caps_evidence_lists() {
    let mut case = Case::new("many", "", 0);
    for number in 0..(CASE_TREE_MAX_EVIDENCE + 3) {
        case.add_evidence(evidence_row(&format!("E-{number}")));
    }
    let sections = case_tree(&case);
    let evidence = sections
        .iter()
        .find(|section| section.title.starts_with("Evidence"))
        .expect("evidence section");
    assert_eq!(evidence.rows.len(), CASE_TREE_MAX_EVIDENCE + 1);
    assert!(evidence.rows.last().unwrap().label.contains("3 more"));
}

#[test]
fn offset_and_clipping_helpers() {
    assert_eq!(offset_in_text("modified at 0x200 (512 bytes)"), Some(0x200));
    assert_eq!(offset_in_text("no offset"), None);
    assert_eq!(offset_in_text("0x"), None);
    assert_eq!(offset_in_text("0xFFFFFFFFFFFFFFFFFFFFFFFF"), None);
    assert_eq!(clipped_text("short", 10), "short");
    assert_eq!(clipped_text("a long sentence", 6), "a lon…");
    assert_eq!(clipped_text("éééé", 3), "éé…");
    assert_eq!(clipped_text("anything", 0), "");
}

#[test]
fn tag_colors_are_stable_and_contrast() {
    assert_eq!(tag_color("seized"), tag_color("seized"));
    assert_eq!(
        tag_text_color(tag_color("seized")),
        tag_text_color(tag_color("seized"))
    );
    let tags = ["seized", "malware", "review", "exfil", "hpa", "deleted"];
    let colors: std::collections::BTreeSet<[u8; 4]> = tags
        .iter()
        .map(|tag| {
            let color = tag_color(tag);
            [color.r(), color.g(), color.b(), color.a()]
        })
        .collect();
    assert!(colors.len() > 1, "tags should spread over the palette");
    for tag in tags {
        let text = tag_text_color(tag_color(tag));
        assert!(
            text == eframe::egui::Color32::BLACK || text == eframe::egui::Color32::WHITE,
            "{text:?}"
        );
    }
}

// ----- device read limit --------------------------------------------------

#[test]
fn format_bytes_uses_binary_units() {
    assert_eq!(format_bytes(0), "0 B");
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(1024), "1 KiB");
    assert_eq!(format_bytes(1536), "1.5 KiB");
    assert_eq!(format_bytes(64 * 1024 * 1024), "64 MiB");
    assert_eq!(format_bytes(4 * 1024 * 1024 * 1024), "4 GiB");
    for choice in DEVICE_LIMIT_CHOICES {
        assert!(!format_bytes(choice).is_empty());
    }
}

#[test]
fn device_read_limit_defaults_to_the_whole_device() {
    let app = HexCraftApp::default();
    // Block devices read as a whole by default; a source of unknown size
    // still falls back to MAX_DEVICE_BYTES in effective_device_limit.
    assert_eq!(app.device_limit, 0);
    assert_eq!(DEVICE_LIMIT_CHOICES[0], MAX_DEVICE_BYTES);
    assert_eq!(*DEVICE_LIMIT_CHOICES.last().unwrap(), 0);
    let finite: Vec<u64> = DEVICE_LIMIT_CHOICES
        .iter()
        .copied()
        .filter(|limit| *limit > 0)
        .collect();
    assert!(finite.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn unlimited_device_limit_is_labeled_and_clamped() {
    assert_eq!(device_limit_label(0), "Unlimited (whole device)");
    assert_eq!(device_limit_label(MAX_DEVICE_BYTES), "64 MiB");

    let five_tib = 5 * 1024u64.pow(4);
    // Unlimited reads the whole device...
    assert_eq!(effective_device_limit(0, Some(five_tib)), five_tib);
    // ...but a source of unknown size keeps the fallback cap.
    assert_eq!(effective_device_limit(0, None), MAX_DEVICE_BYTES);
    // A finite limit is clamped to the device size, never past it.
    assert_eq!(
        effective_device_limit(MAX_DEVICE_BYTES, Some(five_tib)),
        MAX_DEVICE_BYTES
    );
    assert_eq!(effective_device_limit(MAX_DEVICE_BYTES, Some(1)), 1);
    assert_eq!(
        effective_device_limit(MAX_DEVICE_BYTES, None),
        MAX_DEVICE_BYTES
    );
}

#[test]
fn sector_labels_cover_8k_sectors() {
    assert_eq!(sector_label(512, 512), "sector 512 B");
    assert_eq!(sector_label(4096, 4096), "sector 4 KiB");
    assert_eq!(sector_label(8192, 8192), "sector 8 KiB");
    assert_eq!(sector_label(512, 4096), "sector 512 B / 4 KiB physical");
    assert_eq!(sector_label(4096, 8192), "sector 4 KiB / 8 KiB physical");
}

#[test]
fn offset_labels_cover_more_than_two_tib() {
    let two_tib = 2usize * 1024 * 1024 * 1024 * 1024;
    assert_eq!(hex_offset(0), "0x0");
    assert_eq!(hex_offset(0x100), "0x100");
    assert_eq!(hex_offset(two_tib), "0x20000000000");
    assert_eq!(hex_offset(usize::MAX), format!("0x{:X}", usize::MAX));
    // The size label reads the same value in TiB.
    assert_eq!(format_bytes(two_tib as u64), "2 TiB");
    assert_eq!(format_bytes(5 * 1024u64.pow(4)), "5 TiB");
}

#[test]
fn open_device_with_unlimited_reads_the_whole_file() {
    let path = std::env::temp_dir().join(format!("hexcraft-device-all-{}.bin", std::process::id()));
    std::fs::write(&path, vec![0x5Au8; 4096]).unwrap();

    let mut app = HexCraftApp::default();
    app.device_limit = 0;
    app.open_device(path.clone());
    let tab = app.active_tab().expect("device opened");
    assert_eq!(tab.doc.len(), 4096);
    assert!(tab.doc.is_read_only());
    assert!(tab.write_locked, "a raw device cannot be made writable");
    assert!(tab.doc.bytes().iter().all(|byte| *byte == 0x5A));

    let _ = std::fs::remove_file(path);
}

#[test]
fn open_device_reads_only_the_limit() {
    let path = std::env::temp_dir().join(format!("hexcraft-device-{}.bin", std::process::id()));
    std::fs::write(&path, vec![0xABu8; 100]).unwrap();

    let mut app = HexCraftApp::default();
    app.device_limit = 10;
    app.open_device(path.clone());
    let tab = app.active_tab().expect("device opened");
    assert_eq!(tab.doc.len(), 10);
    assert!(tab.doc.is_read_only());
    assert!(tab.doc.bytes().iter().all(|byte| *byte == 0xAB));

    let _ = std::fs::remove_file(path);
}

// ----- whole-file read limit ----------------------------------------------

#[test]
fn whole_file_limit_defaults_to_two_gib_and_offers_larger_choices() {
    let app = HexCraftApp::default();
    assert_eq!(app.whole_file_max, WHOLE_FILE_MAX_BYTES);
    assert_eq!(WHOLE_FILE_MAX_BYTES, 2 * 1024 * 1024 * 1024);
    assert!(
        WHOLE_FILE_LIMIT_CHOICES.contains(&(WHOLE_FILE_MAX_BYTES as u64)),
        "the default is one of the choices"
    );
    assert!(
        WHOLE_FILE_LIMIT_CHOICES
            .iter()
            .any(|&choice| choice >= 16 * 1024 * 1024 * 1024),
        "16 GiB is offered"
    );
    assert!(
        WHOLE_FILE_LIMIT_CHOICES.contains(&0),
        "unlimited is offered"
    );
    assert_eq!(whole_file_limit_label(0), "Unlimited");
    assert_eq!(whole_file_limit_label(WHOLE_FILE_MAX_BYTES), "2 GiB");

    let mut raised = HexCraftApp::default();
    raised.apply_whole_file_limit(4 * 1024 * 1024 * 1024);
    assert_eq!(
        raised.whole_file_max,
        usize::try_from(4u64 * 1024 * 1024 * 1024).unwrap_or(usize::MAX)
    );
    raised.apply_whole_file_limit(0);
    assert_eq!(raised.whole_file_max, 0);
}

#[test]
fn whole_file_limit_refuses_with_the_limit_and_setting_named() {
    let path = std::env::temp_dir().join(format!("hexcraft-limit-{}.bin", std::process::id()));
    std::fs::write(&path, vec![0x41u8; 3 * 1024 * 1024]).unwrap();
    let mut app = HexCraftApp::default();
    app.paged_file_bytes = 1024;
    app.open_path(path.clone());
    assert!(app.tabs[app.active].doc.is_paged());

    app.whole_file_max = 1024 * 1024;
    let error = app.whole_content().unwrap_err();
    assert!(error.contains("more than"), "{error}");
    assert!(error.contains("1048576"), "the limit is named: {error}");
    assert!(
        error.contains("whole_file_limit"),
        "the setting is named: {error}"
    );

    // A raised limit reads the whole document...
    app.whole_file_max = 4 * 1024 * 1024;
    assert_eq!(app.whole_content().unwrap().len(), 3 * 1024 * 1024);
    // ...and zero means unlimited.
    app.whole_file_max = 0;
    assert_eq!(app.whole_content().unwrap().len(), 3 * 1024 * 1024);
    let _ = std::fs::remove_file(path);
}

#[test]
fn histogram_streams_a_paged_document_past_the_whole_file_limit() {
    let path = std::env::temp_dir().join(format!("hexcraft-hist-{}.bin", std::process::id()));
    let mut data = vec![b'A'; 2 * 1024 * 1024];
    data.extend(std::iter::repeat_n(b'B', 1024 * 1024));
    std::fs::write(&path, &data).unwrap();
    let mut app = HexCraftApp::default();
    app.paged_file_bytes = 1024;
    app.open_path(path.clone());
    app.whole_file_max = 1024; // far below the document
    app.refresh_histogram();
    assert!(
        app.histogram_message.contains(&data.len().to_string()),
        "{}",
        app.histogram_message
    );
    let histogram = app.histogram.as_ref().expect("analyzed");
    assert_eq!(histogram.most_common(1), [(b'A', 2 * 1024 * 1024)]);
    let _ = std::fs::remove_file(path);
}

// ----- user manual --------------------------------------------------------

#[test]
fn manual_search_matches_case_insensitively() {
    assert_eq!(search_manual("").len(), manual_sections().len());
    let lower = search_manual("ntfs");
    let upper = search_manual("NTFS");
    assert!(!lower.is_empty());
    assert_eq!(lower.len(), upper.len());
    assert!(
        lower
            .iter()
            .any(|section| section.title == "Filesystem browser and parser tree")
    );
    // Menu paths and shortcuts are searched too.
    assert!(!search_manual("Ctrl+P").is_empty());
    assert!(!search_manual("Case →").is_empty());
    assert!(search_manual("no such feature").is_empty());
}

#[test]
fn manual_search_caps_its_query_and_results() {
    assert!(search_manual("e").len() <= MANUAL_MAX_RESULTS);
    assert!(manual_sections().len() <= MANUAL_MAX_RESULTS);
    // A long multi-byte query is cut on a character boundary, not panicked on.
    let query = "é".repeat(MANUAL_MAX_QUERY * 2);
    let _ = search_manual(&query);
}

#[test]
fn every_menu_action_has_a_manual_section() {
    for action in MENU_ACTIONS {
        assert!(
            MANUAL_SECTIONS
                .iter()
                .any(|section| section.title == action.manual),
            "{} ({}) points at missing section {:?}",
            action.label,
            action.menu,
            action.manual
        );
    }

    // The menu bar code has no button missing from the table.
    let source = include_str!("../src/app.rs");
    let menu = source
        .split("fn menu_bar")
        .nth(1)
        .and_then(|rest| rest.split("fn goto_bookmark").next())
        .expect("menu bar source");
    for prefix in ["ui.button(\"", "menu_item(ui, \""] {
        let mut rest = menu;
        while let Some(at) = rest.find(prefix) {
            rest = &rest[at + prefix.len()..];
            let Some(end) = rest.find('"') else {
                break;
            };
            let label = rest[..end].split("  (").next().unwrap_or("").trim();
            assert!(
                MENU_ACTIONS.iter().any(|action| action.label == label),
                "menu button {label:?} has no MENU_ACTIONS entry"
            );
            rest = &rest[end..];
        }
    }
}

#[test]
fn shortcut_hints_name_the_manual_section() {
    let hint = shortcut_hint("New…  (Ctrl+N)");
    assert!(hint.contains("Ctrl+N"), "{hint}");
    assert!(hint.contains("Open, save and recent files"), "{hint}");
    assert!(hint.contains("User manual"), "{hint}");
    // Unknown actions get no hint rather than a wrong one.
    assert!(shortcut_hint("No such action").is_empty());
}

// ----- auxiliary tools ----------------------------------------------------

#[test]
fn disassembly_starts_at_the_cursor() {
    let bytes = [0x90u8, 0x90, 0xC3];
    let instructions = disassemble_at(&bytes, 1, hexcraft::disasm::Arch::X86_64, 2);
    assert_eq!(instructions.len(), 2);
    assert_eq!(instructions[0].address, 1);
    assert_eq!(instructions[0].mnemonic, "nop");
    let line = disassembly_line(&instructions[0]);
    assert!(line.starts_with("00000001"), "{line}");
    assert!(line.contains("nop"), "{line}");
    // Past the end is empty, not a panic.
    assert!(disassemble_at(&bytes, 99, hexcraft::disasm::Arch::X86_64, 4).is_empty());
    // A zero instruction cap yields nothing.
    assert!(disassemble_at(&bytes, 0, hexcraft::disasm::Arch::X86_64, 0).is_empty());
}

#[test]
fn template_rows_flatten_the_field_forest() {
    let result = hexcraft::template::CTemplate::parse_and_evaluate(
        "u8 magic;\nu16le version;",
        &[0xAA, 0x34, 0x12],
    )
    .unwrap();
    let rows = template_rows(&result.nodes);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].name, "magic");
    assert_eq!(rows[0].offset, 0);
    assert_eq!(rows[0].depth, 0);
    assert_eq!(rows[1].name, "version");
    assert_eq!(rows[1].offset, 1);
    assert_eq!(rows[1].length, 2);
    assert!(template_rows(&[]).is_empty());
}

#[test]
fn convertible_image_formats_are_writable_and_distinct() {
    assert!(!CONVERTIBLE_IMAGE_FORMATS.is_empty());
    for format in CONVERTIBLE_IMAGE_FORMATS {
        assert!(format.can_write(), "{}", format.label());
    }
    let mut labels: Vec<&str> = CONVERTIBLE_IMAGE_FORMATS
        .iter()
        .map(|format| format.label())
        .collect();
    labels.sort_unstable();
    labels.dedup();
    assert_eq!(labels.len(), CONVERTIBLE_IMAGE_FORMATS.len());
}

// ----- OCR, video, skin and write log --------------------------------------

#[test]
fn psm_labels_and_formats_cover_every_mode() {
    use hexcraft::ocr::PageSegMode;
    let values: Vec<u8> = OCR_PAGE_SEG_MODES.iter().map(|mode| mode.value()).collect();
    assert_eq!(values, (0..=13).collect::<Vec<u8>>());
    assert_eq!(psm_label(PageSegMode::Auto), "Fully automatic");
    assert_eq!(psm_label(PageSegMode::SingleWord), "One word");
    // Every label is non-empty and distinct.
    let mut labels: Vec<&str> = OCR_PAGE_SEG_MODES
        .iter()
        .map(|mode| psm_label(*mode))
        .collect();
    labels.sort_unstable();
    labels.dedup();
    assert_eq!(labels.len(), OCR_PAGE_SEG_MODES.len());
}

#[test]
fn ocr_rows_flatten_lines() {
    let result = hexcraft::ocr::OcrResult {
        text: "hello".into(),
        lines: vec![hexcraft::ocr::OcrLine {
            page: 1,
            block: 2,
            paragraph: 0,
            line: 3,
            left: 0,
            top: 0,
            width: 10,
            height: 10,
            conf: 91.5,
            text: "hello".into(),
            words: Vec::new(),
        }],
        words: Vec::new(),
        mean_confidence: Some(91.5),
    };
    let rows = ocr_rows(&result);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].page, 1);
    assert_eq!(rows[0].block, 2);
    assert_eq!(rows[0].line, 3);
    assert_eq!(rows[0].text, "hello");
    assert_eq!(rows[0].confidence, 91.5);
    assert_eq!(rows[0].words, 0);
}

#[test]
fn timestamp_labels_cover_hours_and_fractions() {
    assert_eq!(timestamp_label(0.0), "00:00.000");
    assert_eq!(timestamp_label(61.5), "01:01.500");
    assert_eq!(timestamp_label(3661.25), "1:01:01.250");
    // Negative and non-finite times read as zero.
    assert_eq!(timestamp_label(-5.0), "00:00.000");
    assert_eq!(timestamp_label(f64::NAN), "00:00.000");
}

#[test]
fn video_frame_rows_follow_the_pattern_and_cap() {
    let rows = video_frame_rows("frames/", 10.0, 2.0, 3);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].path, "frames/frame-0001.png");
    assert_eq!(rows[0].timestamp, "00:10.000");
    assert_eq!(rows[1].seconds, 10);
    assert_eq!(rows[1].timestamp, "00:10.500");
    assert_eq!(rows[2].timestamp, "00:11.000");
    // A nonsense frame rate falls back to 25 fps.
    assert_eq!(video_frame_rows("d", 0.0, 0.0, 2)[1].timestamp, "00:00.040");
    // The count is capped at the library limit.
    assert_eq!(
        video_frame_rows("d", 0.0, 25.0, u32::MAX).len(),
        hexcraft::video::MAX_EXTRACT_FRAMES as usize
    );
}

#[test]
fn write_attempt_lines_name_the_blocked_write() {
    let attempt = hexcraft::document::WriteAttempt {
        offset: 0x1234,
        length: 4,
        action: "replace",
    };
    assert_eq!(
        write_attempt_line(&attempt),
        "replace  0x00001234  4 byte(s)"
    );
}

fn bmp_2x2() -> Vec<u8> {
    let mut bmp = vec![0u8; 54 + 16];
    let len = bmp.len() as u32;
    bmp[0..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&len.to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp[18..22].copy_from_slice(&2i32.to_le_bytes());
    bmp[22..26].copy_from_slice(&2i32.to_le_bytes());
    bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
    bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
    // Stored bottom-up, each row padded to four bytes: BGR.
    bmp[54..60].copy_from_slice(&[30, 20, 10, 60, 50, 40]);
    bmp[62..68].copy_from_slice(&[90, 80, 70, 120, 110, 100]);
    bmp
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for byte in data {
        a = (a + u32::from(*byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn png_chunk(png: &mut Vec<u8>, kind: &[u8], data: &[u8]) {
    png.extend_from_slice(&(data.len() as u32).to_be_bytes());
    png.extend_from_slice(kind);
    png.extend_from_slice(data);
    let mut crc = crc32fast::Hasher::new();
    crc.update(kind);
    crc.update(data);
    png.extend_from_slice(&crc.finalize().to_be_bytes());
}

fn png_2x1() -> Vec<u8> {
    let pixels = [255u8, 0, 0, 0, 255, 0];
    let mut raw = vec![0u8]; // filter: none
    raw.extend_from_slice(&pixels);
    let mut zlib = vec![0x78, 0x01, 0x01];
    let len = raw.len() as u16;
    zlib.extend_from_slice(&len.to_le_bytes());
    zlib.extend_from_slice(&(!len).to_le_bytes());
    zlib.extend_from_slice(&raw);
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut header = Vec::new();
    header.extend_from_slice(&2u32.to_be_bytes());
    header.extend_from_slice(&1u32.to_be_bytes());
    header.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &header);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

#[test]
fn bmp_pixels_reads_top_down_rgb() {
    let (pixels, width, height, bpp) = bmp_pixels(&bmp_2x2()).expect("BMP decodes");
    assert_eq!((width, height, bpp), (2, 2, 3));
    assert_eq!(
        pixels,
        vec![70, 80, 90, 100, 110, 120, 10, 20, 30, 40, 50, 60]
    );
    assert!(bmp_pixels(b"not a bitmap").is_none());
    // A truncated file is refused, not read past its end.
    let mut short = bmp_2x2();
    short.truncate(60);
    assert!(bmp_pixels(&short).is_none());
}

#[test]
fn png_pixels_reads_rgb_rows() {
    let (pixels, width, height, bpp) = png_pixels(&png_2x1()).expect("PNG decodes");
    assert_eq!((width, height, bpp), (2, 1, 3));
    assert_eq!(pixels, vec![255, 0, 0, 0, 255, 0]);
    assert!(png_pixels(b"not a png").is_none());
    // A truncated stream is refused.
    let mut short = png_2x1();
    short.truncate(30);
    assert!(png_pixels(&short).is_none());
}

#[test]
fn logical_rows_flatten_container_hits() {
    let hits = vec![hexcraft::search::LogicalHit {
        path: "archive.zip/inner.txt".into(),
        member_offset: 0x100,
        range: 0x20..0x24,
        bytes: b"needle".to_vec(),
    }];
    let rows = logical_rows(&hits);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].path, "archive.zip/inner.txt");
    assert_eq!(rows[0].member_offset, 0x100);
    assert_eq!(rows[0].match_offset, 0x20);
    assert_eq!(rows[0].length, 4);
    assert_eq!(rows[0].bytes, "6E 65 65 64 6C 65");
    let csv = logical_hits_csv(&rows);
    assert!(csv.starts_with("path,member_offset,match_offset,length,bytes\n"));
    assert!(csv.contains("archive.zip/inner.txt,256,32,4"), "{csv}");
}

#[test]
fn remote_address_validates_host_and_port() {
    assert_eq!(
        remote_address("127.0.0.1", "10809").unwrap(),
        "127.0.0.1:10809"
    );
    assert_eq!(remote_address(" nbd.local ", " 1 ").unwrap(), "nbd.local:1");
    assert!(remote_address("", "10809").is_err());
    assert!(remote_address("host", "0").is_err());
    assert!(remote_address("host", "70000").is_err());
    assert!(remote_address("host", "not a port").is_err());
}

#[test]
fn memory_rows_label_processes_and_modules() {
    let processes = vec![
        hexcraft::memory::AnalyzedProcess {
            pid: 4,
            parent_pid: 0,
            name: "System".into(),
            image_path: None,
            command_line: None,
            eprocess: 0x1000,
            eprocess_address: 0,
            on_active_list: true,
            confidence: 90,
        },
        hexcraft::memory::AnalyzedProcess {
            pid: 666,
            parent_pid: 4,
            name: "ghost".into(),
            image_path: Some("C:\\ghost.exe".into()),
            command_line: None,
            eprocess: 0x2000,
            eprocess_address: 0,
            on_active_list: false,
            confidence: 70,
        },
    ];
    let modules = vec![hexcraft::memory::Module {
        name: "ntoskrnl.exe".into(),
        base: 0x1000,
        size: 0x80_0000,
        timestamp: 0,
        version: None,
    }];
    let (process_rows, module_rows) = memory_rows(&processes, &modules);
    assert_eq!(process_rows.len(), 2);
    assert_eq!(process_rows[0].offset, Some(0x1000));
    assert!(
        process_rows[1].name.contains("hidden"),
        "{}",
        process_rows[1].name
    );
    assert!(process_rows[1].detail.contains("ghost.exe"));
    assert_eq!(module_rows.len(), 1);
    assert_eq!(module_rows[0].name, "ntoskrnl.exe");
    assert_eq!(module_rows[0].offset, None);
}

// ----- deleted-file recovery ----------------------------------------------

fn recovery_row(path: &str, size: u64, deleted: bool) -> hexcraft::app::RecoveryRow {
    hexcraft::app::RecoveryRow {
        path: path.into(),
        size,
        offset: Some(0x100),
        deleted,
        source: "filesystem",
        index: 0,
        row: 0,
        volume_index: 0,
    }
}

#[test]
fn filter_recovery_narrows_by_every_field() {
    let rows = vec![
        recovery_row("dir/report.pdf", 2048, true),
        recovery_row("dir/photo.JPG", 4096, false),
        recovery_row("notes.txt", 128, true),
    ];
    let filter = hexcraft::app::RecoveryFilter {
        deleted_only: true,
        ..Default::default()
    };
    assert_eq!(filter_recovery(&rows, &filter).len(), 2);
    assert_eq!(filter_recovery(&rows, &Default::default()).len(), 3);

    let filter = hexcraft::app::RecoveryFilter {
        name: "DIR/".into(),
        ..Default::default()
    };
    assert_eq!(filter_recovery(&rows, &filter).len(), 2);

    // Extensions match case-insensitively, with or without the dot.
    let filter = hexcraft::app::RecoveryFilter {
        extension: ".jpg".into(),
        ..Default::default()
    };
    assert_eq!(filter_recovery(&rows, &filter)[0].path, "dir/photo.JPG");

    let filter = hexcraft::app::RecoveryFilter {
        min_size: "1000".into(),
        max_size: "3000".into(),
        ..Default::default()
    };
    assert_eq!(filter_recovery(&rows, &filter).len(), 1);
    assert_eq!(filter_recovery(&rows, &filter)[0].path, "dir/report.pdf");
}

#[test]
fn safe_file_names_stay_inside_the_target() {
    assert_eq!(safe_file_name("dir/sub/evil.txt"), "evil.txt");
    assert_eq!(safe_file_name("C:\\Windows\\x.dll"), "x.dll");
    assert_eq!(safe_file_name("a:b?.bin"), "a_b_.bin");
    assert_eq!(safe_file_name("../.."), "recovered");
    assert_eq!(safe_file_name(""), "recovered");
    assert_eq!(safe_file_name(".."), "recovered");
}

#[test]
fn unique_paths_avoid_existing_files() {
    let directory = std::env::temp_dir().join(format!("hexcraft-recover-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let first = unique_path(&directory, "a.bin");
    assert_eq!(first, directory.join("a.bin"));
    std::fs::write(&first, b"x").unwrap();
    let second = unique_path(&directory, "a.bin");
    assert_eq!(second, directory.join("a-1.bin"));
    std::fs::write(&second, b"x").unwrap();
    assert_eq!(unique_path(&directory, "a.bin"), directory.join("a-2.bin"));
    // Names without an extension get the counter appended.
    std::fs::write(directory.join("noext"), b"x").unwrap();
    assert_eq!(unique_path(&directory, "noext"), directory.join("noext-1"));
    let _ = std::fs::remove_dir_all(directory);
}

// ----- case workflow ------------------------------------------------------

#[test]
fn sigma_helpers_map_the_case_timeline() {
    use hexcraft::sigma::{HuntSource, SigmaLevel, SigmaMatch};

    assert_eq!(hunt_source_for("Registry"), HuntSource::Registry);
    assert_eq!(hunt_source_for("Event log"), HuntSource::Evtx);
    assert_eq!(hunt_source_for("filesystem"), HuntSource::Ntfs);
    assert_eq!(hunt_source_for("browser"), HuntSource::ExecutionArtifact);

    let mut case = Case::new("hunt", "", 0);
    case.add_event(TimelineEvent::new(
        1,
        "registry",
        CaseEventKind::Changed,
        "HKLM\\X",
        "value 0x10",
    ));
    let events = case_hunt_events(&case);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].origin, "HKLM\\X");
    assert_eq!(events[0].field("detail"), Some("value 0x10"));
    assert_eq!(events[0].field("source"), Some("registry"));

    let matches = vec![SigmaMatch {
        rule_title: "Suspicious key".into(),
        rule_id: "abc".into(),
        level: SigmaLevel::High,
        record_offset: 0,
        event_id: None,
    }];
    let rows = sigma_match_rows(&matches, &events);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].contains("Suspicious key"), "{}", rows[0]);
    assert!(rows[0].contains("HKLM"), "{}", rows[0]);
    // A record index past the events is shown as a dash, not a panic.
    let rows = sigma_match_rows(&matches, &[]);
    assert!(rows[0].contains("→ -"), "{}", rows[0]);
}

#[test]
fn hash_classification_marks_known_evidence() {
    let mut known = hexcraft::hashset::KnownFiles::new();
    known
        .import_plain_text(
            "md5:0123456789ABCDEF0123456789ABCDEF known.bin",
            hexcraft::checksums::Algorithm::Md5,
        )
        .unwrap();
    let evidence = vec![
        (
            "E-1".to_string(),
            vec![(
                hexcraft::checksums::Algorithm::Md5,
                "0123456789ABCDEF0123456789ABCDEF".to_string(),
            )],
        ),
        (
            "E-2".to_string(),
            vec![(
                hexcraft::checksums::Algorithm::Md5,
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF".to_string(),
            )],
        ),
    ];
    let rows = hash_classification_rows(&known, &evidence);
    assert_eq!(rows[0], "E-1: known (1 hash(es))");
    assert_eq!(rows[1], "E-2: not known (1 hash(es))");
}

// ----- ingest runner ------------------------------------------------------

#[test]
fn collect_files_walks_a_directory() {
    let root = std::env::temp_dir().join(format!("hexcraft-ingest-{}", std::process::id()));
    let nested = root.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(root.join("a.txt"), b"a").unwrap();
    std::fs::write(nested.join("b.txt"), b"b").unwrap();

    let files = collect_files(&root, 10);
    assert_eq!(files.len(), 2);
    assert!(files.iter().any(|file| file.ends_with("a.txt")));
    assert!(files.iter().any(|file| file.ends_with("b.txt")));
    // The cap keeps the list bounded.
    assert_eq!(collect_files(&root, 1).len(), 1);
    // A missing directory yields nothing.
    assert!(collect_files(&root.join("missing"), 10).is_empty());

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn ingest_progress_labels_are_bounded() {
    assert_eq!(ingest_progress_label(0.0, false), "idle");
    assert_eq!(ingest_progress_label(0.5, true), "50%");
    assert_eq!(ingest_progress_label(2.0, true), "100%");
    assert_eq!(ingest_progress_label(-1.0, true), "0%");
    assert_eq!(ingest_progress_label(1.0, false), "done (100%)");
}

// ----- Sigma filters and workflow case-tree -----

#[test]
fn sigma_filters_follow_the_panel_fields() {
    use hexcraft::sigma::{SigmaLevel, SigmaStatus};

    let filter = sigma_filter_for(0, "", "");
    assert_eq!(filter.levels, None);
    assert!(filter.statuses.is_empty());
    assert!(filter.tags.is_empty());

    let filter = sigma_filter_for(3, "stable", "attack.* persistence");
    assert_eq!(
        filter.levels,
        Some((SigmaLevel::Medium, SigmaLevel::Unknown))
    );
    assert_eq!(filter.statuses, vec![SigmaStatus::parse("stable")]);
    assert_eq!(
        filter.tags,
        vec!["attack.*".to_string(), "persistence".to_string()]
    );

    // An index past the table is any level.
    assert_eq!(sigma_filter_for(99, "", "").levels, None);
}

#[test]
fn sigma_match_offsets_follow_the_events() {
    use hexcraft::sigma::{HuntEvent, HuntSource, SigmaLevel, SigmaMatch};

    let events = vec![
        HuntEvent::new(HuntSource::Ntfs, "file at 0x120").with_field("detail", "written"),
        HuntEvent::new(HuntSource::Registry, "HKLM\\X")
            .with_field("detail", "value at 0x44 changed"),
    ];
    let found = |record_offset| SigmaMatch {
        rule_title: "rule".into(),
        rule_id: "id".into(),
        level: SigmaLevel::Low,
        record_offset,
        event_id: None,
    };
    let offsets = sigma_match_offsets(&[found(0), found(1), found(9)], &events);
    assert_eq!(offsets, vec![Some(0x120), Some(0x44), None]);
}

#[test]
fn workflow_results_become_a_case_tree_section() {
    assert!(workflow_results_section(&[], &[], &[]).is_none());
    let section = workflow_results_section(
        &["E-1: known (1 hash(es))".into()],
        &["rule [high] id → file at 0x200".into()],
        &[],
    )
    .expect("results make a section");
    assert!(section.title.starts_with("Workflow results"));
    assert_eq!(section.rows.len(), 2);
    assert_eq!(section.rows[0].label, "hash set: E-1: known (1 hash(es))");
    assert_eq!(section.rows[1].offset, Some(0x200));
}

#[test]
fn password_candidates_are_trimmed_unique_and_capped() {
    assert_eq!(
        password_candidates(" first ", "second\n\nfirst\nthird\n", 10),
        vec!["first", "second", "third"]
    );
    assert_eq!(password_candidates("", "", 10), Vec::<String>::new());
    assert_eq!(password_candidates("a", "b\nc\nd", 2), vec!["a", "b"]);
}

// ----- block, histogram and processor -------------------------------------

#[test]
fn block_fields_parse_a_selection() {
    let block = parse_block("", "", "", 10, 16, 100).unwrap();
    assert_eq!(block.start, 10);
    assert_eq!(block.end, 25);
    assert_eq!(block.columns, 16);

    let block = parse_block("0x10", "0x1F", "8", 0, 16, 100).unwrap();
    assert_eq!((block.start, block.end, block.columns), (0x10, 0x1F, 8));

    assert!(parse_block("", "", "", 0, 16, 0).is_err());
    assert!(parse_block("100", "", "", 0, 16, 100).is_err());
    assert!(parse_block("0", "1", "0", 0, 16, 100).is_err());
    assert!(parse_block("0", "1", "", 0, 0, 100).is_err());
    assert!(parse_block("10", "5", "", 0, 16, 100).is_err());
}

#[test]
fn block_rows_round_trip_through_text() {
    let rows = vec![vec![0xDE, 0xAD], vec![0xBE, 0xEF]];
    let text = block_rows_text(&rows);
    assert_eq!(text, "DE AD\nBE EF");
    assert_eq!(parse_block_rows(&text), rows);
    // Invalid lines are skipped.
    assert_eq!(parse_block_rows("GG\n\nDE AD"), vec![vec![0xDE, 0xAD]]);
}

#[test]
fn histogram_helpers_summarise_the_bytes() {
    let table = hexcraft::analysis::DigramTable::of(b"ABABAB");
    let top = top_digrams(&table, 2);
    assert_eq!(top.len(), 2);
    assert_eq!(top[0], ("41 42".to_string(), 3));
    assert_eq!(top[1], ("42 41".to_string(), 2));

    let entropy = entropy_sparkline(&[0u8; 1024]);
    assert!(!entropy.is_empty());
    assert!(entropy.chars().count() <= SPARKLINE_WIDTH);

    let classes = hexcraft::analysis::classify_bytes(b"hello\0\x01\xFF");
    let percentages = class_percentages(&classes);
    assert_eq!(percentages.len(), 5);
    assert!(
        percentages
            .iter()
            .any(|(label, value)| *label == "zero" && *value > 0.0)
    );
    assert!(percentages.iter().map(|(_, value)| value).sum::<f64>() > 0.0);
}

#[test]
fn processor_helpers_chain_operations() {
    use hexcraft::transform::Operation;

    assert_eq!(processor_operation("XOR", 0x20), Some(Operation::Xor(0x20)));
    assert_eq!(
        processor_operation("Rotate left", 9),
        Some(Operation::Rotate(1))
    );
    assert_eq!(processor_operation("Nope", 0), None);

    let operations = [Operation::Base64Encode, Operation::Base64Decode];
    assert_eq!(
        processor_chain_label(&operations),
        "base64_encode → base64_decode"
    );
    assert_eq!(processor_chain_label(&[]), "(no operations)");

    let graph = processor_graph(&operations);
    assert!(graph.validate().is_ok());
    assert_eq!(graph.run(b"hello").unwrap(), b"hello");
}

// ----- print dialog -------------------------------------------------------

#[test]
fn print_targets_preselect_the_default() {
    let printers = vec!["p1".to_string(), "p2".to_string()];

    let (targets, selected) = print_targets(&printers, Some("p2"));
    assert_eq!(targets, printers);
    assert_eq!(selected, Some(1));

    // A default the list does not name is offered first.
    let (targets, selected) = print_targets(&printers, Some("p3"));
    assert_eq!(targets, vec!["p3", "p1", "p2"]);
    assert_eq!(selected, Some(0));

    // Without a default the first printer is selected.
    let (targets, selected) = print_targets(&printers, None);
    assert_eq!(targets.len(), 2);
    assert_eq!(selected, Some(0));

    // No printers at all: nothing to select.
    let (targets, selected) = print_targets(&[], None);
    assert!(targets.is_empty());
    assert_eq!(selected, None);
}

#[test]
fn print_failure_text_suggests_a_pdf() {
    let message = print_failure_message("lp: no destination");
    assert!(message.contains("lp: no destination"), "{message}");
    assert!(message.contains("PDF"), "{message}");
}

#[test]
fn pdf_page_count_ignores_the_pages_node() {
    let pdf = b"/Type /Pages /Kids [1 0 R] /Type /Page /Type /Page /Type /Pages";
    assert_eq!(pdf_page_count(pdf), 2);
    assert_eq!(pdf_page_count(b""), 0);
    let label = print_preview_label("a.bin", &[0u8; 1024]);
    assert!(label.starts_with("a.bin: 0 page(s), 1 KiB"), "{label}");
}

// ----- hex view context menu ----------------------------------------------

#[test]
fn context_menu_actions_follow_the_state() {
    use hexcraft::hex_view::{ContextAction, context_actions};

    let editable = context_actions(true, true, false);
    assert!(editable.contains(&ContextAction::Cut));
    assert!(editable.contains(&ContextAction::ClearBlock));

    // A read-only document drops the edit actions.
    let read_only = context_actions(true, true, true);
    assert!(!read_only.contains(&ContextAction::Cut));
    assert!(!read_only.contains(&ContextAction::Paste));

    // Without a selection there is nothing to cut or copy, and without a
    // block nothing to clear.
    let empty = context_actions(false, false, false);
    assert!(!empty.contains(&ContextAction::CopyHex));
    assert!(!empty.contains(&ContextAction::ClearBlock));

    // Every action is labelled.
    for action in ContextAction::ALL {
        assert!(!action.label().is_empty());
    }
}

#[test]
fn context_menu_actions_dispatch_to_the_app() {
    use hexcraft::hex_view::ContextAction;

    let mut app = HexCraftApp::default();
    app.new_document(vec![1, 2, 3]);
    app.run_context_action(ContextAction::SelectAll);
    assert!(app.active_tab().unwrap().has_selection());
    app.run_context_action(ContextAction::GoToOffset);
    assert!(app.dialogs.goto);
    app.block_mode = true;
    app.run_context_action(ContextAction::ClearBlock);
    assert!(!app.block_mode);
    app.run_context_action(ContextAction::Disassemble);
    assert!(app.dialogs.disassembly);
}

// ----- session restore ----------------------------------------------------

fn session_file(path: &str) -> SessionFile {
    SessionFile {
        path: std::path::PathBuf::from(path),
        cursor: 0,
        anchor: None,
    }
}

#[test]
fn restorable_files_filters_with_the_given_predicate() {
    let session = Session {
        open_files: vec![session_file("/a"), session_file("/b"), session_file("/c")],
        ..Session::default()
    };
    let kept = restorable_files(&session, |path| path != std::path::Path::new("/b"));
    assert_eq!(
        kept,
        vec![session_file("/a"), session_file("/c")],
        "order and per-file state are preserved"
    );
    assert!(restorable_files(&session, |_| false).is_empty());
    assert_eq!(restorable_files(&session, |_| true).len(), 3);
}

#[test]
fn restorable_path_refuses_missing_devices_and_pseudo_files() {
    let directory = std::env::temp_dir().join(format!("hexcraft-session-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let regular = directory.join("regular.bin");
    std::fs::write(&regular, b"data").unwrap();
    let missing = directory.join("missing.bin");

    assert!(restorable_path(&regular));
    assert!(!restorable_path(&missing), "a missing file is not reopened");
    assert!(!restorable_path(&directory), "a directory is not a file");
    #[cfg(unix)]
    {
        assert!(!restorable_path(std::path::Path::new("/dev/null")));
        assert!(!restorable_path(std::path::Path::new("/proc/self/status")));
    }

    let session = Session {
        open_files: vec![
            SessionFile {
                path: regular.clone(),
                cursor: 3,
                anchor: Some(1),
            },
            session_file(missing.to_str().unwrap()),
        ],
        ..Session::default()
    };
    let restored = restorable_files(&session, restorable_path);
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].path, regular);
    assert_eq!(restored[0].cursor, 3);
    assert_eq!(restored[0].anchor, Some(1));

    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn session_active_tab_is_clamped_to_the_files() {
    let (session, warnings) = Session::parse("active_tab = 99\nfile = /tmp/a\nfile = /tmp/b\n");
    assert_eq!(session.active_tab, 1);
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("active_tab")),
        "{warnings:?}"
    );

    let (empty, _) = Session::parse("active_tab = 5\n");
    assert_eq!(empty.active_tab, 0);
}

#[test]
fn a_session_is_restored_only_without_a_file_argument() {
    assert!(restores_session(&[]));
    assert!(!restores_session(&[std::ffi::OsString::from("image.bin")]));
}

#[test]
fn the_session_lives_next_to_the_preferences() {
    if let (Some(session), Some(config)) = (HexCraftApp::session_path(), HexCraftApp::config_path())
    {
        assert_eq!(session.parent(), config.parent());
        assert_eq!(session.file_name().unwrap(), "session.conf");
    }
}

#[test]
fn collect_session_keeps_regular_files_and_skips_devices() {
    let path = std::env::temp_dir().join(format!("hexcraft-collect-{}.bin", std::process::id()));
    std::fs::write(&path, b"abcdef").unwrap();

    let mut app = HexCraftApp::default();
    app.open_path(path.clone());
    {
        let tab = app.active_tab_mut().unwrap();
        tab.cursor = 4;
        tab.anchor = Some(2);
    }
    app.settings.bytes_per_row = 32;
    app.settings.group_size = 4;
    app.dialogs.inspector = true;
    #[cfg(unix)]
    app.open_device(std::path::PathBuf::from("/dev/null"));

    let session = app.collect_session();
    assert_eq!(session.open_files.len(), 1, "{:?}", session.open_files);
    assert_eq!(session.open_files[0].path, path);
    assert_eq!(session.open_files[0].cursor, 4);
    assert_eq!(session.open_files[0].anchor, Some(2));
    assert_eq!(session.active_tab, 0);
    assert_eq!(session.settings.bytes_per_row, 32);
    assert_eq!(session.settings.group_size, 4);
    assert_eq!(session.settings.charset, "UTF-8");
    assert!(session.settings.inspector);

    let _ = std::fs::remove_file(path);
}

// ----- GUI unlock dispatcher ------------------------------------------------

/// A real Info-ZIP archive of `UNLOCK_GUI_ZIP_PLAIN`, password "hunter2".
const UNLOCK_GUI_ZIP_ARCHIVE: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x0a, 0x00, 0x09, 0x00, 0x00, 0x00, 0x7c, 0x98, 0x96, 0x5d, 0x2f, 0xfa,
    0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x1c, 0x00, 0x73, 0x65,
    0x63, 0x72, 0x65, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x55, 0x54, 0x09, 0x00, 0x03, 0x8c, 0xbb, 0x2a,
    0x6b, 0x8c, 0xbb, 0x2a, 0x6b, 0x75, 0x78, 0x0b, 0x00, 0x01, 0x04, 0xe8, 0x03, 0x00, 0x00, 0x04,
    0xe8, 0x03, 0x00, 0x00, 0x98, 0xd9, 0xc2, 0xa8, 0xf9, 0x67, 0xa4, 0xa3, 0x97, 0x1e, 0x7f, 0xd1,
    0xa1, 0x58, 0x63, 0x76, 0x89, 0x05, 0x32, 0x00, 0xfd, 0xf5, 0xb8, 0x9a, 0x71, 0xf8, 0xe5, 0x46,
    0x8d, 0x0b, 0x18, 0xe1, 0x7c, 0x86, 0x2e, 0x37, 0x89, 0xf9, 0x09, 0x60, 0x20, 0xc4, 0x28, 0x63,
    0x07, 0xbc, 0xce, 0x50, 0x4b, 0x07, 0x08, 0x2f, 0xfa, 0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23,
    0x00, 0x00, 0x00, 0x50, 0x4b, 0x01, 0x02, 0x1e, 0x03, 0x0a, 0x00, 0x09, 0x00, 0x00, 0x00, 0x7c,
    0x98, 0x96, 0x5d, 0x2f, 0xfa, 0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a,
    0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb4, 0x81, 0x00, 0x00, 0x00,
    0x00, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x55, 0x54, 0x05, 0x00, 0x03,
    0x8c, 0xbb, 0x2a, 0x6b, 0x75, 0x78, 0x0b, 0x00, 0x01, 0x04, 0xe8, 0x03, 0x00, 0x00, 0x04, 0xe8,
    0x03, 0x00, 0x00, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x50,
    0x00, 0x00, 0x00, 0x83, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const UNLOCK_GUI_ZIP_PLAIN: &[u8] = b"hexcraft zipcrypto fixture payload\n";

/// qpdf 11.9.0 output for a sample PDF, user password `user`.
const UNLOCK_GUI_PDF_RC4_40: &str = "
    255044462d312e360a25bff7a2fe0a312030206f626a0a3c3c202f4d65746164617461203320302052202f4e616d6573
    203c3c202f456d62656464656446696c6573203420302052203e3e202f5061676573203520302052202f54797065202f
    436174616c6f67203e3e0a656e646f626a0a322030206f626a0a3c3c202f417574686f72203c66616338396665313032
    3e202f5469746c65203c6538633139356630303238356436396363633231336636623e203e3e0a656e646f626a0a3320
    30206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f53756274797065202f584d4c202f547970
    65202f4d65746164617461202f4c656e67746820313630203e3e0a73747265616d0a78e0ea6bef3505b5135255e9349c
    bd38c7afe255c654a2237c1b48cd5b8b4fd71957ce5991432322a584e36d90dc410301fd622faa76d05ece118b2257ab
    c51d1ac64ce790f48fd4affe19eb2281438624399186e72cb8672fa7b2e49ff75ee29f703255ce6240476aad16d7d0d1
    942771f04ae0fd3ca8ad2607cdc3bde0f1fdab596716a1b74116971c39e7642b8693e8a88ef6fc953a0ad6a024540ecc
    659d656e6473747265616d0a656e646f626a0a342030206f626a0a3c3c202f4e616d6573205b203c3461363737643261
    6663353034316266373339643e203620302052205d203e3e0a656e646f626a0a352030206f626a0a3c3c202f436f756e
    742031202f4b696473205b203720302052205d202f54797065202f5061676573203e3e0a656e646f626a0a362030206f
    626a0a3c3c202f4546203c3c202f46203820302052203e3e202f46203c36653334303238316430386338366438663231
    323e202f54797065202f46696c6573706563202f5546203c36653334303238316430386338366438663231323e203e3e
    0a656e646f626a0a372030206f626a0a3c3c202f436f6e74656e7473203920302052202f506172656e74203520302052
    202f54797065202f50616765203e3e0a656e646f626a0a382030206f626a0a3c3c202f46696c746572202f466c617465
    4465636f6465202f53756274797065202f74657874233266706c61696e202f54797065202f456d62656464656446696c
    65202f4c656e677468203237203e3e0a73747265616d0a2591fceffad9e072ef076314242ed966bb04cc7c8712bd4801
    1dda656e6473747265616d0a656e646f626a0a392030206f626a0a3c3c202f46696c746572202f466c6174654465636f
    6465202f4c656e677468203530203e3e0a73747265616d0ab3c24f651f66d534ce3334a07b822cd956b2858219bc0a25
    ba4ce07d8531634feb5ef8288537ac74fd9976ed344c856eb3d3656e6473747265616d0a656e646f626a0a3130203020
    6f626a0a3c3c202f46696c746572202f5374616e64617264202f4c656e677468203430202f4f203c3934653830393434
    313936363261373734343432666230373265336439663139653964313330656330396134643030363165373866653932
    30663761623632663e202f50202d34202f522032202f55203c6231663632353638396263613133353664313235343533
    63343363666137353063303239366235633237316330336631636333353966613635386134666132313e202f56203120
    3e3e0a656e646f626a0a787265660a302031310a303030303030303030302036353533352066200a3030303030303030
    3135203030303030206e200a30303030303030313134203030303030206e200a30303030303030313930203030303030
    206e200a30303030303030343531203030303030206e200a30303030303030353132203030303030206e200a30303030
    303030353731203030303030206e200a30303030303030363830203030303030206e200a303030303030303734332030
    30303030206e200a30303030303030383833203030303030206e200a30303030303031303033203030303030206e200a
    747261696c6572203c3c202f496e666f203220302052202f526f6f74203120302052202f53697a65203131202f494420
    5b3c30303131323233333434353536363737383839396161626263636464656566663e3c343133626364353239386638
    33356639323761383430666331633566343362383e5d202f456e637279707420313020302052203e3e0a737461727478
    7265660a313231300a2525454f460a
";

fn unlock_gui_unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    assert!(digits.len().is_multiple_of(2), "odd number of hex digits");
    digits
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex digit")
        })
        .collect()
}

fn unlock_gui_crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn unlock_gui_veracrypt_plain() -> Vec<u8> {
    use hexcraft::veracrypt::{
        HEADER_SIZE, MAGIC_VERA, MASTER_KEY_OFFSET, MASTER_KEY_SIZE, SALT_SIZE,
    };
    fn put_u16_be(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
    }
    fn put_u32_be(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn put_u64_be(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_be_bytes());
    }

    let key_material = [0x5Au8; MASTER_KEY_SIZE];
    let mut plain = vec![0u8; HEADER_SIZE - SALT_SIZE];
    plain[0..4].copy_from_slice(MAGIC_VERA);
    put_u16_be(&mut plain, 4, 5);
    put_u16_be(&mut plain, 6, 0x10b);
    put_u32_be(&mut plain, 8, unlock_gui_crc32_ieee(&key_material));
    put_u64_be(&mut plain, 36, 1 << 20);
    put_u64_be(&mut plain, 44, 1 << 17);
    put_u64_be(&mut plain, 52, 1 << 19);
    put_u32_be(&mut plain, 64, 512);
    plain[MASTER_KEY_OFFSET..MASTER_KEY_OFFSET + MASTER_KEY_SIZE].copy_from_slice(&key_material);
    let header_crc = unlock_gui_crc32_ieee(&plain[..188]);
    put_u32_be(&mut plain, 188, header_crc);
    plain
}

fn unlock_gui_veracrypt_image() -> Vec<u8> {
    use hexcraft::luks::aes_xts_encrypt_with_tweak;
    use hexcraft::veracrypt::{SALT_SIZE, VeraCryptHash, derive_header_key, header_iterations};

    let pim = 1;
    let iterations = header_iterations(pim, false, false);
    let plain = unlock_gui_veracrypt_plain();
    let salt = [0x21u8; SALT_SIZE];
    let key = derive_header_key(b"pw", &salt, VeraCryptHash::Sha512, iterations).unwrap();
    let mut encrypted = plain;
    aes_xts_encrypt_with_tweak(&key, &[0u8; 16], &mut encrypted).unwrap();
    let mut image = salt.to_vec();
    image.extend_from_slice(&encrypted);
    image.resize(2 * 1024 * 1024, 0);
    image
}

#[test]
fn gui_unlock_request_maps_the_dialog_fields() {
    use hexcraft::app::UNLOCK_HASHES;
    use hexcraft::veracrypt::{Cascade, VeraCryptHash};

    let mut app = HexCraftApp::default();
    assert!(app.unlock_request().is_none());
    app.unlock_password = " first ".into();
    app.unlock_password_list = "second\n\nfirst\nthird\n".into();
    app.unlock_pim = "7".into();
    app.unlock_hash = UNLOCK_HASHES
        .iter()
        .position(|hash| *hash == VeraCryptHash::Sha256)
        .unwrap()
        + 1;
    app.unlock_cascade = Cascade::ALL
        .iter()
        .position(|cascade| *cascade == Cascade::AES)
        .unwrap()
        + 1;

    let request = app.unlock_request().expect("a request");
    assert_eq!(request.password, b"first".to_vec());
    assert_eq!(
        request.passwords,
        vec!["second".to_string(), "third".to_string()]
    );
    assert_eq!(request.pim, 7);
    assert_eq!(
        request.options.veracrypt_hashes,
        vec![VeraCryptHash::Sha256]
    );
    assert_eq!(request.options.veracrypt_cascades, vec![Cascade::AES]);
}

#[test]
fn gui_unlock_dispatches_zip_and_pdf() {
    let mut app = HexCraftApp::default();
    app.new_document(UNLOCK_GUI_ZIP_ARCHIVE.to_vec());
    app.unlock_password = "hunter2".into();
    app.dialogs.unlock = true;
    app.unlock_document();
    app.finish_task();
    assert!(!app.dialogs.unlock);
    assert_eq!(app.active_tab().unwrap().doc.bytes(), UNLOCK_GUI_ZIP_PLAIN);
    assert!(
        app.unlock_message.contains("Unlocked"),
        "{}",
        app.unlock_message
    );
    assert!(app.unlock_message.contains("zip"), "{}", app.unlock_message);
    assert!(
        app.unlock_message.contains("ZIP entry"),
        "{}",
        app.unlock_message
    );

    let mut app = HexCraftApp::default();
    app.new_document(unlock_gui_unhex(UNLOCK_GUI_PDF_RC4_40));
    app.unlock_password = "user".into();
    app.dialogs.unlock = true;
    app.unlock_document();
    app.finish_task();
    assert!(!app.dialogs.unlock);
    let data = app.active_tab().unwrap().doc.bytes().to_vec();
    assert!(
        data.windows(b"Hello encrypted world".len())
            .any(|window| window == b"Hello encrypted world"),
        "{}",
        app.unlock_message
    );
    assert!(app.unlock_message.contains("pdf"), "{}", app.unlock_message);
    assert!(
        app.unlock_message.contains("PDF decrypted"),
        "{}",
        app.unlock_message
    );
}

#[test]
fn gui_unlock_dispatches_ewf_with_a_password_list() {
    use hexcraft::ewf::{EwfMetadata, EwfWriter};

    let data: Vec<u8> = (0..4096u32)
        .map(|index| index.wrapping_mul(7) as u8)
        .collect();
    let password = "evidence-password";
    let mut writer = EwfWriter::new(EwfMetadata::default())
        .with_password(password.as_bytes())
        .expect("encryption accepted");
    writer.write(&data);
    let segments = writer.finish();
    assert_eq!(segments.len(), 1);

    let mut app = HexCraftApp::default();
    app.new_document(segments[0].clone());
    app.unlock_password = "wrong".into();
    app.unlock_password_list = format!("also wrong\n{password}");
    app.dialogs.unlock = true;
    app.unlock_document();
    app.finish_task();
    assert!(!app.dialogs.unlock);
    assert_eq!(app.active_tab().unwrap().doc.bytes(), data.as_slice());
    assert!(app.unlock_message.contains("ewf"), "{}", app.unlock_message);
    assert!(
        app.unlock_message.contains("EWF media"),
        "{}",
        app.unlock_message
    );
}

#[test]
fn gui_unlock_dispatches_veracrypt_with_the_selected_options() {
    use hexcraft::app::UNLOCK_HASHES;
    use hexcraft::veracrypt::{Cascade, VeraCryptHash};

    let mut app = HexCraftApp::default();
    app.new_document(unlock_gui_veracrypt_image());
    app.unlock_password = "pw".into();
    app.unlock_pim = "1".into();
    app.unlock_hash = UNLOCK_HASHES
        .iter()
        .position(|hash| *hash == VeraCryptHash::Sha512)
        .unwrap()
        + 1;
    app.unlock_cascade = Cascade::ALL
        .iter()
        .position(|cascade| *cascade == Cascade::AES)
        .unwrap()
        + 1;
    app.dialogs.unlock = true;
    app.unlock_document();
    app.finish_task();
    assert!(!app.dialogs.unlock);
    assert_eq!(app.active_tab().unwrap().doc.len(), 256);
    assert!(
        app.unlock_message.contains("veracrypt"),
        "{}",
        app.unlock_message
    );
    assert!(
        app.unlock_message.contains("sha512"),
        "{}",
        app.unlock_message
    );
    assert!(app.unlock_message.contains("AES"), "{}", app.unlock_message);
}

#[test]
fn gui_unlock_reports_typed_failures_and_keeps_the_password_prompt() {
    let mut app = HexCraftApp::default();
    app.new_document(UNLOCK_GUI_ZIP_ARCHIVE.to_vec());
    app.unlock_document();
    app.finish_task();
    assert_eq!(app.unlock_message, "Enter a password or a password list");
    assert_eq!(app.tabs.len(), 2, "no document was opened");

    app.dialogs.unlock = true;
    app.unlock_password = "wrong".into();
    app.unlock_document();
    app.finish_task();
    assert!(app.dialogs.unlock, "a failed unlock keeps the dialog open");
    assert!(
        app.unlock_message.contains("No password worked"),
        "{}",
        app.unlock_message
    );
    assert!(app.unlock_message.contains("zip"), "{}", app.unlock_message);

    let mut app = HexCraftApp::default();
    app.new_document(b"definitely not encrypted".to_vec());
    app.unlock_password = "x".into();
    app.unlock_document();
    app.finish_task();
    assert!(
        app.unlock_message.contains("Cannot unlock"),
        "{}",
        app.unlock_message
    );
    assert!(
        app.unlock_message
            .contains("no supported container signature"),
        "{}",
        app.unlock_message
    );
}

#[test]
fn gui_unlock_runs_in_a_background_task_with_progress_and_cancel() {
    let mut app = HexCraftApp::default();
    app.new_document(UNLOCK_GUI_ZIP_ARCHIVE.to_vec());
    app.unlock_password = "hunter2".into();
    app.dialogs.unlock = true;
    app.unlock_document();
    assert!(app.task_running());
    assert!(app.task_cancellable());
    assert_eq!(app.busy_label(), Some("Unlocking encrypted file…"));
    assert_eq!(app.unlock_message, "Unlocking…");
    assert!(app.dialogs.unlock);
    assert_eq!(app.tabs.len(), 2, "the result is applied when polled");
    app.finish_task();
    assert!(!app.task_running());
    assert!(!app.dialogs.unlock);
    assert_eq!(app.active_tab().unwrap().doc.bytes(), UNLOCK_GUI_ZIP_PLAIN);
    assert!(
        app.unlock_message.contains("Unlocked"),
        "{}",
        app.unlock_message
    );
}

#[test]
fn gui_unlock_cancel_discards_the_result_and_keeps_the_dialog_open() {
    let mut app = HexCraftApp::default();
    app.new_document(UNLOCK_GUI_ZIP_ARCHIVE.to_vec());
    app.unlock_password = "hunter2".into();
    app.dialogs.unlock = true;
    app.unlock_document();
    assert!(app.cancel_task());
    assert!(app.task_cancel_requested());
    app.finish_task();
    assert!(!app.task_running());
    assert!(app.dialogs.unlock);
    assert_eq!(app.tabs.len(), 2, "a cancelled unlock opens nothing");
    assert_eq!(app.unlock_message, "Unlock cancelled");
}

#[test]
fn gui_unlock_refuses_to_replace_another_running_task() {
    let mut app = HexCraftApp::default();
    app.new_document(b"abc".to_vec());
    app.scan_for_files();
    app.unlock_password = "x".into();
    app.unlock_document();
    assert_eq!(app.status, "Another operation is still running");
    assert_eq!(app.busy_label(), Some("Scanning for files…"));
    assert!(app.unlock_message.is_empty());
    app.finish_task();
}
