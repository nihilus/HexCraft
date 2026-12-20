//! Tests for the window-free helpers in `hexcraft::app`: offset parsing, hex
//! detection, find/replace state, and the tab editing model.

use hexcraft::app::{
    CASE_TREE_MAX_EVENTS, CASE_TREE_MAX_EVIDENCE, CONVERTIBLE_IMAGE_FORMATS, CalendarDay,
    CaseTreeRow, DEVICE_LIMIT_CHOICES, FindMode, FindState, HexCraftApp, HitFilter, HitFilterField,
    INDEX_CHUNK_BYTES, IndexBudget, IndexProgress, IndexedHit, JournalApplyMode, JournalRedoTarget,
    LoadedVolumeJournals, MANUAL_MAX_QUERY, MANUAL_MAX_RESULTS, MANUAL_SECTIONS, MAX_CALENDAR_DAYS,
    MAX_DEVICE_BYTES, MAX_GALLERY_COLUMNS, MAX_PREVIEW_BYTES, MAX_STRUCTURED_PREVIEW_BODY_BYTES,
    MAX_TREE_DEPTH, MENU_ACTIONS, OCR_PAGE_SEG_MODES, ParserTreeRow, PreviewKind, SEARCH_CANCELLED,
    SPARKLINE_WIDTH, SqliteTimestampGuess, SqliteTimestampKind, Tab, WHOLE_FILE_LIMIT_CHOICES,
    WHOLE_FILE_MAX_BYTES, apply_journal_file_data, apply_logfile_for_mft,
    apply_logfile_redo_for_mft, apply_logfile_undo_for_mft, assign_hash_category, block_rows_text,
    bmp_pixels, calendar_days, calendar_level, case_hunt_events, case_tree, class_percentages,
    clipped_text, collect_files, device_limit_label, disassemble_at, disassembly_line,
    effective_device_limit, entropy_sparkline, filter_hits, filter_recovery, format_bytes,
    format_usn_reason, gallery_columns, gallery_jump_target, hash_classification_rows, hex_offset,
    hunt_source_for, indexed_hit_summary, indexed_hits_csv, indexed_search,
    indexed_search_cancellable, indexed_search_document, ingest_progress_label,
    journal_apply_outcome_lines, journal_apply_output_name, logfile_repaired_bytes,
    logical_hits_csv, logical_rows, looks_like_hex, manual_sections, memory_rows, ntfs_tree,
    ocr_rows, offset_in_text, parse_block, parse_block_rows, parse_offset, parser_tree,
    partition_tree, password_candidates, path_tree, pdf_page_count, png_pixels, preview_bytes,
    print_failure_message, print_preview_label, print_targets, processor_chain_label,
    processor_graph, processor_operation, psm_label, recovery_tree_rows, remote_address,
    restorable_files, restorable_path, restores_session, safe_file_name, search_manual,
    sector_label, select_log_operations_for_mft, shortcut_hint, sigma_filter_for,
    sigma_match_offsets, sigma_match_rows, sqlite_btree_cell_lines, sqlite_btree_deleted_lines,
    sqlite_btree_page_lines, sqlite_designer_table_columns, sqlite_designer_table_names,
    sqlite_integer_label, sqlite_property_lines, sqlite_rows_csv, sqlite_sample_rows,
    sqlite_table_lines, sqlite_timestamp_guesses, sqlite_timestamp_iso8601,
    sqlite_value_display_label, sqlite_value_label, tag_color, tag_text_color, template_rows,
    text_chunks, timeline_calendar, timeline_to_case_events, timestamp_label, top_digrams,
    ui_colors, unattributed_nonresident_operations, unique_path, usn_reason_names_by_offset,
    video_frame_rows, volume_activity_rows, vss_tree, whole_file_limit_label,
    workflow_hash_entries, workflow_results_section, write_attempt_line,
    write_journal_apply_output,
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
fn preview_recognises_json() {
    let preview = preview_bytes(br#"{"name":"HexCraft","count":3,"tags":["a","b"]}"#);
    assert_eq!(preview.kind, PreviewKind::Structured);
    assert_eq!(preview.kind.label(), "Structured");
    assert!(preview.label.contains("JSON"), "{}", preview.label);
    assert!(
        preview.body.contains("\"name\": \"HexCraft\""),
        "{}",
        preview.body
    );
    assert!(preview.body.contains("\"count\": 3"), "{}", preview.body);
    assert!(preview.body.contains("\"a\""), "{}", preview.body);
    assert!(preview.body.len() <= MAX_STRUCTURED_PREVIEW_BODY_BYTES);

    // Invalid JSON falls through to the plain text preview.
    let preview = preview_bytes(b"{not json}");
    assert_eq!(preview.kind, PreviewKind::Text);
    assert_eq!(preview.body, "{not json}");
}

#[test]
fn preview_recognises_csv() {
    let preview = preview_bytes(b"name,age,city\nAlice,30,Paris\nBob,25,Rome\n");
    assert_eq!(preview.kind, PreviewKind::Structured);
    assert!(preview.label.contains("CSV table"), "{}", preview.label);
    assert!(preview.body.contains("name"), "{}", preview.body);
    assert!(preview.body.contains("Alice"), "{}", preview.body);
    assert!(preview.body.contains("Paris"), "{}", preview.body);
    assert!(preview.body.len() <= MAX_STRUCTURED_PREVIEW_BODY_BYTES);

    // A long CSV table is capped to the structured body bound.
    let mut text = String::from("name,age\n");
    for index in 0..100 {
        text.push_str(&format!("row{index},{index}\n"));
    }
    let preview = preview_bytes(text.as_bytes());
    assert_eq!(preview.kind, PreviewKind::Structured);
    assert!(preview.body.len() <= MAX_STRUCTURED_PREVIEW_BODY_BYTES);
}

#[test]
fn preview_recognises_email() {
    let preview = preview_bytes(
        b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Hello preview\r\nDate: Mon, 21 Dec 2026 10:00:00 +0000\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello body preview.\r\n",
    );
    assert_eq!(preview.kind, PreviewKind::Structured);
    assert!(preview.label.contains("E-mail"), "{}", preview.label);
    assert!(
        preview.body.contains("alice@example.com"),
        "{}",
        preview.body
    );
    assert!(preview.body.contains("Hello preview"), "{}", preview.body);
    assert!(
        preview.body.contains("Hello body preview."),
        "{}",
        preview.body
    );
}

#[test]
fn preview_recognises_plist() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>name</key><string>preview</string><key>count</key><integer>7</integer><key>items</key><array><string>one</string></array></dict></plist>"#;
    let preview = preview_bytes(xml.as_bytes());
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(preview.label.contains("Property list"), "{}", preview.label);
    assert!(preview.body.contains("name"), "{}", preview.body);
    assert!(preview.body.contains("preview"), "{}", preview.body);
    assert!(preview.body.contains("7"), "{}", preview.body);
    assert!(preview.body.contains("one"), "{}", preview.body);

    let binary = hexcraft::plist::Value::String("preview binary".into()).to_binary();
    let preview = preview_bytes(&binary);
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(preview.body.contains("preview binary"), "{}", preview.body);
}

fn preview_sqlite_varint(mut value: u64) -> Vec<u8> {
    if value <= 0x7F {
        return vec![value as u8];
    }
    let mut groups = Vec::new();
    while value > 0 {
        groups.push((value & 0x7F) as u8);
        value >>= 7;
    }
    groups.reverse();
    let last = groups.len() - 1;
    for group in &mut groups[..last] {
        *group |= 0x80;
    }
    groups
}

fn preview_sqlite_record(values: &[hexcraft::sqlite::Value]) -> Vec<u8> {
    use hexcraft::sqlite::Value;
    let mut serials = Vec::new();
    let mut body = Vec::new();
    for value in values {
        match value {
            Value::Null => serials.extend(preview_sqlite_varint(0)),
            Value::Integer(number) => {
                serials.extend(preview_sqlite_varint(6));
                body.extend_from_slice(&number.to_be_bytes());
            }
            Value::Real(number) => {
                serials.extend(preview_sqlite_varint(7));
                body.extend_from_slice(&number.to_bits().to_be_bytes());
            }
            Value::Text(text) => {
                serials.extend(preview_sqlite_varint(13 + 2 * text.len() as u64));
                body.extend_from_slice(text.as_bytes());
            }
            Value::Blob(blob) => {
                serials.extend(preview_sqlite_varint(12 + 2 * blob.len() as u64));
                body.extend_from_slice(blob);
            }
        }
    }
    let mut header_size = serials.len() + 1;
    loop {
        let encoded = preview_sqlite_varint(header_size as u64);
        if serials.len() + encoded.len() == header_size {
            break;
        }
        header_size = serials.len() + encoded.len();
    }
    let mut record = preview_sqlite_varint(header_size as u64);
    record.extend_from_slice(&serials);
    record.extend_from_slice(&body);
    record
}

fn preview_sqlite_page(page: u32, rows: &[Vec<hexcraft::sqlite::Value>]) -> Vec<u8> {
    const PAGE_SIZE: usize = 512;
    let header = if page == 1 { 100 } else { 0 };
    let mut data = vec![0u8; PAGE_SIZE];
    let cells: Vec<Vec<u8>> = rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let payload = preview_sqlite_record(row);
            let mut cell = preview_sqlite_varint(payload.len() as u64);
            cell.extend(preview_sqlite_varint(index as u64 + 1));
            cell.extend(payload);
            cell
        })
        .collect();
    let mut offsets = Vec::with_capacity(cells.len());
    let mut cursor = PAGE_SIZE;
    for cell in &cells {
        cursor -= cell.len();
        offsets.push(cursor);
    }
    let content_start = offsets.iter().min().copied().unwrap_or(PAGE_SIZE);
    data[header] = 0x0D;
    data[header + 3..header + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());
    data[header + 5..header + 7].copy_from_slice(&(content_start as u16).to_be_bytes());
    for (index, offset) in offsets.iter().enumerate() {
        data[header + 8 + index * 2..header + 10 + index * 2]
            .copy_from_slice(&(*offset as u16).to_be_bytes());
    }
    for (cell, offset) in cells.iter().zip(&offsets) {
        data[*offset..*offset + cell.len()].copy_from_slice(cell);
    }
    data
}

fn preview_sqlite_database() -> Vec<u8> {
    use hexcraft::sqlite::Value;
    let schema = vec![vec![
        Value::Text("table".into()),
        Value::Text("notes".into()),
        Value::Text("notes".into()),
        Value::Integer(2),
        Value::Text("CREATE TABLE notes (id INTEGER, body TEXT)".into()),
    ]];
    let mut first = preview_sqlite_page(1, &schema);
    let mut header = vec![0u8; 100];
    header[..16].copy_from_slice(b"SQLite format 3\0");
    header[16..18].copy_from_slice(&512u16.to_be_bytes());
    header[18] = 1;
    header[19] = 1;
    header[21] = 64;
    header[22] = 32;
    header[23] = 32;
    header[24..28].copy_from_slice(&1u32.to_be_bytes());
    header[28..32].copy_from_slice(&2u32.to_be_bytes());
    header[40..44].copy_from_slice(&1u32.to_be_bytes());
    header[44..48].copy_from_slice(&4u32.to_be_bytes());
    header[56..60].copy_from_slice(&1u32.to_be_bytes());
    header[92..96].copy_from_slice(&1u32.to_be_bytes());
    header[96..100].copy_from_slice(&3_045_001u32.to_be_bytes());
    first[..100].copy_from_slice(&header);
    let second = preview_sqlite_page(
        2,
        &[
            vec![Value::Integer(1), Value::Text("preview row".into())],
            vec![Value::Integer(2), Value::Text("second row".into())],
        ],
    );
    [first, second].concat()
}

#[test]
fn preview_recognises_sqlite() {
    let preview = preview_bytes(&preview_sqlite_database());
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(
        preview.label.contains("SQLite database"),
        "{}",
        preview.label
    );
    assert!(preview.body.contains("notes"), "{}", preview.body);
    assert!(
        preview.body.contains("CREATE TABLE notes"),
        "{}",
        preview.body
    );
    assert!(preview.body.contains("preview row"), "{}", preview.body);
    assert!(preview.body.contains("second row"), "{}", preview.body);
}

const PREVIEW_BASE_BLOCK: usize = 0x1000;
const PREVIEW_HBIN_HEADER: usize = 0x20;

fn preview_utf16z(text: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = text
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

fn preview_hive_checksum(base_block: &[u8]) -> u32 {
    base_block[..508]
        .chunks_exact(4)
        .fold(0u32, |checksum, word| {
            checksum ^ u32::from_le_bytes(word.try_into().unwrap())
        })
}

/// Minimal hive builder for the preview test: real nk/vk/lf cells in one hbin.
struct PreviewHiveBuilder {
    cells: Vec<u8>,
}

impl PreviewHiveBuilder {
    fn new() -> Self {
        Self { cells: Vec::new() }
    }

    fn alloc(&mut self, data: &[u8]) -> u32 {
        let size = (4 + data.len()).div_ceil(8) * 8;
        let offset = (PREVIEW_HBIN_HEADER + self.cells.len()) as u32;
        self.cells
            .extend_from_slice(&(-(size as i32)).to_le_bytes());
        self.cells.extend_from_slice(data);
        self.cells
            .resize(self.cells.len() + size - 4 - data.len(), 0);
        offset
    }

    fn patch_u32(&mut self, cell: u32, field: usize, value: u32) {
        let start = cell as usize - PREVIEW_HBIN_HEADER + 4 + field;
        self.cells[start..start + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn nk(&mut self, name: &str, compressed: bool) -> u32 {
        let name_bytes: Vec<u8> = if compressed {
            name.bytes().collect()
        } else {
            name.encode_utf16()
                .flat_map(|unit| unit.to_le_bytes())
                .collect()
        };
        let mut data = vec![0u8; 0x4C + name_bytes.len()];
        data[..2].copy_from_slice(b"nk");
        let flags: u16 = if compressed { 0x20 } else { 0 };
        data[2..4].copy_from_slice(&flags.to_le_bytes());
        data[0x48..0x4A].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        data[0x4C..].copy_from_slice(&name_bytes);
        self.alloc(&data)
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

    fn vk(&mut self, name: &str, value_type: u32, data_size: u32, data_offset: u32) -> u32 {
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

    fn vk_indirect(&mut self, name: &str, value_type: u32, data: &[u8]) -> u32 {
        let offset = self.alloc(data);
        self.vk(name, value_type, data.len() as u32, offset)
    }

    fn vk_inline(&mut self, name: &str, value_type: u32, data: &[u8]) -> u32 {
        let mut raw = [0u8; 4];
        raw[..data.len()].copy_from_slice(data);
        self.vk(
            name,
            value_type,
            0x8000_0000 | data.len() as u32,
            u32::from_le_bytes(raw),
        )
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
        let hbin_size =
            (PREVIEW_HBIN_HEADER + cells.len()).div_ceil(PREVIEW_BASE_BLOCK) * PREVIEW_BASE_BLOCK;
        let remaining = hbin_size - PREVIEW_HBIN_HEADER - cells.len();
        if remaining > 0 {
            cells.extend_from_slice(&(remaining as i32).to_le_bytes());
            cells.resize(hbin_size - PREVIEW_HBIN_HEADER, 0);
        }
        let mut hive = vec![0u8; PREVIEW_BASE_BLOCK];
        hive[..4].copy_from_slice(b"regf");
        hive[4..8].copy_from_slice(&7u32.to_le_bytes());
        hive[8..12].copy_from_slice(&7u32.to_le_bytes());
        hive[0x0C..0x14].copy_from_slice(&133_485_000_000_000_000u64.to_le_bytes());
        hive[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        hive[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
        hive[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
        hive[0x24..0x28].copy_from_slice(&root.to_le_bytes());
        hive[0x28..0x2C].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        hive[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
        for (index, unit) in "TESTHIVE".encode_utf16().enumerate() {
            hive[0x30 + index * 2..0x32 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        let checksum = preview_hive_checksum(&hive);
        hive[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());
        let mut bins = vec![0u8; hbin_size];
        bins[..4].copy_from_slice(b"hbin");
        bins[8..12].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        bins[PREVIEW_HBIN_HEADER..PREVIEW_HBIN_HEADER + cells.len()].copy_from_slice(&cells);
        hive.extend_from_slice(&bins);
        hive
    }
}

fn preview_registry_hive() -> Vec<u8> {
    const REG_SZ: u32 = 1;
    const REG_DWORD: u32 = 4;
    let mut hb = PreviewHiveBuilder::new();
    let sub_value = hb.vk_indirect("SubValue", REG_SZ, &preview_utf16z("nested"));
    let sub_value_list = hb.u32_list(&[sub_value]);
    let sub_nk = hb.nk("SubKey", false);
    hb.set_nk_values(sub_nk, 1, sub_value_list);
    let root_list = hb.lf(&[sub_nk]);
    let string_value = hb.vk_indirect("StringValue", REG_SZ, &preview_utf16z("Hello preview"));
    let dword_value = hb.vk_inline("DwordValue", REG_DWORD, &42u32.to_le_bytes());
    let root_values = hb.u32_list(&[string_value, dword_value]);
    let root_nk = hb.nk("ROOT", true);
    hb.set_nk_parent(root_nk, u32::MAX);
    hb.set_nk_parent(sub_nk, root_nk);
    hb.set_nk_subkeys(root_nk, 1, root_list);
    hb.set_nk_values(root_nk, 2, root_values);
    hb.build(root_nk)
}

#[test]
fn preview_recognises_registry_hive() {
    let hive = preview_registry_hive();
    // A minimal hive is larger than the plain preview window; structured
    // detection still recognises it.
    assert!(hive.len() > MAX_PREVIEW_BYTES);
    let preview = preview_bytes(&hive);
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(preview.label.contains("Registry hive"), "{}", preview.label);
    assert!(preview.body.contains("SubKey"), "{}", preview.body);
    assert!(preview.body.contains("StringValue"), "{}", preview.body);
    assert!(preview.body.contains("Hello preview"), "{}", preview.body);
    assert!(preview.body.contains("DwordValue"), "{}", preview.body);
    assert!(preview.body.contains("42"), "{}", preview.body);
    assert!(preview.body.contains("nested"), "{}", preview.body);
}

fn preview_pdf_document() -> Vec<u8> {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
        "<< /Title (Preview Title) /Author (Alice) /Creator (HexCraft Test) >>",
    ];
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(out.len() as u64);
        out.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", index + 1).as_bytes());
    }
    let xref_offset = out.len() as u64;
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 4 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

#[test]
fn preview_recognises_pdf() {
    let preview = preview_bytes(&preview_pdf_document());
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(preview.label.contains("PDF document"), "{}", preview.label);
    assert!(preview.body.contains("Preview Title"), "{}", preview.body);
    assert!(preview.body.contains("Alice"), "{}", preview.body);
    assert!(preview.body.contains("Pages: 1"), "{}", preview.body);
}

#[test]
fn preview_structured_parse_failure_falls_through() {
    let mut bytes = b"SQLite format 3\0garbage".to_vec();
    bytes.extend_from_slice(&[0u8; 32]);
    let preview = preview_bytes(&bytes);
    assert_eq!(preview.kind, PreviewKind::Hex);
}

fn preview_put_u64(image: &mut [u8], offset: usize, value: u64) {
    image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn preview_pe_file() -> Vec<u8> {
    let mut data = vec![0u8; 0x200];
    data[..2].copy_from_slice(b"MZ");
    put_u32(&mut data, 0x3C, 0x80);
    data[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    put_u16(&mut data, coff, 0x8664);
    put_u16(&mut data, coff + 2, 1);
    put_u32(&mut data, coff + 4, 0x5F5E_1000);
    put_u16(&mut data, coff + 16, 240);
    put_u16(&mut data, coff + 18, 0x2022);
    let optional = coff + 20;
    put_u16(&mut data, optional, 0x20B);
    data[optional + 2] = 14;
    put_u32(&mut data, optional + 16, 0x1000);
    put_u32(&mut data, optional + 20, 0x1000);
    preview_put_u64(&mut data, optional + 24, 0x1_4000_0000);
    put_u32(&mut data, optional + 32, 0x1000);
    put_u32(&mut data, optional + 36, 0x200);
    put_u32(&mut data, optional + 56, 0x2000);
    put_u32(&mut data, optional + 60, 0x200);
    put_u16(&mut data, optional + 68, 3);
    put_u16(&mut data, optional + 70, 0x4160);
    put_u32(&mut data, optional + 108, 0);
    let section = optional + 240;
    data[section..section + 6].copy_from_slice(b".text\0");
    put_u32(&mut data, section + 8, 0x100);
    put_u32(&mut data, section + 12, 0x1000);
    put_u32(&mut data, section + 16, 0);
    put_u32(&mut data, section + 20, 0);
    put_u32(&mut data, section + 36, 0x6000_0020);
    data
}

fn preview_elf_file() -> Vec<u8> {
    let mut data = vec![0u8; 0x400];
    data[..4].copy_from_slice(b"\x7fELF");
    data[4] = 2;
    data[5] = 1;
    data[6] = 1;
    data[7] = 0;
    put_u16(&mut data, 16, 2);
    put_u16(&mut data, 18, 62);
    put_u32(&mut data, 20, 1);
    preview_put_u64(&mut data, 24, 0x401000);
    preview_put_u64(&mut data, 40, 0x200);
    put_u16(&mut data, 52, 64);
    put_u16(&mut data, 54, 56);
    put_u16(&mut data, 56, 0);
    put_u16(&mut data, 58, 64);
    put_u16(&mut data, 60, 3);
    put_u16(&mut data, 62, 2);
    data[0x80..0x88].copy_from_slice(&[0x90u8; 8]);
    let shstrtab: &[u8] = b"\0.text\0.shstrtab\0";
    data[0x100..0x100 + shstrtab.len()].copy_from_slice(shstrtab);
    let text = 0x200 + 64;
    put_u32(&mut data, text, 1);
    put_u32(&mut data, text + 4, 1);
    preview_put_u64(&mut data, text + 8, 2);
    preview_put_u64(&mut data, text + 16, 0x401000);
    preview_put_u64(&mut data, text + 24, 0x80);
    preview_put_u64(&mut data, text + 32, 8);
    preview_put_u64(&mut data, text + 48, 16);
    let names = 0x200 + 2 * 64;
    put_u32(&mut data, names, 7);
    put_u32(&mut data, names + 4, 3);
    preview_put_u64(&mut data, names + 24, 0x100);
    preview_put_u64(&mut data, names + 32, shstrtab.len() as u64);
    preview_put_u64(&mut data, names + 48, 1);
    data
}

fn preview_macho_file() -> Vec<u8> {
    let mut data = vec![0u8; 0x400];
    let dylib_name: &[u8] = b"/usr/lib/libSystem.B.dylib\0";
    let segment_cmdsize = 72 + 80;
    let symtab_cmdsize = 24;
    let dylib_cmdsize = ((24 + dylib_name.len()) + 7) / 8 * 8;
    let sizeofcmds = segment_cmdsize + symtab_cmdsize + dylib_cmdsize;
    let symoff = 32 + sizeofcmds;
    let stroff = symoff + 16;
    let strtab: &[u8] = b"\0_main\0";
    put_u32(&mut data, 0, 0xFEED_FACF);
    put_u32(&mut data, 4, 0x0100_0007);
    put_u32(&mut data, 8, 3);
    put_u32(&mut data, 12, 2);
    put_u32(&mut data, 16, 3);
    put_u32(&mut data, 20, sizeofcmds as u32);
    let segment = 32;
    put_u32(&mut data, segment, 0x19);
    put_u32(&mut data, segment + 4, segment_cmdsize as u32);
    data[segment + 8..segment + 14].copy_from_slice(b"__TEXT");
    preview_put_u64(&mut data, segment + 24, 0x1_0000_0000);
    preview_put_u64(&mut data, segment + 32, 0x1000);
    preview_put_u64(&mut data, segment + 48, 0x300);
    put_u32(&mut data, segment + 56, 7);
    put_u32(&mut data, segment + 60, 5);
    put_u32(&mut data, segment + 64, 1);
    let section = segment + 72;
    data[section..section + 6].copy_from_slice(b"__text");
    data[section + 16..section + 22].copy_from_slice(b"__TEXT");
    preview_put_u64(&mut data, section + 32, 0x1_0000_0300);
    preview_put_u64(&mut data, section + 40, 0x10);
    put_u32(&mut data, section + 48, 0x300);
    put_u32(&mut data, section + 64, 0x8000_0400);
    let symtab = segment + segment_cmdsize;
    put_u32(&mut data, symtab, 0x2);
    put_u32(&mut data, symtab + 4, symtab_cmdsize as u32);
    put_u32(&mut data, symtab + 8, symoff as u32);
    put_u32(&mut data, symtab + 12, 1);
    put_u32(&mut data, symtab + 16, stroff as u32);
    put_u32(&mut data, symtab + 20, strtab.len() as u32);
    let dylib = symtab + symtab_cmdsize;
    put_u32(&mut data, dylib, 0xC);
    put_u32(&mut data, dylib + 4, dylib_cmdsize as u32);
    put_u32(&mut data, dylib + 8, 24);
    put_u32(&mut data, dylib + 16, 0x0001_0203);
    put_u32(&mut data, dylib + 20, 0x0001_0000);
    data[dylib + 24..dylib + 24 + dylib_name.len()].copy_from_slice(dylib_name);
    put_u32(&mut data, symoff, 1);
    data[symoff + 4] = 0x0F;
    data[symoff + 5] = 1;
    data[stroff..stroff + strtab.len()].copy_from_slice(strtab);
    data
}

fn preview_evtx_file() -> Vec<u8> {
    let mut data = vec![0u8; 0x1000];
    data[..8].copy_from_slice(b"ElfFile\0");
    put_u32(&mut data, 0x20, 0x1000);
    put_u16(&mut data, 0x24, 1);
    put_u16(&mut data, 0x26, 3);
    put_u16(&mut data, 0x28, 0x1000);
    put_u16(&mut data, 0x2A, 0);
    data
}

fn preview_tar_file() -> Vec<u8> {
    let mut data = vec![0u8; 2048];
    data[..9].copy_from_slice(b"hello.txt");
    data[100..108].copy_from_slice(b"0000644\0");
    data[108..116].copy_from_slice(b"0001000\0");
    data[116..124].copy_from_slice(b"0001000\0");
    data[124..136].copy_from_slice(b"00000000005\0");
    data[136..148].copy_from_slice(b"00000000000\0");
    data[156] = b'0';
    data[257..265].copy_from_slice(b"ustar\x0000");
    data[148..156].fill(b' ');
    let sum: u32 = data[..512].iter().map(|&byte| u32::from(byte)).sum();
    let text = format!("{sum:06o}");
    data[148..154].copy_from_slice(text.as_bytes());
    data[154] = 0;
    data[155] = b' ';
    data[512..517].copy_from_slice(b"hello");
    data
}

fn preview_pcap_file() -> Vec<u8> {
    let mut data = vec![0u8; 82];
    data[..4].copy_from_slice(&[0xD4, 0xC3, 0xB2, 0xA1]);
    put_u16(&mut data, 4, 2);
    put_u16(&mut data, 6, 4);
    put_u32(&mut data, 16, 65_535);
    put_u32(&mut data, 20, 1);
    put_u32(&mut data, 24, 1_700_000_000);
    put_u32(&mut data, 32, 42);
    put_u32(&mut data, 36, 42);
    data[40..46].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    data[46..52].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    data[52..54].copy_from_slice(&[0x08, 0x00]);
    data[54] = 0x45;
    data[56..58].copy_from_slice(&28u16.to_be_bytes());
    data[62] = 64;
    data[63] = 17;
    data[66..70].copy_from_slice(&[10, 0, 0, 1]);
    data[70..74].copy_from_slice(&[10, 0, 0, 2]);
    data[74..76].copy_from_slice(&1234u16.to_be_bytes());
    data[76..78].copy_from_slice(&53u16.to_be_bytes());
    data[78..80].copy_from_slice(&8u16.to_be_bytes());
    data
}

fn preview_esedb_file() -> Vec<u8> {
    let mut page = vec![0u8; 4096];
    put_u32(&mut page, 4, 0x89AB_CDEF);
    put_u32(&mut page, 8, 0x620);
    put_u32(&mut page, 52, 3);
    put_u32(&mut page, 236, 4096);
    put_u32(&mut page, 340, 0x620);
    put_u32(&mut page, 344, 0x0C);
    let mut checksum = 0x89AB_CDEFu32;
    for chunk in page[4..668].chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        checksum ^= u32::from_le_bytes(word);
    }
    put_u32(&mut page, 0, checksum);
    let mut data = page.clone();
    data.extend_from_slice(&page);
    data
}

#[test]
fn preview_recognises_zip() {
    let mut writer = hexcraft::zip::ZipWriter::new();
    writer.add_file("hello.txt", b"hello world").unwrap();
    writer.add_file("logs/run.log", b"x\ny\n").unwrap();
    let bytes = writer.finish().unwrap();
    let preview = preview_bytes(&bytes);
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(preview.label.contains("ZIP archive"), "{}", preview.label);
    assert!(preview.body.contains("Entries: 2"), "{}", preview.body);
    assert!(
        preview.body.contains("Uncompressed total: 15 bytes"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("- hello.txt (11 bytes, stored)"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("- logs/run.log (4 bytes, stored)"),
        "{}",
        preview.body
    );
}

#[test]
fn preview_recognises_pe() {
    let preview = preview_bytes(&preview_pe_file());
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(preview.label.contains("PE file"), "{}", preview.label);
    assert!(
        preview.body.contains("Machine: x64 (0x8664)"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("Authenticode: no signature"),
        "{}",
        preview.body
    );
    assert!(preview.body.contains("Sections: 1"), "{}", preview.body);
    assert!(
        preview
            .body
            .contains("- .text: VA 0x1000, virtual 256, raw 0"),
        "{}",
        preview.body
    );
}

#[test]
fn preview_recognises_elf() {
    let preview = preview_bytes(&preview_elf_file());
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(preview.label.contains("ELF file"), "{}", preview.label);
    assert!(
        preview.body.contains("Class: ELF64 (little-endian)"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("Machine: x86-64 (62)"),
        "{}",
        preview.body
    );
    assert!(preview.body.contains("OSABI: 0 (SysV)"), "{}", preview.body);
    assert!(preview.body.contains("Sections: 3"), "{}", preview.body);
    assert!(
        preview.body.contains("- .text (PROGBITS, 8 bytes)"),
        "{}",
        preview.body
    );
}

#[test]
fn preview_recognises_macho() {
    let preview = preview_bytes(&preview_macho_file());
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(preview.label.contains("Mach-O file"), "{}", preview.label);
    assert!(
        preview.body.contains("CPU: x86_64 (all)"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("File type: EXECUTE (2)"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("Load commands: 3"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("Code signature: unsigned"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("- __text (__TEXT), 16 bytes"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("- /usr/lib/libSystem.B.dylib"),
        "{}",
        preview.body
    );
    assert!(preview.body.contains("- _main"), "{}", preview.body);
}

#[test]
fn preview_recognises_evtx() {
    let preview = preview_bytes(&preview_evtx_file());
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(
        preview.label.contains("EVTX event log"),
        "{}",
        preview.label
    );
    assert!(preview.body.contains("Records: 0"), "{}", preview.body);
    assert!(preview.body.contains("Chunks: 0"), "{}", preview.body);
    assert!(preview.body.contains("Version: 3.1"), "{}", preview.body);
}

#[test]
fn preview_recognises_tar() {
    let preview = preview_bytes(&preview_tar_file());
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(preview.label.contains("TAR archive"), "{}", preview.label);
    assert!(preview.body.contains("Entries: 1"), "{}", preview.body);
    assert!(
        preview.body.contains("Total size: 5 bytes"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("- hello.txt (5 bytes, file)"),
        "{}",
        preview.body
    );
}

#[test]
fn preview_recognises_pcap() {
    let preview = preview_bytes(&preview_pcap_file());
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(
        preview.label.contains("Packet capture"),
        "{}",
        preview.label
    );
    assert!(preview.body.contains("Format: pcap"), "{}", preview.body);
    assert!(
        preview.body.contains("Link type: Ethernet (1)"),
        "{}",
        preview.body
    );
    assert!(preview.body.contains("Packets: 1"), "{}", preview.body);
    assert!(preview.body.contains("Flows: 1"), "{}", preview.body);
    assert!(
        preview.body.contains("10.0.0.1 -> 10.0.0.2"),
        "{}",
        preview.body
    );
}

#[test]
fn preview_recognises_esedb() {
    let preview = preview_bytes(&preview_esedb_file());
    assert_eq!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    assert!(preview.label.contains("ESE database"), "{}", preview.label);
    assert!(
        preview.body.contains("Page size: 4096 bytes"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("Format version: 0x620"),
        "{}",
        preview.body
    );
    assert!(
        preview.body.contains("State: clean shutdown"),
        "{}",
        preview.body
    );
    assert!(preview.body.contains("Tables: 0"), "{}", preview.body);
}

#[test]
fn preview_truncated_new_magics_fall_through() {
    let mut zip = b"PK\x03\x04".to_vec();
    zip.extend_from_slice(&[0u8; 64]);
    let mut mz = b"MZ".to_vec();
    mz.extend_from_slice(&[0u8; 64]);
    let mut elf = b"\x7fELF".to_vec();
    elf.extend_from_slice(&[0u8; 64]);
    let mut macho = vec![0xCF, 0xFA, 0xED, 0xFE];
    macho.extend_from_slice(&[0u8; 10]);
    let mut evtx = b"ElfFile\0".to_vec();
    evtx.extend_from_slice(&[0u8; 64]);
    let mut tar = vec![0u8; 512];
    tar[257..262].copy_from_slice(b"ustar");
    let mut esedb = vec![0u8; 64];
    esedb[4..8].copy_from_slice(&[0xEF, 0xCD, 0xAB, 0x89]);
    for bytes in [zip, mz, elf, macho, evtx, tar, esedb] {
        let preview = preview_bytes(&bytes);
        assert_ne!(preview.kind, PreviewKind::Structured, "{}", preview.body);
    }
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

#[test]
fn disk_image_file_can_be_marked_writable_and_saves_aligned_edit() {
    let path = std::env::temp_dir().join(format!("hexcraft-disk-image-{}.bin", std::process::id()));
    let original: Vec<u8> = (0..1024u32).map(|index| (index % 251) as u8).collect();
    std::fs::write(&path, &original).unwrap();

    let mut app = HexCraftApp::default();
    app.device_limit = 0;
    app.open_device(path.clone());
    let tab = app.active_tab().expect("disk image opened");
    assert_eq!(tab.disk_image_len, Some(1024));
    assert!(tab.doc.is_read_only());
    assert!(tab.write_locked);

    app.confirm_writable_disk_image();
    let tab = app.active_tab().expect("disk image opened");
    assert!(!tab.doc.is_read_only());
    assert!(!tab.write_locked);
    assert!(app.status.contains("marked writable"), "{}", app.status);

    let index = app.active;
    assert!(app.tabs[index].doc.replace(0..512, &vec![0x11u8; 512]));
    assert!(app.tabs[index].disk_image_edits_allowed());
    assert!(app.save_tab(index), "{}", app.status);
    assert!(app.status.contains("Saved disk image"), "{}", app.status);
    let saved = std::fs::read(&path).unwrap();
    assert_eq!(saved.len(), 1024);
    assert!(saved[..512].iter().all(|byte| *byte == 0x11));
    assert_eq!(&saved[512..], &original[512..]);

    let _ = std::fs::remove_file(path);
}

#[test]
fn disk_image_save_refuses_unaligned_and_length_changing_edits() {
    let path = std::env::temp_dir().join(format!(
        "hexcraft-disk-image-bad-{}.bin",
        std::process::id()
    ));
    std::fs::write(&path, vec![0x5Au8; 1024]).unwrap();

    let mut app = HexCraftApp::default();
    app.device_limit = 0;
    app.open_device(path.clone());
    app.confirm_writable_disk_image();
    let index = app.active;
    assert!(app.tabs[index].doc.replace(0..10, &vec![0x22u8; 10]));
    assert!(!app.tabs[index].disk_image_edits_allowed());
    assert!(!app.save_tab(index));
    assert!(app.status.contains("sector-aligned"), "{}", app.status);
    assert!(
        std::fs::read(&path)
            .unwrap()
            .iter()
            .all(|byte| *byte == 0x5A)
    );

    // A length-changing edit is refused even on a sector boundary.
    assert!(app.tabs[index].doc.undo().is_some());
    assert!(app.tabs[index].doc.replace(0..512, &vec![0x33u8; 256]));
    assert!(!app.save_tab(index));
    assert!(
        std::fs::read(&path)
            .unwrap()
            .iter()
            .all(|byte| *byte == 0x5A)
    );

    let _ = std::fs::remove_file(path);
}

#[test]
fn truncated_device_read_cannot_be_made_writable() {
    let path = std::env::temp_dir().join(format!(
        "hexcraft-disk-image-cut-{}.bin",
        std::process::id()
    ));
    std::fs::write(&path, vec![0xABu8; 100]).unwrap();

    let mut app = HexCraftApp::default();
    app.device_limit = 10;
    app.open_device(path.clone());
    let tab = app.active_tab().expect("device opened");
    assert_eq!(tab.disk_image_len, None);
    app.confirm_writable_disk_image();
    let tab = app.active_tab().expect("device opened");
    assert!(tab.doc.is_read_only());
    assert!(tab.write_locked);
    assert!(app.status.contains("Only a fully read"), "{}", app.status);
    let index = app.active;
    assert!(!app.save_tab(index));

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

#[test]
fn every_manual_section_is_findable_by_its_title() {
    for section in manual_sections() {
        let hits = search_manual(section.title);
        assert!(
            hits.iter().any(|hit| hit.title == section.title),
            "searching {:?} does not find its own section",
            section.title
        );
    }
}

#[test]
fn manual_covers_recovery_tree_hash_db_redo_and_previews() {
    let mut body = String::new();
    for section in manual_sections() {
        body.push_str(section.title);
        body.push_str(section.description);
        body.push_str(section.menu);
        for step in section.steps {
            body.push_str(step);
        }
        for shortcut in section.shortcuts {
            body.push_str(shortcut);
        }
    }
    let body = body.to_lowercase();
    for term in [
        "tree",
        "<unknown>",
        "hash db",
        "apply redo",
        "hash-chain verification",
        "authenticode",
        "code signature",
        "evtx",
        "esedb",
        "pcap",
        "sqlite",
        "registry",
        "plist",
        "tar/cpio",
        "big-endian",
        "little-endian",
        "s390x",
        "sha3",
        "blake2b",
        "ripemd",
        "reiser4",
        "sqlcipher",
    ] {
        assert!(body.contains(term), "manual body is missing {term:?}");
    }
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
        recovered: false,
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
fn filter_recovery_deleted_only_keeps_recovered_only_rows() {
    // A row reconstructed by recovery but not marked deleted (reached
    // through a deleted directory, say) has is_recovered() semantics:
    // the deleted-only filter keeps it, and the tree built from the
    // filtered rows places it, while a plain live row is dropped by
    // both. The deleted/recovered distinction stays on the row itself.
    let mut recovered_only = recovery_row("dir/kept.txt", 10, false);
    recovered_only.recovered = true;
    let mut deleted_row = recovery_row("dir/gone.txt", 20, true);
    deleted_row.recovered = true;
    let live = recovery_row("dir/live.txt", 30, false);
    assert!(recovered_only.is_recovered());
    assert!(!live.is_recovered());

    let rows = vec![recovered_only, deleted_row, live];
    let filter = hexcraft::app::RecoveryFilter {
        deleted_only: true,
        ..Default::default()
    };
    let filtered = filter_recovery(&rows, &filter);
    let paths: Vec<&str> = filtered.iter().map(|row| row.path.as_str()).collect();
    assert_eq!(paths, ["dir/kept.txt", "dir/gone.txt"]);
    assert!(
        filtered[0].recovered && !filtered[0].deleted,
        "recovered-only row keeps its distinction: {filtered:?}"
    );

    let mut app = HexCraftApp::default();
    app.recover_entries = rows.clone();
    let tree = app.recovery_tree(&filtered);
    let tree_rows = recovery_tree_rows(&tree, &filtered, 500);
    assert!(
        tree_rows.iter().any(|entry| entry.label == "kept.txt"),
        "{tree_rows:?}"
    );
    assert!(
        !tree_rows.iter().any(|entry| entry.label == "live.txt"),
        "{tree_rows:?}"
    );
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

fn numbered_recovery_row(
    path: &str,
    size: u64,
    deleted: bool,
    row: usize,
) -> hexcraft::app::RecoveryRow {
    let mut numbered = recovery_row(path, size, deleted);
    numbered.row = row;
    numbered.index = row;
    numbered
}

fn recovery_tree_fixture() -> Vec<hexcraft::app::RecoveryRow> {
    vec![
        numbered_recovery_row("/live.txt", 5, false, 0),
        numbered_recovery_row("/dir/a.txt", 10, true, 1),
        numbered_recovery_row("/dir/sub/b.txt", 20, true, 2),
        numbered_recovery_row("/<unknown>/lost.txt", 30, true, 3),
        numbered_recovery_row("/", 0, true, 4),
        numbered_recovery_row("/", 0, true, 5),
    ]
}

#[test]
fn recovery_tree_rows_map_nodes_back_to_selection_rows() {
    let rows = recovery_tree_fixture();
    let mut app = HexCraftApp::default();
    app.recover_entries = rows.clone();

    let tree = app.recovery_tree(&rows);
    assert_eq!(tree.unknown_len(), 1);
    assert_eq!(tree.unplaced.len(), 1);
    let tree_rows = recovery_tree_rows(&tree, &rows, 500);

    let by_label = |label: &str| {
        tree_rows
            .iter()
            .find(|entry| entry.label == label)
            .unwrap_or_else(|| panic!("no tree row {label:?} in {tree_rows:?}"))
    };
    let root = by_label("/");
    assert_eq!(root.recover_row, Some(4));
    let dir = by_label("dir");
    assert!(dir.is_dir);
    assert_eq!(dir.recover_row, None, "dir is an implicit parent");
    let a = by_label("a.txt");
    assert_eq!((a.depth, a.recover_row, a.size), (1, Some(1), Some(10)));
    let b = by_label("b.txt");
    assert_eq!((b.depth, b.recover_row, b.size), (2, Some(2), Some(20)));
    assert!(!b.is_dir);
    let lost = by_label("lost.txt");
    assert!(lost.unknown);
    assert_eq!(lost.recover_row, Some(3));
    assert!(
        tree_rows
            .iter()
            .any(|entry| entry.header && entry.label.starts_with("<unknown>")),
        "{tree_rows:?}"
    );
    assert!(
        tree_rows
            .iter()
            .any(|entry| entry.header && entry.label.contains("1 unplaced root entry")),
        "{tree_rows:?}"
    );
    assert!(!tree_rows.iter().any(|entry| entry.label == "live.txt"));

    // Filtering first must not renumber selection: indices into the
    // filtered rows still translate to the full-list row numbers.
    let filtered = vec![rows[2].clone(), rows[3].clone()];
    let filtered_tree = app.recovery_tree(&filtered);
    let filtered_rows = recovery_tree_rows(&filtered_tree, &filtered, 500);
    let filtered_b = filtered_rows
        .iter()
        .find(|entry| entry.label == "b.txt")
        .expect("filtered b.txt");
    assert_eq!(filtered_b.recover_row, Some(2));
    let filtered_lost = filtered_rows
        .iter()
        .find(|entry| entry.label == "lost.txt")
        .expect("filtered lost.txt");
    assert_eq!(filtered_lost.recover_row, Some(3));
}

#[test]
fn recovery_tree_rows_stop_at_the_cap_with_a_more_row() {
    let rows = recovery_tree_fixture();
    let mut app = HexCraftApp::default();
    app.recover_entries = rows.clone();
    let tree = app.recovery_tree(&rows);

    let capped = recovery_tree_rows(&tree, &rows, 2);
    assert_eq!(capped.len(), 3, "{capped:?}");
    assert_eq!(capped[2].label, "… more");
    assert!(capped[2].header);
    assert_eq!(capped[2].recover_row, None);
}

#[test]
fn recovery_tree_view_draws_without_selecting() {
    use eframe::egui;

    let ctx = egui::Context::default();
    let mut app = HexCraftApp::default();
    app.dialogs.recovery = true;
    app.recover_tree_view = true;
    app.recover_entries = recovery_tree_fixture();
    for _ in 0..2 {
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            app.draw(ui);
        });
        output.textures_delta.clear();
    }
    assert!(app.recover_selected.is_none());
    assert!(app.recover_tree_view);
}

#[test]
fn workflow_hash_db_saves_and_loads_through_the_held_state() {
    use hexcraft::checksums::Algorithm;
    use hexcraft::hashset::KnownFiles;

    let dir = std::env::temp_dir().join(format!("hexcraft-hashdb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sha256_empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let sha256_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    let mut app = HexCraftApp::default();
    app.save_workflow_hash_db(&dir);
    assert!(
        app.workflow_message.contains("no hash set loaded"),
        "{}",
        app.workflow_message
    );
    assert!(app.workflow_known_files.is_none());

    let mut known = KnownFiles::new();
    known
        .import_plain_text(
            &format!("{sha256_empty} empty\n{sha256_abc} abc\n"),
            Algorithm::Sha256,
        )
        .unwrap();
    app.workflow_known_files = Some(known);
    app.save_workflow_hash_db(&dir);
    assert!(
        app.workflow_message.contains("hash DB saved"),
        "{}",
        app.workflow_message
    );

    let mut loaded_app = HexCraftApp::default();
    loaded_app.load_workflow_hash_db(&dir);
    assert!(
        loaded_app.workflow_message.contains("hash DB loaded"),
        "{}",
        loaded_app.workflow_message
    );
    let held = loaded_app
        .workflow_known_files
        .as_ref()
        .expect("held hash DB");
    assert_eq!(held.len(), 2);
    assert!(held.find(Algorithm::Sha256, sha256_abc).is_some());
    let rows = hash_classification_rows(
        held,
        &[(
            "ev-1".to_string(),
            vec![(Algorithm::Sha256, sha256_abc.to_string())],
        )],
    );
    assert!(rows[0].contains("known"), "{}", rows[0]);

    // The text hash set named in the dialog saves the same way.
    let text_path = std::env::temp_dir().join(format!("hexcraft-known-{}.txt", std::process::id()));
    std::fs::write(&text_path, format!("{sha256_empty}\n")).unwrap();
    let mut from_text = HexCraftApp::default();
    from_text.workflow_hashset_path = text_path.display().to_string();
    let text_dir = dir.join("from-text");
    from_text.save_workflow_hash_db(&text_dir);
    assert!(
        from_text.workflow_message.contains("hash DB saved"),
        "{}",
        from_text.workflow_message
    );
    let mut reloaded = HexCraftApp::default();
    reloaded.load_workflow_hash_db(&text_dir);
    assert_eq!(
        reloaded
            .workflow_known_files
            .as_ref()
            .expect("reloaded hash DB")
            .len(),
        1
    );

    let _ = std::fs::remove_file(text_path);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn workflow_assign_category_persists_through_the_bucket_database() {
    use hexcraft::checksums::Algorithm;
    use hexcraft::hashset::{HashSetCategory, KnownFiles};

    let dir = std::env::temp_dir().join(format!("hexcraft-hashcat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sha256_empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let sha256_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let sha256_unknown = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    let mut app = HexCraftApp::default();
    app.assign_workflow_hash_category(HashSetCategory::Notable);
    assert!(
        app.workflow_message.contains("no hash set loaded"),
        "{}",
        app.workflow_message
    );

    let mut known = KnownFiles::new();
    known
        .import_plain_text(
            &format!("{sha256_empty} empty\n{sha256_abc} abc\n"),
            Algorithm::Sha256,
        )
        .unwrap();
    // Plain-text imports arrive uncategorized.
    assert_eq!(
        known.category_of(Algorithm::Sha256, sha256_abc),
        Some(HashSetCategory::Uncategorized)
    );
    app.workflow_known_files = Some(known);

    app.assign_workflow_hash_category(HashSetCategory::Notable);
    assert!(
        app.workflow_message.contains("select at least one"),
        "{}",
        app.workflow_message
    );

    // The helper assigns the known digest and skips the unknown one.
    let held = app.workflow_known_files.as_mut().expect("held hash DB");
    let assigned = assign_hash_category(
        held,
        &[
            (Algorithm::Sha256, sha256_abc.to_string()),
            (Algorithm::Sha256, sha256_unknown.to_string()),
        ],
        HashSetCategory::Notable,
    );
    assert_eq!(assigned, 1);
    assert_eq!(
        held.category_of(Algorithm::Sha256, sha256_abc),
        Some(HashSetCategory::Notable)
    );
    assert_eq!(
        held.category_of(Algorithm::Sha256, sha256_empty),
        Some(HashSetCategory::Uncategorized)
    );

    // Assigning through the app persists to the remembered bucket dir.
    app.workflow_selected_hashes = vec![(Algorithm::Sha256, sha256_empty.to_string())];
    app.workflow_hash_db_dir = dir.display().to_string();
    app.assign_workflow_hash_category(HashSetCategory::Irrelevant);
    assert!(
        app.workflow_message
            .contains("assigned 1 entr(ies) category irrelevant")
            && app.workflow_message.contains("saved to"),
        "{}",
        app.workflow_message
    );
    let loaded = KnownFiles::load_from_dir(&dir).unwrap();
    assert_eq!(
        loaded.category_of(Algorithm::Sha256, sha256_empty),
        Some(HashSetCategory::Irrelevant)
    );
    assert_eq!(
        loaded.category_of(Algorithm::Sha256, sha256_abc),
        Some(HashSetCategory::Notable)
    );

    // The entry list behind the window carries digest, name and category.
    let entries = workflow_hash_entries(&loaded);
    assert_eq!(entries.len(), 2);
    let abc = entries
        .iter()
        .find(|entry| entry.digest.eq_ignore_ascii_case(sha256_abc))
        .expect("abc entry");
    assert_eq!(abc.algorithm, Algorithm::Sha256);
    assert_eq!(abc.name, "abc");
    assert_eq!(abc.category, HashSetCategory::Notable);

    // Loading a hash DB clears the selection and remembers its directory;
    // without a directory an assignment stays in memory only.
    let mut loaded_app = HexCraftApp::default();
    loaded_app.workflow_selected_hashes = vec![(Algorithm::Sha256, sha256_abc.to_string())];
    loaded_app.load_workflow_hash_db(&dir);
    assert!(loaded_app.workflow_selected_hashes.is_empty());
    assert_eq!(loaded_app.workflow_hash_db_dir, dir.display().to_string());
    loaded_app.workflow_hash_db_dir.clear();
    loaded_app.workflow_selected_hashes = vec![(Algorithm::Sha256, sha256_abc.to_string())];
    loaded_app.assign_workflow_hash_category(HashSetCategory::Uncategorized);
    assert!(
        loaded_app.workflow_message.contains("not saved"),
        "{}",
        loaded_app.workflow_message
    );
    assert_eq!(
        loaded_app
            .workflow_known_files
            .as_ref()
            .expect("held hash DB")
            .category_of(Algorithm::Sha256, sha256_abc),
        Some(HashSetCategory::Uncategorized)
    );
    // The unpersisted change did not reach the bucket database.
    assert_eq!(
        KnownFiles::load_from_dir(&dir)
            .unwrap()
            .category_of(Algorithm::Sha256, sha256_abc),
        Some(HashSetCategory::Notable)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gui_case_workflow_runs_in_background_with_progress_and_cancel() {
    use hexcraft::checksums::Algorithm;
    use hexcraft::hashset::KnownFiles;

    let sha256_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let mut app = HexCraftApp::default();
    app.run_case_workflow();
    assert_eq!(app.workflow_message, "No case loaded");
    assert!(!app.task_running());

    let mut evidence = evidence_row("E-1");
    evidence.hashes = vec![(Algorithm::Sha256, sha256_abc.to_string())];
    let mut case = Case::new("workflow", "", 0);
    case.add_evidence(evidence);
    app.case = Some(case);
    let mut known = KnownFiles::new();
    known
        .import_plain_text(&format!("{sha256_abc} abc\n"), Algorithm::Sha256)
        .unwrap();
    app.workflow_known_files = Some(known);

    app.run_case_workflow();
    assert!(app.task_running());
    assert!(app.task_cancellable());
    assert_eq!(app.busy_label(), Some("Running case workflow…"));
    app.finish_task();
    assert!(!app.task_running());
    assert_eq!(
        app.workflow_hash_results.len(),
        1,
        "{}",
        app.workflow_message
    );
    assert!(
        app.workflow_hash_results[0].contains("known"),
        "{}",
        app.workflow_hash_results[0]
    );
    assert!(
        app.workflow_message
            .contains("hash set: 1 entr(ies) (loaded hash DB)"),
        "{}",
        app.workflow_message
    );

    // Cancellation discards the run and keeps the previous results.
    app.workflow_hash_results.clear();
    app.workflow_message.clear();
    app.run_case_workflow();
    assert!(app.task_running());
    assert!(app.cancel_task());
    app.finish_task();
    assert_eq!(app.workflow_message, "Case workflow cancelled");
    assert!(app.workflow_hash_results.is_empty());
}

#[test]
fn apply_redo_for_mft_applies_only_operations_naming_that_mft() {
    use hexcraft::logfile::{LogOperation, Payload};

    fn operation(lsn: u64, redo: Payload, target_mft: Option<u64>) -> LogOperation {
        LogOperation {
            record_lsn: lsn,
            transaction_id: 1,
            opcode: 0x07,
            name: "UpdateResidentValue",
            undo_opcode: 0,
            undo_name: "Noop",
            redo,
            undo: Payload::default(),
            target_attribute: 0,
            target_mft,
            target_sequence: None,
            file_name: None,
            target_vcn: 0,
            cluster_block_offset: 0,
            target_block_size: 0,
            lcns: Vec::new(),
        }
    }

    let log_bytes = b"newbad";
    let operations = vec![
        operation(
            2,
            Payload {
                offset: 3,
                length: 3,
            },
            Some(6),
        ),
        operation(
            1,
            Payload {
                offset: 0,
                length: 3,
            },
            Some(5),
        ),
        operation(
            3,
            Payload {
                offset: 3,
                length: 3,
            },
            None,
        ),
    ];
    let applied = apply_logfile_redo_for_mft(b"old", log_bytes, &operations, 512, 5).unwrap();
    assert_eq!(applied, b"new");

    let bad = vec![operation(
        1,
        Payload {
            offset: 9999,
            length: 3,
        },
        Some(5),
    )];
    assert!(matches!(
        apply_logfile_redo_for_mft(b"old", log_bytes, &bad, 512, 5),
        Err(hexcraft::logfile::LogFileError::BadRedo { .. })
    ));
}

#[test]
fn volume_journal_refresh_keeps_redo_targets_aligned_with_rows() {
    use hexcraft::filesystem::{
        ActivityOffset, ActivityRecord, ActivitySource, JournalVolumeKind, VolumeJournals,
    };

    fn record(source: ActivitySource, mft: u64) -> ActivityRecord {
        ActivityRecord {
            source,
            timestamp: None,
            mft: Some(mft),
            sequence: None,
            name: "a.txt".to_string(),
            log_kind: None,
            reason_bits: None,
            lsn: None,
            usn: None,
            offset: ActivityOffset::Mft(mft),
            present_in_mft: true,
        }
    }

    let journals = VolumeJournals {
        kind: JournalVolumeKind::Ntfs,
        mft: Vec::new(),
        logfile: None,
        usn: None,
        objid: None,
        objid_entries: Vec::new(),
        ext_journal: None,
        replayed: Vec::new(),
        activity: vec![
            record(ActivitySource::LogFile, 5),
            record(ActivitySource::Mft, 5),
        ],
        truncated: false,
        warnings: Vec::new(),
    };
    let mut app = HexCraftApp::default();
    app.journal_volumes = vec![LoadedVolumeJournals {
        partition: Some(1),
        offset: 0x1000,
        length: 512,
        journals,
        bytes: Vec::new(),
    }];
    app.refresh_volume_journal_rows();

    assert_eq!(app.journal_volume_rows.len(), 2);
    assert_eq!(app.journal_volume_redo.len(), app.journal_volume_rows.len());
    assert!(
        app.journal_volume_redo
            .iter()
            .all(|target| target.is_none()),
        "no parsed $LogFile means no redo button: {:?}",
        app.journal_volume_redo
    );
    assert!(app.journal_volume_rows[0].text.starts_with("[partition 1]"));
}

// ----- volume journal apply (redo/undo) and USN reasons -------------------

fn journal_log_operation(
    lsn: u64,
    opcode: u16,
    undo_opcode: u16,
    redo: hexcraft::logfile::Payload,
    undo: hexcraft::logfile::Payload,
    target_mft: Option<u64>,
) -> hexcraft::logfile::LogOperation {
    hexcraft::logfile::LogOperation {
        record_lsn: lsn,
        transaction_id: 1,
        opcode,
        name: "UpdateResidentValue",
        undo_opcode,
        undo_name: "Noop",
        redo,
        undo,
        target_attribute: 0,
        target_mft,
        target_sequence: None,
        file_name: None,
        target_vcn: 0,
        cluster_block_offset: 0,
        target_block_size: 0,
        lcns: Vec::new(),
    }
}

#[test]
fn journal_apply_selects_only_operations_naming_the_mft_and_counts_unattributed() {
    use hexcraft::logfile::{OP_UPDATE_NONRESIDENT_VALUE, Payload};

    const RESIDENT: u16 = 0x07;
    let empty = Payload {
        offset: 0,
        length: 0,
    };
    let operations = vec![
        journal_log_operation(
            1,
            RESIDENT,
            RESIDENT,
            Payload {
                offset: 0,
                length: 3,
            },
            Payload {
                offset: 3,
                length: 3,
            },
            Some(5),
        ),
        journal_log_operation(
            2,
            RESIDENT,
            RESIDENT,
            Payload {
                offset: 0,
                length: 3,
            },
            Payload {
                offset: 3,
                length: 3,
            },
            Some(6),
        ),
        // Nonresident in both modes, attributed to nothing.
        journal_log_operation(
            3,
            OP_UPDATE_NONRESIDENT_VALUE,
            OP_UPDATE_NONRESIDENT_VALUE,
            empty,
            empty,
            None,
        ),
        // Nonresident redo naming another record; its undo is resident.
        journal_log_operation(
            4,
            OP_UPDATE_NONRESIDENT_VALUE,
            RESIDENT,
            empty,
            empty,
            Some(6),
        ),
        // Nonresident in both modes, attributed to mft 5 itself.
        journal_log_operation(
            5,
            OP_UPDATE_NONRESIDENT_VALUE,
            OP_UPDATE_NONRESIDENT_VALUE,
            empty,
            empty,
            Some(5),
        ),
    ];

    let selected: Vec<u64> = select_log_operations_for_mft(&operations, 5)
        .iter()
        .map(|operation| operation.record_lsn)
        .collect();
    assert_eq!(selected, vec![1, 5]);
    assert_eq!(select_log_operations_for_mft(&operations, 99).len(), 0);

    // Redo counts the unattributed nonresident redo of mft 3 and the one
    // naming mft 6; undo counts only mft 3, since mft 4's undo is resident
    // and mft 5's nonresident writes are attributed to the target itself.
    assert_eq!(
        unattributed_nonresident_operations(&operations, 5, JournalApplyMode::Redo),
        2
    );
    assert_eq!(
        unattributed_nonresident_operations(&operations, 5, JournalApplyMode::Undo),
        1
    );
}

#[test]
fn journal_apply_dispatches_redo_and_undo_to_the_matching_payloads() {
    use hexcraft::logfile::{OP_UPDATE_NONRESIDENT_VALUE, Payload};

    let log_bytes = b"newoldbad";
    let empty = Payload {
        offset: 0,
        length: 0,
    };
    let operations = vec![
        journal_log_operation(
            1,
            0x07,
            0x07,
            Payload {
                offset: 0,
                length: 3,
            },
            Payload {
                offset: 3,
                length: 3,
            },
            Some(5),
        ),
        journal_log_operation(
            2,
            0x07,
            0x07,
            Payload {
                offset: 6,
                length: 3,
            },
            Payload {
                offset: 6,
                length: 3,
            },
            Some(6),
        ),
        journal_log_operation(
            3,
            OP_UPDATE_NONRESIDENT_VALUE,
            OP_UPDATE_NONRESIDENT_VALUE,
            empty,
            empty,
            None,
        ),
    ];

    assert_eq!(
        apply_logfile_redo_for_mft(b"base", log_bytes, &operations, 512, 5).unwrap(),
        b"new"
    );
    assert_eq!(
        apply_logfile_undo_for_mft(b"base", log_bytes, &operations, 512, 5).unwrap(),
        b"old"
    );
    assert_eq!(
        apply_logfile_for_mft(
            b"base",
            log_bytes,
            &operations,
            512,
            5,
            JournalApplyMode::Undo
        )
        .unwrap(),
        b"old"
    );

    // The dispatch is real: a bad undo payload fails only the undo apply.
    let bad_undo = vec![journal_log_operation(
        1,
        0x07,
        0x07,
        Payload {
            offset: 0,
            length: 3,
        },
        Payload {
            offset: 9999,
            length: 3,
        },
        Some(5),
    )];
    assert_eq!(
        apply_logfile_redo_for_mft(b"base", log_bytes, &bad_undo, 512, 5).unwrap(),
        b"new"
    );
    assert!(matches!(
        apply_logfile_undo_for_mft(b"base", log_bytes, &bad_undo, 512, 5),
        Err(hexcraft::logfile::LogFileError::BadUndo { .. })
    ));

    let outcome = apply_journal_file_data(
        b"base",
        log_bytes,
        &operations,
        512,
        5,
        JournalApplyMode::Redo,
    )
    .unwrap();
    let hash = hexcraft::checksums::Algorithm::Sha256.compute(b"new");
    assert_eq!(outcome.mode, JournalApplyMode::Redo);
    assert_eq!(outcome.mft, 5);
    assert_eq!(outcome.operations, 1);
    assert_eq!(outcome.unattributed_nonresident, 1);
    assert_eq!(outcome.base_size, 4);
    assert_eq!(outcome.size, 3);
    assert_eq!(outcome.sha256, hash);
    assert_eq!(outcome.bytes, b"new");
    assert_eq!(
        outcome.warnings(),
        vec![
            "1 UpdateNonresidentValue operation(s) could not be attributed to an MFT record and were not applied"
                .to_string()
        ]
    );
    assert_eq!(
        outcome.summary_line("a.txt", Some(std::path::Path::new("/tmp/out.bin"))),
        format!(
            "Apply redo to a.txt (mft 5): 1 operation(s), 4 -> 3 bytes, sha256 {hash}, written to /tmp/out.bin"
        )
    );
    assert_eq!(
        outcome.summary_line("a.txt", None),
        format!("Apply redo to a.txt (mft 5): 1 operation(s), 4 -> 3 bytes, sha256 {hash}")
    );

    let undo = apply_journal_file_data(
        b"base",
        log_bytes,
        &operations,
        512,
        5,
        JournalApplyMode::Undo,
    )
    .unwrap();
    assert!(
        undo.summary_line("a.txt", None)
            .starts_with("Apply undo to a.txt (mft 5):")
    );
    assert_eq!(undo.bytes, b"old");
}

#[test]
fn journal_apply_slices_the_repaired_logfile_image_not_the_raw_stream() {
    use hexcraft::logfile::{
        LOG_RECORD_CLIENT, LOGFILE_NO_CLIENT, LogFile, RECORD_PAGE_MAGIC, RESTART_MAGIC,
        RESTART_VOLUME_IS_CLEAN,
    };

    // A minimal hand-built $LogFile (the builder shape tests/logfile.rs
    // uses): two restart pages and one record page holding an initialize
    // plus an UpdateResidentValue whose 600-byte redo payload crosses the
    // first sector trailer, where the raw page carries the update-sequence
    // stamp instead of the payload bytes.
    fn put_i16(bytes: &mut [u8], offset: usize, value: i16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn put_i64(bytes: &mut [u8], offset: usize, value: i64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn align8(value: usize) -> usize {
        (value + 7) & !7
    }

    fn apply_usa(page: &mut [u8], usa_offset: usize, usn: u16) {
        put_u16(page, usa_offset, usn);
        for sector in 1..9 {
            let trailer = sector * 512 - 2;
            let saved = u16::from_le_bytes([page[trailer], page[trailer + 1]]);
            put_u16(page, usa_offset + sector * 2, saved);
            put_u16(page, trailer, usn);
        }
    }

    fn write_client(
        page: &mut [u8],
        base: usize,
        name: &str,
        oldest_lsn: u64,
        restart_lsn: u64,
        sequence: u16,
    ) {
        put_u64(page, base, oldest_lsn);
        put_u64(page, base + 0x08, restart_lsn);
        put_u16(page, base + 0x10, 0xFFFF);
        put_u16(page, base + 0x12, 0xFFFF);
        put_u16(page, base + 0x14, sequence);
        put_u32(page, base + 0x1C, (name.encode_utf16().count() * 2) as u32);
        for (index, unit) in name.encode_utf16().enumerate() {
            put_u16(page, base + 0x20 + index * 2, unit);
        }
    }

    fn restart_page(pages: u64) -> Vec<u8> {
        let mut page = vec![0u8; 4096];
        page[0..4].copy_from_slice(&RESTART_MAGIC);
        put_u16(&mut page, 0x04, 0x20);
        put_u16(&mut page, 0x06, 9);
        put_u64(&mut page, 0x08, 0);
        put_u32(&mut page, 0x10, 4096);
        put_u32(&mut page, 0x14, 4096);
        put_u16(&mut page, 0x18, 0x40);
        put_i16(&mut page, 0x1A, 1);
        put_i16(&mut page, 0x1C, 1);
        let area = 0x40;
        put_u64(&mut page, area, 0x1000);
        put_u16(&mut page, area + 0x08, 2);
        put_u16(&mut page, area + 0x0A, LOGFILE_NO_CLIENT);
        put_u16(&mut page, area + 0x0C, 0);
        put_u16(&mut page, area + 0x0E, RESTART_VOLUME_IS_CLEAN);
        put_u32(&mut page, area + 0x10, 0x40);
        put_u16(&mut page, area + 0x14, (0x30 + 2 * 0xA0) as u16);
        put_u16(&mut page, area + 0x16, 0x30);
        put_i64(&mut page, area + 0x18, (pages * 4096) as i64);
        put_u32(&mut page, area + 0x20, 0);
        put_u16(&mut page, area + 0x24, 0x30);
        put_u16(&mut page, area + 0x26, 0x40);
        put_u32(&mut page, area + 0x28, 1);
        let client = area + 0x30;
        write_client(&mut page, client, "NTFS", 0x100, 0x200, 0);
        write_client(&mut page, client + 0xA0, "Txf", 0x300, 0x400, 1);
        apply_usa(&mut page, 0x20, 0x0001);
        page
    }

    fn record_page(records: &[Vec<u8>]) -> Vec<u8> {
        let mut page = vec![0u8; 4096];
        page[0..4].copy_from_slice(&RECORD_PAGE_MAGIC);
        put_u16(&mut page, 0x04, 0x28);
        put_u16(&mut page, 0x06, 9);
        put_u64(&mut page, 0x08, 0x2001);
        put_u32(&mut page, 0x10, 0);
        put_u32(&mut page, 0x14, 1);
        put_u16(&mut page, 0x16, 1);
        let mut offset = 0x40;
        for record in records {
            page[offset..offset + record.len()].copy_from_slice(record);
            offset += align8(record.len());
        }
        put_u16(&mut page, 0x18, offset as u16);
        put_u64(&mut page, 0x20, 0x2001);
        apply_usa(&mut page, 0x28, 0x0002);
        page
    }

    fn log_record(lsn: u64, previous_lsn: u64, transaction_id: u32, data: Vec<u8>) -> Vec<u8> {
        let mut out = vec![0u8; 0x30];
        put_u64(&mut out, 0x00, lsn);
        put_u64(&mut out, 0x08, previous_lsn);
        put_u64(&mut out, 0x10, 0);
        put_u32(&mut out, 0x18, data.len() as u32);
        put_u32(&mut out, 0x20, LOG_RECORD_CLIENT);
        put_u32(&mut out, 0x24, transaction_id);
        out.extend_from_slice(&data);
        out
    }

    fn ntfs_log_record(
        redo_opcode: u16,
        undo_opcode: u16,
        redo: &[u8],
        undo: &[u8],
        cluster_block_offset: u16,
        target_block_size: u16,
    ) -> Vec<u8> {
        let header = 0x20;
        let redo_offset = if redo.is_empty() { 0 } else { header };
        let undo_offset = if undo.is_empty() {
            0
        } else {
            header + align8(redo.len())
        };
        let length = if undo.is_empty() {
            if redo.is_empty() {
                header
            } else {
                redo_offset + redo.len()
            }
        } else {
            undo_offset + undo.len()
        };
        let mut out = vec![0u8; length];
        put_u16(&mut out, 0x00, redo_opcode);
        put_u16(&mut out, 0x02, undo_opcode);
        put_u16(&mut out, 0x04, redo_offset as u16);
        put_u16(&mut out, 0x06, redo.len() as u16);
        put_u16(&mut out, 0x08, undo_offset as u16);
        put_u16(&mut out, 0x0A, undo.len() as u16);
        put_u16(&mut out, 0x10, 0x10);
        put_u16(&mut out, 0x12, 0x20);
        put_u16(&mut out, 0x14, cluster_block_offset);
        put_u16(&mut out, 0x16, target_block_size);
        if !redo.is_empty() {
            out[redo_offset..redo_offset + redo.len()].copy_from_slice(redo);
        }
        if !undo.is_empty() {
            out[undo_offset..undo_offset + undo.len()].copy_from_slice(undo);
        }
        out
    }

    let mut file_record = vec![0u8; 0x30];
    file_record[0..4].copy_from_slice(b"FILE");
    put_u16(&mut file_record, 0x10, 3);
    put_u32(&mut file_record, 0x2C, 42);

    // The payload starts at page offset 0x40 (first record) + 0x80
    // (initialize record) + 0x30 (record header) + 0x20 (NTFS header), so
    // index 238 lands on the first sector trailer (offset 510).
    let pattern: Vec<u8> = (0..600u32).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    let initialize = ntfs_log_record(0x02, 0, &file_record, &[], 84, 2);
    let update = ntfs_log_record(0x07, 0x07, &pattern, b"oldvalue", 84, 2);

    let mut raw = restart_page(3);
    raw.extend(restart_page(3));
    raw.extend(record_page(&[
        log_record(0x1001, 0, 1, initialize),
        log_record(0x1002, 0x1001, 1, update),
    ]));

    let logfile = LogFile::parse(&raw).unwrap();
    assert_eq!(logfile_repaired_bytes(&logfile), logfile.bytes());
    assert_ne!(
        logfile.bytes(),
        raw.as_slice(),
        "the repaired image restores the sector trailers the raw stream stamps over"
    );

    let cluster_size = logfile.cluster_size().unwrap_or(0);
    let via_repaired = apply_journal_file_data(
        b"base",
        logfile_repaired_bytes(&logfile),
        logfile.operations(),
        cluster_size,
        42,
        JournalApplyMode::Redo,
    )
    .unwrap();
    assert_eq!(via_repaired.bytes, pattern);

    let via_raw = apply_journal_file_data(
        b"base",
        &raw,
        logfile.operations(),
        cluster_size,
        42,
        JournalApplyMode::Redo,
    )
    .unwrap();
    assert_ne!(via_raw.bytes, pattern, "raw slicing corrupts the payload");
    assert_eq!(
        via_raw.bytes[238], 0x02,
        "the update-sequence stamp, not the payload"
    );

    let undo = apply_journal_file_data(
        b"base",
        logfile_repaired_bytes(&logfile),
        logfile.operations(),
        cluster_size,
        42,
        JournalApplyMode::Undo,
    )
    .unwrap();
    assert_eq!(undo.bytes, b"oldvalue");
}

#[test]
fn journal_apply_delivery_writes_the_bytes_and_reports_the_path() {
    use hexcraft::logfile::{OP_UPDATE_NONRESIDENT_VALUE, Payload};

    let log_bytes = b"newold";
    let empty = Payload {
        offset: 0,
        length: 0,
    };
    let operations = vec![
        journal_log_operation(
            1,
            0x07,
            0x07,
            Payload {
                offset: 0,
                length: 3,
            },
            Payload {
                offset: 3,
                length: 3,
            },
            Some(5),
        ),
        journal_log_operation(
            2,
            OP_UPDATE_NONRESIDENT_VALUE,
            OP_UPDATE_NONRESIDENT_VALUE,
            empty,
            empty,
            None,
        ),
    ];
    let outcome = apply_journal_file_data(
        b"base",
        log_bytes,
        &operations,
        512,
        5,
        JournalApplyMode::Redo,
    )
    .unwrap();

    let path =
        std::env::temp_dir().join(format!("hexcraft-journal-apply-{}.bin", std::process::id()));
    let _ = std::fs::remove_file(&path);
    write_journal_apply_output(&path, &outcome.bytes).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"new");

    let written = journal_apply_outcome_lines("a.txt", &outcome, Some(&path), None);
    assert!(
        written[0].contains(&format!("written to {}", path.display())),
        "{written:?}"
    );
    assert_eq!(
        written[1],
        "warning: 1 UpdateNonresidentValue operation(s) could not be attributed to an MFT record and were not applied"
    );

    let cancelled = journal_apply_outcome_lines(
        "a.txt",
        &outcome,
        None,
        Some("not written (no output file chosen)"),
    );
    assert!(!cancelled[0].contains("written to"), "{cancelled:?}");
    assert_eq!(cancelled[1], "not written (no output file chosen)");

    // A path in a directory that does not exist cannot be written.
    let missing = std::env::temp_dir()
        .join(format!(
            "hexcraft-journal-apply-missing-{}",
            std::process::id()
        ))
        .join("out.bin");
    assert!(write_journal_apply_output(&missing, &outcome.bytes).is_err());

    assert_eq!(journal_apply_output_name("dir/a.txt", 5), "a.txt");
    assert_eq!(journal_apply_output_name("dir\\a.txt", 5), "a.txt");
    assert_eq!(journal_apply_output_name("", 5), "mft-5");
    assert_eq!(journal_apply_output_name("  ", 5), "mft-5");
    assert_eq!(journal_apply_output_name("a:b", 5), "a_b");

    let _ = std::fs::remove_file(path);
}

#[test]
fn journal_apply_with_output_asks_for_a_path_only_after_a_successful_apply() {
    let mut app = HexCraftApp::default();
    let target = JournalRedoTarget {
        volume: 99,
        mft: 5,
        name: "a.txt".to_string(),
    };
    let mut asked = false;
    app.apply_volume_journal_with_output(&target, JournalApplyMode::Redo, |_, _| {
        asked = true;
        None
    });
    assert!(!asked, "no save dialog before a successful apply");
    assert_eq!(
        app.journal_volume_message,
        "Apply redo: volume 99 is no longer loaded"
    );

    let mut app = HexCraftApp::default();
    app.apply_volume_journal_with_output(&target, JournalApplyMode::Undo, |_, _| {
        asked = true;
        None
    });
    assert!(!asked);
    assert_eq!(
        app.journal_volume_message,
        "Apply undo: volume 99 is no longer loaded"
    );
}

#[test]
fn usn_reason_formatting_shows_the_decoded_names_beside_the_bits() {
    assert_eq!(
        format_usn_reason(0x8000_0200, &["FILE_DELETE", "CLOSE"]),
        "reason 0x80000200 (FILE_DELETE, CLOSE)"
    );
    assert_eq!(
        format_usn_reason(0x0000_0100, &["FILE_CREATE"]),
        "reason 0x00000100 (FILE_CREATE)"
    );
    // No decoded names: the hex bits alone, as before.
    assert_eq!(format_usn_reason(0x0000_0200, &[]), "reason 0x00000200");
    assert_eq!(format_usn_reason(0, &[]), "reason 0x00000000");
}

#[test]
fn volume_journal_usn_rows_show_reason_names_from_the_parsed_journal() {
    use hexcraft::filesystem::{
        ActivityOffset, ActivityRecord, ActivitySource, JournalVolumeKind, VolumeJournals,
    };
    use hexcraft::usn::{REASON_CLOSE, REASON_FILE_DELETE, UsnJournal};

    // One 64-byte V2 record at offset 0 reporting a deletion and a close.
    let bits = REASON_FILE_DELETE | REASON_CLOSE;
    let mut stream = vec![0u8; 64];
    put_u32(&mut stream, 0, 64);
    put_u16(&mut stream, 4, 2);
    put_u32(&mut stream, 40, bits);
    let usn = UsnJournal::parse(&stream);
    assert_eq!(usn.records().len(), 1, "{usn:?}");

    let record = |offset: u64| ActivityRecord {
        source: ActivitySource::Usn,
        timestamp: None,
        mft: Some(5),
        sequence: None,
        name: "a.txt".to_string(),
        log_kind: None,
        reason_bits: Some(bits),
        lsn: None,
        usn: None,
        offset: ActivityOffset::UsnStream(offset),
        present_in_mft: true,
    };
    let journals = VolumeJournals {
        kind: JournalVolumeKind::Ntfs,
        mft: Vec::new(),
        logfile: None,
        usn: Some(usn),
        objid: None,
        objid_entries: Vec::new(),
        ext_journal: None,
        replayed: Vec::new(),
        activity: vec![record(0), record(0x40)],
        truncated: false,
        warnings: Vec::new(),
    };

    assert_eq!(
        usn_reason_names_by_offset(&journals),
        std::collections::BTreeMap::from([(0, vec!["FILE_DELETE", "CLOSE"])])
    );

    let rows = volume_activity_rows(&journals, None);
    assert_eq!(rows.len(), 2);
    assert!(
        rows[0]
            .text
            .contains("reason 0x80000200 (FILE_DELETE, CLOSE)"),
        "{}",
        rows[0].text
    );
    // A row whose stream offset has no parsed USN record keeps the hex bits.
    assert!(
        rows[1].text.contains("reason 0x80000200"),
        "{}",
        rows[1].text
    );
    assert!(!rows[1].text.contains("FILE_DELETE"), "{}", rows[1].text);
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

#[test]
fn sqlite_explorer_labels_and_sample_caps() {
    use hexcraft::sqlite::Value;
    assert_eq!(sqlite_value_label(&Value::Null), "NULL");
    assert_eq!(sqlite_value_label(&Value::Integer(-7)), "-7");
    assert_eq!(sqlite_value_label(&Value::Real(9.5)), "9.5");
    assert_eq!(
        sqlite_value_label(&Value::Blob(vec![0xDE, 0xAD])),
        "X'dead'"
    );

    let long = vec![vec![Value::Text("x".repeat(300))]; 105];
    let sample = sqlite_sample_rows(&long);
    assert_eq!(sample.len(), 100);
    assert_eq!(sample[0][0].chars().count(), 257);

    let wide = vec![vec![Value::Integer(1); 40]];
    assert_eq!(sqlite_sample_rows(&wide)[0].len(), 32);
}

#[test]
fn sqlite_explorer_table_lines_from_a_written_database() {
    use hexcraft::sqlite::{Sqlite, Value, write_table_database};
    let bytes = write_table_database(
        "people",
        &["id".to_string(), "name".to_string()],
        &[vec![Value::Integer(1), Value::Text("Ada".into())]],
    )
    .expect("writer builds the fixture");
    let db = Sqlite::parse(&bytes).expect("fixture parses");
    assert_eq!(
        sqlite_table_lines(&db.tables()),
        vec!["people (table, page 2)".to_string()]
    );
    let rows = db.rows(&db.tables()[0], 10).expect("rows");
    assert_eq!(
        sqlite_sample_rows(&rows),
        vec![vec!["1".to_string(), "Ada".to_string()]]
    );
}

#[test]
fn sqlite_explorer_property_lines_from_a_written_database() {
    use hexcraft::sqlite::{Sqlite, Value, write_table_database};
    let bytes = write_table_database(
        "people",
        &["id".to_string(), "name".to_string()],
        &[vec![Value::Integer(1), Value::Text("Ada".into())]],
    )
    .expect("writer builds the fixture");
    let db = Sqlite::parse(&bytes).expect("fixture parses");
    let lines = sqlite_property_lines(&db.properties());
    for expected in [
        "page_size=4096",
        "encoding=UTF-8",
        "text_encoding=1",
        "journal_mode=delete",
        "freelist_pages=0",
        "schema_objects=1",
        "table_count=1",
        "integrity_issues=0",
        "header_issues=0",
    ] {
        assert!(lines.contains(&expected.to_string()), "{lines:?}");
    }
    // The Explorer caches the same properties the panel renders.
    let mut app = HexCraftApp::default();
    app.sqlite_properties = Some(db.properties());
    let cached = app.sqlite_properties.expect("cached properties");
    assert_eq!(sqlite_property_lines(&cached), lines);
}

#[test]
fn sqlite_explorer_runs_custom_read_only_sql() {
    use hexcraft::sqlite::{Value, write_table_database};
    let bytes = write_table_database(
        "people",
        &["id".to_string(), "name".to_string()],
        &[
            vec![Value::Integer(1), Value::Text("Ada".into())],
            vec![Value::Integer(2), Value::Text("Grace".into())],
        ],
    )
    .expect("writer builds the fixture");
    let dir = std::env::temp_dir().join(format!(
        "hexcraft-sqlite-query-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let db_path = dir.join("people.sqlite");
    std::fs::write(&db_path, &bytes).expect("write fixture database");
    let mut app = HexCraftApp::default();
    app.sqlite_path = db_path.display().to_string();
    app.load_sqlite_explorer();
    assert!(
        app.sqlite_message.contains("schema object(s)"),
        "{}",
        app.sqlite_message
    );

    app.sqlite_query_sql = "SELECT name FROM people WHERE id = 2".to_string();
    app.run_sqlite_query();
    assert_eq!(app.sqlite_query_columns, vec!["name".to_string()]);
    assert_eq!(
        app.sqlite_query_rows,
        vec![vec![Value::Text("Grace".into())]]
    );
    assert!(
        app.sqlite_query_status.is_empty(),
        "{}",
        app.sqlite_query_status
    );

    app.sqlite_query_sql = "DELETE FROM people".to_string();
    app.run_sqlite_query();
    assert!(app.sqlite_query_rows.is_empty());
    assert!(
        app.sqlite_query_status.contains("Query failed"),
        "{}",
        app.sqlite_query_status
    );

    app.sqlite_query_sql = "SELECT id FROM people".to_string();
    app.sqlite_query_limit = "1".to_string();
    app.run_sqlite_query();
    assert_eq!(app.sqlite_query_rows.len(), 1);
    assert!(app.sqlite_query_truncated);
    assert!(app.sqlite_query_status.contains("truncated"));

    app.sqlite_query_limit = "bad".to_string();
    app.run_sqlite_query();
    assert!(app.sqlite_query_status.contains("LIMIT"));

    let mut empty = HexCraftApp::default();
    empty.sqlite_query_sql = "SELECT 1".to_string();
    empty.run_sqlite_query();
    assert!(empty.sqlite_query_status.contains("No database opened"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sqlite_explorer_paginates_custom_query_results() {
    use hexcraft::app::{MAX_SQLITE_EXPLORER_ROWS, MAX_SQLITE_QUERY_OFFSET};
    use hexcraft::sqlite::{Value, write_table_database};
    let fixture_rows = (1..=250)
        .map(|id| vec![Value::Integer(id)])
        .collect::<Vec<_>>();
    let bytes = write_table_database("t", &["id".to_string()], &fixture_rows)
        .expect("writer builds the fixture");
    let dir = std::env::temp_dir().join(format!(
        "hexcraft-sqlite-page-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let db_path = dir.join("pages.sqlite");
    std::fs::write(&db_path, &bytes).expect("write fixture database");
    let mut app = HexCraftApp::default();
    app.sqlite_path = db_path.display().to_string();
    app.load_sqlite_explorer();
    assert!(
        app.sqlite_message.contains("schema object(s)"),
        "{}",
        app.sqlite_message
    );

    app.sqlite_query_sql = "SELECT id FROM t ORDER BY id".to_string();
    app.sqlite_query_limit = MAX_SQLITE_EXPLORER_ROWS.to_string();
    app.run_sqlite_query();
    assert_eq!(app.sqlite_query_offset, 0);
    assert_eq!(app.sqlite_query_rows.len(), 100);
    assert_eq!(app.sqlite_query_rows.first().unwrap()[0], Value::Integer(1));
    assert_eq!(
        app.sqlite_query_rows.last().unwrap()[0],
        Value::Integer(100)
    );
    assert!(app.sqlite_query_truncated);
    assert!(app.sqlite_query_status.contains("truncated"));
    assert!(app.sqlite_query_status.contains("Rows 1-100"));

    app.sqlite_query_next_page();
    assert_eq!(app.sqlite_query_offset, 100);
    assert_eq!(app.sqlite_query_rows.len(), 100);
    assert_eq!(
        app.sqlite_query_rows.first().unwrap()[0],
        Value::Integer(101)
    );
    assert_eq!(
        app.sqlite_query_rows.last().unwrap()[0],
        Value::Integer(200)
    );
    assert!(app.sqlite_query_truncated);
    assert_eq!(app.sqlite_query_status, "Rows 101-200, more exist");

    app.sqlite_query_next_page();
    assert_eq!(app.sqlite_query_offset, 200);
    assert_eq!(app.sqlite_query_rows.len(), 50);
    assert_eq!(
        app.sqlite_query_rows.first().unwrap()[0],
        Value::Integer(201)
    );
    assert_eq!(
        app.sqlite_query_rows.last().unwrap()[0],
        Value::Integer(250)
    );
    assert!(!app.sqlite_query_truncated);
    assert_eq!(app.sqlite_query_status, "Rows 201-250");

    app.sqlite_query_next_page();
    assert_eq!(app.sqlite_query_offset, 200);
    assert_eq!(app.sqlite_query_rows.len(), 50);
    assert_eq!(app.sqlite_query_status, "Rows 201-250");

    app.sqlite_query_previous_page();
    assert_eq!(app.sqlite_query_offset, 100);
    assert_eq!(app.sqlite_query_rows.len(), 100);
    assert_eq!(
        app.sqlite_query_rows.first().unwrap()[0],
        Value::Integer(101)
    );
    assert_eq!(
        app.sqlite_query_rows.last().unwrap()[0],
        Value::Integer(200)
    );

    app.sqlite_query_previous_page();
    assert_eq!(app.sqlite_query_offset, 0);
    assert_eq!(app.sqlite_query_rows.len(), 100);
    assert_eq!(app.sqlite_query_rows.first().unwrap()[0], Value::Integer(1));
    app.sqlite_query_previous_page();
    assert_eq!(app.sqlite_query_offset, 0);
    assert_eq!(app.sqlite_query_rows.first().unwrap()[0], Value::Integer(1));

    app.sqlite_query_next_page();
    assert_eq!(app.sqlite_query_offset, 100);
    app.run_sqlite_query();
    assert_eq!(app.sqlite_query_offset, 0);
    assert_eq!(app.sqlite_query_rows.first().unwrap()[0], Value::Integer(1));

    app.sqlite_query_offset = MAX_SQLITE_QUERY_OFFSET;
    app.sqlite_query_next_page();
    assert_eq!(app.sqlite_query_offset, MAX_SQLITE_QUERY_OFFSET);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sqlite_explorer_csv_export_quotes_fields() {
    use hexcraft::sqlite::Value;
    let rows = vec![
        vec![
            Value::Text("a,b".into()),
            Value::Integer(1),
            Value::Null,
            Value::Blob(vec![0x01]),
        ],
        vec![Value::Text("say \"hi\"".into()), Value::Real(2.5)],
    ];
    assert_eq!(
        sqlite_rows_csv(&rows),
        "\"a,b\",1,,X'01'\n\"say \"\"hi\"\"\",2.5\n"
    );

    // Formula-injection guard: text cells that a spreadsheet would
    // evaluate (=, +, -, @ after optional blanks) are apostrophe-
    // prefixed; genuine negative numbers stay numeric.
    let rows = vec![vec![
        Value::Text("=2+5".into()),
        Value::Text("  @SUM(1)".into()),
        Value::Integer(-42),
        Value::Real(-2.5),
        Value::Text("-2+3".into()),
    ]];
    assert_eq!(sqlite_rows_csv(&rows), "'=2+5,'  @SUM(1),-42,-2.5,'-2+3\n");
}

#[test]
fn sqlite_designer_pickers_come_from_the_opened_schema() {
    use hexcraft::sqlite::{Sqlite, Value, write_table_database};
    let bytes = write_table_database(
        "people",
        &["id".to_string(), "name".to_string()],
        &[vec![Value::Integer(1), Value::Text("Ada".into())]],
    )
    .expect("writer builds the fixture");
    let db = Sqlite::parse(&bytes).expect("fixture parses");
    let tables = db.tables();
    assert_eq!(
        sqlite_designer_table_names(&tables),
        vec!["people".to_string()]
    );
    assert_eq!(
        sqlite_designer_table_columns(&tables, "people"),
        vec!["id".to_string(), "name".to_string()]
    );
    assert!(sqlite_designer_table_columns(&tables, "absent").is_empty());
}

#[test]
fn sqlite_forensics_lines_describe_pages_cells_and_deleted_records() {
    use hexcraft::sqlite::{Sqlite, Value, write_table_database};

    // The same planted-freeblock synthetic database as the library test: a
    // deleted leaf-table cell at page 2 offset 204.
    let mut bytes = write_table_database(
        "t",
        &["name".to_string()],
        &[vec![Value::Text("live".into())]],
    )
    .expect("writer builds the fixture");
    let page_start = Sqlite::parse(&bytes).expect("fixture parses").page_size();
    bytes[page_start + 1..page_start + 3].copy_from_slice(&200u16.to_be_bytes());
    bytes[page_start + 202..page_start + 204].copy_from_slice(&32u16.to_be_bytes());
    let mut cell = vec![13u8, 99, 2, 35];
    cell.extend_from_slice(b"deleted-row");
    bytes[page_start + 204..page_start + 204 + cell.len()].copy_from_slice(&cell);

    let db = Sqlite::parse(&bytes).expect("fixture with a freeblock parses");
    let map = db.btree_map().expect("map");

    let page_lines = sqlite_btree_page_lines(&map);
    assert!(
        page_lines.iter().any(|line| line.contains("page 2")
            && line.contains("leaf table")
            && line.contains("t")),
        "{page_lines:?}"
    );
    assert!(
        page_lines
            .iter()
            .any(|line| line.contains("page 1") && line.contains("sqlite_schema")),
        "{page_lines:?}"
    );

    let root = map.page(2).expect("root page");
    let cell_lines = sqlite_btree_cell_lines(root);
    assert_eq!(cell_lines.len(), root.cells.len());
    assert!(
        cell_lines[0].contains("rowid=1") && cell_lines[0].contains("live"),
        "{cell_lines:?}"
    );

    let deleted_lines = sqlite_btree_deleted_lines(&map);
    // The recovery scan also decodes overlapping candidates inside the
    // planted cell, so more than the genuine record may be listed; the
    // first is the cell at its planted offset in the freeblock.
    assert!(!deleted_lines.is_empty(), "{deleted_lines:?}");
    assert!(
        deleted_lines
            .iter()
            .all(|line| line.contains("deleted-row")),
        "{deleted_lines:?}"
    );
    let line = &deleted_lines[0];
    assert!(line.contains("page 2 @ 204"), "{line}");
    assert!(
        line.contains(&format!("file {}", page_start + 204)),
        "{line}"
    );
    assert!(line.contains("[freeblock]"), "{line}");
    assert!(line.contains("deleted-row"), "{line}");
    // The raw snippet starts with the planted cell bytes, as hex.
    assert!(line.contains("hex 0d630223"), "{line}");
}

#[test]
fn sqlite_forensics_refresh_populates_the_map_and_selection() {
    use hexcraft::sqlite::{Sqlite, Value, write_table_database};

    let bytes = write_table_database(
        "people",
        &["id".to_string(), "name".to_string()],
        &[vec![Value::Integer(1), Value::Text("Ada".into())]],
    )
    .expect("writer builds the fixture");
    let expected_pages = Sqlite::parse(&bytes)
        .expect("fixture parses")
        .btree_map()
        .expect("map")
        .pages
        .len();

    // Open through the public loader (which also builds the map), via a
    // temp file because the byte cache itself is crate-private.
    let path =
        std::env::temp_dir().join(format!("hexcraft-forensics-test-{}.db", std::process::id()));
    std::fs::write(&path, &bytes).expect("fixture file writes");
    let mut app = HexCraftApp::default();
    app.sqlite_path = path.display().to_string();
    app.load_sqlite_explorer();
    let _ = std::fs::remove_file(&path);
    let map = app.sqlite_forensics_map.as_ref().expect("map built");
    assert_eq!(map.pages.len(), expected_pages);
    assert_eq!(app.sqlite_forensics_selected_page, Some(1));
    assert!(app.sqlite_forensics_message.contains("page(s) mapped"));

    // Selecting a page sticks, including a page outside the map.
    app.select_sqlite_forensics_page(2);
    assert_eq!(app.sqlite_forensics_selected_page, Some(2));

    // Without an opened database the refresh reports that instead of
    // leaving a stale map behind.
    let mut unopened = HexCraftApp::default();
    unopened.refresh_sqlite_forensics();
    assert!(unopened.sqlite_forensics_map.is_none());
    assert_eq!(unopened.sqlite_forensics_message, "No database opened");
}

#[test]
fn sqlite_timestamp_explicit_epoch_conversions() {
    use SqliteTimestampKind as Kind;
    // A chosen reading converts with no guessing guard.
    assert_eq!(
        sqlite_timestamp_iso8601(Kind::UnixSeconds, 1_700_000_000).as_deref(),
        Some("2023-11-14T22:13:20Z")
    );
    assert_eq!(
        sqlite_timestamp_iso8601(Kind::UnixMilliseconds, 1_700_000_000_000).as_deref(),
        Some("2023-11-14T22:13:20Z")
    );
    assert_eq!(
        sqlite_timestamp_iso8601(Kind::UnixMicroseconds, 1_700_000_000_000_000).as_deref(),
        Some("2023-11-14T22:13:20Z")
    );
    assert_eq!(
        sqlite_timestamp_iso8601(Kind::UnixMilliseconds, 1_700_000_000_123).as_deref(),
        Some("2023-11-14T22:13:20.123Z")
    );
    assert_eq!(
        sqlite_timestamp_iso8601(Kind::AppleSeconds, 0).as_deref(),
        Some("2001-01-01T00:00:00Z")
    );
    assert_eq!(
        sqlite_timestamp_iso8601(Kind::AppleSeconds, 721_692_800).as_deref(),
        Some("2023-11-14T22:13:20Z")
    );
    assert_eq!(
        sqlite_timestamp_iso8601(Kind::AppleNanoseconds, 721_692_800_000_000_000).as_deref(),
        Some("2023-11-14T22:13:20Z")
    );
    assert_eq!(
        sqlite_timestamp_iso8601(Kind::WindowsFiletime, 132_223_104_000_000_000).as_deref(),
        Some("2020-01-01T00:00:00Z")
    );
    assert_eq!(Kind::AppleSeconds.unix_time(0), Some((978_307_200, 0)));
    // Out of range renders nothing.
    assert_eq!(sqlite_timestamp_iso8601(Kind::UnixSeconds, i64::MAX), None);
    assert_eq!(sqlite_timestamp_iso8601(Kind::AppleSeconds, i64::MAX), None);
}

#[test]
fn sqlite_timestamp_guesses_by_magnitude() {
    use SqliteTimestampKind as Kind;
    let kinds = |value: i64| {
        sqlite_timestamp_guesses(value)
            .iter()
            .map(|guess| guess.kind)
            .collect::<Vec<_>>()
    };
    // Seconds in the modern range read as both Unix and Apple seconds.
    assert_eq!(
        sqlite_timestamp_guesses(1_700_000_000),
        vec![
            SqliteTimestampGuess {
                kind: Kind::UnixSeconds,
                unix_seconds: 1_700_000_000,
                nanos: 0,
            },
            SqliteTimestampGuess {
                kind: Kind::AppleSeconds,
                unix_seconds: 2_678_307_200,
                nanos: 0,
            },
        ]
    );
    assert_eq!(kinds(1_700_000_000_000), vec![Kind::UnixMilliseconds]);
    assert_eq!(kinds(1_700_000_000_000_000), vec![Kind::UnixMicroseconds]);
    assert_eq!(kinds(721_692_800), vec![Kind::AppleSeconds]);
    assert_eq!(
        sqlite_timestamp_guesses(721_692_800)[0].iso8601_utc(),
        "2023-11-14T22:13:20Z"
    );
    assert_eq!(kinds(721_692_800_000_000_000), vec![Kind::AppleNanoseconds]);
    assert_eq!(
        sqlite_timestamp_guesses(132_223_104_000_000_000),
        vec![SqliteTimestampGuess {
            kind: Kind::WindowsFiletime,
            unix_seconds: 1_577_836_800,
            nanos: 0,
        }]
    );
}

#[test]
fn sqlite_timestamp_guesses_leave_small_and_out_of_range_integers_alone() {
    for value in [i64::MIN, -978_307_200, -7, -1, 0, 1, 42, 100, 999_999] {
        assert!(
            sqlite_timestamp_guesses(value).is_empty(),
            "{value} must not be guessed as a date"
        );
        assert_eq!(sqlite_integer_label(value), value.to_string());
    }
    // 2100-01-01 itself is outside the guessed range.
    assert!(sqlite_timestamp_guesses(4_102_444_800).is_empty());
    assert!(sqlite_timestamp_guesses(i64::MAX).is_empty());
}

#[test]
fn sqlite_display_label_keeps_the_raw_integer_and_appends_guesses() {
    use hexcraft::sqlite::Value;
    assert_eq!(
        sqlite_integer_label(1_700_000_000),
        "1700000000 (Unix seconds: 2023-11-14T22:13:20Z; \
         Apple seconds: 2054-11-14T22:13:20Z)"
    );
    assert_eq!(
        sqlite_value_display_label(&Value::Integer(1_700_000_000_000)),
        "1700000000000 (Unix milliseconds: 2023-11-14T22:13:20Z)"
    );
    // Non-integers, including numeric text, are shown as they are.
    assert_eq!(
        sqlite_value_display_label(&Value::Text("1700000000".into())),
        "1700000000"
    );
    assert_eq!(sqlite_value_display_label(&Value::Null), "NULL");
    assert_eq!(sqlite_value_display_label(&Value::Integer(42)), "42");
}

#[test]
fn sqlite_explorer_copy_based_edits_write_new_databases() {
    use hexcraft::sqlite::{Sqlite, Value, write_table_database};
    let bytes = write_table_database(
        "events",
        &["id".to_string(), "ts".to_string(), "label".to_string()],
        &[vec![
            Value::Integer(7),
            Value::Integer(1_704_067_200),
            Value::Text("hit".into()),
        ]],
    )
    .expect("writer builds the fixture");
    let dir = std::env::temp_dir().join(format!(
        "hexcraft-sqlite-edits-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let input = dir.join("input.sqlite");
    std::fs::write(&input, &bytes).expect("write fixture database");
    let before = std::fs::read(&input).expect("read fixture");
    let mut app = HexCraftApp::default();
    app.sqlite_path = input.display().to_string();
    app.load_sqlite_explorer();
    assert!(
        app.sqlite_message.contains("schema object(s)"),
        "{}",
        app.sqlite_message
    );
    let rows_of = |path: &std::path::Path, name: &str| -> Vec<Vec<Value>> {
        let data = std::fs::read(path).expect("read written database");
        let db = Sqlite::parse(&data).expect("written database parses");
        let table = db
            .tables()
            .into_iter()
            .find(|table| table.name == name)
            .expect("table present");
        db.rows(&table, 10).expect("rows")
    };

    app.sqlite_edit_tables = "events".to_string();
    let exported = dir.join("exported.sqlite");
    app.sqlite_export_tables_copy(&exported);
    assert!(
        app.sqlite_edit_message.contains("Wrote"),
        "{}",
        app.sqlite_edit_message
    );
    assert_eq!(rows_of(&exported, "events"), rows_of(&input, "events"));

    app.sqlite_edit_table = "events".to_string();
    app.sqlite_edit_column = "id".to_string();
    app.sqlite_edit_types = 2;
    let retyped = dir.join("retyped.sqlite");
    app.sqlite_change_column_type_copy(&retyped);
    assert!(
        app.sqlite_edit_message.contains("Wrote"),
        "{}",
        app.sqlite_edit_message
    );
    assert_eq!(rows_of(&retyped, "events")[0][0], Value::Text("7".into()));

    app.sqlite_edit_column = "ts".to_string();
    app.sqlite_edit_new_column = "ts_utc".to_string();
    app.sqlite_edit_kinds = 1;
    let stamped = dir.join("stamped.sqlite");
    app.sqlite_add_timestamp_column_copy(&stamped);
    assert!(
        app.sqlite_edit_message.contains("Wrote"),
        "{}",
        app.sqlite_edit_message
    );
    let rows = rows_of(&stamped, "events");
    assert_eq!(rows[0].len(), 4);
    assert_eq!(rows[0][3], Value::Text("2024-01-01 00:00:00".into()));

    // The opened database is never modified.
    assert_eq!(std::fs::read(&input).expect("read original"), before);

    // A failing edit reports the error and writes nothing.
    app.sqlite_edit_table = "missing".to_string();
    let failed = dir.join("failed.sqlite");
    app.sqlite_change_column_type_copy(&failed);
    assert!(
        app.sqlite_edit_message.contains("Edit failed"),
        "{}",
        app.sqlite_edit_message
    );
    assert!(!failed.exists());

    let mut unopened = HexCraftApp::default();
    unopened.sqlite_export_tables_copy(&exported);
    assert!(unopened.sqlite_edit_message.contains("No database opened"));
    let _ = std::fs::remove_dir_all(&dir);
}
