//! Headless tests for the editing model behind the window: saved-state
//! tracking, the multi-tab lifecycle, selection and nibble editing on a tab,
//! find/replace and the small display/offset helpers.

use hexcraft::app::{
    CopyFormat, FindMode, HexCraftApp, ModifyKind, Tab, group_indices, looks_like_hex, parse_offset,
};
use hexcraft::document::Document;
use hexcraft::encoding::TextEncoding;

fn tab(bytes: &[u8]) -> Tab {
    Tab::new(Document::from_bytes(bytes.to_vec()))
}

fn app_with(bytes: &[u8]) -> HexCraftApp {
    let mut app = HexCraftApp::default();
    app.tabs[0] = tab(bytes);
    app
}

fn temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "hexcraft-app-editing-{}-{name}.bin",
        std::process::id()
    ))
}

// ----- saved state --------------------------------------------------------

#[test]
fn fresh_documents_are_clean_and_edits_mark_them_dirty() {
    assert!(!Document::new().is_dirty());
    assert!(!Document::from_bytes(vec![1, 2, 3]).is_dirty());
    assert!(!tab(b"abc").doc.is_dirty());

    let mut d = Document::from_bytes(vec![1, 2, 3]);
    d.overwrite(0, &[9]);
    assert!(d.is_dirty());
    d.undo();
    assert!(!d.is_dirty(), "undo back to the saved state clears dirty");
    d.redo();
    assert!(d.is_dirty(), "redo makes the document dirty again");
}

#[test]
fn saving_then_editing_and_undoing_clears_dirty() {
    let path = temp_path("save-undo");
    let mut d = Document::from_bytes(b"abc".to_vec());
    d.insert(0, b"1");
    d.save_as(&path).unwrap();
    assert!(!d.is_dirty());

    d.insert(1, b"2");
    assert!(d.is_dirty());
    d.undo();
    assert!(!d.is_dirty(), "undo back to the save point clears dirty");

    // Past the save point the document differs from the file on disk.
    d.undo();
    assert!(d.is_dirty());
    d.redo();
    assert!(
        !d.is_dirty(),
        "redo back onto the save point is clean again"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_discarded_redo_branch_keeps_the_document_dirty_at_the_saved_depth() {
    let path = temp_path("branch");
    let mut d = Document::from_bytes(b"abc".to_vec());
    d.save_as(&path).unwrap();
    d.insert(0, b"X");
    d.save_as(&path).unwrap();
    d.insert(1, b"Y");
    assert!(d.is_dirty());

    d.undo();
    assert!(!d.is_dirty(), "undo reaches the second save point");

    // The new edit drops the redo branch the save point lived on.
    d.insert(2, b"Z");
    assert!(d.is_dirty());
    d.undo();
    assert!(
        d.is_dirty(),
        "the undo depth matches the save point again, but it is on a discarded branch"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn revert_and_clear_history_reset_dirty() {
    let path = temp_path("revert");
    let mut d = Document::from_bytes(b"abc".to_vec());
    d.save_as(&path).unwrap();
    d.overwrite(0, b"Z");
    assert!(d.is_dirty());

    d.revert().unwrap();
    assert!(!d.is_dirty());
    assert_eq!(d.bytes(), b"abc");

    d.insert(0, b"Q");
    assert!(d.is_dirty());
    d.clear_history();
    assert!(!d.is_dirty());
    assert!(!d.can_undo());

    // clear_history also drops a redo branch left by an undo.
    d.insert(0, b"R");
    d.undo();
    assert!(d.can_redo());
    d.clear_history();
    assert!(!d.can_redo());
    assert!(!d.is_dirty());

    let _ = std::fs::remove_file(&path);
}

// ----- multi-tab lifecycle ------------------------------------------------

#[test]
fn new_document_adds_and_activates_a_tab() {
    let mut app = HexCraftApp::default();
    assert_eq!(app.tabs.len(), 1);
    assert_eq!(app.active, 0);

    app.new_document(vec![1, 2, 3]);
    assert_eq!(app.tabs.len(), 2);
    assert_eq!(app.active, 1);
    assert_eq!(app.active_tab().unwrap().doc.bytes(), &[1, 2, 3]);

    app.new_document(Vec::new());
    assert_eq!(app.tabs.len(), 3);
    assert_eq!(app.active, 2);
    assert!(app.active_tab().unwrap().doc.is_empty());
}

#[test]
fn close_tab_keeps_the_active_index_on_the_right_tab() {
    let mut app = HexCraftApp::default();
    app.new_document(vec![1]);
    app.new_document(vec![2]);
    app.new_document(vec![3]);
    assert_eq!(app.active, 3);

    // Closing a tab before the active one shifts the index down with it.
    app.close_tab(1);
    assert_eq!(app.tabs.len(), 3);
    assert_eq!(app.active, 2);
    assert_eq!(app.active_tab().unwrap().doc.bytes(), &[3]);

    // Closing the active tab keeps the index, now showing the next tab.
    app.close_tab(2);
    assert_eq!(app.tabs.len(), 2);
    assert_eq!(app.active, 1);
    assert_eq!(app.active_tab().unwrap().doc.bytes(), &[2]);

    // Closing a tab after the active one leaves the index alone.
    app.active = 0;
    app.close_tab(1);
    assert_eq!(app.tabs.len(), 1);
    assert_eq!(app.active, 0);

    // Out-of-range closes are ignored.
    app.close_tab(5);
    assert_eq!(app.tabs.len(), 1);
}

#[test]
fn closing_the_last_tab_leaves_one_fresh_tab() {
    let mut app = HexCraftApp::default();
    app.active_tab_mut().unwrap().write_bytes(&[1, 2]);
    assert!(app.active_tab().unwrap().doc.is_dirty());

    app.close_tab(0);
    assert_eq!(app.tabs.len(), 1);
    assert_eq!(app.active, 0);
    let tab = app.active_tab().unwrap();
    assert!(tab.doc.is_empty());
    assert!(!tab.doc.is_dirty());
    assert_eq!(tab.cursor, 0);
    assert!(!tab.doc.can_undo());
}

#[test]
fn request_close_tab_prompts_only_for_dirty_tabs() {
    let mut app = HexCraftApp::default();
    app.new_document(vec![1, 2]);
    app.active_tab_mut().unwrap().write_bytes(&[9]);
    assert!(app.active_tab().unwrap().doc.is_dirty());

    app.request_close_tab(1);
    assert_eq!(app.pending_close, Some(1));
    assert_eq!(app.tabs.len(), 2, "a dirty tab waits for confirmation");

    // A clean tab closes immediately and clears the pending prompt.
    app.new_document(Vec::new());
    app.request_close_tab(2);
    assert_eq!(app.tabs.len(), 2);
    assert_eq!(app.pending_close, None);

    // Forcing the dirty tab closed also clears the prompt.
    app.request_close_tab(1);
    assert_eq!(app.pending_close, Some(1));
    app.close_tab(1);
    assert_eq!(app.pending_close, None);
    assert_eq!(app.tabs.len(), 1);
}

// ----- selection and editing on a tab -------------------------------------

#[test]
fn selection_span_tracks_anchor_and_cursor() {
    let mut t = tab(b"abcdef");
    assert!(!t.has_selection());
    assert_eq!(t.selection_span(), 0..1);

    t.set_cursor(2, false);
    assert!(!t.has_selection());
    assert_eq!(t.selection_span(), 2..3);

    t.set_cursor(5, true);
    assert!(t.has_selection());
    assert_eq!(t.anchor, Some(2));
    assert_eq!(t.selection_span(), 2..6);
    assert_eq!(t.selection_bytes(), b"cdef");

    // Extending again keeps the original anchor.
    t.set_cursor(1, true);
    assert_eq!(t.anchor, Some(2));
    assert_eq!(t.selection_span(), 1..3);
    assert_eq!(t.selection_bytes(), b"bc");

    // A plain move drops the selection.
    t.set_cursor(4, false);
    assert!(!t.has_selection());
    assert_eq!(t.selection_span(), 4..5);

    // An empty document has an empty span.
    assert_eq!(tab(&[]).selection_span(), 0..0);
}

#[test]
fn select_all_covers_the_whole_document() {
    let mut t = tab(b"abcd");
    t.set_cursor(2, false);
    t.select_all();
    assert_eq!(t.anchor, Some(0));
    assert_eq!(t.cursor, 3);
    assert_eq!(t.selection_span(), 0..4);
    assert_eq!(t.selection_bytes(), b"abcd");
}

#[test]
fn delete_and_backspace_remove_the_selection_or_one_byte() {
    let mut t = tab(b"abcdef");
    t.set_cursor(1, false);
    t.set_cursor(3, true);
    t.delete_selection();
    assert_eq!(t.doc.bytes(), b"aef");
    assert_eq!(t.cursor, 1);
    assert_eq!(t.anchor, None);

    // Backspace with a selection deletes the selection, not a byte before it.
    t.set_cursor(1, false);
    t.set_cursor(2, true);
    t.backspace();
    assert_eq!(t.doc.bytes(), b"a");
    assert_eq!(t.cursor, 0);

    // Without a selection backspace deletes the byte before the cursor.
    let mut t = tab(b"abc");
    t.set_cursor(2, false);
    t.backspace();
    assert_eq!(t.doc.bytes(), b"ac");
    assert_eq!(t.cursor, 1);
}

#[test]
fn insert_mode_shifts_bytes_while_typing_nibbles() {
    let mut t = tab(&[0x11, 0x22]);
    t.insert_mode = true;
    t.set_cursor(1, false);

    // The first nibble inserts a new byte instead of overwriting.
    t.type_hex_digit(0xA);
    assert_eq!(t.doc.bytes(), &[0x11, 0xA2, 0x22]);
    assert_eq!(t.pending_nibble, Some(0xA));
    assert_eq!(t.cursor, 1);

    // The second nibble completes it in place and moves on.
    t.type_hex_digit(0xB);
    assert_eq!(t.doc.bytes(), &[0x11, 0xAB, 0x22]);
    assert_eq!(t.pending_nibble, None);
    assert_eq!(t.cursor, 2);
}

#[test]
fn delete_and_backspace_reset_the_pending_nibble() {
    let mut t = tab(&[0x11, 0x22, 0x33]);
    t.set_cursor(1, false);
    t.type_hex_digit(0xA);
    assert_eq!(t.pending_nibble, Some(0xA));
    t.backspace();
    assert_eq!(t.pending_nibble, None);

    t.type_hex_digit(0xB);
    assert_eq!(t.pending_nibble, Some(0xB));
    t.delete_selection();
    assert_eq!(t.pending_nibble, None);

    t.type_hex_digit(0xC);
    assert_eq!(t.pending_nibble, Some(0xC));
    t.set_cursor(0, false);
    assert_eq!(t.pending_nibble, None, "moving the cursor drops it too");
}

#[test]
fn write_bytes_fills_an_empty_document_and_edits_a_non_empty_one() {
    let mut t = tab(&[]);
    t.write_bytes(&[1, 2, 3]);
    assert_eq!(t.doc.bytes(), &[1, 2, 3]);
    assert_eq!(t.cursor, 0);
    assert_eq!(t.anchor, None);

    // Empty input changes nothing.
    t.write_bytes(&[]);
    assert_eq!(t.doc.bytes(), &[1, 2, 3]);

    // Overwrite on a non-empty document keeps its length.
    t.set_cursor(1, false);
    t.write_bytes(&[9, 8]);
    assert_eq!(t.doc.bytes(), &[1, 9, 8]);
    assert_eq!(t.cursor, 2);

    // A read-only document ignores writes.
    t.doc.set_read_only(true);
    t.write_bytes(&[0]);
    assert_eq!(t.doc.bytes(), &[1, 9, 8]);
}

// ----- find and replace ---------------------------------------------------

#[test]
fn find_next_selects_a_hit_and_advances() {
    let mut app = app_with(&[0xCA, 0xFE, 0x00, 0xCA, 0xFE, 0x00, 0xCA, 0xFE]);
    app.find.input = "CA FE".into();

    assert_eq!(app.find_next(None), Some(0..2));
    let tab = app.active_tab().unwrap();
    assert_eq!(tab.cursor, 0);
    assert_eq!(tab.anchor, Some(1));
    assert!(tab.has_selection());
    assert_eq!(tab.selection_span(), 0..2);
    assert!(tab.is_search_hit(0));
    assert!(tab.is_search_hit(1));
    assert!(!tab.is_search_hit(2));

    assert_eq!(app.find_next(None), Some(3..5));
    assert_eq!(app.find_next(None), Some(6..8));
    // Wraps around to the first hit.
    assert_eq!(app.find_next(None), Some(0..2));
}

#[test]
fn backward_find_from_a_selection_moves_to_an_earlier_hit() {
    let mut app = app_with(&[0xCA, 0xFE, 0x00, 0xCA, 0xFE, 0x00, 0xCA, 0xFE]);
    app.find.input = "CA FE".into();

    assert_eq!(app.find_next(None), Some(0..2));
    let second = app.find_next(None).unwrap();
    assert_eq!(second, 3..5);

    let backward = app.find_next(Some(true)).unwrap();
    assert_ne!(backward, second);
    assert_eq!(backward, 0..2);

    // Backward from the first hit wraps to the last one.
    assert_eq!(app.find_next(Some(true)), Some(6..8));
}

#[test]
fn replace_continues_after_the_replacement() {
    let mut app = app_with(&[0xCA, 0xFE, 0x00, 0xCA, 0xFE]);
    app.find.input = "CA FE".into();
    app.find.replacement = "12 34".into();

    app.replace();
    assert_eq!(
        app.active_tab().unwrap().doc.bytes(),
        &[0x12, 0x34, 0x00, 0xCA, 0xFE]
    );
    let tab = app.active_tab().unwrap();
    assert_eq!((tab.cursor, tab.anchor), (3, Some(4)));
    assert_eq!(tab.selection_span(), 3..5, "the next hit is selected");
}

#[test]
fn replace_all_is_a_single_undo_step() {
    let mut app = app_with(&[0xCA, 0xFE, 0x00, 0xCA, 0xFE]);
    app.find.input = "CA FE".into();
    app.find.replacement = "11 22 33".into();

    app.replace_all();
    assert_eq!(
        app.active_tab().unwrap().doc.bytes(),
        &[0x11, 0x22, 0x33, 0x00, 0x11, 0x22, 0x33]
    );
    assert!(app.status.starts_with("Replaced 2"), "{}", app.status);

    app.undo();
    assert_eq!(
        app.active_tab().unwrap().doc.bytes(),
        &[0xCA, 0xFE, 0x00, 0xCA, 0xFE]
    );
    assert!(!app.active_tab().unwrap().doc.can_undo());

    // With no match nothing is recorded.
    app.find.input = "FF FF".into();
    app.replace_all();
    assert_eq!(app.status, "Pattern not found");
    assert!(!app.active_tab().unwrap().doc.can_undo());
}

// ----- display helpers ----------------------------------------------------

#[test]
fn group_indices_covers_group_sizes_one_to_eight() {
    for len in 1..=8 {
        let forward: Vec<usize> = (0..len).collect();
        let reverse: Vec<usize> = (0..len).rev().collect();
        assert_eq!(group_indices(len, false), forward, "group size {len}");
        assert_eq!(
            group_indices(len, true),
            reverse,
            "reversed group size {len}"
        );
    }
    // An empty group has no indices either way.
    assert!(group_indices(0, false).is_empty());
    assert!(group_indices(0, true).is_empty());
}

#[test]
fn parse_offset_edge_forms() {
    // Whitespace is trimmed around the sign and the number as well.
    assert_eq!(parse_offset(" + 10 ", 5), Some(15));
    assert_eq!(parse_offset("-0x10", 0x20), Some(0x10));

    // Relative moves saturate instead of overflowing.
    assert_eq!(parse_offset("+5", usize::MAX), Some(usize::MAX));
    assert_eq!(parse_offset("-5", 0), Some(0));

    // Values that do not fit in usize are rejected.
    assert_eq!(parse_offset("0xFFFFFFFFFFFFFFFFF", 0), None);

    // Mixed hex digits without a prefix are hex; all digits stay decimal.
    assert_eq!(parse_offset("ff", 0), Some(255));
    assert_eq!(parse_offset("007", 0), Some(7));
}

#[test]
fn looks_like_hex_edge_cases() {
    // A prefix or separators alone carry no digits.
    assert!(!looks_like_hex("0x"));
    assert!(!looks_like_hex(",;-_:"));
    // An odd number of digits is rejected even when spaced.
    assert!(!looks_like_hex("0xA B"));
    // One complete pair is enough; separators may sit between any digits.
    assert!(looks_like_hex("00"));
    assert!(looks_like_hex("0 0"));
    assert!(looks_like_hex("A_B-C:D;E,F"));
    // Non-ASCII digits are not hex digits.
    assert!(!looks_like_hex("１２"));
}

// ----- known bugs ---------------------------------------------------------

#[test]
fn find_next_advances_past_a_one_byte_hit() {
    let mut app = app_with(&[0xAB, 0x00, 0xAB]);
    app.find.input = "AB".into();
    assert_eq!(app.find_next(None), Some(0..1));
    assert_eq!(app.find_next(None), Some(2..3));
}

#[test]
fn undoing_the_first_edit_of_a_new_document_clears_dirty() {
    let mut d = Document::new();
    d.insert(0, b"x");
    assert!(d.is_dirty());
    d.undo();
    assert!(!d.is_dirty());
}

#[test]
fn jump_history_walks_back_and_forward() {
    let mut app = HexCraftApp::default();
    app.new_document((0..100).collect());
    app.jump_to(10);
    app.jump_to(50);
    app.jump_to(90);
    assert_eq!(app.active_tab().unwrap().cursor, 90);

    app.jump_history_move(false);
    assert_eq!(app.active_tab().unwrap().cursor, 50);
    app.jump_history_move(false);
    assert_eq!(app.active_tab().unwrap().cursor, 10);
    app.jump_history_move(false);
    assert_eq!(app.active_tab().unwrap().cursor, 0);

    app.jump_history_move(true);
    assert_eq!(app.active_tab().unwrap().cursor, 10);
    app.jump_history_move(true);
    assert_eq!(app.active_tab().unwrap().cursor, 50);

    // A new jump discards the forward branch.
    app.jump_history_move(false);
    app.jump_to(5);
    assert_eq!(app.active_tab().unwrap().cursor, 5);
    app.jump_history_move(true);
    assert_eq!(app.active_tab().unwrap().cursor, 5);
}

// ----- characters the code page lacks ------------------------------------

#[test]
fn typing_a_character_the_code_page_lacks_changes_nothing() {
    let mut tab = tab(b"abc");
    assert!(tab.type_text("x€", TextEncoding::Latin1).is_err());
    assert_eq!(tab.doc.bytes(), b"abc");
    assert!(!tab.doc.is_dirty());
    assert!(tab.type_text("x", TextEncoding::Latin1).is_ok());
    assert_eq!(tab.doc.bytes(), b"xbc");
}

#[test]
fn replacing_with_a_character_the_code_page_lacks_is_refused() {
    let mut app = app_with(b"abc");
    app.find.mode = FindMode::Text;
    app.find.encoding = TextEncoding::Latin1;
    app.find.input = "b".into();
    app.find.replacement = "€".into();
    app.replace_all();
    app.replace();
    assert_eq!(app.tabs[0].doc.bytes(), b"abc");
    assert!(app.status.contains('€'), "{}", app.status);

    app.find.input = "€".into();
    app.find.replacement = "x".into();
    app.replace_all();
    assert_eq!(app.tabs[0].doc.bytes(), b"abc");
    assert!(app.status.contains('€'), "{}", app.status);
}

// ----- block operations ----------------------------------------------------

#[test]
fn modify_data_changes_the_selection_as_one_step() {
    let mut app = app_with(&[1, 2, 3, 4]);
    app.tabs[0].anchor = Some(1);
    app.tabs[0].cursor = 2;
    app.modify_kind = ModifyKind::Xor;
    app.modify_input = "FF".into();
    assert!(app.modify_selection_or_file());
    assert_eq!(app.tabs[0].doc.bytes(), &[1, 0xFD, 0xFC, 4]);
    app.undo();
    assert_eq!(app.tabs[0].doc.bytes(), &[1, 2, 3, 4]);

    app.tabs[0].clear_selection();
    app.modify_kind = ModifyKind::Add;
    app.modify_input = "-0x2".into();
    assert!(app.modify_selection_or_file());
    assert_eq!(app.tabs[0].doc.bytes(), &[0xFF, 0, 1, 2]);

    app.modify_input = "lots".into();
    assert!(!app.modify_selection_or_file());
    assert!(app.status.contains("lots"), "{}", app.status);
}

#[test]
fn read_only_mode_blocks_every_change() {
    let mut app = app_with(&[1, 2, 3, 4]);
    app.set_read_only_mode(true);
    app.tabs[0].type_hex_digit(0xF);
    app.modify_kind = ModifyKind::Invert;
    assert!(!app.modify_selection_or_file());
    assert_eq!(app.tabs[0].doc.bytes(), &[1, 2, 3, 4]);
    app.set_read_only_mode(false);
    assert!(app.modify_selection_or_file());
    assert_eq!(app.tabs[0].doc.bytes()[0], 0xFE);

    // A source that cannot be written stays read-only.
    app.tabs[0].write_locked = true;
    app.tabs[0].doc.set_read_only(true);
    app.set_read_only_mode(false);
    assert!(app.tabs[0].doc.is_read_only());
}

#[test]
fn a_block_is_selected_by_offsets_and_copied_out() {
    let mut app = app_with(b"0123456789");
    app.select_start = "0x2".into();
    app.select_end = "+3".into();
    assert!(app.select_block());
    assert_eq!(app.tabs[0].selection_bytes(), b"2345");
    assert_eq!(
        app.block_text(CopyFormat::Grep).unwrap(),
        "\\x32\\x33\\x34\\x35"
    );
    app.block_to_new_tab();
    assert_eq!(app.tabs[1].doc.bytes(), b"2345");
    assert!(app.tabs[1].doc.is_dirty());

    app.active = 0;
    for (start, end) in [("8", "3"), ("0", "10"), ("x", "1")] {
        app.select_start = start.into();
        app.select_end = end.into();
        assert!(!app.select_block(), "{start}..{end}");
    }
}

// ----- files opened through the page cache ----------------------------------

#[test]
fn a_large_file_is_searched_edited_and_saved_without_being_loaded() {
    let path = std::env::temp_dir().join(format!("hexcraft-paged-{}.bin", std::process::id()));
    let mut data = vec![b'.'; 3 * 1024 * 1024];
    data.extend_from_slice(b"needle..needle");
    std::fs::write(&path, &data).unwrap();

    let mut app = HexCraftApp::default();
    app.paged_file_bytes = 1024;
    app.open_path(path.clone());
    assert!(app.tabs[app.active].doc.is_paged(), "{}", app.status);

    app.find.mode = FindMode::Text;
    app.find.input = "needle".into();
    let hit = app.find_next(Some(false)).unwrap();
    assert_eq!(hit.start, 3 * 1024 * 1024);
    assert_eq!(app.tabs[app.active].search_hits.len(), 2);

    app.find.replacement = "thread!".into();
    app.replace_all();
    assert_eq!(app.tabs[app.active].doc.len(), data.len() + 2);
    assert_eq!(std::fs::read(&path).unwrap(), data, "written before a save");
    app.tabs[app.active].doc.save().unwrap();
    let saved = std::fs::read(&path).unwrap();
    assert!(saved.ends_with(b"thread!..thread!"));

    // Tools needing the whole content refuse what is too large for them.
    app.whole_file_max = 1024;
    assert!(app.whole_content().is_err());
    app.refresh_parser_tree();
    assert!(app.parser_tree_error.is_some());
    app.collect_gallery();
    assert!(app.status.contains("more than"), "{}", app.status);
    app.tabs[app.active].select_all();
    assert!(app.block_text(CopyFormat::Grep).is_err());

    std::fs::remove_file(path).unwrap();
}

#[test]
fn a_number_is_searched_and_replaced_in_its_stored_form() {
    let mut app = app_with(&[9, 0, 0, 1, 0, 9]);
    app.find.mode = FindMode::Number;
    app.find.number_type = hexcraft::search::NumberType::Int16;
    app.find.big_endian = true;
    app.find.input = "1".into();
    app.find.replacement = "0x0203".into();
    assert_eq!(app.find_next(Some(false)).unwrap(), 2..4);
    app.replace_all();
    assert_eq!(app.tabs[0].doc.bytes(), &[9, 0, 2, 3, 0, 9]);
}

#[test]
fn bookmarks_of_a_file_are_there_when_it_is_opened_again() {
    let base = std::env::temp_dir().join(format!("hexcraft-marks-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    let file = base.join("data.bin");
    std::fs::write(&file, b"0123456789").unwrap();
    let open = || {
        let mut app = HexCraftApp::default();
        app.bookmarks_dir = Some(base.join("marks"));
        app.open_path(file.clone());
        app
    };

    let mut app = open();
    app.tabs[app.active].bookmarks.set(3, "three");
    app.store_bookmarks();
    assert_eq!(open().active_tab().unwrap().bookmarks.get(3), Some("three"));

    app.tabs[app.active].bookmarks.remove(3);
    app.store_bookmarks();
    assert!(open().active_tab().unwrap().bookmarks.is_empty());
    assert_eq!(std::fs::read_dir(base.join("marks")).unwrap().count(), 0);
    std::fs::remove_dir_all(base).unwrap();
}

// ----- background tasks -----------------------------------------------------

#[test]
fn hashing_carving_and_acquisition_run_off_the_ui_thread() {
    let base = std::env::temp_dir().join(format!("hexcraft-tasks-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();

    let mut app = app_with(b"abc");
    app.compute_checksums();
    // An edit after the start does not change what is being hashed.
    app.tabs[0].doc.insert(0, b"x");
    app.finish_task();
    assert_eq!(app.checksum_results, hexcraft::checksums::checksums(b"abc"));

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&[0; 17]);
    png.extend_from_slice(b"\0\0\0\0IEND\xAE\x42\x60\x82");
    let mut app = app_with(&png);
    app.scan_for_files();
    app.finish_task();
    assert_eq!(app.forensics_carved.len(), 1, "{}", app.status);
    // What is extracted is what was scanned, whatever is shown by now.
    app.new_document(vec![0; png.len()]);
    app.extract_carved(&base.join("carved"));
    let written = std::fs::read_dir(base.join("carved")).unwrap().next();
    assert_eq!(
        std::fs::read(written.unwrap().unwrap().path()).unwrap(),
        png
    );

    std::fs::write(base.join("source"), b"evidence").unwrap();
    app.forensics_source = base.join("source").display().to_string();
    app.forensics_image = base.join("image.dd").display().to_string();
    app.acquire_image();
    app.finish_task();
    assert!(app.forensics_report.as_ref().unwrap().verified);
    assert_eq!(std::fs::read(base.join("image.dd")).unwrap(), b"evidence");
    std::fs::remove_dir_all(base).unwrap();
}

#[test]
fn several_terms_are_searched_at_once() {
    let mut app = app_with(b"cat dog cat bird dog");
    app.find.mode = FindMode::Text;
    app.find.multi_term = true;
    app.find.input = "dog\n\nbird".into();
    app.find_all();
    assert_eq!(app.tabs[0].search_hits, vec![4..7, 12..16, 17..20]);
    assert_eq!(app.find_next(Some(false)).unwrap(), 4..7);
    assert_eq!(app.find_next(Some(false)).unwrap(), 12..16);
    assert_eq!(app.find_next(Some(true)).unwrap(), 4..7);
    // Overlapping terms highlight one range; replacing needs a single term.
    app.find.input = "cat d\ndog".into();
    app.find_all();
    assert_eq!(app.tabs[0].search_hits, vec![0..7, 17..20]);
    app.find.replacement = "x".into();
    app.replace_all();
    assert_eq!(app.tabs[0].doc.bytes(), b"cat dog cat bird dog");
}
