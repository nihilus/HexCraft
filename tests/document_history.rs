//! Saved-state and dirty tracking across undo, redo, coalescing, the undo
//! limit, save points and the tab close prompt.

use hexcraft::app::HexCraftApp;
use hexcraft::document::{Document, UNDO_LIMIT};

fn doc(bytes: &[u8]) -> Document {
    Document::from_bytes(bytes.to_vec())
}

fn temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "hexcraft-document-history-{}-{name}.bin",
        std::process::id()
    ))
}

#[test]
fn fresh_documents_are_clean_and_undo_to_depth_zero_restores_that() {
    let mut d = Document::new();
    assert!(!d.is_dirty());
    assert!(!d.can_undo());
    d.insert(0, b"x");
    assert!(d.is_dirty(), "an edit makes a fresh document dirty");
    d.undo();
    assert!(!d.is_dirty(), "undo back to depth 0 is the initial state");

    let mut d = doc(b"abc");
    assert!(!d.is_dirty());
    d.overwrite(0, b"Z");
    assert!(d.is_dirty());
    d.undo();
    assert!(!d.is_dirty(), "undo back to depth 0 is clean again");
}

#[test]
fn undo_and_redo_around_a_saved_depth() {
    let path = temp_path("save-depth");
    let mut d = doc(b"abc");
    d.insert(0, b"1");
    d.insert(1, b"2");
    d.save_as(&path).unwrap();
    assert!(!d.is_dirty());

    d.append(b"3");
    assert!(d.is_dirty());

    d.undo();
    assert!(!d.is_dirty(), "undo reaches the save point");
    d.redo();
    assert!(d.is_dirty(), "redo leaves the save point");
    d.undo();
    assert!(!d.is_dirty(), "undo reaches it again");

    // Undoing past the save point and redoing back restores the exact history.
    d.undo();
    d.undo();
    assert!(d.is_dirty());
    d.redo();
    d.redo();
    assert!(!d.is_dirty(), "redo restores the saved history");

    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_discarded_redo_branch_cannot_bring_back_the_save_point() {
    let path = temp_path("branch");
    let mut d = doc(b"abc");
    d.insert(0, b"1");
    d.save_as(&path).unwrap();

    d.undo();
    assert!(d.is_dirty(), "undoing past the save point is dirty");
    assert!(d.can_redo());

    d.insert(1, b"2");
    assert!(!d.can_redo(), "a new edit discards the redo branch");
    assert!(d.is_dirty());

    d.undo();
    assert!(
        d.is_dirty(),
        "the depth matches the save point but its history is gone"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_coalescing_edit_at_the_save_point_moves_it() {
    let path = temp_path("coalesce-same");
    let mut d = doc(&[0, 0, 0]);
    d.overwrite(0, &[1]);
    d.save_as(&path).unwrap();
    assert!(!d.is_dirty());

    // Same offset: the single-byte edit merges into the saved undo entry.
    d.overwrite(0, &[2]);
    assert_eq!(d.bytes(), &[2, 0, 0]);
    assert!(d.is_dirty());
    d.undo();
    assert!(
        d.is_dirty(),
        "the merged entry no longer undoes to the saved state"
    );
    d.redo();
    assert!(d.is_dirty(), "the merged entry is not the saved state");

    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_coalescing_edit_next_to_the_save_point_moves_it() {
    let path = temp_path("coalesce-adjacent");
    let mut d = doc(&[0, 0, 0]);
    d.overwrite(0, &[1]);
    d.save_as(&path).unwrap();
    assert!(!d.is_dirty());

    // Adjacent offset: the overwrite run continues into the saved entry.
    d.overwrite(1, &[2]);
    assert_eq!(d.bytes(), &[1, 2, 0]);
    assert!(d.is_dirty());
    d.undo();
    assert!(d.is_dirty(), "the merged entry undoes past the save point");
    d.redo();
    assert!(d.is_dirty());

    let _ = std::fs::remove_file(&path);
}

#[test]
fn dropping_the_oldest_entry_invalidates_the_save_point() {
    let path = temp_path("undo-limit");
    let mut d = doc(&[0]);
    // Insert/delete pairs never coalesce, so each pair is two undo steps.
    for _ in 0..UNDO_LIMIT.div_ceil(2) + 2 {
        d.insert(1, &[0]);
        d.delete(1..2);
    }
    d.save_as(&path).unwrap();
    assert!(!d.is_dirty());

    // This edit pushes the oldest entry out of the history.
    d.insert(1, &[0]);
    assert!(d.is_dirty());
    d.undo();
    assert!(
        d.is_dirty(),
        "the depth matches the save point but its history was dropped"
    );
    d.redo();
    assert!(d.is_dirty());

    while d.can_undo() {
        d.undo();
    }
    assert!(d.is_dirty());
    while d.can_redo() {
        d.redo();
    }
    assert!(
        d.is_dirty(),
        "redoing to the saved depth must not claim clean"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn save_as_moves_the_save_point_and_revert_and_clear_history_reset_it() {
    let first = temp_path("save-as-first");
    let second = temp_path("save-as-second");
    let mut d = doc(b"abc");

    d.overwrite(0, b"X");
    d.save_as(&first).unwrap();
    assert_eq!(d.path(), Some(first.as_path()));
    assert!(!d.is_dirty());

    d.overwrite(2, b"Z");
    d.save_as(&second).unwrap();
    assert_eq!(d.path(), Some(second.as_path()), "save_as moves the path");
    assert!(!d.is_dirty());

    d.undo();
    assert!(d.is_dirty(), "undo from the second save point is dirty");
    d.redo();
    assert!(!d.is_dirty());

    d.revert().unwrap();
    assert!(!d.is_dirty());
    assert!(!d.can_undo());
    assert_eq!(d.bytes(), b"XbZ");

    d.insert(0, b"Q");
    assert!(d.is_dirty());
    d.clear_history();
    assert!(!d.is_dirty());
    assert!(!d.can_undo());
    assert!(!d.can_redo());

    let _ = std::fs::remove_file(&first);
    let _ = std::fs::remove_file(&second);
}

#[test]
fn request_close_tab_prompts_only_while_dirty() {
    let path = temp_path("tab-close");
    let mut app = HexCraftApp::default();
    app.active_tab_mut().unwrap().doc.save_as(&path).unwrap();
    assert!(!app.active_tab().unwrap().doc.is_dirty());

    // Clean: closes without a prompt; the last tab is replaced by a fresh one.
    app.request_close_tab(0);
    assert_eq!(app.pending_close, None);
    assert_eq!(app.tabs.len(), 1);

    // Dirty: asks first.
    app.active_tab_mut().unwrap().doc.save_as(&path).unwrap();
    app.active_tab_mut().unwrap().write_bytes(&[9]);
    assert!(app.active_tab().unwrap().doc.is_dirty());
    app.request_close_tab(0);
    assert_eq!(app.pending_close, Some(0));
    assert_eq!(app.tabs.len(), 1, "a dirty tab waits for confirmation");

    // Undo back to the saved state: clean again, so it closes.
    app.undo();
    assert!(!app.active_tab().unwrap().doc.is_dirty());
    app.request_close_tab(0);
    assert_eq!(app.pending_close, None);
    assert_eq!(app.tabs.len(), 1);

    let _ = std::fs::remove_file(&path);
}
