//! Tests for regular-expression search in the find dialog.

use hexcraft::app::{FindMode, HexCraftApp};

fn app_with(data: &[u8]) -> HexCraftApp {
    let mut app = HexCraftApp::default();
    app.new_document(data.to_vec());
    app
}

fn set_find(app: &mut HexCraftApp, pattern: &str, replacement: &str) {
    app.find.mode = FindMode::Regex;
    app.find.input = pattern.to_string();
    app.find.replacement = replacement.to_string();
    app.find.wrap = true;
}

#[test]
fn regex_find_next_and_wrap() {
    let mut app = app_with(b"abc123abc456");
    set_find(&mut app, "abc\\d+", "");
    assert_eq!(app.find_next(None), Some(0..6));
    assert_eq!(app.find_next(None), Some(6..12));
    assert_eq!(app.find_next(None), Some(0..6), "wraps around");
}

#[test]
fn regex_find_backward() {
    let mut app = app_with(b"abc123abc456");
    set_find(&mut app, "abc\\d+", "");
    assert_eq!(app.find_next(Some(false)), Some(0..6));
    assert_eq!(app.find_next(Some(false)), Some(6..12));
    assert_eq!(app.find_next(Some(true)), Some(0..6));
}

#[test]
fn regex_find_all_highlights_every_match() {
    let mut app = app_with(b"a1 a2 a3");
    set_find(&mut app, "a\\d", "");
    app.find_all();
    assert_eq!(app.active_tab().unwrap().search_hits.len(), 3);
}

#[test]
fn regex_replace_all_is_one_undo_step() {
    let mut app = app_with(b"n1 n22 n333");
    set_find(&mut app, "n\\d+", "#");
    app.replace_all();
    assert_eq!(app.active_tab().unwrap().doc.bytes(), b"# # #");
    app.active_tab_mut().unwrap().doc.undo();
    assert_eq!(app.active_tab().unwrap().doc.bytes(), b"n1 n22 n333");
}

#[test]
fn regex_replace_one() {
    let mut app = app_with(b"x1 x2");
    set_find(&mut app, "x\\d", "Y");
    app.replace();
    assert_eq!(app.active_tab().unwrap().doc.bytes(), b"Y x2");
}

#[test]
fn invalid_regex_is_reported() {
    let mut app = app_with(b"abc");
    set_find(&mut app, "(abc", "");
    assert!(app.find_next(None).is_none());
    assert!(app.status.contains("Regex"), "{}", app.status);
}

#[test]
fn empty_matches_advance() {
    let mut app = app_with(b"abc");
    set_find(&mut app, "x*", "");
    let mut starts = Vec::new();
    for _ in 0..3 {
        starts.push(app.find_next(None).unwrap().start);
    }
    assert_eq!(starts, vec![0, 1, 2]);
}
