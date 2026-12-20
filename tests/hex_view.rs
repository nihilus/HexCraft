//! Tests for the hex grid's block selection: the rectangle model, its
//! interaction and copy helpers, and the highlight it paints.

use eframe::egui;
use hexcraft::app::{Tab, ViewSettings};
use hexcraft::document::Document;
use hexcraft::hex_view::{
    BlockSelection, ContextAction, ContextState, MAX_BLOCK_CELLS, block_bytes, block_cell_colors,
    block_status_text, block_text, cell_colors, context_action_groups, context_actions,
    context_menu, draw, draw_with_block, draw_with_context_menu,
};

// ----- the rectangle model ------------------------------------------------

#[test]
fn normalized_orders_both_corners() {
    let block = BlockSelection {
        anchor_row: 5,
        anchor_col: 7,
        cursor_row: 2,
        cursor_col: 3,
    };
    assert_eq!(
        block.normalized(),
        BlockSelection {
            anchor_row: 2,
            anchor_col: 3,
            cursor_row: 5,
            cursor_col: 7,
        }
    );
    // One axis can be reversed while the other is not.
    let mixed = BlockSelection {
        anchor_row: 1,
        anchor_col: 9,
        cursor_row: 4,
        cursor_col: 2,
    };
    assert_eq!(
        mixed.normalized(),
        BlockSelection {
            anchor_row: 1,
            anchor_col: 2,
            cursor_row: 4,
            cursor_col: 9,
        }
    );
    // Already normalized blocks are unchanged.
    let block = mixed.normalized();
    assert_eq!(block.normalized(), block);
}

#[test]
fn contains_covers_the_rectangle_edges_inclusively() {
    let block = BlockSelection {
        anchor_row: 4,
        anchor_col: 5,
        cursor_row: 2,
        cursor_col: 3,
    };
    for (row, col) in [(2, 3), (2, 5), (4, 3), (4, 5), (3, 4)] {
        assert!(block.contains(row, col), "({row}, {col}) is inside");
    }
    for (row, col) in [(1, 4), (5, 4), (3, 2), (3, 6)] {
        assert!(!block.contains(row, col), "({row}, {col}) is outside");
    }
}

#[test]
fn rows_and_counts_follow_the_normalized_range() {
    let block = BlockSelection {
        anchor_row: 9,
        anchor_col: 4,
        cursor_row: 2,
        cursor_col: 6,
    };
    assert_eq!(
        block.rows().collect::<Vec<_>>(),
        vec![2, 3, 4, 5, 6, 7, 8, 9]
    );
    assert_eq!(block.row_count(), 8);
    assert_eq!(block.col_count(), 3);
    // Counts saturate instead of overflowing at the end of the address space.
    let edge = BlockSelection {
        anchor_row: 0,
        anchor_col: 0,
        cursor_row: usize::MAX,
        cursor_col: usize::MAX,
    };
    assert_eq!(edge.row_count(), usize::MAX);
    assert_eq!(edge.col_count(), usize::MAX);
}

#[test]
fn is_empty_tracks_a_started_block_until_it_is_extended() {
    let mut block = BlockSelection::default();
    assert!(block.is_empty());

    block.start_block((3, 7));
    assert!(block.is_empty(), "a fresh block is one cell");
    assert!(block.contains(3, 7));

    block.extend_block((5, 2));
    assert!(!block.is_empty());
    assert_eq!(
        block.normalized(),
        BlockSelection {
            anchor_row: 3,
            anchor_col: 2,
            cursor_row: 5,
            cursor_col: 7,
        }
    );

    block.clear_block();
    assert_eq!(block, BlockSelection::default());
    assert!(block.is_empty());
}

#[test]
fn byte_offsets_walk_rows_and_cap_columns() {
    let block = BlockSelection {
        anchor_row: 1,
        anchor_col: 1,
        cursor_row: 2,
        cursor_col: 2,
    };
    assert_eq!(block.byte_offsets(4), vec![5, 6, 9, 10]);
    // A reversed block reads top to bottom, left to right.
    let reversed = BlockSelection {
        anchor_row: 2,
        anchor_col: 2,
        cursor_row: 1,
        cursor_col: 1,
    };
    assert_eq!(reversed.byte_offsets(4), vec![5, 6, 9, 10]);
    // No row width, no offsets.
    assert!(block.byte_offsets(0).is_empty());
    // Columns past the row width are dropped.
    let wide = BlockSelection {
        anchor_row: 0,
        anchor_col: 2,
        cursor_row: 0,
        cursor_col: 9,
    };
    assert_eq!(wide.byte_offsets(4), vec![2, 3]);
    // A block entirely past the row width selects nothing.
    let outside = BlockSelection {
        anchor_row: 0,
        anchor_col: 4,
        cursor_row: 0,
        cursor_col: 9,
    };
    assert!(outside.byte_offsets(4).is_empty());
}

#[test]
fn byte_offsets_cap_their_length_and_saturate() {
    let huge = BlockSelection {
        anchor_row: 0,
        anchor_col: 0,
        cursor_row: usize::MAX,
        cursor_col: usize::MAX,
    };
    let offsets = huge.byte_offsets(16);
    assert_eq!(offsets.len(), MAX_BLOCK_CELLS);
    assert_eq!(offsets[0], 0);
    assert_eq!(offsets[16], 16);

    // The last address cannot be multiplied without overflow.
    let edge = BlockSelection {
        anchor_row: usize::MAX,
        anchor_col: 1,
        cursor_row: usize::MAX,
        cursor_col: 1,
    };
    assert_eq!(edge.byte_offsets(usize::MAX), vec![usize::MAX]);
}

#[test]
fn block_from_linear_covers_a_linear_selection() {
    let block = BlockSelection::block_from_linear(5, 6, 4);
    assert_eq!(
        block,
        BlockSelection {
            anchor_row: 1,
            anchor_col: 1,
            cursor_row: 1,
            cursor_col: 2,
        }
    );
    // The ends may come in either order.
    assert_eq!(BlockSelection::block_from_linear(6, 5, 4), block);
    // Across rows the block spans every column between the endpoints.
    assert_eq!(
        BlockSelection::block_from_linear(14, 17, 4).normalized(),
        BlockSelection {
            anchor_row: 3,
            anchor_col: 1,
            cursor_row: 4,
            cursor_col: 2,
        }
    );
    // No row width gives the default block.
    assert_eq!(
        BlockSelection::block_from_linear(1, 9, 0),
        BlockSelection::default()
    );
}

#[test]
fn clamped_keeps_every_corner_inside_the_document() {
    let block = BlockSelection {
        anchor_row: 0,
        anchor_col: 0,
        cursor_row: 100,
        cursor_col: 100,
    };
    assert_eq!(
        block.clamped(10, 8),
        BlockSelection {
            anchor_row: 0,
            anchor_col: 0,
            cursor_row: 1,
            cursor_col: 7,
        }
    );
    // An empty document or a zero row width has nothing to clamp onto.
    assert_eq!(block.clamped(0, 8), BlockSelection::default());
    assert_eq!(block.clamped(10, 0), BlockSelection::default());
}

// ----- copy helpers -------------------------------------------------------

#[test]
fn block_text_prints_rows_of_hex() {
    let bytes = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
    let block = BlockSelection {
        anchor_row: 0,
        anchor_col: 0,
        cursor_row: 1,
        cursor_col: 1,
    };
    assert_eq!(block_text(&bytes, block, 4), "DE AD\n01 02");
    // Reversed corners show the same block.
    let reversed = BlockSelection {
        anchor_row: 1,
        anchor_col: 1,
        cursor_row: 0,
        cursor_col: 0,
    };
    assert_eq!(block_text(&bytes, reversed, 4), "DE AD\n01 02");
    // The ragged last row comes out short.
    let ragged_bytes = [0xDE, 0xAD, 0xBE, 0xEF, 0x01];
    let ragged = BlockSelection {
        anchor_row: 0,
        anchor_col: 0,
        cursor_row: 1,
        cursor_col: 2,
    };
    assert_eq!(block_text(&ragged_bytes, ragged, 4), "DE AD BE\n01");
    // Rows past the document are not emitted as blank lines.
    let past = BlockSelection {
        anchor_row: 10,
        anchor_col: 0,
        cursor_row: 10,
        cursor_col: 3,
    };
    assert_eq!(block_text(&bytes, past, 4), "");
    assert_eq!(block_text(&bytes, block, 0), "");
}

#[test]
fn block_bytes_skips_cells_past_the_document() {
    let bytes = [0x10, 0x20, 0x30, 0x40, 0x50];
    let block = BlockSelection {
        anchor_row: 0,
        anchor_col: 1,
        cursor_row: 1,
        cursor_col: 2,
    };
    // Row 1 has only one byte, so its block columns are skipped.
    assert_eq!(block_bytes(&bytes, block, 4), vec![0x20, 0x30]);
    // The whole document.
    let all = BlockSelection {
        anchor_row: 0,
        anchor_col: 0,
        cursor_row: 1,
        cursor_col: 3,
    };
    assert_eq!(block_bytes(&bytes, all, 4), bytes.to_vec());
    // Columns past the row width repeat no bytes of the next row.
    let wide = BlockSelection {
        anchor_row: 0,
        anchor_col: 1,
        cursor_row: 0,
        cursor_col: 9,
    };
    assert_eq!(block_bytes(&bytes, wide, 4), vec![0x20, 0x30, 0x40]);
    assert!(block_bytes(&bytes, block, 0).is_empty());
}

#[test]
fn block_status_text_reports_dimensions_and_start() {
    let block = BlockSelection {
        anchor_row: 1,
        anchor_col: 2,
        cursor_row: 2,
        cursor_col: 4,
    };
    assert_eq!(
        block_status_text(&block, 16),
        "Block 2x3 (6 bytes) from 0x12"
    );
    let one = BlockSelection::default();
    assert_eq!(block_status_text(&one, 16), "Block 1x1 (1 byte) from 0x0");
    assert_eq!(block_status_text(&block, 0), "Block: no columns");
}

#[test]
fn block_colours_are_theme_aware_and_distinct_from_the_linear_selection() {
    let dark = block_cell_colors(&egui::Visuals::dark());
    let light = block_cell_colors(&egui::Visuals::light());
    assert_ne!(dark.background, light.background);
    for visuals in [egui::Visuals::dark(), egui::Visuals::light()] {
        let block = block_cell_colors(&visuals);
        let linear = cell_colors(&visuals, false, true, false);
        assert_ne!(block.background, egui::Color32::TRANSPARENT);
        assert_ne!(block.background, linear.background);
        assert!(block.text.is_some());
    }
}

// ----- context menu -------------------------------------------------------

#[test]
fn context_actions_follow_selection_block_and_read_only() {
    assert_eq!(
        context_actions(true, true, false),
        ContextAction::ALL.to_vec()
    );

    // Without a selection cut and copy are dropped, paste stays.
    let no_selection = context_actions(false, true, false);
    for action in [
        ContextAction::Cut,
        ContextAction::CopyHex,
        ContextAction::CopyText,
    ] {
        assert!(!no_selection.contains(&action), "{action:?}");
    }
    assert!(no_selection.contains(&ContextAction::Paste));

    // A read-only document keeps copy but loses every edit action.
    let read_only = context_actions(true, true, true);
    for action in [
        ContextAction::Cut,
        ContextAction::Paste,
        ContextAction::Fill,
        ContextAction::Modify,
    ] {
        assert!(!read_only.contains(&action), "{action:?}");
    }
    assert!(read_only.contains(&ContextAction::CopyHex));

    // Clearing needs a block; selecting one does not.
    let no_block = context_actions(true, false, false);
    assert!(!no_block.contains(&ContextAction::ClearBlock));
    assert!(no_block.contains(&ContextAction::SelectBlock));

    // Everything disabled leaves only the actions that always apply.
    assert_eq!(
        context_actions(false, false, true),
        vec![
            ContextAction::SelectAll,
            ContextAction::SelectBlock,
            ContextAction::Bookmark,
            ContextAction::JumpTo,
            ContextAction::GoToOffset,
            ContextAction::AddToCase,
            ContextAction::InspectSelection,
            ContextAction::Disassemble,
        ]
    );
}

#[test]
fn context_action_groups_separate_the_menu_sections() {
    let groups = context_action_groups(true, true, false);
    let sizes: Vec<usize> = groups.iter().map(Vec::len).collect();
    assert_eq!(sizes, [4, 2, 3, 3, 3]);
    assert_eq!(groups.concat(), ContextAction::ALL.to_vec());

    // Every state keeps its groups filled and holds each action once.
    for has_selection in [false, true] {
        for block in [false, true] {
            for read_only in [false, true] {
                let groups = context_action_groups(has_selection, block, read_only);
                assert!(
                    groups.iter().all(|group| !group.is_empty()),
                    "{has_selection} {block} {read_only}: an empty group"
                );
                let flat: Vec<ContextAction> = groups.iter().flatten().copied().collect();
                assert_eq!(flat, context_actions(has_selection, block, read_only));
                let unique: std::collections::HashSet<ContextAction> =
                    flat.iter().copied().collect();
                assert_eq!(
                    unique.len(),
                    flat.len(),
                    "{has_selection} {block} {read_only}: duplicate action"
                );
            }
        }
    }
}

#[test]
fn context_state_actions_match_the_bool_form() {
    for has_selection in [false, true] {
        for block in [false, true] {
            for read_only in [false, true] {
                let state = ContextState {
                    has_selection,
                    block,
                    read_only,
                };
                assert_eq!(
                    state.actions(),
                    context_actions(has_selection, block, read_only)
                );
            }
        }
    }
}

#[test]
fn context_action_labels_and_shortcut_hints() {
    let mut labels = std::collections::HashSet::new();
    for action in ContextAction::ALL {
        assert!(!action.label().is_empty());
        assert!(
            labels.insert(action.label()),
            "duplicate label {:?}",
            action.label()
        );
        let hint = action.shortcut_hint();
        assert!(
            hint.is_empty() || hint == "Esc" || hint.contains('+'),
            "{}: {hint:?}",
            action.label()
        );
    }
    assert_eq!(ContextAction::Cut.shortcut_hint(), "Ctrl+X");
    assert_eq!(ContextAction::CopyHex.shortcut_hint(), "Ctrl+C");
    assert_eq!(ContextAction::CopyText.shortcut_hint(), "Ctrl+Shift+C");
    assert_eq!(ContextAction::Paste.shortcut_hint(), "Ctrl+V");
    assert_eq!(ContextAction::SelectAll.shortcut_hint(), "Ctrl+A");
    assert_eq!(ContextAction::GoToOffset.shortcut_hint(), "Ctrl+G");
    assert_eq!(ContextAction::ClearBlock.shortcut_hint(), "Esc");
    assert_eq!(ContextAction::Disassemble.shortcut_hint(), "");
}

#[test]
fn context_menu_draws_every_enabled_action_once() {
    let ctx = egui::Context::default();
    let state = ContextState {
        has_selection: true,
        block: true,
        read_only: false,
    };
    let mut chosen = None;
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(800.0, 600.0),
        )),
        ..Default::default()
    };
    let mut output = ctx.run_ui(input, |ui| {
        chosen = context_menu(ui, state);
    });
    output.textures_delta.clear();
    let mut texts = Vec::new();
    for clipped in &output.shapes {
        collect_texts(&clipped.shape, &mut texts);
    }
    for action in state.actions() {
        let count = texts
            .iter()
            .filter(|(text, _)| text.starts_with(action.label()))
            .count();
        assert_eq!(count, 1, "{} is drawn {count} times", action.label());
    }
    assert_eq!(chosen, None, "nothing was clicked");
}

#[test]
fn secondary_click_opens_the_menu_and_choosing_returns_the_action() {
    let mut tab = Tab::new(Document::from_bytes((0u8..16).collect()));
    // A linear selection keeps copy enabled however the right click lands.
    tab.anchor = Some(0);
    tab.cursor = 1;
    let settings = ViewSettings {
        bytes_per_row: 4,
        ..Default::default()
    };
    let ctx = egui::Context::default();

    // Find the cell showing byte 0x0A, which no column header repeats.
    let (action, texts) = run_view_frame(&ctx, &mut tab, &settings, Vec::new());
    assert_eq!(action, None);
    let cell = text_center(&texts, "0A").expect("byte 0A is drawn");

    // A right click only opens the menu.
    run_view_frame(
        &ctx,
        &mut tab,
        &settings,
        vec![egui::Event::PointerMoved(cell)],
    );
    run_view_frame(
        &ctx,
        &mut tab,
        &settings,
        vec![pointer_button(cell, egui::PointerButton::Secondary, true)],
    );
    let (action, _) = run_view_frame(
        &ctx,
        &mut tab,
        &settings,
        vec![pointer_button(cell, egui::PointerButton::Secondary, false)],
    );
    assert_eq!(action, None);

    // The open menu offers the actions; click "Copy as hex".
    let (action, texts) = run_view_frame(&ctx, &mut tab, &settings, Vec::new());
    assert_eq!(action, None);
    let item = texts
        .iter()
        .find(|(text, _)| text.starts_with(ContextAction::CopyHex.label()))
        .map(|(_, rect)| rect.center())
        .expect("the menu is open");
    run_view_frame(
        &ctx,
        &mut tab,
        &settings,
        vec![egui::Event::PointerMoved(item)],
    );
    run_view_frame(
        &ctx,
        &mut tab,
        &settings,
        vec![pointer_button(item, egui::PointerButton::Primary, true)],
    );
    let (action, _) = run_view_frame(
        &ctx,
        &mut tab,
        &settings,
        vec![pointer_button(item, egui::PointerButton::Primary, false)],
    );
    assert_eq!(action, Some(ContextAction::CopyHex));
}

// ----- rendering ----------------------------------------------------------

/// Text, lines and fills painted in one headless frame.
#[derive(Default)]
struct Painted {
    texts: Vec<(String, egui::Color32)>,
    lines: Vec<egui::Stroke>,
}

impl Painted {
    fn collect(&mut self, shape: &egui::Shape) {
        match shape {
            egui::Shape::Vec(shapes) => shapes.iter().for_each(|shape| self.collect(shape)),
            egui::Shape::Text(text) => {
                let color = text
                    .galley
                    .job
                    .sections
                    .first()
                    .map(|section| section.format.color)
                    .filter(|&color| color != egui::Color32::PLACEHOLDER)
                    .unwrap_or(text.fallback_color);
                self.texts.push((text.galley.text().to_owned(), color));
            }
            egui::Shape::LineSegment { stroke, .. } => self.lines.push(*stroke),
            _ => {}
        }
    }

    fn color_of(&self, text: &str) -> Option<egui::Color32> {
        self.texts
            .iter()
            .find(|(shown, _)| shown == text)
            .map(|(_, color)| *color)
    }
}

/// Every piece of text painted in `shape`, with where it landed.
fn collect_texts(shape: &egui::Shape, texts: &mut Vec<(String, egui::Rect)>) {
    match shape {
        egui::Shape::Vec(shapes) => shapes.iter().for_each(|shape| collect_texts(shape, texts)),
        egui::Shape::Text(text) => texts.push((
            text.galley.text().to_owned(),
            text.galley.rect.translate(text.pos.to_vec2()),
        )),
        _ => {}
    }
}

fn text_center(texts: &[(String, egui::Rect)], text: &str) -> Option<egui::Pos2> {
    texts
        .iter()
        .find(|(shown, _)| shown == text)
        .map(|(_, rect)| rect.center())
}

fn pointer_button(pos: egui::Pos2, button: egui::PointerButton, pressed: bool) -> egui::Event {
    egui::Event::PointerButton {
        pos,
        button,
        pressed,
        modifiers: egui::Modifiers::NONE,
    }
}

/// One frame of the hex view with its context menu, returning the chosen
/// action and the painted text.
fn run_view_frame(
    ctx: &egui::Context,
    tab: &mut Tab,
    settings: &ViewSettings,
    events: Vec<egui::Event>,
) -> (Option<ContextAction>, Vec<(String, egui::Rect)>) {
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(800.0, 600.0),
        )),
        events,
        ..Default::default()
    };
    let mut action = None;
    let mut output = ctx.run_ui(input, |ui| {
        action = draw_with_context_menu(ui, tab, settings, None);
    });
    output.textures_delta.clear();
    let mut texts = Vec::new();
    for clipped in &output.shapes {
        collect_texts(&clipped.shape, &mut texts);
    }
    (action, texts)
}

/// Draw `tab` three times headlessly, as the app does once sizes settle, and
/// keep the last frame's shapes.
fn paint(
    tab: &mut Tab,
    settings: &ViewSettings,
    block: Option<&BlockSelection>,
) -> (egui::Context, Painted) {
    let ctx = egui::Context::default();
    let mut painted = Painted::default();
    for _ in 0..3 {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(800.0, 600.0),
            )),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| match block {
            Some(block) => draw_with_block(ui, tab, settings, Some(block)),
            None => draw(ui, tab, settings),
        });
        output.textures_delta.clear();
        painted = Painted::default();
        for clipped in &output.shapes {
            painted.collect(&clipped.shape);
        }
    }
    (ctx, painted)
}

#[test]
fn a_block_cell_is_highlighted_and_outlined() {
    let mut tab = Tab::new(Document::from_bytes(vec![0x11, 0x22, 0x33, 0x44, 0x55]));
    let settings = ViewSettings {
        bytes_per_row: 4,
        ..Default::default()
    };
    let block = BlockSelection {
        anchor_row: 0,
        anchor_col: 1,
        cursor_row: 0,
        cursor_col: 2,
    };
    let (ctx, painted) = paint(&mut tab, &settings, Some(&block));
    let text = block_cell_colors(&ctx.global_style().visuals)
        .text
        .expect("block cells have a text colour");

    // Hex "22" and "33" are in the block; "44" is outside it.
    assert_eq!(painted.color_of("22"), Some(text));
    assert_eq!(painted.color_of("33"), Some(text));
    assert_ne!(painted.color_of("44"), Some(text));
    // The outline is painted in the block's colour.
    assert!(
        painted.lines.iter().any(|stroke| stroke.color == text),
        "no block outline among {} line(s)",
        painted.lines.len()
    );
}

#[test]
fn without_a_block_nothing_is_block_coloured() {
    let mut tab = Tab::new(Document::from_bytes(vec![0x11, 0x22, 0x33, 0x44, 0x55]));
    let settings = ViewSettings {
        bytes_per_row: 4,
        ..Default::default()
    };
    let (ctx, painted) = paint(&mut tab, &settings, None);
    let text = block_cell_colors(&ctx.global_style().visuals)
        .text
        .expect("block cells have a text colour");
    assert!(!painted.texts.iter().any(|(_, color)| *color == text));
    assert!(!painted.lines.iter().any(|stroke| stroke.color == text));
}

#[test]
fn a_block_over_a_ragged_last_row_draws_without_panicking() {
    let mut tab = Tab::new(Document::from_bytes(vec![1, 2, 3, 4, 5]));
    let settings = ViewSettings {
        bytes_per_row: 4,
        ..Default::default()
    };
    let block = BlockSelection {
        anchor_row: 0,
        anchor_col: 2,
        cursor_row: 3,
        cursor_col: 9,
    };
    let (_, painted) = paint(&mut tab, &settings, Some(&block));
    assert!(!painted.texts.is_empty());
}
