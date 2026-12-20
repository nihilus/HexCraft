//! Where the UI puts things: draw headlessly and read back the painted text
//! and boxes.

use eframe::egui;
use hexcraft::app::HexCraftApp;

/// One painted piece of text, with the colour it ends up in.
struct Text {
    text: String,
    rect: egui::Rect,
    color: egui::Color32,
}

#[derive(Default)]
struct Frame {
    texts: Vec<Text>,
    /// Rectangles with a visible fill or outline.
    boxes: Vec<egui::Rect>,
}

impl Frame {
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
                self.texts.push(Text {
                    text: text.galley.text().to_owned(),
                    rect: text.galley.rect.translate(text.pos.to_vec2()),
                    color,
                });
            }
            egui::Shape::Rect(rect)
                if rect.fill != egui::Color32::TRANSPARENT || !rect.stroke.is_empty() =>
            {
                self.boxes.push(rect.rect);
            }
            _ => {}
        }
    }

    /// Every place `text` is painted, top to bottom.
    fn find(&self, text: &str) -> Vec<&Text> {
        let mut found: Vec<&Text> = self.texts.iter().filter(|t| t.text == text).collect();
        found.sort_by(|a, b| a.rect.top().total_cmp(&b.rect.top()));
        found
    }

    fn one(&self, text: &str) -> &Text {
        let found = self.find(text);
        assert_eq!(found.len(), 1, "{text:?} is painted {} times", found.len());
        found[0]
    }

    /// A toolbar- or tab-sized box around all of `inside` and none of `outside`.
    fn box_around(&self, inside: &[&Text], outside: &[&Text]) -> Option<egui::Rect> {
        self.boxes.iter().copied().find(|rect| {
            rect.height() <= 40.0
                && inside.iter().all(|t| rect.contains(t.rect.center()))
                && !outside.iter().any(|t| rect.contains(t.rect.center()))
        })
    }
}

fn run(app: &mut HexCraftApp, ctx: &egui::Context, events: Vec<egui::Event>) -> Frame {
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 800.0),
        )),
        events,
        ..Default::default()
    };
    let mut output = ctx.run_ui(input, |ui| app.draw(ui));
    output.textures_delta.clear();
    let mut frame = Frame::default();
    for clipped in &output.shapes {
        frame.collect(&clipped.shape);
    }
    frame
}

/// The third frame of a new window, when sizes and the theme have settled.
fn settled(app: &mut HexCraftApp) -> (egui::Context, Frame) {
    let ctx = egui::Context::default();
    run(app, &ctx, Vec::new());
    run(app, &ctx, Vec::new());
    let frame = run(app, &ctx, Vec::new());
    (ctx, frame)
}

fn click(app: &mut HexCraftApp, ctx: &egui::Context, pos: egui::Pos2) -> Frame {
    let button = |pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    run(app, ctx, vec![egui::Event::PointerMoved(pos)]);
    run(app, ctx, vec![button(true)]);
    run(app, ctx, vec![button(false)]);
    run(app, ctx, Vec::new())
}

/// An app showing `bytes` alone, with the text column off unless asked for.
fn app_with(bytes: Vec<u8>, show_ascii: bool) -> HexCraftApp {
    let mut app = HexCraftApp::default();
    app.new_document(bytes);
    app.settings.show_ascii = show_ascii;
    app
}

/// Printable bytes whose hex digits cannot be mistaken for a column number.
fn letters(len: usize) -> Vec<u8> {
    (0..len).map(|i| 0x40 + (i % 0x40) as u8).collect()
}

/// The text of the cell that the header puts over column `column`.
fn assert_header_over(frame: &Frame, column: usize, byte: u8) {
    let header = frame.one(&format!("{column:02X}"));
    let cell = frame.find(&format!("{byte:02X}"))[0];
    assert!(
        (header.rect.left() - cell.rect.left()).abs() < 0.5,
        "column {column:02X} is at {} and its byte at {}",
        header.rect.left(),
        cell.rect.left()
    );
    assert!(header.rect.bottom() <= cell.rect.top());
}

#[test]
fn a_column_header_sits_over_the_bytes_it_numbers() {
    for (bytes_per_row, group_size, reverse) in
        [(16, 1, false), (8, 2, false), (32, 4, true), (24, 8, true)]
    {
        let mut app = app_with(letters(256), true);
        app.settings.bytes_per_row = bytes_per_row;
        app.settings.group_size = group_size;
        app.settings.reverse_groups = reverse;
        let (_, frame) = settled(&mut app);
        for column in 0..bytes_per_row {
            assert_header_over(&frame, column, 0x40 + column as u8);
        }
        // The offset and text columns are headed too.
        let first_row = frame.one("00000000").rect;
        let offset = frame.texts.iter().find(|t| t.text.trim_end() == "Offset");
        let offset = offset.expect("a header over the offsets").rect;
        assert!((offset.left() - first_row.left()).abs() < 0.5);
        assert!(offset.bottom() <= first_row.top());
        let charset = frame.find("UTF-8")[0].rect;
        assert!((charset.left() - frame.find("@")[0].rect.left()).abs() < 0.5);
        assert!(charset.bottom() <= first_row.top());
    }
}

#[test]
fn a_very_large_document_has_the_column_header_too() {
    let rows = hexcraft::hex_view::SCROLL_AREA_ROWS_MAX + 1;
    let mut app = app_with(letters(rows * 8), false);
    app.settings.bytes_per_row = 8;
    let (_, frame) = settled(&mut app);
    for column in 0..8 {
        assert_header_over(&frame, column, 0x40 + column as u8);
    }
}

#[test]
fn groups_of_eight_bytes_are_set_apart() {
    for group_size in [1, 2, 4, 8] {
        let mut app = app_with(letters(64), false);
        app.settings.group_size = group_size;
        app.settings.bytes_per_row = 24;
        let (_, frame) = settled(&mut app);
        let left = |column: u8| frame.find(&format!("{:02X}", 0x40 + column))[0].rect.left();
        // The step from column 3 to 4 is a group boundary for sizes 1, 2 and 4;
        // for size 8 the plain boundary is the group gap alone.
        let plain = left(4) - left(3) + if group_size == 8 { 4.0 } else { 0.0 };
        for edge in [8, 16] {
            let across = left(edge) - left(edge - 1);
            assert!(
                across > plain + 3.0,
                "group size {group_size}: {across} at {edge}, {plain} elsewhere"
            );
        }
    }
}

#[test]
fn zero_bytes_are_dimmed() {
    for theme in [egui::ThemePreference::Light, egui::ThemePreference::Dark] {
        // Byte 4 is changed to zero below; the cursor starts on byte 0.
        let mut app = app_with(vec![0x41, 0x00, 0x42, 0x43, 0x44, 0x00, 0x45], true);
        app.theme = theme;
        app.active_tab_mut().unwrap().doc.overwrite(4, &[0]);
        let (ctx, frame) = settled(&mut app);
        let visuals = ctx.global_style().visuals.clone();
        let weak = visuals.weak_text_color();
        let row = frame.one("42").rect.center().y;
        let in_row = |text: &str| -> Vec<egui::Color32> {
            let mut cells: Vec<&Text> = frame.find(text);
            cells.retain(|t| (t.rect.center().y - row).abs() < 1.0);
            cells.sort_by(|a, b| a.rect.left().total_cmp(&b.rect.left()));
            cells.iter().map(|t| t.color).collect()
        };
        let modified = hexcraft::hex_view::modified_text_color(&visuals);
        let zeros = in_row("00");
        assert_eq!(zeros, [weak, modified, weak], "{theme:?}");
        assert_eq!(in_row("."), [weak, modified, weak], "{theme:?}");
        assert_ne!(in_row("42"), [weak], "{theme:?}");
    }
}

#[test]
fn a_letter_decoded_at_a_zero_byte_is_not_dimmed() {
    let mut app = app_with(vec![0x00, 0x41, 0x00, 0x42], true);
    app.settings.charset = hexcraft::encoding::TextEncoding::Utf16Be;
    let (ctx, frame) = settled(&mut app);
    let weak = ctx.global_style().visuals.weak_text_color();
    assert_ne!(frame.one("B").color, weak);
}

#[test]
fn toolbar_actions_are_boxed_in_groups() {
    const GROUPS: [&[&str]; 5] = [
        &["Open", "Save"],
        &["Undo", "Redo"],
        &["Cut", "Copy", "Paste"],
        &["Find", "Go to"],
        &["INS", "Inspector", "Case tree"],
    ];
    for theme in [egui::ThemePreference::Light, egui::ThemePreference::Dark] {
        let mut app = HexCraftApp::default();
        app.theme = theme;
        let (_, frame) = settled(&mut app);
        // The status bar repeats "INS" lower down; the toolbar is on top.
        let labels = |group: &[&str]| -> Vec<&Text> {
            group.iter().map(|label| frame.find(label)[0]).collect()
        };
        for (index, group) in GROUPS.iter().enumerate() {
            let others: Vec<&Text> = GROUPS
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != index)
                .flat_map(|(_, other)| labels(other))
                .collect();
            assert!(
                frame.box_around(&labels(group), &others).is_some(),
                "{theme:?}: no box around {group:?} alone"
            );
        }
    }
}

/// Three tabs, the middle one with unsaved changes and the last one shown.
fn three_tabs() -> HexCraftApp {
    let mut app = HexCraftApp::default();
    app.new_document(b"unsaved".to_vec());
    app.new_document(Vec::new());
    app
}

/// The titles of the tab bar, left to right, and their close buttons.
fn tabs(frame: &Frame) -> (Vec<&Text>, Vec<&Text>) {
    let mut closes = frame.find("×");
    closes.sort_by(|a, b| a.rect.left().total_cmp(&b.rect.left()));
    let row = closes[0].rect.center().y;
    let mut titles: Vec<&Text> = frame
        .texts
        .iter()
        .filter(|t| t.text.ends_with("untitled") && (t.rect.center().y - row).abs() < 4.0)
        .collect();
    titles.sort_by(|a, b| a.rect.left().total_cmp(&b.rect.left()));
    (titles, closes)
}

#[test]
fn each_tab_holds_its_title_and_close_button() {
    for theme in [egui::ThemePreference::Light, egui::ThemePreference::Dark] {
        let mut app = three_tabs();
        app.theme = theme;
        let (_, frame) = settled(&mut app);
        let (titles, closes) = tabs(&frame);
        assert_eq!((titles.len(), closes.len()), (3, 3));
        for index in 0..3 {
            let others: Vec<&Text> = (0..3)
                .filter(|&other| other != index)
                .flat_map(|other| [titles[other], closes[other]])
                .collect();
            assert!(
                frame
                    .box_around(&[titles[index], closes[index]], &others)
                    .is_some(),
                "{theme:?}: tab {index} does not hold its close button"
            );
        }
    }
}

#[test]
fn clicking_a_tab_shows_it_and_its_close_button_closes_it() {
    let mut app = three_tabs();
    let (ctx, frame) = settled(&mut app);
    let first_title = tabs(&frame).0[0].rect.center();
    let frame = click(&mut app, &ctx, first_title);
    assert_eq!((app.active, app.tabs.len()), (0, 3));

    // Closing another tab keeps the one shown.
    let last_close = tabs(&frame).1[2].rect.center();
    let frame = click(&mut app, &ctx, last_close);
    assert_eq!((app.active, app.tabs.len()), (0, 2));

    // A changed document asks first and stays open.
    let changed_close = tabs(&frame).1[1].rect.center();
    click(&mut app, &ctx, changed_close);
    assert_eq!((app.pending_close, app.tabs.len()), (Some(1), 2));
}

#[test]
fn a_very_large_document_ends_above_the_status_bar() {
    let rows = hexcraft::hex_view::SCROLL_AREA_ROWS_MAX + 1;
    for show_ascii in [false, true] {
        let mut app = app_with(letters(rows * 8), show_ascii);
        app.settings.bytes_per_row = 8;
        let (ctx, frame) = settled(&mut app);
        let status = frame.one("OVR").rect.top();
        let offsets = |frame: &Frame| -> Vec<egui::Rect> {
            let is_offset =
                |t: &&Text| t.text.len() == 8 && t.text.bytes().all(|b| b.is_ascii_hexdigit());
            frame
                .texts
                .iter()
                .filter(is_offset)
                .map(|t| t.rect)
                .collect()
        };
        let bottom = offsets(&frame).iter().fold(0.0, |y, r| r.bottom().max(y));
        assert!(bottom <= status, "rows reach {bottom}, status at {status}");
        assert!(
            status - bottom < 60.0,
            "rows stop {} short",
            status - bottom
        );

        // The last row can be brought into view.
        app.jump_to(rows * 8 - 1);
        run(&mut app, &ctx, Vec::new());
        let frame = run(&mut app, &ctx, Vec::new());
        let last = frame.one(&format!("{:08X}", (rows - 1) * 8)).rect;
        assert!(last.bottom() <= status, "last row at {last:?}");
    }
}

/// The same row height places the rows of an ordinary document.
#[test]
fn jumping_to_a_row_puts_it_in_the_middle_of_the_view() {
    let mut app = app_with(letters(8 * 10_000), false);
    app.settings.bytes_per_row = 8;
    let (ctx, frame) = settled(&mut app);
    let top = frame.one("00000000").rect.top();
    let bottom = frame.one("OVR").rect.top();
    app.jump_to(8 * 5000);
    run(&mut app, &ctx, Vec::new());
    let frame = run(&mut app, &ctx, Vec::new());
    let row = frame.one(&format!("{:08X}", 8 * 5000)).rect.center().y;
    let middle = (top + bottom) / 2.0;
    assert!((row - middle).abs() < 25.0, "row at {row}, middle {middle}");
}
