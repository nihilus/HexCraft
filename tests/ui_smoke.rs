//! Headless smoke tests: drive the real egui UI code with no window, and make
//! sure every screen and dialog draws without panicking.

use eframe::egui;
use hexcraft::app::{HexCraftApp, ViewSettings};

fn run_frames(app: &mut HexCraftApp, frames: usize) {
    let ctx = egui::Context::default();
    for _ in 0..frames {
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.draw(ui));
        // The headless test never uploads textures, so release them explicitly.
        output.textures_delta.clear();
    }
}

fn sample_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

#[test]
fn draws_an_empty_document() {
    let mut app = HexCraftApp::default();
    run_frames(&mut app, 3);
}

#[test]
fn draws_a_document_with_selection_and_cursor() {
    let mut app = HexCraftApp::default();
    app.new_document(sample_bytes(4096));
    if let Some(tab) = app.active_tab_mut() {
        tab.select_all();
        tab.cursor = 1234;
        tab.anchor = Some(100);
    }
    run_frames(&mut app, 3);
}

#[test]
fn draws_every_dialog() {
    let mut app = HexCraftApp::default();
    app.new_document(sample_bytes(1024));
    app.dialogs.find = true;
    app.dialogs.goto = true;
    app.dialogs.fill = true;
    app.dialogs.new_file = true;
    app.dialogs.checksums = true;
    app.dialogs.template = true;
    app.dialogs.winhex_script = true;
    app.dialogs.compare = true;
    app.dialogs.conversions = true;
    app.dialogs.bookmarks = true;
    app.dialogs.inspector = true;
    app.dialogs.about = true;
    app.dialogs.shortcuts = true;
    app.dialogs.forensics = true;
    app.dialogs.analyze = true;
    app.dialogs.parser_tree = true;
    app.dialogs.indexed_search = true;
    app.dialogs.manual = true;
    app.dialogs.convert_image = true;
    app.dialogs.portable = true;
    app.dialogs.disassembly = true;
    app.dialogs.ocr = true;
    app.dialogs.video_frames = true;
    app.dialogs.remote = true;
    app.dialogs.memory = true;
    app.dialogs.recovery = true;
    app.dialogs.workflow = true;
    app.dialogs.ingest = true;
    app.dialogs.log_viewer = true;
    app.dialogs.unlock = true;
    app.dialogs.block = true;
    app.dialogs.histogram = true;
    app.dialogs.processor = true;
    app.dialogs.print = true;
    app.dialogs.file_analysis = true;
    app.dialogs.case = true;
    app.dialogs.gallery = true;
    app.dialogs.case_report = true;
    app.dialogs.modify = true;
    app.dialogs.select_block = true;
    app.refresh_file_analysis();
    run_frames(&mut app, 3);
}

#[test]
fn draws_parser_tree_and_indexed_search_with_content() {
    let mut app = HexCraftApp::default();
    app.new_document(b"alpha beta gamma\nalpha delta beta\n".to_vec());
    app.refresh_parser_tree();
    app.indexed_query = "alpha beta".into();
    app.run_indexed_search();
    assert!(!app.indexed_hits.is_empty(), "{}", app.indexed_message);
    app.hit_filter.term = "alpha".into();
    app.hit_filter.min_score = "0".into();
    app.dialogs.parser_tree = true;
    app.dialogs.indexed_search = true;
    run_frames(&mut app, 3);
}

fn collect_elided(shape: &egui::Shape, out: &mut Vec<String>) {
    match shape {
        egui::Shape::Vec(shapes) => shapes.iter().for_each(|shape| collect_elided(shape, out)),
        egui::Shape::Text(text) if text.galley.elided => out.push(text.galley.text().to_owned()),
        _ => {}
    }
}

/// A field in a grid column can be squeezed until its hint reads "fil…".
#[test]
fn no_dialog_clips_its_text() {
    let dialogs: [(&str, fn(&mut HexCraftApp)); 18] = [
        ("find", |app| app.dialogs.find = true),
        ("goto", |app| app.dialogs.goto = true),
        ("fill", |app| app.dialogs.fill = true),
        ("new file", |app| app.dialogs.new_file = true),
        ("checksums", |app| app.dialogs.checksums = true),
        ("template", |app| app.dialogs.template = true),
        ("compare", |app| app.dialogs.compare = true),
        ("conversions", |app| app.dialogs.conversions = true),
        ("bookmarks", |app| app.dialogs.bookmarks = true),
        ("forensics", |app| app.dialogs.forensics = true),
        ("analyze", |app| app.dialogs.analyze = true),
        ("filesystem", |app| app.dialogs.filesystem = true),
        ("parser tree", |app| app.dialogs.parser_tree = true),
        ("indexed search", |app| app.dialogs.indexed_search = true),
        ("file analysis", |app| app.dialogs.file_analysis = true),
        ("case", |app| app.dialogs.case = true),
        ("gallery", |app| app.dialogs.gallery = true),
        ("case report", |app| app.dialogs.case_report = true),
    ];
    let mut clipped = Vec::new();
    for (name, open) in dialogs {
        let mut app = HexCraftApp::default();
        app.case = Some(hexcraft::case::Case::new("Case", "tester", 1_700_000_000));
        app.new_document(sample_bytes(1024));
        open(&mut app);
        let ctx = egui::Context::default();
        let mut elided = Vec::new();
        for _ in 0..4 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 800.0),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| app.draw(ui));
            output.textures_delta.clear();
            elided.clear();
            for clipped_shape in &output.shapes {
                collect_elided(&clipped_shape.shape, &mut elided);
            }
        }
        if !elided.is_empty() {
            clipped.push((name, elided));
        }
    }
    assert!(clipped.is_empty(), "{clipped:#?}");
}

#[test]
fn draws_the_case_tree_panel() {
    let mut app = HexCraftApp::default();
    let mut case = hexcraft::case::Case::new("Tree case", "tester", 1_700_000_000);
    case.add_event(hexcraft::case::TimelineEvent::new(
        1_700_000_100,
        "filesystem",
        hexcraft::case::EventKind::Modified,
        "C:\\a.txt",
        "written at 0x10",
    ));
    app.case = Some(case);
    app.dialogs.case_tree = true;
    app.dialogs.inspector = true;
    run_frames(&mut app, 3);
}

#[test]
fn draws_all_view_configurations() {
    let mut app = HexCraftApp::default();
    app.new_document(sample_bytes(300));
    for bytes_per_row in [8, 16, 32, 64, 256] {
        for group_size in [1, 2, 4, 8] {
            app.settings = ViewSettings {
                bytes_per_row,
                group_size,
                reverse_groups: group_size > 1,
                show_ascii: group_size != 4,
                ..ViewSettings::default()
            };
            run_frames(&mut app, 1);
        }
    }
}

#[test]
fn draws_multiple_tabs_and_switches() {
    let mut app = HexCraftApp::default();
    app.new_document(sample_bytes(64));
    app.new_document(sample_bytes(128));
    app.active = 0;
    run_frames(&mut app, 2);
    app.active = 2;
    run_frames(&mut app, 2);
}

#[test]
fn draws_close_and_quit_prompts() {
    let mut app = HexCraftApp::default();
    app.new_document(sample_bytes(32));
    if let Some(tab) = app.active_tab_mut() {
        tab.doc.overwrite(0, &[0xFF]);
    }
    app.pending_close = Some(0);
    run_frames(&mut app, 2);
    app.pending_close = None;
    app.pending_quit = true;
    run_frames(&mut app, 2);
}

#[test]
fn draws_after_editing_and_undo() {
    let mut app = HexCraftApp::default();
    app.new_document(sample_bytes(256));
    let charset = app.settings.charset;
    if let Some(tab) = app.active_tab_mut() {
        tab.type_hex_digit(0xA);
        tab.type_hex_digit(0xB);
        tab.insert_mode = true;
        tab.type_text("hello", charset).unwrap();
    }
    app.undo();
    app.redo();
    run_frames(&mut app, 2);
}

#[test]
fn draws_a_read_only_device_like_document() {
    let mut app = HexCraftApp::default();
    let mut doc = hexcraft::document::Document::from_bytes(sample_bytes(512));
    doc.set_read_only(true);
    app.tabs.push(hexcraft::app::Tab::new(doc));
    app.active = app.tabs.len() - 1;
    run_frames(&mut app, 2);
}

#[test]
fn draws_in_dark_light_and_system_themes() {
    for theme in [
        eframe::egui::ThemePreference::System,
        eframe::egui::ThemePreference::Dark,
        eframe::egui::ThemePreference::Light,
    ] {
        let mut app = HexCraftApp::default();
        app.theme = theme;
        run_frames(&mut app, 2);
    }
}

#[test]
fn draws_themed_dialogs_in_light_and_dark() {
    for theme in [
        eframe::egui::ThemePreference::Light,
        eframe::egui::ThemePreference::Dark,
    ] {
        let mut app = HexCraftApp::default();
        app.new_document(sample_bytes(2048));
        app.theme = theme;
        app.dialogs.forensics = true;
        app.dialogs.case = true;
        app.dialogs.filesystem = true;
        app.dialogs.parser_tree = true;
        app.dialogs.indexed_search = true;
        app.dialogs.template = true;
        app.dialogs.file_analysis = true;
        app.dialogs.inspector = true;
        app.dialogs.case_tree = true;
        app.refresh_file_analysis();
        run_frames(&mut app, 2);
    }
}

#[test]
fn draws_ocr_and_video_dialogs() {
    let mut app = HexCraftApp::default();
    app.dialogs.ocr = true;
    app.dialogs.video_frames = true;
    app.ocr_message = "Tesseract was not found".into();
    app.video_frames = hexcraft::app::video_frame_rows("/tmp/frames", 0.0, 25.0, 3);
    app.video_message = "Extracted 3 frame(s)".into();
    run_frames(&mut app, 2);
}

#[test]
fn draws_print_dialog_and_failure_modal() {
    let mut app = HexCraftApp::default();
    app.new_document(sample_bytes(64));
    app.dialogs.print = true;
    app.print_job_name = "test.bin".into();
    app.print_pdf = Some(b"%PDF-1.4 /Type /Page".to_vec());
    app.print_printers = vec!["printer-a".into(), "printer-b".into()];
    app.print_default = Some("printer-a".into());
    app.print_selected = Some("printer-a".into());
    run_frames(&mut app, 2);

    // The failure modal draws too.
    app.print_error = Some(hexcraft::app::print_failure_message("lp: no destination"));
    run_frames(&mut app, 2);
}

#[test]
fn draws_block_histogram_and_processor() {
    let mut app = HexCraftApp::default();
    app.new_document(sample_bytes(512));
    app.dialogs.block = true;
    app.block_mode = true;
    app.block_start = "0".into();
    app.block_end = "0x1F".into();
    app.block_columns = "16".into();
    app.block_message = "Block: fill done".into();
    app.dialogs.histogram = true;
    app.refresh_histogram();
    app.dialogs.processor = true;
    app.processor_chain = vec![hexcraft::transform::Operation::HexEncode];
    app.processor_preview = Some(b"DE AD BE EF".to_vec());
    app.processor_message = "4 → 11 byte(s)".into();
    app.processor_graph_text = "as saved".into();
    run_frames(&mut app, 2);
}

#[test]
fn draws_unlock_dialog() {
    let mut app = HexCraftApp::default();
    app.new_document(sample_bytes(64));
    app.dialogs.unlock = true;
    app.unlock_password = "secret".into();
    app.unlock_password_list = "one\ntwo\n".into();
    app.unlock_message = "No password worked: bad header".into();
    run_frames(&mut app, 2);
}

#[test]
fn draws_log_viewer() {
    let mut app = HexCraftApp::default();
    app.dialogs.log_viewer = true;
    app.log_kind = 2;
    app.log_path = "/tmp/capture.pcap".into();
    app.log_message = "PCAP: 2 row(s)".into();
    app.log_rows = vec![hexcraft::app::LogRow {
        time: "2026-12-23 08:00:00 UTC".into(),
        source: "flow".into(),
        text: "10.0.0.1 → 10.0.0.2 UDP · 3 packet(s), 240 bytes".into(),
    }];
    run_frames(&mut app, 2);
}

#[test]
fn draws_ingest_runner() {
    let mut app = HexCraftApp::default();
    app.dialogs.ingest = true;
    app.ingest_path = "/evidence".into();
    app.ingest_message = "Ingesting 2 item(s)…".into();
    app.ingest_running = true;
    if let Ok(mut value) = app.ingest_progress.lock() {
        *value = 0.5;
    }
    app.ingest_records = vec!["file-type PNG image (image/png)".into()];
    run_frames(&mut app, 2);
}

#[test]
fn draws_case_workflow_dialog() {
    let mut app = HexCraftApp::default();
    app.dialogs.workflow = true;
    app.workflow_hashset_path = "/tmp/known.txt".into();
    app.workflow_hash_results = vec!["E-1: known (1 hash(es))".into()];
    app.workflow_sigma_results = vec!["Suspicious key [high] abc → HKLM\\X".into()];
    app.workflow_yara_results = vec!["E-1: rule at 0x10".into()];
    app.workflow_message = "hash set: 1 entr(ies) · sigma: 1 match(es)".into();
    run_frames(&mut app, 2);
}

#[test]
fn draws_remote_and_memory_dialogs() {
    let mut app = HexCraftApp::default();
    app.dialogs.remote = true;
    app.remote_host = "127.0.0.1".into();
    app.remote_exports = vec!["disk".into(), "memory".into()];
    app.remote_export = "disk".into();
    app.remote_message = "2 export(s)".into();
    app.dialogs.memory = true;
    app.memory_processes = vec![hexcraft::app::MemoryRow {
        name: "ghost (pid 666) · hidden".into(),
        detail: "ppid 4 · confidence 70%".into(),
        offset: Some(0x2000),
    }];
    app.memory_modules = vec![hexcraft::app::MemoryRow {
        name: "ntoskrnl.exe".into(),
        detail: "base 0x1000 · 8388608 bytes".into(),
        offset: None,
    }];
    app.memory_message = "1 process(es), 1 hidden, 1 module(s)".into();
    run_frames(&mut app, 2);
}

#[test]
fn draws_disassembly_and_c_template() {
    let mut app = HexCraftApp::default();
    app.new_document(vec![0x55, 0x48, 0x89, 0xE5, 0x90, 0xC3]);
    app.dialogs.disassembly = true;
    app.disasm_arch = 0;
    app.dialogs.template = true;
    app.template_c_mode = true;
    app.template_source = "u8 magic;\nu16le version;".into();
    app.apply_c_template();
    run_frames(&mut app, 2);
}

#[test]
fn runs_a_winhex_script_against_the_document() {
    let mut app = HexCraftApp::default();
    app.new_document(b"0123456789".to_vec());
    app.dialogs.winhex_script = true;
    app.winhex_script_source =
        "template \"t\"\nbegin\n    goto 1\n    write 0x4142\n    message \"done\"\nend\n".into();
    app.run_winhex_script();
    assert!(
        app.winhex_script_error.is_none(),
        "{:?}",
        app.winhex_script_error
    );
    assert_eq!(app.active_tab().unwrap().doc.bytes(), b"0AB3456789");
    let result = app.winhex_script_result.as_ref().expect("script result");
    assert_eq!(result.outcome.edits.len(), 1);
    assert_eq!(result.outcome.messages, ["done"]);
    assert!(app.status.contains("1 edit(s) applied"), "{}", app.status);
    run_frames(&mut app, 2);
}

#[test]
fn winhex_script_loads_from_a_file() {
    let path =
        std::env::temp_dir().join(format!("hexcraft-winhex-script-{}.tpl", std::process::id()));
    std::fs::write(&path, "template \"t\"\nbegin\n    insert \"XYZ\"\nend\n").unwrap();

    let mut app = HexCraftApp::default();
    app.new_document(b"0123".to_vec());
    app.dialogs.winhex_script = true;
    app.load_winhex_script_file(&path);
    assert!(
        app.winhex_script_error.is_none(),
        "{:?}",
        app.winhex_script_error
    );
    assert!(app.winhex_script_source.contains("insert \"XYZ\""));
    app.run_winhex_script();
    assert_eq!(app.active_tab().unwrap().doc.bytes(), b"XYZ0123");
    run_frames(&mut app, 2);
    let _ = std::fs::remove_file(path);
}

#[test]
fn winhex_script_errors_do_not_change_the_document() {
    let mut app = HexCraftApp::default();
    app.new_document(b"0123".to_vec());

    // A missing script file is reported, not panicked on.
    let missing = std::env::temp_dir().join(format!(
        "hexcraft-winhex-missing-{}.tpl",
        std::process::id()
    ));
    app.load_winhex_script_file(&missing);
    assert!(
        app.winhex_script_error
            .as_deref()
            .is_some_and(|error| error.contains("Cannot read script")),
        "{:?}",
        app.winhex_script_error
    );

    // Malformed source: the parse error surfaces and nothing is edited.
    app.winhex_script_source = "this is not a script".into();
    app.run_winhex_script();
    assert!(app.winhex_script_error.is_some());
    assert_eq!(app.active_tab().unwrap().doc.bytes(), b"0123");

    // A script that errors while running is recorded and applies nothing.
    app.winhex_script_source = "template \"t\"\nbegin\n    block 5 2\nend\n".into();
    app.run_winhex_script();
    let result = app.winhex_script_result.as_ref().expect("script result");
    assert!(!result.evaluation.errors.is_empty());
    assert_eq!(app.active_tab().unwrap().doc.bytes(), b"0123");

    // A read-only document is refused before anything is applied.
    app.active_tab_mut().unwrap().doc.set_read_only(true);
    app.winhex_script_source = "template \"t\"\nbegin\n    write 0x41\nend\n".into();
    app.run_winhex_script();
    assert_eq!(app.active_tab().unwrap().doc.bytes(), b"0123");
    assert!(
        app.winhex_script_error
            .as_deref()
            .is_some_and(|error| error.contains("read-only")),
        "{:?}",
        app.winhex_script_error
    );
    assert!(app.status.contains("read-only"), "{}", app.status);

    app.dialogs.winhex_script = true;
    run_frames(&mut app, 2);
}

#[test]
fn draws_the_user_manual_with_and_without_a_query() {
    let mut app = HexCraftApp::default();
    app.dialogs.manual = true;
    run_frames(&mut app, 2);

    app.manual_query = "NTFS".into();
    run_frames(&mut app, 2);

    app.manual_query = "no such feature".into();
    run_frames(&mut app, 2);
}

#[test]
fn draws_help_panels_in_both_themes() {
    for theme in [
        eframe::egui::ThemePreference::Light,
        eframe::egui::ThemePreference::Dark,
    ] {
        let mut app = HexCraftApp::default();
        app.theme = theme;
        app.dialogs.getting_started = true;
        app.dialogs.shortcuts = true;
        app.dialogs.about = true;
        run_frames(&mut app, 2);
    }
}

#[test]
fn draws_the_status_bar_states() {
    // No document open.
    let mut app = HexCraftApp::default();
    app.tabs.clear();
    run_frames(&mut app, 2);

    // Read-only, modified, selected, insert mode and an encoding.
    let mut app = HexCraftApp::default();
    app.new_document(sample_bytes(128));
    app.settings.charset = hexcraft::encoding::TextEncoding::Utf16Le;
    if let Some(tab) = app.active_tab_mut() {
        tab.doc.overwrite(0, &[0xFF]);
        tab.doc.set_read_only(true);
        tab.select_all();
        tab.insert_mode = true;
    }
    run_frames(&mut app, 2);
}

#[test]
fn draws_device_limits_and_sector_labels() {
    for limit in hexcraft::app::DEVICE_LIMIT_CHOICES {
        let mut app = HexCraftApp::default();
        app.device_limit = limit;
        let mut doc = hexcraft::document::Document::from_bytes(sample_bytes(64));
        doc.set_read_only(true);
        let mut tab = hexcraft::app::Tab::new(doc);
        tab.write_locked = true;
        tab.sector_sizes = Some((8192, 8192));
        app.tabs.push(tab);
        app.active = app.tabs.len() - 1;
        run_frames(&mut app, 1);
    }
}

fn press_key(app: &mut HexCraftApp, key: egui::Key) {
    let ctx = egui::Context::default();
    let input = egui::RawInput {
        events: vec![egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }],
        ..Default::default()
    };
    let mut output = ctx.run_ui(input, |ui| app.draw(ui));
    output.textures_delta.clear();
}

#[test]
fn escape_closes_dialogs_and_keeps_the_inspector() {
    let mut app = HexCraftApp::default();
    app.new_document(sample_bytes(64));
    app.dialogs.find = true;
    app.dialogs.goto = true;
    app.dialogs.winhex_script = true;
    app.dialogs.inspector = true;

    press_key(&mut app, egui::Key::Escape);
    assert!(!app.dialogs.find);
    assert!(!app.dialogs.goto);
    assert!(!app.dialogs.winhex_script);
    assert!(app.dialogs.inspector);
}

#[derive(Debug)]
struct TestDroppedFile(std::path::PathBuf);

impl egui::DroppedFile for TestDroppedFile {
    fn path(&self) -> &std::path::Path {
        &self.0
    }

    fn bytes(&self) -> Result<Vec<u8>, String> {
        std::fs::read(&self.0).map_err(|error| error.to_string())
    }
}

#[test]
fn dropped_files_open_in_tabs() {
    let path = std::env::temp_dir().join(format!("hexcraft-drop-{}.bin", std::process::id()));
    std::fs::write(&path, [1u8, 2, 3]).unwrap();

    let mut app = HexCraftApp::default();
    let ctx = egui::Context::default();
    let input = egui::RawInput {
        dropped_files: vec![std::sync::Arc::new(TestDroppedFile(path.clone()))],
        ..Default::default()
    };
    let mut output = ctx.run_ui(input, |ui| app.draw(ui));
    output.textures_delta.clear();

    assert_eq!(app.tabs.len(), 2, "the dropped file opened in a new tab");
    assert_eq!(app.tabs[1].doc.bytes(), [1, 2, 3]);
    let _ = std::fs::remove_file(path);
}

/// A minimal valid-shaped 1×1 PNG: signature, IHDR and IEND chunks.
fn minimal_png() -> Vec<u8> {
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&1u32.to_be_bytes());
    png.extend_from_slice(&1u32.to_be_bytes());
    png.extend_from_slice(&[8, 0, 0, 0, 0]);
    png.extend_from_slice(&[0u8; 4]);
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0u8; 4]);
    png
}

#[test]
fn case_and_gallery_dialogs_round() {
    let mut app = HexCraftApp::default();
    let png = minimal_png();
    let mut document = vec![0u8; 8];
    document.extend_from_slice(&png);
    document.extend_from_slice(&[0u8; 8]);
    app.new_document(document);

    let pid = std::process::id();
    let evidence_path = std::env::temp_dir().join(format!("hexcraft-ui-evidence-{pid}.bin"));
    let case_path = std::env::temp_dir().join(format!("hexcraft-ui-case-{pid}.hxc"));
    std::fs::write(&evidence_path, b"evidence").unwrap();

    let mut case = hexcraft::case::Case::new("UI case", "tester", 1_700_000_000);
    case.add_evidence(
        hexcraft::case::Evidence::from_file(
            "E-1",
            &evidence_path,
            hexcraft::case::EvidenceKind::File,
            1_700_000_000,
        )
        .unwrap(),
    );
    case.add_event(hexcraft::case::TimelineEvent::new(
        1_700_000_100,
        "filesystem",
        hexcraft::case::EventKind::Modified,
        "C:\\a.txt",
        "written",
    ));
    app.case = Some(case);
    app.case_path = case_path.display().to_string();

    // Saving and reopening keeps evidence and events.
    app.save_case();
    app.case = None;
    app.open_case();
    assert_eq!(app.case.as_ref().map(|case| case.evidence.len()), Some(1));
    assert_eq!(app.filtered_case_events().len(), 1);

    // A source filter that does not match hides the event.
    app.timeline_source_filter = "registry".into();
    assert!(app.filtered_case_events().is_empty());
    app.timeline_source_filter.clear();

    // The embedded PNG becomes one gallery item at offset 8.
    app.collect_gallery();
    assert_eq!(app.gallery_items.len(), 1);
    assert_eq!(app.gallery_items[0].offset, 8);

    app.dialogs.case = true;
    app.dialogs.gallery = true;
    app.dialogs.case_report = true;
    run_frames(&mut app, 3);

    let _ = std::fs::remove_file(&evidence_path);
    let _ = std::fs::remove_file(&case_path);
}

#[test]
fn draws_gallery_grid_selection_and_preview() {
    let mut app = HexCraftApp::default();
    let png = minimal_png();
    let mut document = vec![0u8; 8];
    document.extend_from_slice(&png);
    document.extend_from_slice(&png);
    app.new_document(document);
    app.collect_gallery();
    assert_eq!(app.gallery_items.len(), 2);

    app.gallery_selected = Some(1);
    app.gallery_jump = "0x10".into();
    app.dialogs.gallery = true;
    run_frames(&mut app, 3);
    assert!(app.gallery_preview(Some(1)).is_some());

    // A selection past the end is dropped when the gallery is recollected.
    app.gallery_selected = Some(99);
    app.collect_gallery();
    assert_eq!(app.gallery_selected, None);
}

#[test]
fn draws_gallery_preview_for_text_and_hex() {
    let mut app = HexCraftApp::default();
    app.new_document(b"plain text preview".to_vec());
    app.dialogs.gallery = true;
    run_frames(&mut app, 2);

    app.new_document(vec![0u8, 1, 2, 3, 0xFF, 0xFE]);
    run_frames(&mut app, 2);
}

#[test]
fn draws_calendar_heatmap() {
    let mut app = HexCraftApp::default();
    let mut case = hexcraft::case::Case::new("Calendar", "tester", 1_700_000_000);
    for day in 0..40i64 {
        case.add_event(hexcraft::case::TimelineEvent::new(
            1_700_000_000 + day * 86_400,
            "filesystem",
            hexcraft::case::EventKind::Modified,
            format!("C:\\file{day}.txt"),
            "written",
        ));
    }
    app.case = Some(case);
    app.dialogs.case = true;
    run_frames(&mut app, 3);
}

#[test]
fn choosing_a_theme_switches_the_context_theme() {
    let mut app = HexCraftApp::default();
    let ctx = egui::Context::default();
    // The theme is applied on the next frame, so two frames are needed.
    app.theme = egui::ThemePreference::Light;
    for _ in 0..2 {
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.draw(ui));
        output.textures_delta.clear();
    }
    assert_eq!(ctx.theme(), egui::Theme::Light);

    app.theme = egui::ThemePreference::Dark;
    for _ in 0..2 {
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.draw(ui));
        output.textures_delta.clear();
    }
    assert_eq!(ctx.theme(), egui::Theme::Dark);
}

/// Beyond the scroll area's `f32` precision the grid keeps its own top row.
#[test]
fn a_very_large_document_scrolls_to_the_cursor_row() {
    let rows = hexcraft::hex_view::SCROLL_AREA_ROWS_MAX + 10_000;
    let mut app = HexCraftApp::default();
    app.settings.bytes_per_row = 8;
    app.new_document(sample_bytes(rows * 8));
    let last = rows * 8 - 1;
    app.jump_to(last);
    run_frames(&mut app, 3);
    let top = app.tabs[app.active].top_row;
    // The headless window is tall; what matters is that the end is in view.
    assert!(top < rows && top + 2000 > rows, "top row {top} of {rows}");

    app.jump_to(0);
    run_frames(&mut app, 2);
    assert_eq!(app.tabs[app.active].top_row, 0);
}

#[test]
fn draws_a_file_opened_through_the_page_cache() {
    let path = std::env::temp_dir().join(format!("hexcraft-smoke-{}.bin", std::process::id()));
    std::fs::write(&path, sample_bytes(64 * 1024)).unwrap();
    let mut app = HexCraftApp::default();
    app.paged_file_bytes = 1024;
    app.open_path(path.clone());
    app.dialogs.inspector = true;
    app.dialogs.gallery = true;
    run_frames(&mut app, 3);
    assert!(app.active_tab().unwrap().doc.is_paged());
    std::fs::remove_file(path).unwrap();
}
