//! Dialog windows: find/replace, go to, fill, new file, checksums,
//! templates, compare, conversions, bookmarks and the close prompts.

use crate::app::{
    ACQUIRE_MODES, BlockAction, CALENDAR_LEVELS, CASE_EVENT_KINDS, CONVERTIBLE_IMAGE_FORMATS,
    CalendarDay, ConversionMode, FindMode, HexCraftApp, HitFilter, HitFilterField, INGEST_MODULES,
    JOURNAL_SOURCE_CHOICES, JournalApplyMode, JournalRedoTarget, LOG_KINDS, MAX_GALLERY_THUMBS,
    ModifyKind, OCR_FORMATS, OCR_PAGE_SEG_MODES, PROCESSOR_PRESETS, ParserTreeNode, Preview,
    PreviewKind, SIGMA_LEVEL_CHOICES, Scope, UNLOCK_HASHES, WORKFLOW_HASH_ENTRY_ROWS,
    alternate_volume_rows, bmp_pixels, case_tree, class_percentages, device_limit_label,
    disassemble_at, disassembly_line, filter_hits, filter_recovery, gallery_columns,
    gallery_jump_target, indexed_hits_csv, ingest_progress_label, journal_apply_output_name,
    logical_hits_csv, ocr_rows, parse_offset, parse_timestamp_input, png_pixels,
    print_preview_label, processor_chain_label, processor_operation, psm_label, recovery_tree_rows,
    search_manual, set_clipboard, sqlite_property_lines, sqlite_rows_csv, sqlite_sample_rows,
    sqlite_table_lines, sqlite_value_display_label, tag_color, tag_text_color, template_rows,
    timeline_calendar, ui_colors, workflow_hash_entries, workflow_results_section,
};
use crate::compare::compare_readers;
use crate::encoding::{self, TextEncoding};
use crate::gallery::{Gallery, GalleryItem};
use crate::hashset::HashSetCategory;
use crate::inspector::format_unix_time;
use crate::search::NumberType;
use crate::template::{BUILTINS, Template};
use eframe::egui;
use std::path::Path;

/// Gap between tightly related dialog widgets.
const GAP_SMALL: f32 = 4.0;
/// Gap between dialog sections.
const GAP_LARGE: f32 = 12.0;

/// What the user chose in a close prompt.
enum CloseChoice {
    Save,
    Discard,
    Cancel,
}

impl HexCraftApp {
    /// Draw every open dialog. Call once per frame.
    pub fn dialogs(&mut self, ctx: &egui::Context) {
        self.find_window(ctx);
        self.goto_window(ctx);
        self.fill_window(ctx);
        self.modify_window(ctx);
        self.description_window(ctx);
        self.select_block_window(ctx);
        self.new_file_window(ctx);
        self.checksums_window(ctx);
        self.template_window(ctx);
        self.winhex_script_window(ctx);
        self.compare_window(ctx);
        self.conversions_window(ctx);
        self.bookmarks_window(ctx);
        self.forensics_window(ctx);
        self.analyze_window(ctx);
        self.filesystem_window(ctx);
        self.parser_tree_window(ctx);
        self.indexed_search_window(ctx);
        self.convert_image_window(ctx);
        self.portable_window(ctx);
        self.ocr_window(ctx);
        self.video_frames_window(ctx);
        self.remote_window(ctx);
        self.memory_window(ctx);
        self.log_viewer_window(ctx);
        self.volume_journals_window(ctx);
        self.unlock_window(ctx);
        self.block_window(ctx);
        self.histogram_window(ctx);
        self.processor_window(ctx);
        self.print_window(ctx);
        self.recovery_window(ctx);
        self.sqlite_explorer_window(ctx);
        self.workflow_window(ctx);
        self.ingest_window(ctx);
        self.file_analysis_window(ctx);
        self.case_window(ctx);
        self.gallery_window(ctx);
        self.case_report_window(ctx);
        self.about_window(ctx);
        self.getting_started_window(ctx);
        self.manual_window(ctx);
        self.shortcuts_window(ctx);
        self.close_prompt(ctx);
        self.quit_prompt(ctx);
    }

    fn find_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.find;
        let mut jump = None;
        egui::Window::new("Find / Replace")
            .open(&mut open)
            .resizable(true)
            .default_width(460.0)
            .show(ctx, |ui| {
                self.manual_link(ui, "Search and replace");
                egui::Grid::new("find_grid").num_columns(2).show(ui, |ui| {
                    ui.label("Find");
                    let input = if self.find.multi_term && self.find.mode != FindMode::Regex {
                        egui::TextEdit::multiline(&mut self.find.input)
                            .desired_rows(4)
                            .hint_text("one term per line")
                    } else {
                        egui::TextEdit::singleline(&mut self.find.input)
                            .hint_text("DE AD BE EF or text")
                    };
                    let input = ui.add(input.desired_width(320.0));
                    focus_on_open(ui, &input);
                    ui.end_row();
                    ui.label("Replace");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.find.replacement)
                            .desired_width(320.0)
                            .hint_text("replacement bytes or text"),
                    );
                    ui.end_row();
                });
                ui.horizontal(|ui| {
                    ui.radio_value(&mut self.find.mode, FindMode::Hex, "Hex");
                    ui.radio_value(&mut self.find.mode, FindMode::Text, "Text");
                    ui.radio_value(&mut self.find.mode, FindMode::Regex, "Regex");
                    ui.radio_value(&mut self.find.mode, FindMode::Number, "Number");
                    if self.find.mode == FindMode::Number {
                        egui::ComboBox::from_id_salt("find_number_type")
                            .selected_text(self.find.number_type.label())
                            .show_ui(ui, |ui| {
                                for kind in NumberType::ALL {
                                    ui.selectable_value(
                                        &mut self.find.number_type,
                                        kind,
                                        kind.label(),
                                    );
                                }
                            });
                        ui.checkbox(&mut self.find.big_endian, "Big-endian");
                    }
                    // A regular expression has its own alternation.
                    if self.find.mode != FindMode::Regex {
                        ui.checkbox(&mut self.find.multi_term, "One term per line")
                            .on_hover_text("Search for several terms at once");
                    }
                    ui.checkbox(&mut self.find.logical, "Inside containers")
                        .on_hover_text(
                            "Also search the decoded members of ZIP, OLE, PDF, TAR, \
                             gzip/zlib and EML containers",
                        );
                    if self.find.mode == FindMode::Text {
                        egui::ComboBox::from_id_salt("find_encoding")
                            .selected_text(self.find.encoding.label())
                            .show_ui(ui, |ui| {
                                for encoding in TextEncoding::ALL {
                                    ui.selectable_value(
                                        &mut self.find.encoding,
                                        encoding,
                                        encoding.label(),
                                    );
                                }
                            });
                        ui.checkbox(&mut self.find.case_insensitive, "Case-insensitive");
                    }
                    if self.find.mode == FindMode::Regex {
                        ui.label("(?i) (?s) (?m) for flags");
                    }
                });
                ui.horizontal(|ui| {
                    ui.radio_value(&mut self.find.backward, false, "Forward");
                    ui.radio_value(&mut self.find.backward, true, "Backward");
                    ui.checkbox(&mut self.find.wrap, "Wrap around");
                });
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Find next").clicked() {
                        let hit = self.find_next(None);
                        self.find.message = match hit {
                            Some(range) => format!("Match at 0x{:X}", range.start),
                            None => "Not found".into(),
                        };
                    }
                    if ui.button("Find previous").clicked() {
                        let hit = self.find_next(Some(true));
                        self.find.message = match hit {
                            Some(range) => format!("Match at 0x{:X}", range.start),
                            None => "Not found".into(),
                        };
                    }
                    if ui.button("Find all").clicked() {
                        self.find_all();
                        if self.find.logical {
                            self.run_logical_search();
                        }
                        self.find.message = self.status.clone();
                    }
                    if ui.button("Replace").clicked() {
                        self.replace();
                        self.find.message = self.status.clone();
                    }
                    if ui.button("Replace all").clicked() {
                        self.replace_all();
                        self.find.message = self.status.clone();
                    }
                });
                if !self.find.message.is_empty() {
                    ui.label(&self.find.message);
                }
                ui.separator();
                let hits = self
                    .active_tab()
                    .map(|tab| tab.search_hits.len())
                    .unwrap_or(0);
                ui.label(format!("{hits} match(es) highlighted"));
                if !self.logical_hits.is_empty() || !self.logical_message.is_empty() {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.strong("Container hits");
                        ui.label(&self.logical_message);
                        if ui
                            .add_enabled(
                                !self.logical_hits.is_empty(),
                                egui::Button::new("Export CSV…"),
                            )
                            .on_disabled_hover_text("No container hits to export")
                            .clicked()
                            && let Some(path) = rfd::FileDialog::new()
                                .add_filter("CSV hit list", &["csv"])
                                .save_file()
                        {
                            match std::fs::write(&path, logical_hits_csv(&self.logical_hits)) {
                                Ok(()) => self.set_status(format!(
                                    "Container hits saved to {}",
                                    path.display()
                                )),
                                Err(error) => self.set_status(format!("Export failed: {error}")),
                            }
                        }
                    });
                    egui::ScrollArea::vertical()
                        .id_salt("logical_hits")
                        .max_height(200.0)
                        .show(ui, |ui| {
                            egui::Grid::new("logical_grid")
                                .num_columns(5)
                                .striped(true)
                                .show(ui, |ui| {
                                    for header in ["Path", "Member", "Match", "Bytes", ""] {
                                        ui.strong(header);
                                    }
                                    ui.end_row();
                                    for row in &self.logical_hits {
                                        ui.label(&row.path);
                                        ui.monospace(format!("0x{:X}", row.member_offset));
                                        ui.monospace(format!("0x{:X}", row.match_offset));
                                        ui.monospace(&row.bytes);
                                        if ui
                                            .small_button("Jump")
                                            .on_hover_text(
                                                "Jump to the member offset in the container",
                                            )
                                            .clicked()
                                        {
                                            jump = Some(row.member_offset);
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                }
            });
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
        self.dialogs.find = open;
    }

    fn goto_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.goto;
        let mut close = false;
        egui::Window::new("Go to offset")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                self.manual_link(ui, "Search and replace");
                ui.label("Offset (hex, decimal, or +N / -N relative to the cursor):");
                let response = ui.add(
                    egui::TextEdit::singleline(&mut self.goto_input)
                        .desired_width(240.0)
                        .hint_text("0x100"),
                );
                focus_on_open(ui, &response);
                let base = self.active_tab().map(|tab| tab.cursor).unwrap_or(0);
                let valid = parse_offset(&self.goto_input, base).is_some();
                if !self.goto_input.trim().is_empty() && !valid {
                    ui.colored_label(
                        ui_colors(ui.visuals()).error,
                        "Not an offset: use 0x10, 16, or +5 / -5",
                    );
                }
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        // Right-to-left layout: Cancel first keeps it right
                        // of Go.
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui
                            .add_enabled(valid, egui::Button::new("Go"))
                            .on_disabled_hover_text("Enter a valid offset first")
                            .clicked()
                            || (enter && response.has_focus())
                        {
                            self.goto();
                            close = true;
                        }
                    });
                });
            });
        self.dialogs.goto = open && !close;
    }

    fn fill_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.fill;
        let mut close = false;
        egui::Window::new("Fill with pattern")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label("Hex pattern, repeated over the range:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.fill_input)
                        .desired_width(240.0)
                        .hint_text("00 FF"),
                );
                let has_selection = self.active_tab().is_some_and(|tab| tab.has_selection());
                ui.label(if has_selection {
                    "Target: the current selection"
                } else {
                    "Target: the whole file (no selection)"
                });
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        // Right-to-left layout: Cancel first keeps it right
                        // of Fill.
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui.button("Fill").clicked() {
                            self.fill_selection_or_file();
                            if !self.status.starts_with("Fill pattern") {
                                close = true;
                            }
                        }
                    });
                });
            });
        self.dialogs.fill = open && !close;
    }

    fn description_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.description;
        if let Some(description) = &self.description {
            egui::Window::new(description.kind)
                .id(egui::Id::unique("description"))
                .open(&mut open)
                .default_size([560.0, 420.0])
                .show(ctx, |ui| {
                    egui::ScrollArea::both()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(&description.text).monospace(),
                                )
                                .selectable(true)
                                .extend(),
                            );
                        });
                });
        }
        self.dialogs.description = open;
    }

    fn modify_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.modify;
        let mut close = false;
        egui::Window::new("Modify data")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                for kind in ModifyKind::ALL {
                    ui.radio_value(&mut self.modify_kind, kind, kind.label());
                }
                if let Some(hint) = self.modify_kind.input_hint() {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.modify_input)
                            .desired_width(240.0)
                            .hint_text(hint),
                    );
                }
                if self.modify_kind == ModifyKind::Add {
                    ui.horizontal(|ui| {
                        ui.label("Element bytes");
                        for width in [1, 2, 4] {
                            ui.radio_value(&mut self.modify_width, width, width.to_string());
                        }
                    });
                    ui.checkbox(&mut self.modify_signed, "Signed");
                    ui.checkbox(&mut self.modify_saturate, "Stop at the range limit");
                }
                let has_selection = self.active_tab().is_some_and(|tab| tab.has_selection());
                ui.label(if has_selection {
                    "Target: the current selection"
                } else {
                    "Target: the whole file (no selection)"
                });
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui.button("Apply").clicked() && self.modify_selection_or_file() {
                            close = true;
                        }
                    });
                });
            });
        self.dialogs.modify = open && !close;
    }

    fn select_block_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.select_block;
        let mut close = false;
        egui::Window::new("Select block")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                egui::Grid::new("select_block")
                    .num_columns(2)
                    .show(ui, |ui| {
                        ui.label("Start offset");
                        ui.text_edit_singleline(&mut self.select_start);
                        ui.end_row();
                        ui.label("End offset");
                        ui.text_edit_singleline(&mut self.select_end)
                            .on_hover_text("Included; +N counts from the start");
                        ui.end_row();
                    });
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui.button("Select").clicked() && self.select_block() {
                            close = true;
                        }
                    });
                });
            });
        self.dialogs.select_block = open && !close;
    }

    fn new_file_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.new_file;
        let mut close = false;
        egui::Window::new("New file")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                egui::Grid::new("new_file_grid")
                    .num_columns(2)
                    .show(ui, |ui| {
                        ui.label("Size (bytes)");
                        ui.add(egui::TextEdit::singleline(&mut self.new_size).desired_width(160.0));
                        ui.end_row();
                        ui.label("Fill pattern (hex)");
                        ui.add(egui::TextEdit::singleline(&mut self.new_fill).desired_width(160.0));
                        ui.end_row();
                    });
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        // Right-to-left layout: Cancel first keeps it right
                        // of Create.
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui.button("Create").clicked() {
                            let limit = crate::app::MAX_DEVICE_BYTES as usize;
                            match (
                                self.new_size.trim().parse::<usize>(),
                                encoding::parse_hex(&self.new_fill),
                            ) {
                                (Ok(size), Ok(pattern)) if !pattern.is_empty() && size <= limit => {
                                    let mut bytes: Vec<u8> = Vec::new();
                                    if bytes.try_reserve_exact(size).is_err() {
                                        self.set_status("Not enough memory for that file size");
                                        return;
                                    }
                                    bytes.extend((0..size).map(|i| pattern[i % pattern.len()]));
                                    self.new_document(bytes);
                                    close = true;
                                }
                                (Ok(size), Ok(pattern)) if !pattern.is_empty() && size > limit => {
                                    self.set_status(format!(
                                        "New files are limited to {limit} bytes"
                                    ));
                                }
                                _ => self.set_status("Size must be a number and the pattern hex"),
                            }
                        }
                    });
                });
            });
        self.dialogs.new_file = open && !close;
    }

    fn checksums_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.checksums;
        egui::Window::new("Checksums / hashes")
            .open(&mut open)
            .resizable(true)
            .default_width(520.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    self.manual_link(ui, "Checksums and hashes");
                    ui.radio_value(&mut self.checksum_scope, Scope::WholeFile, "Whole file");
                    ui.radio_value(&mut self.checksum_scope, Scope::Selection, "Selection");
                    if ui.button("Compute").clicked() {
                        self.compute_checksums();
                    }
                });
                let len = self
                    .active_tab()
                    .map(|tab| match self.checksum_scope {
                        Scope::WholeFile => tab.doc.len(),
                        Scope::Selection => tab.selection_span().len(),
                    })
                    .unwrap_or(0);
                ui.label(format!("{len} bytes in scope"));
                ui.separator();
                if self.checksum_results.is_empty() {
                    ui.label("Press Compute.");
                } else {
                    let mut copy = None;
                    egui::Grid::new("checksum_grid")
                        .num_columns(3)
                        .striped(true)
                        .show(ui, |ui| {
                            for (algorithm, digest) in &self.checksum_results {
                                ui.label(algorithm.label());
                                ui.add(
                                    egui::Label::new(egui::RichText::new(digest).monospace())
                                        .selectable(true),
                                );
                                if ui.small_button("Copy").clicked() {
                                    copy = Some(digest.clone());
                                }
                                ui.end_row();
                            }
                            if let Some(digest) = &self.tlsh_result {
                                ui.label("TLSH");
                                ui.add(
                                    egui::Label::new(egui::RichText::new(digest).monospace())
                                        .selectable(true),
                                );
                                if ui.small_button("Copy").clicked() {
                                    copy = Some(digest.clone());
                                }
                                ui.end_row();
                            }
                        });
                    if let Some(text) = copy
                        && let Err(error) = set_clipboard(&text)
                    {
                        self.set_status(error);
                    }
                    if ui.button("Copy all").clicked() {
                        let text: String = self
                            .checksum_results
                            .iter()
                            .map(|(algorithm, digest)| format!("{}: {digest}\n", algorithm.label()))
                            .chain(
                                self.tlsh_result
                                    .iter()
                                    .map(|digest| format!("TLSH: {digest}\n")),
                            )
                            .collect();
                        if let Err(error) = set_clipboard(&text) {
                            self.set_status(error);
                        }
                    }
                }
            });
        self.dialogs.checksums = open;
    }

    fn template_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.template;
        let mut jump = None;
        egui::Window::new("Structure template")
            .open(&mut open)
            .resizable(true)
            .default_width(680.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    self.manual_link(ui, "Templates and WinHex templates");
                    ui.radio_value(&mut self.template_winhex, false, "HexCraft template");
                    ui.radio_value(&mut self.template_winhex, true, "WinHex .tpl");
                    ui.checkbox(&mut self.template_c_mode, "C-like syntax")
                        .on_hover_text("Read the source as a C-like binary template");
                });
                if self.template_winhex {
                    ui.label("WinHex / X-Ways .tpl source:");
                    ui.add(
                        egui::TextEdit::multiline(&mut self.template_winhex_source)
                            .desired_rows(10)
                            .code_editor()
                            .desired_width(f32::INFINITY),
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Apply").clicked() {
                            match crate::winhex_template::WinHexTemplate::parse(
                                &self.template_winhex_source,
                            ) {
                                Ok(template) => {
                                    let evaluation = if self.active_tab().is_some() {
                                        self.whole_content().map(|data| template.evaluate(&data))
                                    } else {
                                        Ok(template.evaluate(&[]))
                                    };
                                    match evaluation {
                                        Ok(evaluation) => {
                                            self.template_winhex_result = Some(evaluation);
                                            self.template_winhex_error = None;
                                        }
                                        Err(error) => self.template_winhex_error = Some(error),
                                    }
                                }
                                Err(error) => {
                                    self.template_winhex_error = Some(error.to_string());
                                    self.template_winhex_result = None;
                                }
                            }
                        }
                        if ui.button("Clear").clicked() {
                            self.template_winhex_result = None;
                            self.template_winhex_error = None;
                        }
                    });
                    if let Some(error) = &self.template_winhex_error {
                        ui.colored_label(ui_colors(ui.visuals()).error, error);
                    }
                    if let Some(result) = &self.template_winhex_result {
                        let colors = ui_colors(ui.visuals());
                        for error in &result.errors {
                            ui.colored_label(colors.warning, error);
                        }
                        egui::ScrollArea::vertical()
                            .id_salt("tpl_fields")
                            .max_height(320.0)
                            .show(ui, |ui| {
                                egui::Grid::new("tpl_grid")
                                    .num_columns(5)
                                    .striped(true)
                                    .show(ui, |ui| {
                                        ui.strong("Offset");
                                        ui.strong("Section");
                                        ui.strong("Type");
                                        ui.strong("Name");
                                        ui.strong("Value");
                                        ui.end_row();
                                        for field in &result.fields {
                                            if ui
                                                .selectable_label(
                                                    false,
                                                    egui::RichText::new(format!(
                                                        "0x{:X}",
                                                        field.offset
                                                    ))
                                                    .monospace(),
                                                )
                                                .clicked()
                                            {
                                                jump = Some(field.offset);
                                            }
                                            ui.label(&field.section);
                                            ui.monospace(&field.type_name);
                                            ui.label(&field.name);
                                            ui.monospace(&field.value);
                                            ui.end_row();
                                        }
                                    });
                            });
                    }
                } else {
                    let mut selected = self.template_builtin;
                    egui::ComboBox::from_id_salt("template_choice")
                        .selected_text(BUILTINS[selected].0)
                        .show_ui(ui, |ui| {
                            for (index, (name, _)) in BUILTINS.iter().enumerate() {
                                ui.selectable_value(&mut selected, index, *name);
                            }
                        });
                    if selected != self.template_builtin {
                        self.template_builtin = selected;
                        self.template_source = BUILTINS[selected].1.to_string();
                        self.template_result = None;
                        self.template_error = None;
                    }
                    ui.label("Template source (# comments, @offset, type name):");
                    ui.add(
                        egui::TextEdit::multiline(&mut self.template_source)
                            .desired_rows(8)
                            .code_editor()
                            .desired_width(f32::INFINITY),
                    );
                    ui.horizontal(|ui| {
                        if self.template_c_mode {
                            if ui.button("Apply C template").clicked() {
                                self.apply_c_template();
                            }
                        } else if ui.button("Apply").clicked() {
                            match Template::parse(&self.template_source) {
                                Ok(template) => {
                                    let evaluation = if self.active_tab().is_some() {
                                        self.whole_content().map(|data| template.evaluate(&data))
                                    } else {
                                        Ok(template.evaluate(&[]))
                                    };
                                    match evaluation {
                                        Ok(evaluation) => {
                                            self.template_result = Some(evaluation);
                                            self.template_error = None;
                                        }
                                        Err(error) => self.template_error = Some(error),
                                    }
                                }
                                Err(error) => {
                                    self.template_error = Some(error.to_string());
                                    self.template_result = None;
                                }
                            }
                        }
                        if ui.button("Clear").clicked() {
                            self.template_result = None;
                            self.template_error = None;
                            self.template_c_result = None;
                            self.template_c_error = None;
                        }
                    });
                    if let Some(error) = &self.template_error {
                        ui.colored_label(ui_colors(ui.visuals()).error, error);
                    }
                    if let Some(error) = &self.template_c_error {
                        ui.colored_label(ui_colors(ui.visuals()).error, error);
                    }
                    if let Some(result) = &self.template_result {
                        let colors = ui_colors(ui.visuals());
                        for error in &result.errors {
                            ui.colored_label(colors.warning, error);
                        }
                        egui::ScrollArea::vertical()
                            .id_salt("template_fields")
                            .max_height(320.0)
                            .show(ui, |ui| {
                                egui::Grid::new("template_grid")
                                    .num_columns(5)
                                    .striped(true)
                                    .show(ui, |ui| {
                                        ui.strong("Offset");
                                        ui.strong("Type");
                                        ui.strong("Name");
                                        ui.strong("Length");
                                        ui.strong("Value");
                                        ui.end_row();
                                        for field in &result.fields {
                                            if ui
                                                .selectable_label(
                                                    false,
                                                    egui::RichText::new(format!(
                                                        "0x{:X}",
                                                        field.offset
                                                    ))
                                                    .monospace(),
                                                )
                                                .clicked()
                                            {
                                                jump = Some(field.offset);
                                            }
                                            ui.monospace(&field.type_name);
                                            ui.label(&field.name);
                                            ui.monospace(field.len.to_string());
                                            ui.monospace(&field.value);
                                            ui.end_row();
                                        }
                                    });
                            });
                    }
                    if self.template_c_mode
                        && let Some(result) = &self.template_c_result
                    {
                        let colors = ui_colors(ui.visuals());
                        for error in &result.errors {
                            ui.colored_label(colors.warning, error.to_string());
                        }
                        if !result.output.is_empty() {
                            ui.monospace(&result.output);
                        }
                        egui::ScrollArea::vertical()
                            .id_salt("ctemplate_fields")
                            .max_height(320.0)
                            .show(ui, |ui| {
                                egui::Grid::new("ctemplate_grid")
                                    .num_columns(4)
                                    .striped(true)
                                    .show(ui, |ui| {
                                        ui.strong("Offset");
                                        ui.strong("Name");
                                        ui.strong("Length");
                                        ui.strong("Value");
                                        ui.end_row();
                                        for row in template_rows(&result.nodes) {
                                            if ui
                                                .selectable_label(
                                                    false,
                                                    egui::RichText::new(format!(
                                                        "0x{:X}",
                                                        row.offset
                                                    ))
                                                    .monospace(),
                                                )
                                                .clicked()
                                            {
                                                jump = Some(row.offset);
                                            }
                                            ui.label(format!(
                                                "{}{}",
                                                "  ".repeat(row.depth),
                                                row.name
                                            ));
                                            ui.monospace(row.length.to_string());
                                            ui.monospace(&row.value);
                                            ui.end_row();
                                        }
                                    });
                            });
                    }
                }
            });
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
        self.dialogs.template = open;
    }

    fn winhex_script_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.winhex_script;
        let mut jump = None;
        egui::Window::new("Run WinHex script")
            .open(&mut open)
            .resizable(true)
            .default_width(680.0)
            .show(ctx, |ui| {
                self.manual_link(ui, "Templates and WinHex templates");
                ui.horizontal(|ui| {
                    ui.label("Script (.tpl / .hh):");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.winhex_script_path)
                            .desired_width(380.0)
                            .hint_text("/path/to/script.tpl"),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .add_filter("WinHex template/script", &["tpl", "hh"])
                            .pick_file()
                    {
                        self.load_winhex_script_file(&path);
                    }
                    if ui.button("Load").clicked() {
                        let path = std::path::PathBuf::from(self.winhex_script_path.trim());
                        if path.as_os_str().is_empty() {
                            self.winhex_script_error = Some("Choose a script file first".into());
                        } else {
                            self.load_winhex_script_file(&path);
                        }
                    }
                });
                ui.add(
                    egui::TextEdit::multiline(&mut self.winhex_script_source)
                        .desired_rows(10)
                        .code_editor()
                        .desired_width(f32::INFINITY),
                );
                let (has_doc, read_only) = match self.active_tab() {
                    Some(tab) => (true, tab.doc.is_read_only()),
                    None => (false, false),
                };
                if !has_doc {
                    ui.label("No document open.");
                } else if read_only {
                    ui.colored_label(
                        ui_colors(ui.visuals()).warning,
                        "The active document is read-only; the script will not be run.",
                    );
                }
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(has_doc && !read_only, egui::Button::new("Run"))
                        .on_disabled_hover_text(
                            "Open a writable document first: a script edits the buffer in memory",
                        )
                        .clicked()
                    {
                        self.run_winhex_script();
                    }
                    if ui.button("Clear").clicked() {
                        self.winhex_script_result = None;
                        self.winhex_script_error = None;
                    }
                });
                if let Some(error) = &self.winhex_script_error {
                    ui.colored_label(ui_colors(ui.visuals()).error, error);
                }
                if let Some(result) = &self.winhex_script_result {
                    let colors = ui_colors(ui.visuals());
                    for error in &result.evaluation.errors {
                        ui.colored_label(colors.warning, error);
                    }
                    if !result.outcome.output.is_empty() {
                        ui.label("Output:");
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&result.outcome.output).monospace(),
                            )
                            .selectable(true),
                        );
                    }
                    for message in &result.outcome.messages {
                        ui.label(format!("message: {message}"));
                    }
                    ui.label(format!(
                        "{} edit(s), exit code {}",
                        result.outcome.edits.len(),
                        result.outcome.exit_code
                    ));
                    if !result.outcome.edits.is_empty() {
                        egui::ScrollArea::vertical()
                            .id_salt("winhex_script_edits")
                            .max_height(160.0)
                            .show(ui, |ui| {
                                egui::Grid::new("winhex_script_edit_grid")
                                    .num_columns(3)
                                    .striped(true)
                                    .show(ui, |ui| {
                                        ui.strong("Offset");
                                        ui.strong("Remove");
                                        ui.strong("Insert");
                                        ui.end_row();
                                        for edit in &result.outcome.edits {
                                            if ui
                                                .selectable_label(
                                                    false,
                                                    egui::RichText::new(format!(
                                                        "0x{:X}",
                                                        edit.offset
                                                    ))
                                                    .monospace(),
                                                )
                                                .clicked()
                                            {
                                                jump = Some(edit.offset);
                                            }
                                            ui.monospace(edit.remove.to_string());
                                            ui.monospace(encoding::format_hex(
                                                &edit.insert,
                                                false,
                                                "",
                                            ));
                                            ui.end_row();
                                        }
                                    });
                            });
                    }
                    if !result.evaluation.fields.is_empty() {
                        egui::ScrollArea::vertical()
                            .id_salt("winhex_script_fields")
                            .max_height(200.0)
                            .show(ui, |ui| {
                                egui::Grid::new("winhex_script_field_grid")
                                    .num_columns(5)
                                    .striped(true)
                                    .show(ui, |ui| {
                                        ui.strong("Offset");
                                        ui.strong("Section");
                                        ui.strong("Type");
                                        ui.strong("Name");
                                        ui.strong("Value");
                                        ui.end_row();
                                        for field in &result.evaluation.fields {
                                            if ui
                                                .selectable_label(
                                                    false,
                                                    egui::RichText::new(format!(
                                                        "0x{:X}",
                                                        field.offset
                                                    ))
                                                    .monospace(),
                                                )
                                                .clicked()
                                            {
                                                jump = Some(field.offset);
                                            }
                                            ui.label(&field.section);
                                            ui.monospace(&field.type_name);
                                            ui.label(&field.name);
                                            ui.monospace(&field.value);
                                            ui.end_row();
                                        }
                                    });
                            });
                    }
                }
            });
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
        self.dialogs.winhex_script = open;
    }

    fn compare_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.compare;
        let mut jump = None;
        egui::Window::new("Compare files")
            .open(&mut open)
            .resizable(true)
            .default_width(620.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    self.manual_link(ui, "Compare files");
                    ui.label("Compare with:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.compare_path)
                            .desired_width(360.0)
                            .hint_text("/path/to/other.bin"),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.compare_path = path.display().to_string();
                    }
                    if ui.button("Compare").clicked() {
                        let path = self.compare_path.trim().to_string();
                        match std::fs::metadata(&path) {
                            Ok(meta) if meta.is_file() && !crate::app::is_pseudo_path(std::path::Path::new(&path)) => {
                                let comparison = std::fs::File::open(&path).and_then(|mut right| {
                                    match self.active_tab() {
                                        Some(tab) => compare_readers(
                                            &mut tab.doc.reader(0..tab.doc.len()),
                                            &mut right,
                                        ),
                                        None => compare_readers(&mut std::io::empty(), &mut right),
                                    }
                                });
                                match comparison {
                                    Ok(comparison) => {
                                        self.compare_name = path;
                                        self.comparison = Some(comparison);
                                    }
                                    Err(error) => self.set_status(format!("Compare failed: {error}")),
                                }
                            }
                            Ok(_) => self.set_status("Compare: choose a regular file"),
                            Err(error) => self.set_status(format!("Compare failed: {error}")),
                        }
                    }
                });
                if self.comparison.is_some() {
                    ui.horizontal(|ui| {
                        ui.label("IPS patch:");
                        for (label, reverse) in [
                            ("This document → file…", false),
                            ("File → this document…", true),
                        ] {
                            if ui.button(label).clicked()
                                && let Some(path) = rfd::FileDialog::new()
                                    .set_file_name("patch.ips")
                                    .save_file()
                            {
                                let other = std::path::PathBuf::from(&self.compare_name);
                                self.export_patch(&path, &other, reverse);
                            }
                        }
                    });
                }
                if let Some(comparison) = &self.comparison {
                    ui.separator();
                    if comparison.identical() {
                        ui.label(format!("{} is identical to the current document", self.compare_name));
                    } else {
                        ui.label(format!(
                            "{}: {} differing byte(s) in {} block(s) (left {} bytes, right {} bytes)",
                            self.compare_name,
                            comparison.differing_bytes(),
                            comparison.blocks.len(),
                            comparison.left_len,
                            comparison.right_len
                        ));
                        egui::ScrollArea::vertical()
                            .id_salt("compare_blocks")
                            .max_height(360.0)
                            .show(ui, |ui| {
                                for block in &comparison.blocks {
                                    let preview = format!(
                                        "0x{:08X}  {} | {}",
                                        block.offset,
                                        preview_hex(&block.left),
                                        preview_hex(&block.right)
                                    );
                                    if ui
                                        .selectable_label(
                                            false,
                                            egui::RichText::new(preview).monospace(),
                                        )
                                        .clicked()
                                    {
                                        jump = Some(block.offset);
                                    }
                                }
                            });
                    }
                }
            });
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
        self.dialogs.compare = open;
    }

    fn conversions_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.conversions;
        egui::Window::new("Conversions")
            .open(&mut open)
            .resizable(true)
            .default_width(620.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.radio_value(
                        &mut self.conversion_mode,
                        ConversionMode::Encode,
                        "Text → bytes",
                    );
                    ui.radio_value(
                        &mut self.conversion_mode,
                        ConversionMode::Decode,
                        "Bytes (hex) → text",
                    );
                });
                ui.add(
                    egui::TextEdit::multiline(&mut self.conversion_input)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .hint_text(if self.conversion_mode == ConversionMode::Encode {
                            "text to encode"
                        } else {
                            "hex bytes, e.g. C8 C5 D3 D3 D6"
                        }),
                );
                ui.separator();
                for (label, value) in self.conversion_rows() {
                    ui.horizontal(|ui| {
                        ui.strong(label);
                        ui.add(
                            egui::Label::new(egui::RichText::new(&value).monospace())
                                .selectable(true),
                        );
                        if ui.small_button("Copy").clicked()
                            && let Err(error) = set_clipboard(&value)
                        {
                            self.set_status(error);
                        }
                    });
                }
            });
        self.dialogs.conversions = open;
    }

    /// The conversion table for the current input, one row per representation.
    pub fn conversion_rows(&self) -> Vec<(String, String)> {
        let mut rows = Vec::new();
        match self.conversion_mode {
            ConversionMode::Encode => {
                let bytes = self.conversion_input.as_bytes();
                rows.push(("Hex".into(), encoding::format_hex(bytes, true, " ")));
                rows.push(("Base64".into(), encoding::base64_encode(bytes)));
                rows.push(("URL".into(), encoding::url_encode(&self.conversion_input)));
                for encoding in TextEncoding::ALL {
                    let value = match encoding.try_encode(&self.conversion_input) {
                        Ok(encoded) => encoding::format_hex(&encoded, true, " "),
                        Err(error) => error.to_string(),
                    };
                    rows.push((encoding.label().to_string(), value));
                }
            }
            ConversionMode::Decode => match encoding::parse_hex(&self.conversion_input) {
                Ok(bytes) => {
                    for encoding in TextEncoding::ALL {
                        rows.push((
                            encoding.label().to_string(),
                            escape_text(&encoding.decode_text(&bytes)),
                        ));
                    }
                    rows.push((
                        "Base64".into(),
                        escape_text(&encoding::base64_encode(&bytes)),
                    ));
                    rows.push(("URL".into(), escape_text(&String::from_utf8_lossy(&bytes))));
                }
                Err(error) => rows.push(("Error".into(), format!("The input is not hex: {error}"))),
            },
        }
        rows
    }

    fn analyze_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.analyze;
        egui::Window::new("Analyze disk image")
            .open(&mut open)
            .resizable(true)
            .default_width(760.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Image");
                    self.manual_link(ui, "Disk images, devices and the read limit");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.analysis_path)
                            .desired_width(400.0)
                            .hint_text("disk image, file or device"),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.analysis_path = path.display().to_string();
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Sector size");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.analysis_sector).desired_width(60.0),
                    );
                    ui.checkbox(&mut self.analysis_carve, "Carve embedded files");
                    if ui.button("Analyze").clicked() {
                        self.run_analysis();
                    }
                });
                if let Some(result) = &self.analysis_result {
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .id_salt("analysis_report")
                        .max_height(440.0)
                        .show(ui, |ui| {
                            ui.monospace(result.to_text());
                        });
                    if ui.button("Export report…").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .add_filter("HTML report", &["html"])
                            .add_filter("Text report", &["txt"])
                            .save_file()
                    {
                        let html = path
                            .extension()
                            .is_some_and(|extension| extension.eq_ignore_ascii_case("html"));
                        let report = if html {
                            result.to_html()
                        } else {
                            result.to_text()
                        };
                        match crate::fileio::write_file(&path, report) {
                            Ok(()) => {
                                self.set_status(format!("Report saved to {}", path.display()))
                            }
                            Err(error) => self.set_status(format!("Report failed: {error}")),
                        }
                    }
                }
            });
        self.dialogs.analyze = open;
    }

    /// Read the image (bounded for devices and pseudo files) and run the
    /// partition/encryption/carving pipeline.
    fn run_analysis(&mut self) {
        let path = self.analysis_path.trim().to_string();
        if path.is_empty() {
            self.set_status("Choose an image to analyze");
            return;
        }
        let sector = match self.analysis_sector.trim().parse::<usize>() {
            Ok(sector) if sector >= 512 && sector.is_power_of_two() => sector,
            _ => {
                self.set_status("Sector size must be a power of two >= 512");
                return;
            }
        };
        let bytes = match read_image(&path, self.device_limit) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.set_status(format!("Cannot read {path}: {error}"));
                return;
            }
        };
        let analysis = crate::analysis::analyze(&bytes, sector, self.analysis_carve);
        self.set_status(format!(
            "Analyzed {} bytes: {} partition(s), {} carved file(s)",
            bytes.len(),
            analysis.partitions.len(),
            analysis
                .partitions
                .iter()
                .map(|part| part.carved.len())
                .sum::<usize>()
        ));
        self.analysis_result = Some(analysis);
    }

    fn filesystem_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.filesystem;
        egui::Window::new("Filesystem browser")
            .open(&mut open)
            .resizable(true)
            .default_width(860.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Image");
                    self.manual_link(ui, "Filesystem browser and parser tree");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.fs_path)
                            .desired_width(420.0)
                            .hint_text("disk image or device"),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.fs_path = path.display().to_string();
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Start");
                    ui.add(egui::TextEdit::singleline(&mut self.fs_start).desired_width(90.0));
                    ui.label("Length");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.fs_length)
                            .desired_width(90.0)
                            .hint_text("to end"),
                    );
                    ui.label("Sector");
                    ui.add(egui::TextEdit::singleline(&mut self.fs_sector).desired_width(60.0))
                        .on_hover_text("Logical sector size of the image: a power of two ≥ 512");
                    if ui.button("Load").clicked() {
                        self.load_filesystem();
                    }
                    if ui
                        .add_enabled(self.fs_cache.is_some(), egui::Button::new("Journals…"))
                        .on_disabled_hover_text("Load a filesystem first")
                        .on_hover_text("Show $LogFile, $UsnJrnl, MFT and ext journal activity")
                        .clicked()
                    {
                        self.open_volume_journals_from_cache();
                    }
                });
                if !self.fs_shadow_labels.is_empty() {
                    ui.horizontal(|ui| {
                        ui.label("Shadow copy");
                        let selected = if self.fs_shadow_index == 0 {
                            "Live volume".to_string()
                        } else {
                            self.fs_shadow_labels
                                .get(self.fs_shadow_index - 1)
                                .cloned()
                                .unwrap_or_default()
                        };
                        let mut changed = false;
                        egui::ComboBox::from_id_salt("fs_shadow")
                            .selected_text(selected)
                            .show_ui(ui, |ui| {
                                changed |= ui
                                    .selectable_value(&mut self.fs_shadow_index, 0, "Live volume")
                                    .clicked();
                                for (index, label) in self.fs_shadow_labels.iter().enumerate() {
                                    changed |= ui
                                        .selectable_value(
                                            &mut self.fs_shadow_index,
                                            index + 1,
                                            label.as_str(),
                                        )
                                        .clicked();
                                }
                            });
                        changed |= ui
                            .checkbox(&mut self.fs_shadow_chain, "Diff chain")
                            .changed();
                        if changed && let Some(cache) = self.fs_cache.clone() {
                            let sector = self.fs_sector.trim().parse::<usize>().unwrap_or(512);
                            self.list_volumes(cache.to_vec(), sector);
                        }
                    });
                }
                if !self.fs_entries.is_empty() {
                    ui.separator();
                    ui.strong(&self.fs_kinds);
                }
                if let Some(volume) = &self.fs_volume {
                    let uuid = volume
                        .uuid
                        .map(|uuid| {
                            uuid.iter()
                                .map(|byte| format!("{byte:02X}"))
                                .collect::<Vec<_>>()
                                .join("")
                        })
                        .unwrap_or_default();
                    ui.horizontal_wrapped(|ui| {
                        if !volume.label.is_empty() {
                            ui.label(format!("label {:?}", volume.label));
                        }
                        if let Some(serial) = volume.serial {
                            ui.label(format!("serial {serial:08X}"));
                        }
                        if !uuid.is_empty() {
                            ui.label(format!("uuid {uuid}"));
                        }
                        if let Some(sector) = volume.bytes_per_sector {
                            ui.label(format!("{sector}-byte sectors"));
                        }
                        if let Some(cluster) = volume.cluster_size {
                            ui.label(format!("{cluster}-byte clusters"));
                        }
                    });
                }
                if let Some(error) = &self.fs_error {
                    ui.colored_label(ui_colors(ui.visuals()).error, error);
                }
                if self.fs_entries.is_empty() && self.fs_error.is_none() {
                    ui.label("No entries yet. Choose an image, then press Load.");
                }
                if !self.fs_entries.is_empty() {
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .id_salt("fs_entries")
                        .max_height(340.0)
                        .show(ui, |ui| {
                            let mut clicked = None;
                            egui::Grid::new("fs_grid")
                                .num_columns(4)
                                .striped(true)
                                .show(ui, |ui| {
                                    ui.strong("Path");
                                    ui.strong("Size");
                                    ui.strong("Modified");
                                    ui.strong("Flags");
                                    ui.end_row();
                                    for (index, entry) in self.fs_entries.iter().enumerate() {
                                        let path = entry.path.clone();
                                        if ui
                                            .selectable_label(self.fs_selected == Some(index), path)
                                            .clicked()
                                        {
                                            clicked = Some(index);
                                        }
                                        ui.monospace(entry.size.to_string());
                                        ui.monospace(
                                            entry
                                                .modified
                                                .map(format_unix_time)
                                                .unwrap_or_default(),
                                        );
                                        let mut flags = Vec::new();
                                        if entry.is_dir {
                                            flags.push("dir");
                                        }
                                        if entry.deleted {
                                            flags.push("deleted");
                                        }
                                        ui.label(flags.join(", "));
                                        ui.end_row();
                                    }
                                });
                            if let Some(index) = clicked {
                                self.fs_selected = Some(index);
                                self.load_file_preview();
                            }
                        });
                }
                if !self.fs_entries.is_empty() {
                    ui.horizontal(|ui| {
                        let selected = self.fs_selected;
                        if ui
                            .add_enabled(selected.is_some(), egui::Button::new("Recover selected…"))
                            .clicked()
                            && let Some(index) = selected
                            && let Some(directory) = rfd::FileDialog::new().pick_folder()
                        {
                            self.start_extract_fs_entries(&[index], &directory);
                        }
                        if ui.button("Recover all…").clicked()
                            && let Some(directory) = rfd::FileDialog::new().pick_folder()
                        {
                            let all: Vec<usize> = (0..self.fs_entries.len()).collect();
                            self.start_extract_fs_entries(&all, &directory);
                        }
                    });
                }
                if !self.fs_other_entries.is_empty() {
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.strong(
                            self.fs_other_family
                                .clone()
                                .unwrap_or_else(|| "Other filesystem".to_string()),
                        );
                        ui.weak("preview is not available for this family");
                    });
                    egui::ScrollArea::vertical()
                        .id_salt("fs_other_entries")
                        .max_height(240.0)
                        .show(ui, |ui| {
                            egui::Grid::new("fs_other_grid")
                                .num_columns(4)
                                .striped(true)
                                .show(ui, |ui| {
                                    for header in ["Path", "Size", "Type", "Detail"] {
                                        ui.strong(header);
                                    }
                                    ui.end_row();
                                    for row in &self.fs_other_entries {
                                        ui.label(&row.path);
                                        ui.monospace(row.size.to_string());
                                        ui.label(if row.is_dir { "dir" } else { "file" });
                                        ui.label(&row.detail);
                                        ui.end_row();
                                    }
                                });
                        });
                }
                if let Some(preview) = &self.fs_preview {
                    ui.separator();
                    ui.strong("Preview (first 4 KiB)");
                    egui::ScrollArea::vertical()
                        .id_salt("fs_preview")
                        .max_height(260.0)
                        .show(ui, |ui| {
                            ui.monospace(dump_rows(preview, 16));
                        });
                }
            });
        self.dialogs.filesystem = open;
    }

    /// Read the chosen range, detect its filesystem and list the entries.
    /// Open one part's volume honouring the shadow-copy selection: the live
    /// volume, one shadow copy, or its layered diff chain.
    fn open_browser_volume(
        bytes: &[u8],
        sector: usize,
        shadow_index: usize,
        shadow_chain: bool,
    ) -> Option<crate::volume::Volume<'_>> {
        if shadow_index == 0 {
            return crate::volume::Volume::open(bytes, sector);
        }
        let scanned = crate::vss::Vss::scan(bytes, sector);
        let copies = scanned.shadow_copies();
        let copy = copies.get(shadow_index - 1)?;
        if shadow_chain {
            let chain = scanned.shadow_chain(copy).ok()?;
            crate::volume::Volume::open_shadow_chain(bytes, &chain, sector)
        } else {
            crate::volume::Volume::open_shadow(bytes, copy, sector)
        }
    }

    fn load_filesystem(&mut self) {
        let path = self.fs_path.trim().to_string();
        if path.is_empty() {
            self.fs_error = Some("Choose an image first".into());
            return;
        }
        let sector = match self.fs_sector.trim().parse::<usize>() {
            Ok(sector) if sector >= 512 && sector.is_power_of_two() => sector,
            _ => {
                self.fs_error = Some("Sector size must be a power of two >= 512".into());
                return;
            }
        };
        let start = parse_offset(&self.fs_start, 0).unwrap_or(0);
        let length = if self.fs_length.trim().is_empty() {
            None
        } else {
            match parse_offset(&self.fs_length, 0) {
                Some(length) => Some(length),
                None => {
                    self.fs_error = Some("Length must be a number".into());
                    return;
                }
            }
        };
        let bytes = match read_image(&path, self.device_limit) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.fs_error = Some(format!("Cannot read {path}: {error}"));
                return;
            }
        };
        let end = length
            .map(|length| start.saturating_add(length))
            .unwrap_or(bytes.len())
            .min(bytes.len());
        if start >= end {
            self.fs_error = Some("The range is outside the image".into());
            return;
        }
        let range = &bytes[start..end];
        self.fs_shadow_labels.clear();
        if crate::vss::looks_like_store(range) {
            let scanned = crate::vss::Vss::scan(range, sector);
            self.fs_shadow_labels = scanned
                .shadow_copies()
                .iter()
                .enumerate()
                .map(|(index, copy)| format!("{index}: {}", copy.label()))
                .collect();
        }
        if self.fs_shadow_index > self.fs_shadow_labels.len() {
            self.fs_shadow_index = 0;
            self.fs_shadow_chain = false;
        }
        self.list_volumes(range.to_vec(), sector);
    }

    /// List every filesystem in `disk`: the whole of it or its partitions.
    pub fn list_volumes(&mut self, disk: Vec<u8>, sector: usize) {
        self.fs_volume = None;
        self.fs_entries.clear();
        self.fs_sources.clear();
        self.fs_other_family = None;
        self.fs_other_entries.clear();
        self.fs_selected = None;
        self.fs_preview = None;
        self.fs_cache = None;
        let mut kinds = Vec::new();
        for part in crate::volume::volume_ranges(&disk, sector) {
            let bytes = &disk[part.start..part.start + part.length];
            let Some(volume) = Self::open_browser_volume(
                bytes,
                sector,
                self.fs_shadow_index,
                self.fs_shadow_chain,
            ) else {
                // Families the unified volume reader does not know yet.
                if let Some((family, rows)) = alternate_volume_rows(bytes) {
                    let prefix = part
                        .partition
                        .map(|slot| format!("partition{slot}/"))
                        .unwrap_or_default();
                    kinds.push(match part.partition {
                        Some(slot) => format!("partition {slot}: {family}"),
                        None => family.clone(),
                    });
                    self.fs_other_family.get_or_insert(family);
                    for mut row in rows {
                        row.path = format!("{prefix}{}", row.path.trim_start_matches('/'));
                        self.fs_other_entries.push(row);
                    }
                }
                continue;
            };
            let prefix = match part.partition {
                Some(slot) => {
                    kinds.push(format!("partition {slot}: {}", volume.kind()));
                    format!("partition{slot}/")
                }
                None => {
                    kinds.push(volume.kind().to_string());
                    self.fs_volume = crate::filesystem::Filesystem::open(bytes, sector)
                        .ok()
                        .map(|filesystem| filesystem.volume_info().clone());
                    String::new()
                }
            };
            for (index, item) in volume.items().iter().enumerate() {
                let mut item = item.clone();
                if !prefix.is_empty() {
                    item.path = format!("{prefix}{}", item.path.trim_start_matches('/'));
                }
                self.fs_entries.push(item);
                self.fs_sources.push((part.clone(), index));
            }
        }
        if kinds.is_empty() {
            self.fs_error = Some("Not a supported filesystem".into());
            return;
        }
        self.fs_kinds = kinds.join(", ");
        self.fs_error = None;
        self.fs_cache = Some(std::sync::Arc::new(disk));
        self.set_status(format!(
            "{} entries",
            self.fs_entries.len() + self.fs_other_entries.len()
        ));
    }

    /// Run `f` on the volume holding entry `index`, with the entry's index
    /// inside that volume.
    fn with_volume<R>(
        &self,
        index: usize,
        f: impl FnOnce(&crate::volume::Volume, usize) -> R,
    ) -> Option<R> {
        let disk = self.fs_cache.as_deref()?;
        let (part, item) = self.fs_sources.get(index)?;
        let sector = self.fs_sector.trim().parse::<usize>().unwrap_or(512);
        let bytes = disk.get(part.start..part.start + part.length)?;
        let volume =
            Self::open_browser_volume(bytes, sector, self.fs_shadow_index, self.fs_shadow_chain)?;
        Some(f(&volume, *item))
    }

    /// Recover the listed entries `indexes` below `directory`, keeping their
    /// paths.
    pub fn extract_fs_entries(&mut self, indexes: &[usize], directory: &Path) {
        use crate::volume::Extracted;
        let Some(disk) = self.fs_cache.as_deref() else {
            return;
        };
        let sector = self.fs_sector.trim().parse::<usize>().unwrap_or(512);
        let (mut written, mut failed) = (0usize, 0usize);
        // Entries of one volume are listed together: open each volume once.
        let mut open: Option<(crate::volume::VolumeRange, crate::volume::Volume)> = None;
        for &index in indexes {
            let Some((part, item)) = self.fs_sources.get(index) else {
                continue;
            };
            if open.as_ref().is_none_or(|(range, _)| range != part) {
                open = disk
                    .get(part.start..part.start + part.length)
                    .and_then(|bytes| {
                        Self::open_browser_volume(
                            bytes,
                            sector,
                            self.fs_shadow_index,
                            self.fs_shadow_chain,
                        )
                    })
                    .map(|volume| (part.clone(), volume));
            }
            let Some((_, volume)) = &open else {
                failed += 1;
                continue;
            };
            let target = match part.partition {
                Some(slot) => directory.join(format!("partition{slot}")),
                None => directory.to_path_buf(),
            };
            match volume.extract(*item, &target) {
                Ok(Extracted::File(_)) => written += 1,
                Ok(Extracted::Directory | Extracted::Skipped) => {}
                Ok(Extracted::Unreadable) | Err(_) => failed += 1,
            }
        }
        let failures = if failed > 0 {
            format!(", {failed} could not be recovered")
        } else {
            String::new()
        };
        self.set_status(format!(
            "Recovered {written} file(s) into {}{failures}",
            directory.display()
        ));
    }

    /// Read the selected file out of the cached filesystem.
    fn load_file_preview(&mut self) {
        let preview = self.fs_selected.and_then(|selected| {
            self.with_volume(selected, |volume, item| volume.read(item))
                .flatten()
        });
        self.fs_preview = preview.map(|mut bytes| {
            bytes.truncate(4096);
            bytes
        });
    }

    fn parser_tree_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.parser_tree;
        let mut jump = None;
        egui::Window::new("Parser tree")
            .open(&mut open)
            .resizable(true)
            .default_width(720.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Scan active document").clicked() {
                        self.refresh_parser_tree();
                    }
                    if ui.button("Clear").clicked() {
                        self.parser_tree_nodes.clear();
                        self.parser_tree_error = None;
                    }
                    ui.label(format!("{} parser(s)", self.parser_tree_nodes.len()));
                    self.manual_link(ui, "Filesystem browser and parser tree");
                });
                if let Some(error) = &self.parser_tree_error {
                    ui.colored_label(ui_colors(ui.visuals()).error, error);
                } else if self.parser_tree_nodes.is_empty() {
                    ui.label(
                        "Scan the active document to list its filesystems, volume \
                         snapshots, partitions and object file sections.",
                    );
                }
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("parser_tree")
                    .max_height(520.0)
                    .show(ui, |ui| {
                        for node in &self.parser_tree_nodes {
                            draw_parser_node(ui, node, &mut jump);
                        }
                    });
            });
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
        self.dialogs.parser_tree = open;
    }

    fn indexed_search_window(&mut self, ctx: &egui::Context) {
        // The search keeps running while the dialog is closed, so poll it
        // before checking whether the window is open.
        let running = self.poll_indexed_search();
        if running {
            ctx.request_repaint();
        }
        let busy_label = self.busy_label().map(str::to_string);
        let mut open = self.dialogs.indexed_search;
        let mut jump = None;
        egui::Window::new("Indexed search")
            .open(&mut open)
            .resizable(true)
            .default_width(760.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Query");
                    self.manual_link(ui, "Indexed search and hit list");
                    let query = ui.add(
                        egui::TextEdit::singleline(&mut self.indexed_query)
                            .desired_width(360.0)
                            .hint_text("term AND term, \"phrase\", OR, NOT, NEAR/5"),
                    );
                    focus_on_open(ui, &query);
                    let enter = query.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui
                        .add_enabled(!running, egui::Button::new("Search"))
                        .on_disabled_hover_text("The running search must finish or be cancelled")
                        .clicked()
                        || enter
                    {
                        self.start_indexed_search();
                    }
                    if ui.button("Clear").clicked() {
                        self.indexed_query.clear();
                        self.indexed_hits.clear();
                        self.indexed_message.clear();
                    }
                });
                if running {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(busy_label.as_deref().unwrap_or("Searching…"));
                        if ui.button("Cancel").clicked() {
                            self.cancel_indexed_search();
                        }
                    });
                }
                if !self.indexed_message.is_empty() {
                    ui.label(&self.indexed_message);
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label("Filter");
                    ui.label("Term");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.hit_filter.term).desired_width(80.0),
                    )
                    .on_hover_text("Keep hits matching this term");
                    ui.label("Name");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.hit_filter.name).desired_width(80.0),
                    )
                    .on_hover_text("Keep hits from documents or containers with this name");
                    for field in HitFilterField::ALL {
                        ui.label(field.label());
                        ui.add(
                            egui::TextEdit::singleline(self.hit_filter.field_mut(field))
                                .desired_width(80.0),
                        )
                        .on_hover_text(match field {
                            HitFilterField::MinScore | HitFilterField::MaxScore => {
                                "Keep hits whose score is in this range"
                            }
                            HitFilterField::FromOffset | HitFilterField::ToOffset => {
                                "Keep hits whose offset is in this range (0x10, 16, +5)"
                            }
                        });
                        if let Some(error) = self.hit_filter.error(field) {
                            ui.colored_label(ui_colors(ui.visuals()).error, error);
                        }
                    }
                    if ui
                        .add_enabled(
                            !self.hit_filter.is_empty(),
                            egui::Button::new("Clear filters"),
                        )
                        .on_disabled_hover_text("No filters are set")
                        .clicked()
                    {
                        self.hit_filter = HitFilter::default();
                    }
                });
                let filtered = filter_hits(&self.indexed_hits, &self.hit_filter);
                ui.separator();
                if self.indexed_hits.is_empty() && !running {
                    ui.label(
                        "No hits yet. Enter a query and press Search; hits jump to their \
                         offset in the document.",
                    );
                } else if !running && filtered.is_empty() {
                    ui.label("No hits match the filters.");
                }
                egui::ScrollArea::vertical()
                    .id_salt("indexed_hits")
                    .max_height(360.0)
                    .show(ui, |ui| {
                        egui::Grid::new("indexed_hit_grid")
                            .num_columns(5)
                            .striped(true)
                            .show(ui, |ui| {
                                ui.strong("Offset")
                                    .on_hover_text("Byte offset of the first matched term");
                                ui.strong("Score").on_hover_text("Relevance from the index");
                                ui.strong("Name")
                                    .on_hover_text("Document or container the hit came from");
                                ui.strong("Snippet")
                                    .on_hover_text("Context around the first match");
                                ui.strong("");
                                ui.end_row();
                                for row in &filtered {
                                    ui.monospace(format!("0x{:08X}", row.offset));
                                    ui.monospace(format!("{:.2}", row.score));
                                    ui.label(&row.name);
                                    ui.label(&row.snippet);
                                    if ui
                                        .small_button("Jump")
                                        .on_hover_text("Go to the match in the hex view")
                                        .clicked()
                                    {
                                        jump = Some((row.offset, row.length));
                                    }
                                    ui.end_row();
                                }
                            });
                    });
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{} of {} hit(s)",
                        filtered.len(),
                        self.indexed_hits.len()
                    ));
                    right_aligned(ui, |ui| {
                        if ui
                            .add_enabled(!filtered.is_empty(), egui::Button::new("Export CSV…"))
                            .on_disabled_hover_text("No hits to export")
                            .clicked()
                            && let Some(path) = rfd::FileDialog::new()
                                .add_filter("CSV hit list", &["csv"])
                                .save_file()
                        {
                            match crate::fileio::write_file(&path, indexed_hits_csv(&filtered)) {
                                Ok(()) => {
                                    self.set_status(format!("Hit list saved to {}", path.display()))
                                }
                                Err(error) => {
                                    self.set_status(format!("Hit list export failed: {error}"))
                                }
                            }
                        }
                    });
                });
            });
        if let Some((offset, length)) = jump {
            self.jump_to(offset);
            if length > 0
                && let Some(tab) = self.active_tab_mut()
            {
                tab.set_cursor(offset, false);
                tab.set_cursor(offset.saturating_add(length - 1), true);
            }
        }
        self.dialogs.indexed_search = open;
    }

    fn file_analysis_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.file_analysis;
        let mut jump = None;
        egui::Window::new("File analysis")
            .open(&mut open)
            .resizable(true)
            .default_width(760.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        self.refresh_file_analysis();
                    }
                    if ui.button("Copy report").clicked() {
                        let report = self.file_analysis_report();
                        if let Err(error) = set_clipboard(&report) {
                            self.set_status(error);
                        }
                    }
                });
                ui.separator();
                if let Some((file_type, findings)) = &self.file_analysis_result {
                    ui.heading(&file_type.description);
                    ui.label(format!(
                        "MIME: {}   Extension: {}   Category: {}",
                        file_type.mime,
                        file_type.extension.as_deref().unwrap_or("-"),
                        file_type.category.label()
                    ));
                    if file_type.category == crate::filetype::Category::Image {
                        let decoded = self
                            .active_tab()
                            .map(|tab| tab.doc.bytes())
                            .and_then(|bytes| png_pixels(bytes).or_else(|| bmp_pixels(bytes)));
                        match decoded {
                            Some((pixels, width, height, bpp)) => {
                                let stats = crate::media::skin_ratio(&pixels, width, height, bpp);
                                ui.label(stats.hint()).on_hover_text(
                                    "Heuristic only: skin-coloured pixels, not a content \
                                     classification",
                                );
                                let faces = crate::media::detect_faces_rgb(
                                    &pixels,
                                    width,
                                    height,
                                    u32::from(bpp),
                                );
                                ui.label(format!("faces: {}", faces.len())).on_hover_text(
                                    "Heuristic only: frontal-face boxes from a Haar cascade, \
                                     not identification",
                                );
                            }
                            None => {
                                ui.weak("skin tones: no decodable pixels (BMP or 8-bit PNG)");
                            }
                        }
                    }
                    egui::Grid::new("file_type_details")
                        .num_columns(2)
                        .striped(true)
                        .show(ui, |ui| {
                            for (label, value) in &file_type.details {
                                ui.strong(label);
                                ui.monospace(value);
                                ui.end_row();
                            }
                        });
                    ui.separator();
                    ui.heading(format!("Steganography indicators ({})", findings.len()));
                    if findings.is_empty() {
                        ui.label("None found. These checks are heuristics, not proof.");
                    }
                    egui::ScrollArea::vertical()
                        .id_salt("steg_findings")
                        .max_height(320.0)
                        .show(ui, |ui| {
                            for finding in findings {
                                let label = format!(
                                    "0x{:08X}  {:>8} bytes  {:?}  {}",
                                    finding.offset,
                                    finding.length,
                                    finding.confidence,
                                    finding.description
                                );
                                if ui.selectable_label(false, label).clicked() {
                                    jump = Some(finding.offset);
                                }
                                for (label, value) in &finding.details {
                                    ui.label(format!("      {label}: {value}"));
                                }
                            }
                        });
                } else {
                    ui.label("No document open.");
                }
            });
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
        self.dialogs.file_analysis = open;
    }

    /// The file analysis as copyable plain text.
    pub fn file_analysis_report(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let Some((file_type, findings)) = &self.file_analysis_result else {
            return "no document".into();
        };
        let _ = writeln!(out, "{}", file_type.description);
        let _ = writeln!(out, "MIME: {}", file_type.mime);
        if let Some(extension) = &file_type.extension {
            let _ = writeln!(out, "Extension: {extension}");
        }
        let _ = writeln!(out, "Category: {}", file_type.category.label());
        for (label, value) in &file_type.details {
            let _ = writeln!(out, "{label}: {value}");
        }
        let _ = writeln!(out, "Steganography indicators: {}", findings.len());
        for finding in findings {
            let _ = writeln!(
                out,
                "0x{:08X}  {:?}  {}",
                finding.offset, finding.confidence, finding.description
            );
            for (label, value) in &finding.details {
                let _ = writeln!(out, "      {label}: {value}");
            }
        }
        out
    }

    fn bookmarks_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.bookmarks;
        let mut jump = None;
        let mut remove = None;
        egui::Window::new("Bookmarks")
            .open(&mut open)
            .resizable(true)
            .default_width(420.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    self.manual_link(ui, "Bookmarks");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.bookmark_name)
                            .desired_width(200.0)
                            .hint_text("name"),
                    );
                    if ui.button("Add at cursor").clicked() {
                        let cursor = self.active_tab().map(|tab| tab.cursor).unwrap_or(0);
                        let name = if self.bookmark_name.is_empty() {
                            format!("mark 0x{cursor:X}")
                        } else {
                            self.bookmark_name.clone()
                        };
                        if let Some(tab) = self.active_tab_mut() {
                            tab.bookmarks.set(cursor, name);
                        }
                        self.bookmark_name.clear();
                    }
                });
                ui.separator();
                let marks: Vec<(usize, String)> = self
                    .active_tab()
                    .map(|tab| {
                        tab.bookmarks
                            .iter()
                            .map(|(offset, name)| (offset, name.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                if marks.is_empty() {
                    ui.label("No bookmarks yet. Move the cursor and add one above.");
                }
                for (offset, name) in marks {
                    ui.horizontal(|ui| {
                        if ui
                            .selectable_label(false, format!("0x{offset:08X}"))
                            .clicked()
                        {
                            jump = Some(offset);
                        }
                        ui.label(name);
                        if ui.small_button("Remove").clicked() {
                            remove = Some(offset);
                        }
                    });
                }
            });
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
        if let Some(offset) = remove
            && let Some(tab) = self.active_tab_mut()
        {
            tab.bookmarks.remove(offset);
        }
        self.dialogs.bookmarks = open;
    }

    fn case_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.case;
        egui::Window::new("Case & timeline")
            .open(&mut open)
            .resizable(true)
            .default_width(920.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Case file");
                    self.manual_link(ui, "Case management");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.case_path)
                            .desired_width(380.0)
                            .hint_text("/path/to/case.hxc"),
                    );
                    if ui.button("Create").clicked() {
                        self.create_case();
                    }
                    if ui.button("Open").clicked() {
                        self.open_case();
                    }
                    if ui.button("Save").clicked() {
                        self.save_case();
                    }
                });

                ui.separator();
                ui.horizontal(|ui| {
                    ui.heading("Evidence");
                    if ui.button("Add active document").clicked() {
                        self.add_active_document_as_evidence();
                    }
                });
                ui.separator();
                let evidence_rows: Vec<(String, String, u64, Vec<String>)> = self
                    .case
                    .as_ref()
                    .map(|case| {
                        case.evidence
                            .values()
                            .map(|evidence| {
                                (
                                    evidence.id.clone(),
                                    evidence.name.clone(),
                                    evidence.size,
                                    evidence.tags.iter().cloned().collect::<Vec<_>>(),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if evidence_rows.is_empty() {
                    ui.label("No evidence yet. Add the active document or open a case.");
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("case_evidence")
                        .max_height(140.0)
                        .show(ui, |ui| {
                            egui::Grid::new("case_evidence_grid")
                                .num_columns(4)
                                .striped(true)
                                .show(ui, |ui| {
                                    ui.strong("ID");
                                    ui.strong("Name");
                                    ui.strong("Size");
                                    ui.strong("Tags");
                                    ui.end_row();
                                    for (id, name, size, tags) in &evidence_rows {
                                        if ui
                                            .selectable_label(
                                                self.case_selected.as_deref() == Some(id.as_str()),
                                                id,
                                            )
                                            .clicked()
                                        {
                                            self.case_selected = Some(id.clone());
                                        }
                                        ui.label(name);
                                        ui.monospace(size.to_string());
                                        ui.horizontal_wrapped(|ui| {
                                            for tag in tags {
                                                tag_chip(ui, tag);
                                            }
                                        });
                                        ui.end_row();
                                    }
                                });
                        });
                }
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.case_tag)
                            .desired_width(120.0)
                            .hint_text("tag"),
                    );
                    if ui.button("Tag evidence").clicked() {
                        self.tag_selected_evidence();
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.case_note)
                            .desired_width(220.0)
                            .hint_text("note"),
                    );
                    if ui.button("Set note").clicked() {
                        self.set_selected_evidence_note();
                    }
                });

                ui.separator();
                ui.heading("Timeline");
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Extract from document").clicked() {
                        self.extract_events_from_document();
                    }
                    if ui.button("Extract from evidence").clicked() {
                        self.extract_events_from_evidence();
                    }
                    if ui.button("Import case events").clicked() {
                        self.import_case_events();
                    }
                });
                egui::Grid::new("case_event_grid")
                    .num_columns(4)
                    .show(ui, |ui| {
                        ui.label("Time");
                        ui.add(
                            grid_field(&mut self.event_time, 240.0)
                                .hint_text("now, unix or YYYY-MM-DD HH:MM"),
                        );
                        ui.label("Source");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.event_source).desired_width(120.0),
                        );
                        ui.end_row();
                        ui.label("Kind");
                        egui::ComboBox::from_id_salt("case_event_kind")
                            .selected_text(self.event_kind.label())
                            .show_ui(ui, |ui| {
                                for kind in CASE_EVENT_KINDS {
                                    ui.selectable_value(&mut self.event_kind, kind, kind.label());
                                }
                            });
                        ui.label("Subject");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.event_subject)
                                .desired_width(220.0),
                        );
                        ui.end_row();
                        ui.label("Detail");
                        ui.add(grid_field(&mut self.event_detail, 400.0));
                        ui.end_row();
                    });
                if ui.button("Add event").clicked() {
                    self.add_manual_event();
                }

                ui.add_space(GAP_SMALL);
                ui.horizontal_wrapped(|ui| {
                    ui.label("Filter");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.timeline_source_filter)
                            .desired_width(100.0)
                            .hint_text("source"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.timeline_kind_filter)
                            .desired_width(100.0)
                            .hint_text("kind"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.timeline_from)
                            .desired_width(110.0)
                            .hint_text("from"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.timeline_to)
                            .desired_width(110.0)
                            .hint_text("to"),
                    );
                    if ui.button("Clear").clicked() {
                        self.timeline_source_filter.clear();
                        self.timeline_kind_filter.clear();
                        self.timeline_from.clear();
                        self.timeline_to.clear();
                    }
                    for (text, label, end_of_day) in [
                        (&self.timeline_from, "from", false),
                        (&self.timeline_to, "to", true),
                    ] {
                        if !text.trim().is_empty()
                            && parse_timestamp_input(text, end_of_day).is_none()
                        {
                            ui.colored_label(
                                ui_colors(ui.visuals()).error,
                                format!("{label}: not a time"),
                            );
                        }
                    }
                });

                let calendar = timeline_calendar(&self.filtered_timeline());
                if !calendar.is_empty() {
                    ui.add_space(GAP_SMALL);
                    ui.horizontal(|ui| {
                        ui.strong("Activity calendar");
                        ui.label("UTC; stronger colour is busier");
                    });
                    draw_calendar(ui, &calendar);
                }

                let filtered = self.filtered_case_events();
                ui.label(format!(
                    "{} event(s) shown, {} in the case",
                    filtered.len(),
                    self.case
                        .as_ref()
                        .map(|case| case.events.len())
                        .unwrap_or(0)
                ));
                egui::ScrollArea::vertical()
                    .id_salt("case_timeline")
                    .max_height(260.0)
                    .show(ui, |ui| {
                        if filtered.is_empty() {
                            ui.label(
                                "No events yet. Extract them from the document or add one \
                                 below.",
                            );
                        }
                        for event in &filtered {
                            ui.monospace(format!(
                                "{}  {:<12} {:<9} {}  {}",
                                format_unix_time(event.timestamp),
                                event.source,
                                event.kind.label(),
                                event.subject,
                                event.detail
                            ));
                        }
                    });
                ui.add_space(GAP_SMALL);
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        // Right-to-left layout: add in reverse so HTML stays
                        // left of CSV.
                        if ui.button("Export CSV…").clicked()
                            && let Some(path) = rfd::FileDialog::new()
                                .add_filter("CSV timeline", &["csv"])
                                .save_file()
                        {
                            let timeline = self.filtered_timeline();
                            match crate::fileio::write_file(&path, timeline.to_csv()) {
                                Ok(()) => {
                                    self.set_status(format!("Timeline saved to {}", path.display()))
                                }
                                Err(error) => {
                                    self.set_status(format!("Timeline export failed: {error}"))
                                }
                            }
                        }
                        if ui.button("Export HTML…").clicked()
                            && let Some(path) = rfd::FileDialog::new()
                                .add_filter("HTML timeline", &["html"])
                                .save_file()
                        {
                            let timeline = self.filtered_timeline();
                            match crate::fileio::write_file(&path, timeline.to_html()) {
                                Ok(()) => {
                                    self.set_status(format!("Timeline saved to {}", path.display()))
                                }
                                Err(error) => {
                                    self.set_status(format!("Timeline export failed: {error}"))
                                }
                            }
                        }
                    });
                });
            });
        self.dialogs.case = open;
    }

    /// Draw the dockable case tree: metadata, evidence, timeline by source,
    /// passwords (secrets hidden), examiners and the audit log.
    pub(crate) fn case_tree_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Case tree");
            if ui
                .button("Case…")
                .on_hover_text("Open the case & timeline dialog")
                .clicked()
            {
                self.dialogs.case = true;
            }
        });
        ui.separator();
        let mut sections = self.case.as_ref().map(case_tree).unwrap_or_default();
        if let Some(section) = workflow_results_section(
            &self.workflow_hash_results,
            &self.workflow_sigma_results,
            &self.workflow_yara_results,
        ) {
            sections.push(section);
        }
        if sections.is_empty() {
            ui.label("No case loaded. Open one from Case → Open case & timeline…");
            return;
        }
        let mut selected = self.case_tree_selected.clone();
        let mut jump = None;
        egui::ScrollArea::vertical()
            .id_salt("case_tree_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for section in &sections {
                    egui::CollapsingHeader::new(&section.title)
                        .id_salt(&section.title)
                        .default_open(true)
                        .show(ui, |ui| {
                            for row in &section.rows {
                                ui.horizontal_wrapped(|ui| {
                                    if ui
                                        .selectable_label(
                                            selected.as_deref() == Some(row.id.as_str()),
                                            &row.label,
                                        )
                                        .clicked()
                                    {
                                        selected = Some(row.id.clone());
                                    }
                                    if let Some(offset) = row.offset
                                        && ui
                                            .small_button("Jump")
                                            .on_hover_text("Jump to this offset in the hex view")
                                            .clicked()
                                    {
                                        jump = Some(offset);
                                    }
                                });
                                if !row.detail.is_empty() || !row.tags.is_empty() {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add_space(GAP_LARGE);
                                        if !row.detail.is_empty() {
                                            ui.weak(&row.detail);
                                        }
                                        for tag in &row.tags {
                                            tag_chip(ui, tag);
                                        }
                                    });
                                }
                                for hash in &row.hashes {
                                    ui.monospace(format!("            {hash}"));
                                }
                            }
                        });
                }
            });
        if selected != self.case_tree_selected {
            if let Some(id) = &selected {
                let evidence = sections
                    .iter()
                    .flat_map(|section| &section.rows)
                    .find(|row| row.id == *id)
                    .and_then(|row| row.evidence.clone());
                if let Some(evidence) = evidence {
                    self.case_selected = Some(evidence);
                }
            }
            self.case_tree_selected = selected;
        }
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
    }

    fn gallery_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.gallery;
        let mut jump = None;
        let items: Vec<GalleryItem> = self
            .gallery_items
            .iter()
            .take(MAX_GALLERY_THUMBS)
            .cloned()
            .collect();
        let total = self.gallery_items.len();
        let mut selected = self.gallery_selected.filter(|index| *index < items.len());
        egui::Window::new("Gallery")
            .open(&mut open)
            .resizable(true)
            .default_width(820.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        self.collect_gallery();
                    }
                    if ui.button("Extract…").clicked()
                        && let Some(directory) = rfd::FileDialog::new().pick_folder()
                    {
                        let result = self
                            .whole_content()
                            .map_err(std::io::Error::other)
                            .and_then(|bytes| {
                                let gallery = Gallery::collect(&bytes);
                                gallery
                                    .extract(&directory)
                                    .map(|files| (files.len(), gallery.to_html()))
                            });
                        match result {
                            Ok((count, html)) => {
                                let index = directory.join("index.html");
                                match crate::fileio::write_file(&index, html) {
                                    Ok(()) => self.set_status(format!(
                                        "Extracted {count} image(s); HTML index: {}",
                                        index.display()
                                    )),
                                    Err(error) => self.set_status(format!(
                                        "Extracted {count} image(s); index not written: {error}"
                                    )),
                                }
                            }
                            Err(error) => {
                                self.set_status(format!("Gallery extraction failed: {error}"))
                            }
                        }
                    }
                    ui.label(format!("{total} item(s)"));
                    if total > items.len() {
                        ui.label(format!("(showing first {})", items.len()));
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Jump to offset");
                    self.manual_link(ui, "Gallery, calendar and preview");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.gallery_jump)
                            .desired_width(130.0)
                            .hint_text("0x… or +N"),
                    );
                    if ui
                        .button("Jump")
                        .on_hover_text("Go to the typed offset, or to the selected item")
                        .clicked()
                    {
                        let base = self.active_tab().map(|tab| tab.cursor).unwrap_or(0);
                        match gallery_jump_target(&self.gallery_jump, base, selected, &items) {
                            Some(offset) => jump = Some(offset),
                            None => self.set_status("Enter an offset or select an item"),
                        }
                    }
                    if let Some(item) = selected.and_then(|index| items.get(index)) {
                        ui.separator();
                        ui.label(format!(
                            "{} at 0x{:08X}, {} bytes",
                            item.source.label(),
                            item.offset,
                            item.length
                        ));
                    }
                });
                ui.separator();
                let width = ui.available_width();
                let preview_width = (width * 0.35).clamp(200.0, 320.0);
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width((width - preview_width - 20.0).max(160.0));
                        egui::ScrollArea::vertical()
                            .id_salt("gallery_items")
                            .max_height(360.0)
                            .show(ui, |ui| {
                                if items.is_empty() {
                                    ui.label(
                                        "No embedded images. Refresh to scan the active document.",
                                    );
                                    return;
                                }
                                let columns = gallery_columns(
                                    ui.available_width(),
                                    GALLERY_THUMB_WIDTH + 8.0,
                                );
                                egui::Grid::new(("gallery_thumbs", columns))
                                    .num_columns(columns)
                                    .spacing([8.0, 8.0])
                                    .show(ui, |ui| {
                                        for (index, item) in items.iter().enumerate() {
                                            let response = gallery_thumbnail(
                                                ui,
                                                item,
                                                selected == Some(index),
                                            );
                                            if response.clicked() {
                                                selected = Some(index);
                                            }
                                            if response.double_clicked() {
                                                jump = Some(item.offset);
                                            }
                                            if (index + 1) % columns == 0 {
                                                ui.end_row();
                                            }
                                        }
                                    });
                            });
                    });
                    ui.separator();
                    ui.vertical(|ui| {
                        ui.set_width(preview_width);
                        let preview = self.gallery_preview(selected);
                        draw_gallery_preview(ui, preview.as_ref());
                    });
                });
            });
        self.gallery_selected = selected.filter(|index| *index < self.gallery_items.len());
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
        self.dialogs.gallery = open;
    }

    fn case_report_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.case_report;
        let report = self.case.as_ref().map(|case| case.to_html());
        let summary = self.case.as_ref().map(|case| {
            format!(
                "{}: {} evidence item(s), {} event(s)",
                case.name,
                case.evidence.len(),
                case.events.len()
            )
        });
        egui::Window::new("Case report")
            .open(&mut open)
            .resizable(true)
            .default_width(780.0)
            .show(ctx, |ui| {
                let Some(report) = &report else {
                    ui.label("No case loaded. Use Tools → Case & timeline to create or open one.");
                    return;
                };
                ui.horizontal(|ui| {
                    if let Some(summary) = &summary {
                        ui.label(summary);
                    }
                    if ui.button("Save report…").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .add_filter("HTML report", &["html"])
                            .save_file()
                    {
                        match crate::fileio::write_file(&path, report) {
                            Ok(()) => {
                                self.set_status(format!("Report saved to {}", path.display()))
                            }
                            Err(error) => self.set_status(format!("Report failed: {error}")),
                        }
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("case_report_scroll")
                    .max_height(500.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(egui::RichText::new(report).monospace())
                                .selectable(true),
                        );
                    });
            });
        self.dialogs.case_report = open;
    }

    fn log_viewer_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.log_viewer;
        egui::Window::new("Log viewer")
            .open(&mut open)
            .resizable(true)
            .default_width(760.0)
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    egui::ComboBox::from_id_salt("log_kind")
                        .selected_text(LOG_KINDS.get(self.log_kind).copied().unwrap_or("-"))
                        .show_ui(ui, |ui| {
                            for (index, kind) in LOG_KINDS.iter().enumerate() {
                                ui.selectable_value(&mut self.log_kind, index, *kind);
                            }
                        });
                    ui.add(egui::TextEdit::singleline(&mut self.log_path).desired_width(360.0));
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.log_path = path.display().to_string();
                    }
                    if ui.button("Load").clicked() {
                        self.load_log();
                    }
                });
                if !self.log_message.is_empty() {
                    ui.label(&self.log_message);
                }
                ui.separator();
                if self.log_rows.is_empty() {
                    ui.label(
                        "No log rows yet. Choose a journal, unified log or PCAP file and \
                         press Load.",
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("log_rows")
                        .max_height(420.0)
                        .show(ui, |ui| {
                            egui::Grid::new("log_grid")
                                .num_columns(3)
                                .striped(true)
                                .show(ui, |ui| {
                                    for header in ["Time", "Source", "Text"] {
                                        ui.strong(header);
                                    }
                                    ui.end_row();
                                    for row in &self.log_rows {
                                        ui.monospace(&row.time);
                                        ui.label(&row.source);
                                        ui.label(&row.text);
                                        ui.end_row();
                                    }
                                });
                        });
                }
            });
        self.dialogs.log_viewer = open;
    }

    fn volume_journals_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.volume_journals;
        let mut load = false;
        let mut load_current = false;
        let mut apply_target: Option<(JournalRedoTarget, JournalApplyMode)> = None;
        let previous_source = self.journal_source;
        egui::Window::new("Volume journals")
            .open(&mut open)
            .resizable(true)
            .default_width(860.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Image");
                    self.manual_link(ui, "Volume journals");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.journal_path)
                            .desired_width(360.0)
                            .hint_text("disk image or device"),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.journal_path = path.display().to_string();
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Start");
                    ui.add(egui::TextEdit::singleline(&mut self.journal_start).desired_width(90.0));
                    ui.label("Length");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.journal_length).desired_width(90.0),
                    );
                    ui.label("Sector");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.journal_sector).desired_width(60.0),
                    )
                    .on_hover_text("Logical sector size of the image: a power of two ≥ 512");
                    if ui.button("Load image").clicked() {
                        load = true;
                    }
                    if ui.button("Load current document").clicked() {
                        load_current = true;
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Activity source");
                    let selected = JOURNAL_SOURCE_CHOICES
                        .get(self.journal_source)
                        .copied()
                        .unwrap_or("all sources");
                    egui::ComboBox::from_id_salt("journal_source")
                        .selected_text(selected)
                        .show_ui(ui, |ui| {
                            for (index, choice) in JOURNAL_SOURCE_CHOICES.iter().enumerate() {
                                ui.selectable_value(&mut self.journal_source, index, *choice);
                            }
                        });
                    ui.weak(format!(
                        "{} volume(s), {} activity row(s)",
                        self.journal_volumes.len(),
                        self.journal_volume_rows.len()
                    ));
                });
                ui.separator();
                if !self.journal_volume_message.is_empty() {
                    egui::ScrollArea::vertical()
                        .id_salt("journal_volume_summary")
                        .max_height(180.0)
                        .show(ui, |ui| {
                            for line in self.journal_volume_message.lines() {
                                ui.add(
                                    egui::Label::new(egui::RichText::new(line).monospace())
                                        .wrap_mode(egui::TextWrapMode::Wrap),
                                );
                            }
                        });
                    ui.separator();
                }
                if self.journal_volume_rows.is_empty() {
                    ui.label(
                        "No volume journal activity yet. Open an NTFS or ext image and press \
                         Load image or Load current document.",
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("journal_volume_rows")
                        .max_height(420.0)
                        .show(ui, |ui| {
                            egui::Grid::new("journal_volume_grid")
                                .num_columns(4)
                                .striped(true)
                                .show(ui, |ui| {
                                    for header in ["Time", "Source", "Text", "Apply"] {
                                        ui.strong(header);
                                    }
                                    ui.end_row();
                                    for (index, row) in self.journal_volume_rows.iter().enumerate()
                                    {
                                        ui.monospace(&row.time);
                                        ui.label(&row.source);
                                        ui.add(
                                            egui::Label::new(&row.text)
                                                .wrap_mode(egui::TextWrapMode::Wrap),
                                        );
                                        match self
                                            .journal_volume_redo
                                            .get(index)
                                            .and_then(|target| target.as_ref())
                                        {
                                            Some(target) => {
                                                ui.horizontal(|ui| {
                                                    if ui.button("Apply redo").clicked() {
                                                        apply_target = Some((
                                                            target.clone(),
                                                            JournalApplyMode::Redo,
                                                        ));
                                                    }
                                                    if ui.button("Apply undo").clicked() {
                                                        apply_target = Some((
                                                            target.clone(),
                                                            JournalApplyMode::Undo,
                                                        ));
                                                    }
                                                });
                                            }
                                            None => {
                                                ui.label("-");
                                            }
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                }
            });
        self.dialogs.volume_journals = open;
        if load {
            self.load_volume_journals();
        }
        if load_current {
            self.load_volume_journals_from_document();
        }
        if self.journal_source != previous_source {
            self.refresh_volume_journal_rows();
        }
        if let Some((target, mode)) = apply_target {
            self.apply_volume_journal_with_output(&target, mode, |name, outcome| {
                rfd::FileDialog::new()
                    .set_file_name(journal_apply_output_name(name, outcome.mft))
                    .save_file()
            });
        }
    }

    fn recovery_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.recovery;
        egui::Window::new("Deleted-file recovery")
            .open(&mut open)
            .resizable(true)
            .default_width(880.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Image");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.recover_path)
                            .desired_width(360.0)
                            .hint_text("disk image"),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.recover_path = path.display().to_string();
                    }
                    ui.label("Sector");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.recover_sector).desired_width(60.0),
                    )
                    .on_hover_text("Logical sector size of the image");
                    if ui.button("Load").clicked() {
                        self.load_recovery_entries();
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("Name");
                    ui.add(egui::TextEdit::singleline(&mut self.recover_name).desired_width(100.0));
                    ui.label("Extension");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.recover_extension).desired_width(60.0),
                    );
                    ui.label("Min size");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.recover_min_size).desired_width(70.0),
                    );
                    ui.label("Max size");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.recover_max_size).desired_width(70.0),
                    );
                    ui.checkbox(&mut self.recover_deleted_only, "Deleted only")
                        .on_hover_text("Hide live entries");
                    ui.checkbox(&mut self.recover_tree_view, "Tree")
                        .on_hover_text("Group the deleted entries into a directory tree");
                });
                if !self.recover_message.is_empty() {
                    ui.label(&self.recover_message);
                }
                let filter = self.recovery_filter();
                let rows = filter_recovery(&self.recover_entries, &filter);
                ui.label(format!(
                    "{} of {} entr(ies)",
                    rows.len(),
                    self.recover_entries.len()
                ));
                ui.separator();
                if self.recover_tree_view {
                    let tree = self.recovery_tree(&rows);
                    let tree_rows =
                        recovery_tree_rows(&tree, &rows, crate::app::MAX_RECOVERY_SHOWN);
                    if tree_rows.is_empty() {
                        ui.label("No deleted entries among the filtered rows");
                    }
                    egui::ScrollArea::vertical()
                        .id_salt("recovery_tree_entries")
                        .max_height(240.0)
                        .show(ui, |ui| {
                            for entry in &tree_rows {
                                let mut label = "  ".repeat(entry.depth);
                                label.push_str(&entry.label);
                                if let Some(size) = entry.size {
                                    label.push_str(&format!("  {size} bytes"));
                                }
                                if let Some(recover_row) = entry.recover_row
                                    && let Some(row) = self.recover_entries.get(recover_row)
                                    && row.recovered
                                    && !row.deleted
                                {
                                    label.push_str("  (recovered)");
                                }
                                if entry.header {
                                    ui.strong(label);
                                } else if let Some(recover_row) = entry.recover_row {
                                    if ui
                                        .selectable_label(
                                            self.recover_selected == Some(recover_row),
                                            label,
                                        )
                                        .clicked()
                                    {
                                        self.recover_selected = Some(recover_row);
                                        self.preview_recovery();
                                    }
                                } else {
                                    ui.label(label);
                                }
                            }
                        });
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("recovery_entries")
                        .max_height(240.0)
                        .show(ui, |ui| {
                            egui::Grid::new("recovery_grid")
                                .num_columns(4)
                                .striped(true)
                                .show(ui, |ui| {
                                    for header in ["Path", "Size", "Source", "State"] {
                                        ui.strong(header);
                                    }
                                    ui.end_row();
                                    for entry in rows.iter().take(crate::app::MAX_RECOVERY_SHOWN) {
                                        if ui
                                            .selectable_label(
                                                self.recover_selected == Some(entry.row),
                                                &entry.path,
                                            )
                                            .clicked()
                                        {
                                            self.recover_selected = Some(entry.row);
                                            self.preview_recovery();
                                        }
                                        ui.monospace(entry.size.to_string());
                                        ui.label(entry.source);
                                        ui.label(if entry.deleted {
                                            "deleted"
                                        } else if entry.recovered {
                                            "recovered"
                                        } else {
                                            "live"
                                        });
                                        ui.end_row();
                                    }
                                });
                        });
                }
                if let Some(preview) = &self.recover_preview {
                    ui.separator();
                    ui.strong("Preview (first 4 KiB)");
                    egui::ScrollArea::vertical()
                        .id_salt("recovery_preview")
                        .max_height(160.0)
                        .show(ui, |ui| {
                            ui.monospace(dump_rows(preview, 16));
                        });
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Recover to");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.recover_directory)
                            .desired_width(320.0),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(directory) = rfd::FileDialog::new().pick_folder()
                    {
                        self.recover_directory = directory.display().to_string();
                    }
                    right_aligned(ui, |ui| {
                        if ui
                            .add_enabled(
                                !self.recover_entries.is_empty(),
                                egui::Button::new("Recover all"),
                            )
                            .on_disabled_hover_text("Load an image first")
                            .on_hover_text(
                                "Write every filtered entry, never over the source image",
                            )
                            .clicked()
                        {
                            self.start_recover_to_directory();
                        }
                    });
                });
                self.task_progress_row(ui);
            });
        self.dialogs.recovery = open;
    }

    fn sqlite_explorer_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.sqlite_explorer;
        egui::Window::new("SQLite Explorer (read-only)")
            .open(&mut open)
            .resizable(true)
            .default_width(880.0)
            .show(ctx, |ui| {
                ui.label(
                    "Read-only: schema objects, a bounded row sample, and a query-designer preview. No editing.",
                );
                ui.horizontal(|ui| {
                    ui.label("Database");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sqlite_path)
                            .desired_width(380.0)
                            .hint_text("SQLite database"),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.sqlite_path = path.display().to_string();
                    }
                    if ui.button("Open").clicked() {
                        self.load_sqlite_explorer();
                    }
                });
                if !self.sqlite_message.is_empty() {
                    ui.label(&self.sqlite_message);
                }
                if let Some(properties) = &self.sqlite_properties {
                    ui.separator();
                    ui.strong("Properties");
                    let lines = sqlite_property_lines(properties);
                    egui::ScrollArea::vertical()
                        .id_salt("sqlite_explorer_properties")
                        .max_height(180.0)
                        .show(ui, |ui| {
                            for line in &lines {
                                ui.monospace(line);
                            }
                        });
                }
                if self.sqlite_tables.is_empty() {
                    ui.label("No database opened, or it has no schema objects.");
                } else {
                    ui.separator();
                    ui.strong("Tables");
                    let lines = sqlite_table_lines(&self.sqlite_tables);
                    let mut clicked: Option<String> = None;
                    egui::ScrollArea::vertical()
                        .id_salt("sqlite_explorer_tables")
                        .max_height(120.0)
                        .show(ui, |ui| {
                            for (index, line) in lines.iter().enumerate() {
                                let name = self.sqlite_tables[index].name.clone();
                                let selected =
                                    self.sqlite_selected.as_deref() == Some(name.as_str());
                                if ui.selectable_label(selected, line).clicked() {
                                    clicked = Some(name);
                                }
                            }
                        });
                    if let Some(name) = clicked {
                        self.select_sqlite_table(&name);
                    }
                    let schema = self
                        .sqlite_tables
                        .iter()
                        .find(|table| self.sqlite_selected.as_deref() == Some(table.name.as_str()))
                        .and_then(|table| table.sql.clone());
                    match &schema {
                        Some(sql) => {
                            ui.strong("Schema");
                            ui.monospace(sql);
                        }
                        None => {
                            ui.label("No SQL recorded for the selected object.");
                        }
                    }
                    ui.separator();
                    ui.strong(format!("Rows ({} shown)", self.sqlite_rows.len()));
                    let sample = sqlite_sample_rows(&self.sqlite_rows);
                    let columns = sample.iter().map(Vec::len).max().unwrap_or(0);
                    if columns == 0 {
                        ui.label("No rows in the sample.");
                    } else {
                        egui::ScrollArea::vertical()
                            .id_salt("sqlite_explorer_rows")
                            .max_height(240.0)
                            .show(ui, |ui| {
                                egui::Grid::new("sqlite_explorer_grid")
                                    .num_columns(columns + 1)
                                    .striped(true)
                                    .show(ui, |ui| {
                                        ui.strong("#");
                                        for column in 1..=columns {
                                            ui.strong(column.to_string());
                                        }
                                        ui.end_row();
                                        for (row_index, row) in sample.iter().enumerate() {
                                            ui.monospace((row_index + 1).to_string());
                                            let original = self.sqlite_rows.get(row_index);
                                            for (cell_index, cell) in row.iter().enumerate() {
                                                // Integer cells keep their raw value and
                                                // gain any guessed dates next to it.
                                                let text = original
                                                    .and_then(|row| row.get(cell_index))
                                                    .map(sqlite_value_display_label)
                                                    .unwrap_or_else(|| cell.clone());
                                                ui.monospace(text);
                                            }
                                            ui.end_row();
                                        }
                                    });
                            });
                    }
                    ui.horizontal(|ui| {
                        if ui.button("Export sample CSV…").clicked()
                            && let Some(path) = rfd::FileDialog::new().save_file()
                        {
                            match std::fs::write(&path, sqlite_rows_csv(&self.sqlite_rows)) {
                                Ok(()) => {
                                    self.sqlite_message =
                                        format!("Exported the row sample to {}", path.display());
                                }
                                Err(error) => {
                                    self.sqlite_message =
                                        format!("Cannot write {}: {error}", path.display());
                                }
                            }
                        }
                    });
                    self.sqlite_designer_panel(ui);
                    self.sqlite_query_panel(ui);
                    self.sqlite_edit_panel(ui);
                    self.sqlite_forensics_panel(ui);
                }
            });
        self.dialogs.sqlite_explorer = open;
    }

    fn ingest_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.ingest;
        egui::Window::new("Ingest runner")
            .open(&mut open)
            .resizable(true)
            .default_width(720.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Input");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ingest_path)
                            .desired_width(360.0)
                            .hint_text("file or directory"),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.ingest_path = path.display().to_string();
                    }
                    if ui.button("Browse directory…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_folder()
                    {
                        self.ingest_path = path.display().to_string();
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("Modules");
                    for (index, label) in INGEST_MODULES.iter().enumerate() {
                        ui.checkbox(&mut self.ingest_modules[index], *label);
                    }
                });
                let fraction = self
                    .ingest_progress
                    .lock()
                    .map(|value| *value)
                    .unwrap_or(0.0);
                ui.horizontal(|ui| {
                    ui.add(egui::ProgressBar::new(fraction).show_percentage());
                    ui.monospace(ingest_progress_label(fraction, self.ingest_running));
                });
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        // Right-to-left layout: Cancel first keeps it right
                        // of Run.
                        if ui
                            .add_enabled(self.ingest_running, egui::Button::new("Cancel"))
                            .on_disabled_hover_text("Nothing is running")
                            .clicked()
                        {
                            self.cancel_ingest();
                        }
                        if ui
                            .add_enabled(!self.ingest_running, egui::Button::new("Run"))
                            .on_disabled_hover_text("An ingest is already running")
                            .clicked()
                        {
                            self.run_ingest();
                        }
                    });
                });
                if !self.ingest_message.is_empty() {
                    ui.label(&self.ingest_message);
                }
                ui.separator();
                if self.ingest_records.is_empty() {
                    ui.label("No records yet. Choose an input, the modules, then press Run.");
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("ingest_records")
                        .max_height(360.0)
                        .show(ui, |ui| {
                            for record in &self.ingest_records {
                                ui.monospace(record);
                            }
                        });
                }
            });
        self.dialogs.ingest = open;
    }

    fn workflow_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.workflow;
        let mut jump = None;
        let has_results = !self.workflow_hash_results.is_empty()
            || !self.workflow_sigma_results.is_empty()
            || !self.workflow_yara_results.is_empty()
            || !self.workflow_events.is_empty();
        egui::Window::new("Case workflow")
            .open(&mut open)
            .resizable(true)
            .default_width(760.0)
            .show(ctx, |ui| {
                ui.label(
                    "Classify evidence hashes, hunt the timeline with Sigma rules and \
                     scan evidence with YARA rules, then record the results in the case.",
                );
                ui.horizontal(|ui| {
                    ui.label("Hash set");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.workflow_hashset_path)
                            .desired_width(340.0),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.workflow_hashset_path = path.display().to_string();
                    }
                });
                ui.horizontal(|ui| {
                    if ui.button("Save hash DB…").clicked()
                        && let Some(dir) = rfd::FileDialog::new().pick_folder()
                    {
                        self.save_workflow_hash_db(&dir);
                    }
                    if ui.button("Load hash DB…").clicked()
                        && let Some(dir) = rfd::FileDialog::new().pick_folder()
                    {
                        self.load_workflow_hash_db(&dir);
                    }
                    if let Some(known) = &self.workflow_known_files {
                        ui.weak(format!("loaded hash DB: {} entr(ies)", known.len()));
                    }
                });
                let hash_entries = self
                    .workflow_known_files
                    .as_ref()
                    .map(workflow_hash_entries)
                    .unwrap_or_default();
                if !hash_entries.is_empty() {
                    ui.horizontal(|ui| {
                        ui.label("Hash DB entries");
                        ui.weak(format!("{} selected", self.workflow_selected_hashes.len()));
                    });
                    egui::ScrollArea::vertical()
                        .id_salt("workflow_hash_entries")
                        .max_height(140.0)
                        .show(ui, |ui| {
                            for entry in hash_entries.iter().take(WORKFLOW_HASH_ENTRY_ROWS) {
                                let key = (entry.algorithm, entry.digest.clone());
                                let mut selected = self.workflow_selected_hashes.contains(&key);
                                let label = format!(
                                    "{} {} {} [{}]",
                                    entry.algorithm.label(),
                                    entry.digest,
                                    entry.name,
                                    entry.category.label()
                                );
                                if ui.checkbox(&mut selected, label).clicked() {
                                    if selected {
                                        if !self.workflow_selected_hashes.contains(&key) {
                                            self.workflow_selected_hashes.push(key);
                                        }
                                    } else {
                                        self.workflow_selected_hashes
                                            .retain(|candidate| candidate != &key);
                                    }
                                }
                            }
                        });
                    if hash_entries.len() > WORKFLOW_HASH_ENTRY_ROWS {
                        ui.weak(format!(
                            "showing first {WORKFLOW_HASH_ENTRY_ROWS} of {} entries",
                            hash_entries.len()
                        ));
                    }
                    let has_selection = !self.workflow_selected_hashes.is_empty();
                    ui.horizontal(|ui| {
                        ui.label("Assign category");
                        for category in HashSetCategory::ALL {
                            let text = match category {
                                HashSetCategory::Notable => "Notable (known bad)",
                                HashSetCategory::Irrelevant => "Irrelevant (known good)",
                                HashSetCategory::Uncategorized => "Uncategorized",
                            };
                            if ui
                                .add_enabled(has_selection, egui::Button::new(text))
                                .on_disabled_hover_text("Select an entry first")
                                .clicked()
                            {
                                self.assign_workflow_hash_category(category);
                            }
                        }
                    });
                }
                ui.horizontal(|ui| {
                    ui.label("Sigma rules");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.workflow_sigma_path)
                            .desired_width(340.0),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.workflow_sigma_path = path.display().to_string();
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("Sigma level");
                    egui::ComboBox::from_id_salt("workflow_sigma_level")
                        .selected_text(match self.workflow_sigma_level {
                            0 => "Any".to_string(),
                            index => SIGMA_LEVEL_CHOICES
                                .get(index - 1)
                                .map(|level| level.label().to_string())
                                .unwrap_or_else(|| "Any".to_string()),
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.workflow_sigma_level, 0, "Any");
                            for (index, level) in SIGMA_LEVEL_CHOICES.iter().enumerate() {
                                ui.selectable_value(
                                    &mut self.workflow_sigma_level,
                                    index + 1,
                                    level.label(),
                                );
                            }
                        });
                    ui.label("Status");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.workflow_sigma_status)
                            .desired_width(80.0),
                    )
                    .on_hover_text("Only rules with this status, e.g. stable or test");
                    ui.label("Tags");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.workflow_sigma_tags)
                            .desired_width(160.0),
                    )
                    .on_hover_text("Space-separated tags; * and ? wildcards accepted");
                });
                ui.horizontal(|ui| {
                    ui.label("YARA rules");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.workflow_yara_path)
                            .desired_width(340.0),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.workflow_yara_path = path.display().to_string();
                    }
                });
                if !self.workflow_message.is_empty() {
                    ui.label(&self.workflow_message);
                }
                self.task_progress_row(ui);
                ui.separator();
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        // Right-to-left layout: Add is rightmost, Run left of it.
                        if ui
                            .add_enabled(has_results, egui::Button::new("Add results to case"))
                            .on_disabled_hover_text("Run a rule set first")
                            .clicked()
                        {
                            self.add_workflow_results_to_case();
                        }
                        if ui
                            .add_enabled(!self.task_running(), egui::Button::new("Run"))
                            .on_disabled_hover_text("An operation is still running")
                            .clicked()
                        {
                            self.run_case_workflow();
                        }
                    });
                });
                egui::ScrollArea::vertical()
                    .id_salt("workflow_results")
                    .max_height(360.0)
                    .show(ui, |ui| {
                        result_section(ui, "Hash classification", &self.workflow_hash_results);
                        if !self.workflow_sigma_results.is_empty() {
                            egui::CollapsingHeader::new(format!(
                                "Sigma matches ({})",
                                self.workflow_sigma_results.len()
                            ))
                            .default_open(true)
                            .show(ui, |ui| {
                                egui::ScrollArea::vertical()
                                    .id_salt("workflow_sigma")
                                    .max_height(140.0)
                                    .show(ui, |ui| {
                                        for (index, row) in
                                            self.workflow_sigma_results.iter().enumerate()
                                        {
                                            ui.horizontal_wrapped(|ui| {
                                                ui.monospace(row);
                                                if let Some(offset) = self
                                                    .workflow_sigma_offsets
                                                    .get(index)
                                                    .copied()
                                                    .flatten()
                                                    && ui
                                                        .small_button("Jump")
                                                        .on_hover_text(
                                                            "Jump to the offset named by the match",
                                                        )
                                                        .clicked()
                                                {
                                                    jump = Some(offset);
                                                }
                                            });
                                        }
                                    });
                            });
                        }
                        result_section(ui, "YARA matches", &self.workflow_yara_results);
                    });
            });
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
        self.dialogs.workflow = open;
    }

    fn remote_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.remote;
        egui::Window::new("Open remote device")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                egui::Grid::new("remote_grid")
                    .num_columns(2)
                    .show(ui, |ui| {
                        ui.label("Server");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.remote_host)
                                    .desired_width(180.0)
                                    .hint_text("host or address"),
                            );
                            ui.label("Port");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.remote_port)
                                    .desired_width(60.0),
                            );
                        });
                        ui.end_row();
                        ui.label("Export");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.remote_export)
                                    .desired_width(180.0),
                            );
                            if ui.button("List exports").clicked() {
                                self.list_remote_exports();
                            }
                        });
                        ui.end_row();
                    });
                if !self.remote_exports.is_empty() {
                    egui::ScrollArea::vertical()
                        .id_salt("remote_exports")
                        .max_height(120.0)
                        .show(ui, |ui| {
                            let exports = self.remote_exports.clone();
                            for export in exports {
                                if ui
                                    .selectable_label(self.remote_export == export, &export)
                                    .clicked()
                                {
                                    self.remote_export = export;
                                }
                            }
                        });
                }
                if !self.remote_message.is_empty() {
                    ui.label(&self.remote_message);
                }
                ui.separator();
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        if ui
                            .button("Connect")
                            .on_hover_text("Open the export read-only like a device")
                            .clicked()
                        {
                            self.open_remote_device();
                        }
                    });
                });
            });
        self.dialogs.remote = open;
    }

    fn memory_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.memory;
        let mut jump = None;
        egui::Window::new("Memory analysis")
            .open(&mut open)
            .resizable(true)
            .default_width(760.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Dump");
                    ui.add(egui::TextEdit::singleline(&mut self.memory_path).desired_width(360.0));
                    if ui.button("Browse…").clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.memory_path = path.display().to_string();
                    }
                    if ui.button("Analyze").clicked() {
                        self.analyze_memory();
                    }
                });
                if !self.memory_message.is_empty() {
                    ui.label(&self.memory_message);
                }
                ui.separator();
                if self.memory_processes.is_empty() && self.memory_modules.is_empty() {
                    ui.label("No memory dump analyzed yet. Choose a dump and press Analyze.");
                }
                egui::ScrollArea::vertical()
                    .id_salt("memory_scroll")
                    .max_height(420.0)
                    .show(ui, |ui| {
                        egui::CollapsingHeader::new(format!(
                            "Processes ({})",
                            self.memory_processes.len()
                        ))
                        .default_open(true)
                        .show(ui, |ui| {
                            for row in &self.memory_processes {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(&row.name);
                                    ui.weak(&row.detail);
                                    if let Some(offset) = row.offset
                                        && ui.small_button("Jump").clicked()
                                    {
                                        jump = Some(offset);
                                    }
                                });
                            }
                        });
                        egui::CollapsingHeader::new(format!(
                            "Modules ({})",
                            self.memory_modules.len()
                        ))
                        .default_open(false)
                        .show(ui, |ui| {
                            for row in &self.memory_modules {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(&row.name);
                                    ui.weak(&row.detail);
                                });
                            }
                        });
                    });
            });
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
        self.dialogs.memory = open;
    }

    fn block_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.block;
        egui::Window::new("Block")
            .open(&mut open)
            .resizable(true)
            .default_width(660.0)
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.block_mode, "Block mode")
                        .on_hover_text("Ctrl+C copies the block, Ctrl+V replaces it");
                    ui.label("Start");
                    ui.add(egui::TextEdit::singleline(&mut self.block_start).desired_width(80.0));
                    ui.label("End");
                    ui.add(egui::TextEdit::singleline(&mut self.block_end).desired_width(80.0));
                    ui.label("Columns");
                    ui.add(egui::TextEdit::singleline(&mut self.block_columns).desired_width(50.0));
                    ui.label("Fill");
                    ui.add(egui::TextEdit::singleline(&mut self.block_pattern).desired_width(60.0));
                });
                let block = self.block_selection();
                match &block {
                    Ok(block) => {
                        let rows = block.end.saturating_sub(block.start) / block.columns + 1;
                        ui.label(format!(
                            "0x{:X}..0x{:X}: {rows} row(s) x {} column(s)",
                            block.start, block.end, block.columns
                        ));
                    }
                    Err(error) => {
                        ui.colored_label(ui_colors(ui.visuals()).error, error);
                    }
                }
                if let (Ok(block), Some(tab)) = (&block, self.active_tab()) {
                    let rows = tab.doc.block_copy(*block);
                    egui::ScrollArea::vertical()
                        .id_salt("block_rows")
                        .max_height(140.0)
                        .show(ui, |ui| {
                            for (number, row) in rows.iter().take(16).enumerate() {
                                ui.monospace(format!(
                                    "{number:>4}  {}",
                                    encoding::format_hex(row, true, " ")
                                ));
                            }
                        });
                }
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    for action in BlockAction::ALL {
                        if ui
                            .button(action.label())
                            .on_hover_text(match action {
                                BlockAction::Copy => "Copy the block rows as hex text",
                                BlockAction::Fill => "Fill the block with the fill pattern",
                                BlockAction::Replace => "Replace the block with the clipboard rows",
                                BlockAction::Insert => "Insert the clipboard bytes into the block",
                                BlockAction::Delete => "Delete the block bytes",
                            })
                            .clicked()
                        {
                            self.run_block_action(action);
                        }
                    }
                });
                if !self.block_message.is_empty() {
                    ui.label(&self.block_message);
                }
            });
        self.dialogs.block = open;
    }

    fn histogram_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.histogram;
        egui::Window::new("Byte histogram")
            .open(&mut open)
            .resizable(true)
            .default_width(680.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        self.refresh_histogram();
                    }
                    ui.checkbox(&mut self.histogram_selection, "Selection only")
                        .on_hover_text("Analyze the selection instead of the whole document");
                    if !self.histogram_message.is_empty() {
                        ui.label(&self.histogram_message);
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("histogram_scroll")
                    .max_height(480.0)
                    .show(ui, |ui| {
                        if let Some(histogram) = &self.histogram {
                            ui.strong("Byte frequencies");
                            let max = histogram.max().max(1);
                            egui::Grid::new("histogram_grid")
                                .num_columns(2)
                                .striped(true)
                                .show(ui, |ui| {
                                    for (value, count) in histogram.counts.iter().enumerate() {
                                        if *count == 0 {
                                            continue;
                                        }
                                        ui.monospace(format!("{value:02X}"));
                                        ui.add(
                                            egui::ProgressBar::new(*count as f32 / max as f32)
                                                .desired_width(220.0)
                                                .text(count.to_string()),
                                        );
                                        ui.end_row();
                                    }
                                });
                            ui.separator();
                            ui.strong("Top digrams");
                            egui::Grid::new("digram_grid")
                                .num_columns(2)
                                .striped(true)
                                .show(ui, |ui| {
                                    for (pair, count) in &self.histogram_digrams {
                                        ui.monospace(pair);
                                        ui.monospace(count.to_string());
                                        ui.end_row();
                                    }
                                });
                            ui.separator();
                            ui.strong("Entropy");
                            ui.monospace(&self.histogram_entropy);
                        }
                        if let Some(classes) = &self.histogram_classes {
                            ui.separator();
                            ui.strong("Byte classes");
                            for (label, percent) in class_percentages(classes) {
                                ui.label(format!("{label}: {percent:.1}%"));
                            }
                        }
                        if self.histogram.is_none() {
                            ui.label("No histogram yet. Open a document and press Refresh.");
                        }
                    });
            });
        self.dialogs.histogram = open;
    }

    fn processor_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.processor;
        egui::Window::new("Data processor")
            .open(&mut open)
            .resizable(true)
            .default_width(720.0)
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    egui::ComboBox::from_id_salt("processor_preset")
                        .selected_text(
                            PROCESSOR_PRESETS
                                .get(self.processor_preset)
                                .copied()
                                .unwrap_or("-"),
                        )
                        .show_ui(ui, |ui| {
                            for (index, name) in PROCESSOR_PRESETS.iter().enumerate() {
                                ui.selectable_value(&mut self.processor_preset, index, *name);
                            }
                        });
                    ui.label("Parameter");
                    ui.add(egui::DragValue::new(&mut self.processor_parameter).range(0..=255));
                    if ui
                        .add_enabled(
                            self.processor_chain.len() < crate::app::MAX_PROCESSOR_NODES,
                            egui::Button::new("Add"),
                        )
                        .on_disabled_hover_text("The chain is full")
                        .clicked()
                        && let Some(name) = PROCESSOR_PRESETS.get(self.processor_preset)
                        && let Some(operation) = processor_operation(name, self.processor_parameter)
                    {
                        self.processor_chain.push(operation);
                    }
                });
                ui.label(processor_chain_label(&self.processor_chain));
                egui::ScrollArea::vertical()
                    .id_salt("processor_chain")
                    .max_height(140.0)
                    .show(ui, |ui| {
                        let mut remove = None;
                        for (index, operation) in self.processor_chain.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.monospace(format!("{}. {}", index + 1, operation.name()));
                                if ui.small_button("Remove").clicked() {
                                    remove = Some(index);
                                }
                            });
                        }
                        if let Some(index) = remove {
                            self.processor_chain.remove(index);
                        }
                    });
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button("Preview")
                        .on_hover_text("Process the selection or document without changing it")
                        .clicked()
                    {
                        self.run_processor(false);
                    }
                    if ui
                        .button("Apply as new document")
                        .on_hover_text("Process and open the result in a new tab")
                        .clicked()
                    {
                        self.run_processor(true);
                    }
                    if ui
                        .button("Graph → text")
                        .on_hover_text("Write the chain as graph text")
                        .clicked()
                    {
                        self.save_processor_graph();
                    }
                    if ui
                        .button("Text → graph")
                        .on_hover_text("Load the chain from graph text")
                        .clicked()
                    {
                        self.load_processor_graph();
                    }
                });
                ui.add(
                    egui::TextEdit::multiline(&mut self.processor_graph_text)
                        .code_editor()
                        .desired_rows(5)
                        .desired_width(f32::INFINITY)
                        .hint_text("graph text"),
                );
                if !self.processor_message.is_empty() {
                    ui.label(&self.processor_message);
                }
                ui.separator();
                if let Some(preview) = &self.processor_preview {
                    ui.strong(format!("Preview ({} bytes)", preview.len()));
                    egui::ScrollArea::vertical()
                        .id_salt("processor_preview")
                        .max_height(200.0)
                        .show(ui, |ui| {
                            ui.monospace(dump_rows(preview, 16));
                        });
                } else {
                    ui.label("No preview yet. Build a chain and press Preview.");
                }
            });
        self.dialogs.processor = open;
    }

    fn print_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.print;
        let mut close = false;
        let mut print = false;
        let mut save = false;
        let mut view = false;
        egui::Window::new("Print")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                if let Some(pdf) = &self.print_pdf {
                    ui.label(print_preview_label(&self.print_job_name, pdf));
                } else {
                    ui.label("Nothing is rendered yet.");
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Printer");
                    egui::ComboBox::from_id_salt("print_target")
                        .selected_text(
                            self.print_selected
                                .clone()
                                .unwrap_or_else(|| "No printer".to_string()),
                        )
                        .show_ui(ui, |ui| {
                            for printer in &self.print_printers {
                                ui.selectable_value(
                                    &mut self.print_selected,
                                    Some(printer.clone()),
                                    printer,
                                );
                            }
                        });
                });
                if self.print_printers.is_empty() {
                    ui.weak(
                        "No printer is configured (lpstat -a is empty). Save as PDF \
                         instead.",
                    );
                }
                ui.separator();
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        // Right-to-left layout: Close first keeps it rightmost.
                        if ui.button("Close").clicked() {
                            close = true;
                        }
                        if ui
                            .button("View PDF")
                            .on_hover_text("Open the rendered PDF in the system viewer")
                            .clicked()
                        {
                            view = true;
                        }
                        if ui.button("Save as PDF…").clicked() {
                            save = true;
                        }
                        if ui
                            .add_enabled(self.print_selected.is_some(), egui::Button::new("Print"))
                            .on_disabled_hover_text(
                                "No printer is configured; save the PDF instead",
                            )
                            .clicked()
                        {
                            print = true;
                        }
                    });
                });
                if !self.print_message.is_empty() {
                    ui.label(&self.print_message);
                }
            });
        if print {
            self.print_job();
        }
        if save {
            self.save_print_pdf();
        }
        if view {
            self.view_print_pdf();
        }
        self.dialogs.print = open && !close;

        if let Some(error) = self.print_error.clone() {
            let mut close_error = false;
            let modal = egui::Modal::new(egui::Id::unique("print_error_modal")).show(ctx, |ui| {
                ui.heading("Printing failed");
                ui.label(&error);
                ui.horizontal(|ui| {
                    if ui.button("Save as PDF…").clicked() {
                        save = true;
                    }
                    if ui.button("Close").clicked() {
                        close_error = true;
                    }
                });
            });
            if modal.should_close() || close_error {
                self.print_error = None;
            }
            if save {
                self.save_print_pdf();
            }
        }
    }

    fn unlock_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.unlock;
        egui::Window::new("Unlock encrypted file")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(
                    "Kind is detected automatically: LUKS, BitLocker, FileVault/APFS, \
                     VeraCrypt/TrueCrypt, Office, PDF, ZIP, RAR or EWF.",
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label("Password");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.unlock_password)
                            .password(true)
                            .desired_width(200.0),
                    );
                });
                ui.label("VeraCrypt/TrueCrypt options (used when no other signature matches):");
                ui.horizontal_wrapped(|ui| {
                    ui.label("PIM");
                    ui.add(egui::TextEdit::singleline(&mut self.unlock_pim).desired_width(60.0))
                        .on_hover_text("Personal Iterations Multiplier; empty means unset");
                    ui.label("Hash");
                    egui::ComboBox::from_id_salt("unlock_hash")
                        .selected_text(match self.unlock_hash {
                            0 => "All supported".to_string(),
                            index => UNLOCK_HASHES
                                .get(index - 1)
                                .map(|hash| hash.label().to_string())
                                .unwrap_or_else(|| "All supported".to_string()),
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.unlock_hash, 0, "All supported");
                            for (index, hash) in UNLOCK_HASHES.iter().enumerate() {
                                ui.selectable_value(&mut self.unlock_hash, index + 1, hash.label());
                            }
                        });
                    ui.label("Cascade");
                    egui::ComboBox::from_id_salt("unlock_cascade")
                        .selected_text(match self.unlock_cascade {
                            0 => "All known".to_string(),
                            index => crate::veracrypt::Cascade::ALL
                                .get(index - 1)
                                .map(|cascade| cascade.name())
                                .unwrap_or_else(|| "All known".to_string()),
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.unlock_cascade, 0, "All known");
                            for (index, cascade) in
                                crate::veracrypt::Cascade::ALL.iter().enumerate()
                            {
                                ui.selectable_value(
                                    &mut self.unlock_cascade,
                                    index + 1,
                                    cascade.name(),
                                );
                            }
                        });
                });
                ui.label("Password list (one per line, tried after the password):");
                ui.add(
                    egui::TextEdit::multiline(&mut self.unlock_password_list)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY),
                );
                if self.task_running() {
                    let fraction = self.task_progress_fraction();
                    ui.add(
                        egui::ProgressBar::new(fraction.unwrap_or(0.0))
                            .animate(
                                fraction.is_none() || fraction.is_some_and(|value| value < 1.0),
                            )
                            .show_percentage(),
                    );
                }
                if !self.unlock_message.is_empty() {
                    ui.label(&self.unlock_message);
                }
                ui.separator();
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        if ui
                            .add_enabled(!self.task_running(), egui::Button::new("Unlock"))
                            .on_disabled_hover_text("An operation is still running")
                            .on_hover_text(
                                "Detect the container, try the password and then the list, \
                                 and open the decrypted content",
                            )
                            .clicked()
                        {
                            self.unlock_document();
                        }
                    });
                });
            });
        self.dialogs.unlock = open;
    }

    fn ocr_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.ocr;
        let mut insert = false;
        egui::Window::new("OCR")
            .open(&mut open)
            .resizable(true)
            .default_width(640.0)
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Language");
                    ui.add(egui::TextEdit::singleline(&mut self.ocr_language).desired_width(80.0))
                        .on_hover_text("Tesseract language codes, e.g. eng or deu+eng");
                    ui.label("Page mode");
                    egui::ComboBox::from_id_salt("ocr_psm")
                        .selected_text(
                            OCR_PAGE_SEG_MODES
                                .get(self.ocr_psm)
                                .map(|mode| psm_label(*mode))
                                .unwrap_or("-"),
                        )
                        .show_ui(ui, |ui| {
                            for (index, mode) in OCR_PAGE_SEG_MODES.iter().enumerate() {
                                ui.selectable_value(&mut self.ocr_psm, index, psm_label(*mode));
                            }
                        });
                    ui.label("Format");
                    egui::ComboBox::from_id_salt("ocr_format")
                        .selected_text(format!(
                            "{:?}",
                            OCR_FORMATS
                                .get(self.ocr_format)
                                .copied()
                                .unwrap_or(crate::ocr::OcrFormat::Tsv)
                        ))
                        .show_ui(ui, |ui| {
                            for (index, format) in OCR_FORMATS.iter().enumerate() {
                                ui.selectable_value(
                                    &mut self.ocr_format,
                                    index,
                                    format!("{format:?}"),
                                );
                            }
                        });
                    if ui
                        .button("Run OCR")
                        .on_hover_text("Run Tesseract on the active image")
                        .clicked()
                    {
                        self.run_ocr();
                    }
                });
                if !self.ocr_message.is_empty() {
                    ui.label(&self.ocr_message);
                }
                ui.separator();
                if let Some(result) = &self.ocr_result {
                    if !result.text.is_empty() {
                        ui.horizontal(|ui| {
                            right_aligned(ui, |ui| {
                                if ui.button("Insert text as new document").clicked() {
                                    insert = true;
                                }
                            });
                        });
                    }
                    egui::ScrollArea::vertical()
                        .id_salt("ocr_rows")
                        .max_height(360.0)
                        .show(ui, |ui| {
                            egui::Grid::new("ocr_grid")
                                .num_columns(5)
                                .striped(true)
                                .show(ui, |ui| {
                                    for header in ["Page", "Block", "Line", "Conf.", "Text"] {
                                        ui.strong(header);
                                    }
                                    ui.end_row();
                                    for row in ocr_rows(result) {
                                        ui.monospace(row.page.to_string());
                                        ui.monospace(row.block.to_string());
                                        ui.monospace(row.line.to_string());
                                        ui.monospace(format!("{:.0}%", row.confidence));
                                        ui.label(row.text);
                                        ui.end_row();
                                    }
                                });
                        });
                } else {
                    ui.label("No OCR result yet. Open an image and press Run OCR.");
                }
            });
        if insert {
            self.ocr_text_to_document();
        }
        self.dialogs.ocr = open;
    }

    fn video_frames_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.video_frames;
        let mut open_frame = None;
        egui::Window::new("Video frames")
            .open(&mut open)
            .resizable(true)
            .default_width(680.0)
            .show(ctx, |ui| {
                egui::Grid::new("video_grid").num_columns(2).show(ui, |ui| {
                    ui.label("Video");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.video_path).desired_width(360.0),
                        );
                        if ui.button("Browse…").clicked()
                            && let Some(path) = rfd::FileDialog::new().pick_file()
                        {
                            self.video_path = path.display().to_string();
                        }
                    });
                    ui.end_row();
                    ui.label("Directory");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.video_directory)
                                .desired_width(360.0),
                        );
                        if ui.button("Browse…").clicked()
                            && let Some(directory) = rfd::FileDialog::new().pick_folder()
                        {
                            self.video_directory = directory.display().to_string();
                        }
                    });
                    ui.end_row();
                    ui.label("Around (seconds)");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.video_time).desired_width(80.0),
                        );
                        ui.label("Frames");
                        ui.add(
                            egui::DragValue::new(&mut self.video_count)
                                .range(1..=crate::video::MAX_EXTRACT_FRAMES),
                        );
                        if ui
                            .button("Extract")
                            .on_hover_text("Write frames around the time as PNG files")
                            .clicked()
                        {
                            self.extract_video_frames();
                        }
                        if ui
                            .button("Scan faces")
                            .on_hover_text("Detect frontal faces in keyframes")
                            .clicked()
                        {
                            self.scan_video_faces();
                        }
                    });
                    ui.end_row();
                });
                if !self.video_message.is_empty() {
                    ui.label(&self.video_message);
                }
                for (index, boxes) in &self.video_faces {
                    ui.label(format!(
                        "Keyframe {index}: {} face(s) {boxes:?}",
                        boxes.len()
                    ));
                }
                ui.separator();
                if self.video_frames.is_empty() {
                    ui.label(
                        "No frames extracted yet. Choose a video and a directory, then \
                         press Extract.",
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("video_frames")
                        .max_height(320.0)
                        .show(ui, |ui| {
                            egui::Grid::new("video_frame_grid")
                                .num_columns(4)
                                .striped(true)
                                .show(ui, |ui| {
                                    for header in ["Time", "Seconds", "File", ""] {
                                        ui.strong(header);
                                    }
                                    ui.end_row();
                                    for row in &self.video_frames {
                                        ui.monospace(&row.timestamp);
                                        ui.monospace(row.seconds.to_string());
                                        ui.label(&row.path);
                                        if ui.small_button("Open").clicked() {
                                            open_frame = Some(row.path.clone());
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                }
            });
        if let Some(path) = open_frame {
            self.open_path(std::path::PathBuf::from(path));
        }
        self.dialogs.video_frames = open;
    }

    fn convert_image_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.convert_image;
        egui::Window::new("Convert image")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                egui::Grid::new("convert_grid")
                    .num_columns(2)
                    .show(ui, |ui| {
                        ui.label("Source");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.convert_source)
                                    .desired_width(320.0)
                                    .hint_text("disk image to read"),
                            );
                            if ui.button("Browse…").clicked()
                                && let Some(path) = rfd::FileDialog::new().pick_file()
                            {
                                self.convert_source = path.display().to_string();
                            }
                        });
                        ui.end_row();
                        ui.label("Target");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.convert_target)
                                    .desired_width(320.0)
                                    .hint_text("image to write"),
                            );
                            if ui.button("Browse…").clicked()
                                && let Some(path) = rfd::FileDialog::new().save_file()
                            {
                                self.convert_target = path.display().to_string();
                            }
                        });
                        ui.end_row();
                        ui.label("Format");
                        egui::ComboBox::from_id_salt("convert_format")
                            .selected_text(
                                CONVERTIBLE_IMAGE_FORMATS
                                    .get(self.convert_format)
                                    .map(|format| format.label())
                                    .unwrap_or("-"),
                            )
                            .show_ui(ui, |ui| {
                                for (index, format) in CONVERTIBLE_IMAGE_FORMATS.iter().enumerate()
                                {
                                    ui.selectable_value(
                                        &mut self.convert_format,
                                        index,
                                        format.label(),
                                    );
                                }
                            });
                        ui.end_row();
                    });
                ui.separator();
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        if ui.button("Convert").clicked() {
                            self.convert_image();
                        }
                    });
                });
                if !self.convert_message.is_empty() {
                    ui.label(&self.convert_message);
                }
            });
        self.dialogs.convert_image = open;
    }

    fn portable_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.portable;
        egui::Window::new("Export portable case")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Directory");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.portable_directory)
                            .desired_width(320.0)
                            .hint_text("directory to write the package into"),
                    );
                    if ui.button("Browse…").clicked()
                        && let Some(directory) = rfd::FileDialog::new().pick_folder()
                    {
                        self.portable_directory = directory.display().to_string();
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        if ui
                            .add_enabled(self.case.is_some(), egui::Button::new("Export"))
                            .on_disabled_hover_text("No case is loaded")
                            .clicked()
                        {
                            self.export_portable_case();
                        }
                    });
                });
                if !self.portable_message.is_empty() {
                    ui.label(&self.portable_message);
                }
            });
        self.dialogs.portable = open;
    }

    /// Panel below the hex view: disassemble from the cursor with the
    /// selected architecture.
    pub(crate) fn disassembly_panel(&mut self, ui: &mut egui::Ui) {
        let mut jump = None;
        ui.horizontal(|ui| {
            ui.heading("Disassembly");
            egui::ComboBox::from_id_salt("disasm_arch")
                .selected_text(
                    crate::disasm::Arch::ALL
                        .get(self.disasm_arch)
                        .map(|arch| arch.name())
                        .unwrap_or("-"),
                )
                .show_ui(ui, |ui| {
                    for (index, arch) in crate::disasm::Arch::ALL.iter().enumerate() {
                        ui.selectable_value(&mut self.disasm_arch, index, arch.name());
                    }
                });
            ui.label("Instructions");
            ui.add(egui::DragValue::new(&mut self.disasm_count).range(1..=256));
            if ui.button("Close").clicked() {
                self.dialogs.disassembly = false;
            }
        });
        ui.separator();
        let arch = crate::disasm::Arch::ALL
            .get(self.disasm_arch)
            .copied()
            .unwrap_or(crate::disasm::Arch::X86_64);
        let instructions = match self.active_tab() {
            Some(tab) => disassemble_at(tab.doc.bytes(), tab.cursor, arch, self.disasm_count),
            None => Vec::new(),
        };
        if instructions.is_empty() {
            ui.label(
                "No decodable instructions at the cursor. Pick another architecture or \
                 move the cursor.",
            );
        }
        egui::ScrollArea::vertical()
            .id_salt("disasm_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for instruction in &instructions {
                    if ui
                        .monospace(disassembly_line(instruction))
                        .on_hover_text("Jump to this instruction")
                        .clicked()
                        && let Ok(offset) = usize::try_from(instruction.address)
                    {
                        jump = Some(offset);
                    }
                }
            });
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
    }

    /// Progress bar and Cancel button for the running background task, for
    /// dialogs whose long jobs run through it.
    fn task_progress_row(&mut self, ui: &mut egui::Ui) {
        if !self.task_running() {
            return;
        }
        let fraction = self.task_progress_fraction();
        ui.horizontal(|ui| {
            ui.add(
                egui::ProgressBar::new(fraction.unwrap_or(0.0))
                    .animate(fraction.is_none() || fraction.is_some_and(|value| value < 1.0))
                    .show_percentage(),
            );
            if self.task_cancellable()
                && ui
                    .button("Cancel")
                    .on_hover_text("Stop the running operation; what it wrote so far is kept")
                    .clicked()
            {
                self.cancel_task();
            }
        });
    }

    /// A `?` button that opens the manual at `section`.
    fn manual_link(&mut self, ui: &mut egui::Ui, section: &str) {
        if ui
            .small_button("?")
            .on_hover_text(format!("Open the user manual: {section}"))
            .clicked()
        {
            self.manual_query = section.to_string();
            self.dialogs.manual = true;
        }
    }

    fn manual_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.manual;
        egui::Window::new("User manual")
            .open(&mut open)
            .resizable(true)
            .default_width(720.0)
            .default_height(560.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Search");
                    let search = ui.add(
                        egui::TextEdit::singleline(&mut self.manual_query)
                            .desired_width(320.0)
                            .hint_text("feature, menu or shortcut"),
                    );
                    focus_on_open(ui, &search);
                    if ui
                        .add_enabled(!self.manual_query.is_empty(), egui::Button::new("Clear"))
                        .on_disabled_hover_text("No search query")
                        .clicked()
                    {
                        self.manual_query.clear();
                    }
                    let count = search_manual(&self.manual_query).len();
                    ui.label(format!("{count} section(s)"));
                });
                ui.separator();
                let sections = search_manual(&self.manual_query);
                let searching = !self.manual_query.trim().is_empty();
                egui::ScrollArea::vertical()
                    .id_salt("manual_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if sections.is_empty() {
                            ui.label(
                                "No section matches. Try a menu name, a feature or a \
                                 shortcut.",
                            );
                        }
                        for section in sections {
                            egui::CollapsingHeader::new(section.title)
                                .id_salt(section.title)
                                .default_open(searching)
                                .show(ui, |ui| {
                                    ui.label(section.description);
                                    if !section.menu.is_empty() {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.weak("Menu:");
                                            ui.monospace(section.menu);
                                        });
                                    }
                                    if !section.steps.is_empty() {
                                        ui.strong("Steps");
                                        for (number, step) in section.steps.iter().enumerate() {
                                            ui.label(format!("{}. {step}", number + 1));
                                        }
                                    }
                                    if !section.shortcuts.is_empty() {
                                        ui.strong("Shortcuts");
                                        ui.horizontal_wrapped(|ui| {
                                            for shortcut in section.shortcuts {
                                                ui.monospace(*shortcut);
                                            }
                                        });
                                    }
                                });
                        }
                    });
            });
        self.dialogs.manual = open;
    }

    fn about_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.about;
        egui::Window::new("About HexCraft")
            .open(&mut open)
            .resizable(false)
            .show(ctx, |ui| {
                ui.heading("HexCraft");
                ui.label(
                    "A WinHex-class hex editor and forensic workbench written in Rust with egui.",
                );
                ui.add_space(4.0);
                ui.label(
                    "Hex editing with nibble entry, insert/overwrite and multi-step undo; \
                     search and replace with hex masks, text encodings and GREP regular \
                     expressions; WinHex-style templates, checksums and data inspector.",
                );
                ui.label(
                    "Forensics: disk images and devices, carving, filesystem, archive, \
                     mail, registry, event-log and memory parsers, encrypted-volume support \
                     (LUKS, BitLocker, FileVault, VeraCrypt), case management with an audit \
                     chain, and an X-Tension style extension host.",
                );
                ui.add_space(4.0);
                ui.label(format!("Version {}", env!("CARGO_PKG_VERSION")));
                ui.label("License: MIT OR Apache-2.0");
                ui.hyperlink_to(
                    "WinHex is a product of X-Ways Software Technology AG",
                    "https://www.x-ways.net/",
                );
                ui.label("Runs on Linux, macOS and Windows.");
            });
        self.dialogs.about = open;
    }

    fn getting_started_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.getting_started;
        egui::Window::new("Getting started")
            .open(&mut open)
            .resizable(true)
            .default_width(520.0)
            .show(ctx, |ui| {
                ui.heading("Open something");
                ui.label(
                    "File → Open… (Ctrl+O) opens a file or a disk image; you can also \
                     drop a file on the window. The format is detected automatically.",
                );
                ui.separator();
                ui.heading("Look around");
                ui.label(
                    "Search → Go to offset… (Ctrl+G) jumps to a position, Alt+Left/Right \
                     walks the jump history, and the Tools menu parses filesystems, \
                     templates and checksums.",
                );
                ui.separator();
                ui.heading("Keep a case");
                ui.label(
                    "Case → Open case & timeline… records evidence, extracts events and \
                     exports a report.",
                );
                ui.separator();
                ui.heading("Forensic terms");
                for (term, meaning) in [
                    (
                        "HPA / DCO",
                        "Hidden areas of a disk that firmware can hide from the \
                         operating system; data can hide there.",
                    ),
                    (
                        "Slack space",
                        "Unused bytes at the end of a cluster or sector, which can hold \
                         remnants of deleted data.",
                    ),
                    (
                        "Superimposition",
                        "Overlapping allocations where one file's data is written over \
                         another's.",
                    ),
                    (
                        "Hit list",
                        "The matches of an indexed search, one row per matching chunk, \
                         with a snippet and the offset to jump to.",
                    ),
                ] {
                    ui.label(egui::RichText::new(term).strong())
                        .on_hover_text(meaning);
                }
                ui.separator();
                if ui.button("Show keyboard shortcuts").clicked() {
                    self.dialogs.shortcuts = true;
                }
            });
        self.dialogs.getting_started = open;
    }

    fn shortcuts_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.shortcuts;
        egui::Window::new("Keyboard shortcuts")
            .open(&mut open)
            .resizable(true)
            .default_width(460.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("shortcuts_scroll")
                    .max_height(480.0)
                    .show(ui, |ui| {
                        egui::Grid::new("shortcuts_grid")
                            .num_columns(2)
                            .striped(true)
                            .show(ui, |ui| {
                                for (keys, action) in [
                                    ("Ctrl+O", "Open file"),
                                    ("Ctrl+S", "Save"),
                                    ("Ctrl+Shift+S", "Save as"),
                                    ("Ctrl+N", "New file"),
                                    ("Ctrl+P", "Print"),
                                    ("Ctrl+W", "Close tab"),
                                    ("Ctrl+Q", "Quit"),
                                    ("Ctrl+Z / Ctrl+Y", "Undo / redo"),
                                    ("Ctrl+F / Ctrl+H", "Find / replace"),
                                    ("F3 / F4", "Find next / previous"),
                                    ("Ctrl+G", "Go to offset"),
                                    ("Ctrl+A", "Select all"),
                                    ("Ctrl+C", "Copy as hex"),
                                    ("Ctrl+Shift+C", "Copy as text"),
                                    ("Ctrl+X / Ctrl+V", "Cut / paste"),
                                    ("Ctrl+Shift+V", "Paste as hex"),
                                    ("Ctrl+Tab", "Next tab"),
                                    ("Alt+Left / Alt+Right", "Jump history back / forward"),
                                    ("Insert", "Toggle insert mode"),
                                    ("Delete", "Delete selection"),
                                    ("Arrows / Page keys", "Move the cursor"),
                                    ("Shift+arrows", "Extend the selection"),
                                    ("Home / End", "Row start / end"),
                                    ("Ctrl+Home / Ctrl+End", "File start / end"),
                                    ("Esc", "Close a dialog, then deselect"),
                                    ("Tab", "Switch hex / ASCII column"),
                                    ("0-9 A-F", "Type a byte in the hex column"),
                                ] {
                                    ui.monospace(keys);
                                    ui.label(action);
                                    ui.end_row();
                                }
                            });
                    });
            });
        self.dialogs.shortcuts = open;
    }

    fn close_prompt(&mut self, ctx: &egui::Context) {
        let Some(index) = self.pending_close else {
            return;
        };
        if index >= self.tabs.len() {
            self.pending_close = None;
            return;
        }
        let name = self.tabs[index].doc.file_name();
        let mut choice = None;
        egui::Window::new("Unsaved changes")
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(format!("Save changes to {name} before closing?"));
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        // Right-to-left layout: Cancel first keeps it right
                        // of Discard, which stays right of Save.
                        if ui
                            .button("Cancel")
                            .on_hover_text("Keep the tab open (Esc)")
                            .clicked()
                        {
                            choice = Some(CloseChoice::Cancel);
                        }
                        if ui
                            .button("Discard")
                            .on_hover_text("Close and lose the changes")
                            .clicked()
                        {
                            choice = Some(CloseChoice::Discard);
                        }
                        if ui
                            .button("Save")
                            .on_hover_text("Save the tab, then close it")
                            .clicked()
                        {
                            choice = Some(CloseChoice::Save);
                        }
                    });
                });
            });
        match choice {
            Some(CloseChoice::Save) => {
                if self.save_tab(index) {
                    self.close_tab(index);
                }
            }
            Some(CloseChoice::Discard) => self.close_tab(index),
            Some(CloseChoice::Cancel) => self.pending_close = None,
            None => {}
        }
    }

    fn quit_prompt(&mut self, ctx: &egui::Context) {
        if !self.pending_quit {
            return;
        }
        let dirty_count = self.tabs.iter().filter(|tab| tab.doc.is_dirty()).count();
        let dirty: Vec<String> = self
            .tabs
            .iter()
            .filter(|tab| tab.doc.is_dirty())
            .map(|tab| tab.doc.file_name())
            .take(10)
            .collect();
        let mut choice = None;
        egui::Window::new("Unsaved documents")
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(format!("{dirty_count} document(s) have unsaved changes:"));
                for name in &dirty {
                    ui.monospace(name);
                }
                if dirty.len() < dirty_count {
                    ui.label("…");
                }
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        // Right-to-left layout: Cancel first keeps it right
                        // of Discard, which stays right of Save.
                        if ui
                            .button("Cancel")
                            .on_hover_text("Stay in the editor (Esc)")
                            .clicked()
                        {
                            choice = Some(CloseChoice::Cancel);
                        }
                        if ui
                            .button("Discard all")
                            .on_hover_text("Quit and lose the changes")
                            .clicked()
                        {
                            choice = Some(CloseChoice::Discard);
                        }
                        if ui
                            .button("Save all")
                            .on_hover_text("Save every changed document, then quit")
                            .clicked()
                        {
                            choice = Some(CloseChoice::Save);
                        }
                    });
                });
            });
        match choice {
            Some(CloseChoice::Save) => {
                let dirty: Vec<usize> = (0..self.tabs.len())
                    .filter(|&index| {
                        self.tabs[index].doc.is_dirty() && !self.tabs[index].doc.is_read_only()
                    })
                    .collect();
                let saved = dirty.into_iter().all(|index| self.save_tab(index));
                if saved {
                    self.pending_quit = false;
                    self.allowed_close = true;
                }
            }
            Some(CloseChoice::Discard) => {
                self.pending_quit = false;
                self.allowed_close = true;
            }
            Some(CloseChoice::Cancel) => self.pending_quit = false,
            None => {}
        }
    }

    fn forensics_window(&mut self, ctx: &egui::Context) {
        let mut open = self.dialogs.forensics;
        let mut jump = None;
        egui::Window::new("Forensics")
            .open(&mut open)
            .resizable(true)
            .default_width(700.0)
            .show(ctx, |ui| {
                self.manual_link(ui, "Carving and extraction");
                ui.heading("Acquire disk image");
                ui.separator();
                egui::Grid::new("acquire_grid")
                    .num_columns(3)
                    .show(ui, |ui| {
                        ui.label("Source");
                        ui.add(
                            grid_field(&mut self.forensics_source, 380.0)
                                .hint_text("file, disk image or device"),
                        );
                        if ui.button("Browse…").clicked()
                            && let Some(path) = rfd::FileDialog::new().pick_file()
                        {
                            self.forensics_source = path.display().to_string();
                        }
                        ui.end_row();
                        ui.label("Image");
                        ui.add(
                            grid_field(&mut self.forensics_image, 380.0)
                                .hint_text("image file; .E01 writes EWF"),
                        );
                        if ui.button("Browse…").clicked()
                            && let Some(path) = rfd::FileDialog::new().save_file()
                        {
                            self.forensics_image = path.display().to_string();
                        }
                        ui.end_row();
                        ui.label("Mode");
                        egui::ComboBox::from_id_salt("acquire_mode")
                            .selected_text(
                                ACQUIRE_MODES.get(self.acquire_mode).copied().unwrap_or("-"),
                            )
                            .show_ui(ui, |ui| {
                                for (index, mode) in ACQUIRE_MODES.iter().enumerate() {
                                    ui.selectable_value(&mut self.acquire_mode, index, *mode);
                                }
                            });
                        if self.acquire_mode == 1 {
                            ui.horizontal(|ui| {
                                ui.label("Offset");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.acquire_offset)
                                        .desired_width(70.0),
                                );
                                ui.label("Length");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.acquire_length)
                                        .desired_width(70.0),
                                );
                            });
                        } else {
                            ui.label("");
                        }
                        ui.end_row();
                        ui.label("Format");
                        egui::ComboBox::from_id_salt("acquire_format")
                            .selected_text(
                                CONVERTIBLE_IMAGE_FORMATS
                                    .get(self.acquire_format)
                                    .map(|format| format.label())
                                    .unwrap_or("-"),
                            )
                            .show_ui(ui, |ui| {
                                for (index, format) in CONVERTIBLE_IMAGE_FORMATS.iter().enumerate()
                                {
                                    ui.selectable_value(
                                        &mut self.acquire_format,
                                        index,
                                        format.label(),
                                    );
                                }
                            });
                        ui.label("raw acquisitions only");
                        ui.end_row();
                        ui.label("Max bytes");
                        ui.add(grid_field(&mut self.forensics_max, 120.0).hint_text("all"));
                        ui.label(format!(
                            "optional; whole devices use the device limit ({})",
                            device_limit_label(self.device_limit)
                        ));
                        ui.end_row();
                    });
                ui.add_space(GAP_LARGE);
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        if ui
                            .add_enabled(!self.task_running(), egui::Button::new("Acquire image"))
                            .clicked()
                        {
                            self.acquire_image();
                        }
                    });
                });
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        if ui
                            .add_enabled(!self.task_running(), egui::Button::new("Rescue image"))
                            .on_hover_text(
                                "Copy from the source, retrying bad sectors; keeps what was read",
                            )
                            .clicked()
                        {
                            self.rescue_image();
                        }
                        if ui
                            .add_enabled(!self.task_running(), egui::Button::new("Clone image"))
                            .on_hover_text(
                                "Raw clone with bad-sector handling, verification and progress",
                            )
                            .clicked()
                        {
                            self.clone_image();
                        }
                    });
                });
                self.task_progress_row(ui);
                if let Some(report) = &self.forensics_report {
                    ui.separator();
                    ui.label(format!(
                        "{} bytes written to {}",
                        report.bytes,
                        report.image.display()
                    ));
                    if report.verified {
                        ui.colored_label(
                            ui_colors(ui.visuals()).success,
                            "Verified: the image hashes match the source",
                        );
                    } else {
                        ui.colored_label(ui_colors(ui.visuals()).error, "VERIFICATION FAILED");
                    }
                    egui::Grid::new("acquire_hashes")
                        .num_columns(2)
                        .striped(true)
                        .show(ui, |ui| {
                            for (algorithm, digest) in &report.hashes {
                                ui.label(algorithm.label());
                                ui.add(
                                    egui::Label::new(egui::RichText::new(digest).monospace())
                                        .selectable(true),
                                );
                                ui.end_row();
                            }
                        });
                }

                ui.separator();
                ui.heading("Carve files from the current document");
                ui.separator();
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!self.task_running(), egui::Button::new("Scan for files"))
                        .clicked()
                    {
                        self.scan_for_files();
                    }
                    if ui
                        .add_enabled(!self.task_running(), egui::Button::new("Extract all…"))
                        .clicked()
                        && let Some(directory) = rfd::FileDialog::new().pick_folder()
                    {
                        self.start_extract_carved(&directory);
                    }
                });
                if self.forensics_carved.is_empty() {
                    ui.label(
                        "No carved files yet. Scan the current document to list \
                         embedded files.",
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("carved_files")
                        .max_height(220.0)
                        .show(ui, |ui| {
                            for file in &self.forensics_carved {
                                let label = format!(
                                    "0x{:08X}  {:>10} bytes  {} (.{})",
                                    file.offset, file.len, file.signature, file.extension
                                );
                                if ui
                                    .selectable_label(false, egui::RichText::new(label).monospace())
                                    .clicked()
                                {
                                    jump = Some(file.offset);
                                }
                            }
                        });
                }

                ui.separator();
                ui.heading("Report");
                ui.separator();
                ui.add(
                    egui::TextEdit::singleline(&mut self.forensics_notes)
                        .desired_width(f32::INFINITY)
                        .hint_text("case note (optional)"),
                );
                ui.horizontal(|ui| {
                    right_aligned(ui, |ui| {
                        if ui.button("Export report…").clicked()
                            && let Some(path) = rfd::FileDialog::new()
                                .add_filter("HTML report", &["html"])
                                .add_filter("Text report", &["txt"])
                                .save_file()
                        {
                            match self.export_forensic_report(&path) {
                                Ok(()) => {
                                    self.set_status(format!("Report saved to {}", path.display()))
                                }
                                Err(error) => self.set_status(format!("Report failed: {error}")),
                            }
                        }
                    });
                });
            });
        if let Some(offset) = jump {
            self.jump_to(offset);
        }
        self.dialogs.forensics = open;
    }

    fn export_forensic_report(&mut self, path: &Path) -> std::io::Result<()> {
        let source = if self.forensics_source.is_empty() {
            self.active_tab()
                .map(|tab| tab.doc.file_name())
                .unwrap_or_else(|| "untitled".into())
        } else {
            self.forensics_source.clone()
        };
        let size = self
            .forensics_report
            .as_ref()
            .map(|report| report.bytes)
            .or_else(|| self.active_tab().map(|tab| tab.doc.len() as u64))
            .unwrap_or(0);
        let hashes = match &self.forensics_report {
            Some(report) => report.hashes.clone(),
            None => match self.active_tab() {
                Some(tab) => crate::checksums::hash_reader(&mut tab.doc.reader(0..tab.doc.len()))?,
                None => crate::checksums::checksums(&[]),
            },
        };
        let report = crate::forensics::ForensicReport {
            title: "HexCraft forensic report".into(),
            source,
            size,
            hashes,
            carved: self.forensics_carved.clone(),
            notes: if self.forensics_notes.is_empty() {
                Vec::new()
            } else {
                vec![self.forensics_notes.clone()]
            },
        };
        let html = path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("html"));
        let content = if html {
            report.to_html()
        } else {
            report.to_text()
        };
        crate::fileio::write_file(path, content)
    }
}

/// Draw a tag as a coloured chip, with a text colour that reads on it.
fn tag_chip(ui: &mut egui::Ui, tag: &str) {
    let background = tag_color(tag);
    ui.label(
        egui::RichText::new(tag)
            .background_color(background)
            .color(tag_text_color(background)),
    );
}

/// One collapsible list of case-workflow results.
fn result_section(ui: &mut egui::Ui, title: &str, rows: &[String]) {
    if rows.is_empty() {
        return;
    }
    egui::CollapsingHeader::new(format!("{title} ({})", rows.len()))
        .default_open(true)
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt(title)
                .max_height(140.0)
                .show(ui, |ui| {
                    for row in rows {
                        ui.monospace(row);
                    }
                });
        });
}

/// Lay out a dialog's action buttons at its right edge. The closure runs in a
/// right-to-left layout, so add the buttons in reverse visual order.
fn right_aligned(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), add);
}

/// Give `response` focus when a dialog opens with nothing focused, so
/// keyboard users land on its primary control.
fn focus_on_open(ui: &egui::Ui, response: &egui::Response) {
    if ui.memory(|memory| memory.focused().is_none()) {
        response.request_focus();
    }
}

/// Draw one parser tree node, recursing into its children. The tree is
/// depth-limited when it is built, so this cannot recurse unboundedly.
fn draw_parser_node(ui: &mut egui::Ui, node: &ParserTreeNode, jump: &mut Option<usize>) {
    if node.children.is_empty() {
        ui.horizontal(|ui| {
            ui.label(&node.label);
            if !node.detail.is_empty() {
                ui.weak(&node.detail);
            }
            if let Some(offset) = node.offset
                && ui
                    .small_button("Jump")
                    .on_hover_text("Jump to this offset in the hex view")
                    .clicked()
            {
                *jump = Some(offset);
            }
        });
        return;
    }
    egui::CollapsingHeader::new(&node.label)
        .id_salt(&node.label)
        .default_open(false)
        .show(ui, |ui| {
            if !node.detail.is_empty() {
                ui.label(&node.detail);
            }
            if let Some(offset) = node.offset
                && ui
                    .small_button("Jump")
                    .on_hover_text("Jump to this offset in the hex view")
                    .clicked()
            {
                *jump = Some(offset);
            }
            for child in &node.children {
                draw_parser_node(ui, child, jump);
            }
        });
}

fn preview_hex(bytes: &[u8]) -> String {
    let shown: Vec<String> = bytes.iter().take(12).map(|b| format!("{b:02X}")).collect();
    let mut text = shown.join(" ");
    if bytes.len() > 12 {
        text.push_str(" …");
    }
    if text.is_empty() {
        text.push_str("(none)");
    }
    text
}

fn escape_text(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => "\\t".to_string(),
            c if c.is_control() => format!("\\u{{{:X}}}", c as u32),
            c => c.to_string(),
        })
        .collect()
}

/// Read an image for the parsers: the disk inside a container or the file
/// whole, and devices and pseudo files bounded to `device_limit`.
pub(crate) fn read_image(path: &str, device_limit: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let path = Path::new(path);
    let metadata = std::fs::metadata(path)?;
    if metadata.is_file() && !crate::app::is_pseudo_path(path) {
        return crate::image::read_disk(path, crate::image::MAX_DISK_BYTES)
            .map_err(std::io::Error::other);
    }
    let mut file = std::fs::File::open(path)?;
    let size = crate::app::file_size(&mut file);
    let limit = crate::app::effective_device_limit(device_limit, size);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Hex and ASCII rows for a short buffer.
fn dump_rows(bytes: &[u8], width: usize) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(width).enumerate() {
        let _ = write!(out, "{:08X}  ", row * width);
        for byte in chunk {
            let _ = write!(out, "{byte:02X} ");
        }
        for _ in chunk.len()..width {
            out.push_str("   ");
        }
        out.push_str(" |");
        for byte in chunk {
            out.push(crate::encoding::printable_ascii(*byte));
        }
        out.push_str("|\n");
    }
    out
}

/// Width and height of one gallery thumbnail cell.
const GALLERY_THUMB_WIDTH: f32 = 104.0;
const GALLERY_THUMB_HEIGHT: f32 = 72.0;
/// Width and height of one calendar day cell.
const CALENDAR_CELL_SIZE: f32 = 12.0;
const CALENDAR_CELL_GAP: f32 = 2.0;

/// One clickable gallery thumbnail: the image type, dimensions and offset.
/// No image is decoded, so the cell is a label, not a picture.
fn gallery_thumbnail(ui: &mut egui::Ui, item: &GalleryItem, selected: bool) -> egui::Response {
    let dimensions = match item.dimensions() {
        Some((width, height)) => format!("{width}x{height}"),
        None => "-".to_string(),
    };
    let label = format!("{}\n{}\n0x{:08X}", item.format, dimensions, item.offset);
    ui.add_sized(
        [GALLERY_THUMB_WIDTH, GALLERY_THUMB_HEIGHT],
        egui::Button::new(egui::RichText::new(label).monospace()).selected(selected),
    )
    .on_hover_text(format!(
        "{} at 0x{:08X}, {} bytes",
        item.source.label(),
        item.offset,
        item.length
    ))
}

/// The preview pane beside the gallery grid.
fn draw_gallery_preview(ui: &mut egui::Ui, preview: Option<&Preview>) {
    ui.heading("Preview");
    ui.separator();
    let Some(preview) = preview else {
        ui.label("No document open.");
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.strong(preview.kind.label());
        ui.label(&preview.label);
    });
    if preview.body.is_empty() {
        return;
    }
    // Every non-empty body is plain text here: structured summaries render
    // exactly like Text, as selectable monospace.
    match preview.kind {
        PreviewKind::Empty => {}
        PreviewKind::Text | PreviewKind::Structured | PreviewKind::Image | PreviewKind::Hex => {
            egui::ScrollArea::both()
                .id_salt("gallery_preview")
                .max_height(320.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(egui::RichText::new(&preview.body).monospace())
                            .selectable(true)
                            .wrap_mode(egui::TextWrapMode::Extend),
                    );
                });
        }
    }
}

/// One colour per calendar heat level, from no activity to the busiest day,
/// adapted to the active theme so the empty cells stay subtle on white too.
pub fn calendar_color(level: u8, visuals: &egui::Visuals) -> egui::Color32 {
    const DARK: [egui::Color32; CALENDAR_LEVELS] = [
        egui::Color32::from_gray(52),
        egui::Color32::from_rgb(38, 82, 52),
        egui::Color32::from_rgb(56, 128, 76),
        egui::Color32::from_rgb(80, 172, 100),
        egui::Color32::from_rgb(116, 210, 136),
    ];
    const LIGHT: [egui::Color32; CALENDAR_LEVELS] = [
        egui::Color32::from_gray(226),
        egui::Color32::from_rgb(198, 228, 204),
        egui::Color32::from_rgb(150, 205, 162),
        egui::Color32::from_rgb(96, 172, 116),
        egui::Color32::from_rgb(46, 125, 74),
    ];
    let palette = if visuals.dark_mode { &DARK } else { &LIGHT };
    palette[usize::from(level).min(CALENDAR_LEVELS - 1)]
}

/// A text field for a grid column other than the last, where `desired_width`
/// alone is capped at the column's width so far.
fn grid_field(text: &mut String, width: f32) -> egui::TextEdit<'_> {
    egui::TextEdit::singleline(text)
        .desired_width(width)
        .min_size(egui::vec2(width, 0.0))
}

/// A Monday-first calendar heat map: one column per week, one square per day,
/// in a stronger colour with more events.
fn draw_calendar(ui: &mut egui::Ui, days: &[CalendarDay]) {
    egui::ScrollArea::horizontal()
        .id_salt("calendar_heatmap")
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                for week in days.chunks(7) {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = CALENDAR_CELL_GAP;
                        for day in week {
                            let (rect, response) = ui.allocate_exact_size(
                                egui::vec2(CALENDAR_CELL_SIZE, CALENDAR_CELL_SIZE),
                                egui::Sense::hover(),
                            );
                            if day.date.is_empty() {
                                continue;
                            }
                            let color = calendar_color(day.level, ui.visuals());
                            ui.painter().rect_filled(rect, 2.0, color);
                            response.on_hover_text(format!("{}: {} event(s)", day.date, day.count));
                        }
                    });
                }
            });
        });
}
