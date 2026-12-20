//! The hex grid: offset column, hex bytes, ASCII column.
//!
//! Rows are virtualized, so opening a large file only lays out the rows that
//! are actually visible.

use crate::app::{EditColumn, Tab, ViewSettings};
use eframe::egui;

/// Gap between the offset column and the hex bytes.
const OFFSET_GAP: f32 = 8.0;
/// Gap between byte groups and around the ASCII separator.
const GROUP_GAP: f32 = 4.0;
/// Extra gap after every eighth byte of a row.
const EIGHT_GAP: f32 = 6.0;
/// Spacing between neighbouring cells.
const CELL_SPACING: f32 = 2.0;
/// Most rows handed to egui's scroll area. Its offsets are `f32` pixels, which
/// lose single-pixel precision a little beyond this; larger documents keep
/// their own top row instead.
pub const SCROLL_AREA_ROWS_MAX: usize = 500_000;

/// Most cells one block operation returns, so a block over a whole disk cannot
/// exhaust memory.
pub const MAX_BLOCK_CELLS: usize = 1 << 20;

/// A rectangular selection over the hex grid.
///
/// A position is a grid cell: `row` is `offset / bytes_per_row` and `col` the
/// byte index in that row. Both corners belong to the block, so even a block
/// that was started but not extended covers one cell; [`is_empty`](Self::is_empty)
/// reports that state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockSelection {
    pub anchor_row: usize,
    pub anchor_col: usize,
    pub cursor_row: usize,
    pub cursor_col: usize,
}

impl BlockSelection {
    /// The block with the smaller corners first, rows and columns separately.
    pub fn normalized(&self) -> Self {
        Self {
            anchor_row: self.anchor_row.min(self.cursor_row),
            anchor_col: self.anchor_col.min(self.cursor_col),
            cursor_row: self.anchor_row.max(self.cursor_row),
            cursor_col: self.anchor_col.max(self.cursor_col),
        }
    }

    /// Whether the cell `(row, col)` is inside the block, edges included.
    pub fn contains(&self, row: usize, col: usize) -> bool {
        let block = self.normalized();
        row >= block.anchor_row
            && row <= block.cursor_row
            && col >= block.anchor_col
            && col <= block.cursor_col
    }

    /// The rows the block covers, top to bottom.
    pub fn rows(&self) -> std::ops::RangeInclusive<usize> {
        let block = self.normalized();
        block.anchor_row..=block.cursor_row
    }

    /// Number of rows covered, at least one.
    pub fn row_count(&self) -> usize {
        let block = self.normalized();
        block
            .cursor_row
            .saturating_sub(block.anchor_row)
            .saturating_add(1)
    }

    /// Number of columns covered, at least one.
    pub fn col_count(&self) -> usize {
        let block = self.normalized();
        block
            .cursor_col
            .saturating_sub(block.anchor_col)
            .saturating_add(1)
    }

    /// Whether the block is a single cell: started, but not extended yet.
    pub fn is_empty(&self) -> bool {
        self.anchor_row == self.cursor_row && self.anchor_col == self.cursor_col
    }

    /// Start a new block at `pos`, given as `(row, col)`.
    pub fn start_block(&mut self, pos: (usize, usize)) {
        self.anchor_row = pos.0;
        self.anchor_col = pos.1;
        self.cursor_row = pos.0;
        self.cursor_col = pos.1;
    }

    /// Move the moving corner to `pos`, keeping the anchor.
    pub fn extend_block(&mut self, pos: (usize, usize)) {
        self.cursor_row = pos.0;
        self.cursor_col = pos.1;
    }

    /// Drop the block.
    pub fn clear_block(&mut self) {
        *self = Self::default();
    }

    /// The block covering the linear selection `start..=end` on rows
    /// `bytes_per_row` bytes wide. The ends may come in either order.
    pub fn block_from_linear(start: usize, end: usize, bytes_per_row: usize) -> Self {
        if bytes_per_row == 0 {
            return Self::default();
        }
        let (start, end) = (start.min(end), start.max(end));
        Self {
            anchor_row: start / bytes_per_row,
            anchor_col: start % bytes_per_row,
            cursor_row: end / bytes_per_row,
            cursor_col: end % bytes_per_row,
        }
    }

    /// The block with every corner inside a document of `len` bytes shown
    /// `bytes_per_row` bytes per row.
    ///
    /// Rows stop at the document's last row and columns at the last column of
    /// a full row; a ragged last row is handled when offsets are read.
    pub fn clamped(&self, len: usize, bytes_per_row: usize) -> Self {
        if len == 0 || bytes_per_row == 0 {
            return Self::default();
        }
        let last_row = (len - 1) / bytes_per_row;
        let last_col = bytes_per_row - 1;
        Self {
            anchor_row: self.anchor_row.min(last_row),
            anchor_col: self.anchor_col.min(last_col),
            cursor_row: self.cursor_row.min(last_row),
            cursor_col: self.cursor_col.min(last_col),
        }
    }

    /// Byte offsets of the block's cells, row by row, top to bottom.
    ///
    /// Columns past `bytes_per_row` are dropped and at most
    /// [`MAX_BLOCK_CELLS`] offsets are returned.
    pub fn byte_offsets(&self, bytes_per_row: usize) -> Vec<usize> {
        if bytes_per_row == 0 {
            return Vec::new();
        }
        let block = self.normalized();
        let last_col = block.cursor_col.min(bytes_per_row - 1);
        if last_col < block.anchor_col {
            return Vec::new();
        }
        let mut offsets = Vec::new();
        for row in block.rows() {
            let base = row.saturating_mul(bytes_per_row);
            for col in block.anchor_col..=last_col {
                if offsets.len() == MAX_BLOCK_CELLS {
                    return offsets;
                }
                offsets.push(base.saturating_add(col));
            }
        }
        offsets
    }
}

/// Colours of one hex cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellColors {
    pub background: egui::Color32,
    /// Explicit text colour, when the background needs one to stay readable.
    pub text: Option<egui::Color32>,
}

impl Default for CellColors {
    fn default() -> Self {
        Self {
            background: egui::Color32::TRANSPARENT,
            text: None,
        }
    }
}

/// Colours for a cell that is the cursor, part of the selection or a search
/// hit, in that priority order. Both themes get a background with contrast:
/// the dark theme keeps the olive search hit, the light theme uses a yellow
/// wash with dark text.
pub fn cell_colors(
    visuals: &egui::Visuals,
    cursor: bool,
    selected: bool,
    search_hit: bool,
) -> CellColors {
    if cursor {
        return CellColors {
            background: visuals.selection.bg_fill,
            text: Some(highlight_text(visuals)),
        };
    }
    if selected {
        return CellColors {
            background: visuals.selection.bg_fill.gamma_multiply(0.45),
            text: Some(highlight_text(visuals)),
        };
    }
    if search_hit {
        return if visuals.dark_mode {
            CellColors {
                background: egui::Color32::from_rgb(90, 70, 0),
                text: None,
            }
        } else {
            CellColors {
                background: egui::Color32::from_rgb(255, 243, 176),
                text: Some(egui::Color32::from_rgb(60, 45, 0)),
            }
        };
    }
    CellColors::default()
}

/// Text colour that contrasts with the selection background.
fn highlight_text(visuals: &egui::Visuals) -> egui::Color32 {
    if visuals.dark_mode {
        egui::Color32::from_rgb(230, 240, 255)
    } else {
        egui::Color32::from_rgb(10, 30, 50)
    }
}

/// Colour of a byte changed since the document was opened: the theme's link
/// colour.
pub fn modified_text_color(visuals: &egui::Visuals) -> egui::Color32 {
    visuals.hyperlink_color
}

/// Colours of a cell inside the block selection.
///
/// The block uses a violet wash, distinct from the linear selection's blue and
/// the search hit's yellow/olive, with text that stays readable in both themes.
pub fn block_cell_colors(visuals: &egui::Visuals) -> CellColors {
    if visuals.dark_mode {
        CellColors {
            background: egui::Color32::from_rgb(78, 58, 120),
            text: Some(egui::Color32::from_rgb(240, 232, 255)),
        }
    } else {
        CellColors {
            background: egui::Color32::from_rgb(216, 200, 255),
            text: Some(egui::Color32::from_rgb(40, 15, 80)),
        }
    }
}

/// Outline of the block selection.
fn block_outline_color(visuals: &egui::Visuals) -> egui::Color32 {
    block_cell_colors(visuals)
        .text
        .unwrap_or_else(|| visuals.selection.stroke.color)
}

/// Status line text for a block: its dimensions and the byte it starts at.
pub fn block_status_text(block: &BlockSelection, bytes_per_row: usize) -> String {
    if bytes_per_row == 0 {
        return "Block: no columns".to_string();
    }
    let block = block.normalized();
    let rows = block.row_count();
    let cols = block.col_count().min(bytes_per_row);
    let bytes = rows.saturating_mul(cols);
    let unit = if bytes == 1 { "byte" } else { "bytes" };
    let start = block
        .anchor_row
        .saturating_mul(bytes_per_row)
        .saturating_add(block.anchor_col);
    format!("Block {rows}x{cols} ({bytes} {unit}) from 0x{start:X}")
}

/// Bytes of `bytes` inside the block, in row-major order.
///
/// Cells past the end of the document (a ragged last row) are skipped, and the
/// result stops at [`MAX_BLOCK_CELLS`] bytes.
pub fn block_bytes(bytes: &[u8], selection: BlockSelection, bytes_per_row: usize) -> Vec<u8> {
    selection
        .byte_offsets(bytes_per_row)
        .into_iter()
        .filter_map(|offset| bytes.get(offset).copied())
        .collect()
}

/// The block as rows of hex pairs, one row per line, uppercase.
///
/// Cells past the end of `bytes` are left out, so the last line can be short,
/// and a row with no bytes at all is not emitted. At most
/// [`MAX_BLOCK_CELLS`] cells are read.
pub fn block_text(bytes: &[u8], selection: BlockSelection, bytes_per_row: usize) -> String {
    use std::fmt::Write as _;

    if bytes_per_row == 0 {
        return String::new();
    }
    let block = selection.normalized();
    let last_col = block.cursor_col.min(bytes_per_row - 1);
    if last_col < block.anchor_col {
        return String::new();
    }
    let mut lines = Vec::new();
    let mut examined = 0usize;
    'rows: for row in block.rows() {
        let base = row.saturating_mul(bytes_per_row);
        let mut line = String::new();
        for col in block.anchor_col..=last_col {
            if examined == MAX_BLOCK_CELLS {
                break 'rows;
            }
            examined += 1;
            let Some(byte) = bytes.get(base.saturating_add(col)) else {
                continue;
            };
            if !line.is_empty() {
                line.push(' ');
            }
            let _ = write!(line, "{byte:02X}");
        }
        if !line.is_empty() {
            lines.push(line);
        }
    }
    lines.join("\n")
}

/// One command the hex view's context menu can offer.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ContextAction {
    Cut,
    CopyHex,
    CopyText,
    Paste,
    Fill,
    Modify,
    SelectAll,
    SelectBlock,
    ClearBlock,
    Bookmark,
    JumpTo,
    GoToOffset,
    AddToCase,
    InspectSelection,
    Disassemble,
}

impl ContextAction {
    /// Every action, in menu order.
    pub const ALL: [ContextAction; 15] = [
        Self::Cut,
        Self::CopyHex,
        Self::CopyText,
        Self::Paste,
        Self::Fill,
        Self::Modify,
        Self::SelectAll,
        Self::SelectBlock,
        Self::ClearBlock,
        Self::Bookmark,
        Self::JumpTo,
        Self::GoToOffset,
        Self::AddToCase,
        Self::InspectSelection,
        Self::Disassemble,
    ];

    /// Menu label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Cut => "Cut",
            Self::CopyHex => "Copy as hex",
            Self::CopyText => "Copy as text",
            Self::Paste => "Paste",
            Self::Fill => "Fill…",
            Self::Modify => "Modify data…",
            Self::SelectAll => "Select all",
            Self::SelectBlock => "Select block…",
            Self::ClearBlock => "Clear block",
            Self::Bookmark => "Bookmark",
            Self::JumpTo => "Jump to…",
            Self::GoToOffset => "Go to offset…",
            Self::AddToCase => "Add to case…",
            Self::InspectSelection => "Inspect selection",
            Self::Disassemble => "Disassemble",
        }
    }

    /// The key combination the app binds to the action, if any.
    pub fn shortcut_hint(self) -> &'static str {
        match self {
            Self::Cut => "Ctrl+X",
            Self::CopyHex => "Ctrl+C",
            Self::CopyText => "Ctrl+Shift+C",
            Self::Paste => "Ctrl+V",
            Self::SelectAll => "Ctrl+A",
            Self::GoToOffset => "Ctrl+G",
            Self::ClearBlock => "Esc",
            _ => "",
        }
    }
}

/// What the context menu knows about the current view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContextState {
    /// A linear or block selection exists, so cut and copy apply.
    pub has_selection: bool,
    /// A block selection is active.
    pub block: bool,
    /// The document cannot be edited.
    pub read_only: bool,
}

impl ContextState {
    /// The enabled actions for this state.
    pub fn actions(self) -> Vec<ContextAction> {
        context_actions(self.has_selection, self.block, self.read_only)
    }
}

/// The enabled actions for the current state, in menu order.
pub fn context_actions(has_selection: bool, block: bool, read_only: bool) -> Vec<ContextAction> {
    context_action_groups(has_selection, block, read_only)
        .into_iter()
        .flatten()
        .collect()
}

/// The enabled actions for the current state, split into the groups the menu
/// separates with a line.
///
/// Without a selection cut and copy are dropped, a read-only document drops
/// the edit actions, and [`ContextAction::ClearBlock`] needs a block. Groups
/// left with nothing enabled are removed.
pub fn context_action_groups(
    has_selection: bool,
    block: bool,
    read_only: bool,
) -> Vec<Vec<ContextAction>> {
    let mut groups = vec![
        vec![
            ContextAction::Cut,
            ContextAction::CopyHex,
            ContextAction::CopyText,
            ContextAction::Paste,
        ],
        vec![ContextAction::Fill, ContextAction::Modify],
        vec![
            ContextAction::SelectAll,
            ContextAction::SelectBlock,
            ContextAction::ClearBlock,
        ],
        vec![
            ContextAction::Bookmark,
            ContextAction::JumpTo,
            ContextAction::GoToOffset,
        ],
        vec![
            ContextAction::AddToCase,
            ContextAction::InspectSelection,
            ContextAction::Disassemble,
        ],
    ];
    if !has_selection {
        groups[0].retain(|action| {
            !matches!(
                action,
                ContextAction::Cut | ContextAction::CopyHex | ContextAction::CopyText
            )
        });
    }
    if read_only {
        groups[0].retain(|action| !matches!(action, ContextAction::Cut | ContextAction::Paste));
        groups[1].clear();
    }
    if !block {
        groups[2].retain(|action| *action != ContextAction::ClearBlock);
    }
    groups.retain(|group| !group.is_empty());
    groups
}

/// Draw the context menu and return the action the user picked.
///
/// Groups are separated by lines, and an action with a [`shortcut_hint`]
/// shows it beside the label.
///
/// [`shortcut_hint`]: ContextAction::shortcut_hint
pub fn context_menu(ui: &mut egui::Ui, state: ContextState) -> Option<ContextAction> {
    let mut chosen = None;
    let groups = context_action_groups(state.has_selection, state.block, state.read_only);
    for (index, group) in groups.iter().enumerate() {
        if index > 0 {
            ui.separator();
        }
        for action in group {
            let button = egui::Button::new(action.label());
            let button = match action.shortcut_hint() {
                "" => button,
                hint => button.shortcut_text(hint),
            };
            if ui.add(button).clicked() {
                chosen = Some(*action);
                ui.close();
            }
        }
    }
    chosen
}

/// Draw the grid for one tab.
pub fn draw(ui: &mut egui::Ui, tab: &mut Tab, settings: &ViewSettings) {
    draw_with_block(ui, tab, settings, None);
}

/// Draw the grid for one tab, highlighting `block` on top of the linear
/// selection and outlining its edges.
pub fn draw_with_block(
    ui: &mut egui::Ui,
    tab: &mut Tab,
    settings: &ViewSettings,
    block: Option<&BlockSelection>,
) {
    draw_grid(ui, tab, settings, block, None);
}

/// Draw the grid and show its context menu on a secondary click. Returns the
/// action the user chose; the caller runs it.
pub fn draw_with_context_menu(
    ui: &mut egui::Ui,
    tab: &mut Tab,
    settings: &ViewSettings,
    block: Option<&BlockSelection>,
) -> Option<ContextAction> {
    let state = ContextState {
        has_selection: tab.has_selection() || block.is_some(),
        block: block.is_some(),
        read_only: tab.doc.is_read_only() || tab.write_locked,
    };
    let clicked_at = std::cell::Cell::new(None);
    draw_grid(ui, tab, settings, block, Some(&clicked_at));

    let popup_id = ui.scope_id().with("hex_context_menu");
    if let Some(pos) = clicked_at.get() {
        ui.memory_mut(|memory| memory.data.insert_temp(popup_id, pos));
        egui::Popup::open_id(ui.ctx(), popup_id);
    }
    if !egui::Popup::is_id_open(ui.ctx(), popup_id) {
        return None;
    }
    let pos = ui
        .memory(|memory| memory.data.get_temp::<egui::Pos2>(popup_id))
        .unwrap_or_default();
    let mut chosen = None;
    egui::Popup::new(
        popup_id,
        ui.ctx().clone(),
        egui::PopupAnchor::Position(pos),
        ui.layer_id(),
    )
    .kind(egui::PopupKind::Menu)
    .layout(egui::Layout::top_down_justified(egui::Align::Min))
    .style(egui::menu::menu_style)
    .open_memory(None)
    .show(|ui| {
        chosen = context_menu(ui, state);
    });
    chosen
}

fn draw_grid(
    ui: &mut egui::Ui,
    tab: &mut Tab,
    settings: &ViewSettings,
    block: Option<&BlockSelection>,
    context: Option<&std::cell::Cell<Option<egui::Pos2>>>,
) {
    if tab.doc.is_empty() {
        ui.centered_and_justified(|ui| {
            ui.label("Empty document - type to start editing, or open a file.");
        });
        return;
    }
    if !ui.input(|i| i.pointer.primary_down()) {
        tab.dragging = false;
    }

    let bytes_per_row = settings.bytes_per_row.max(1);
    let row_count = tab.doc.len().div_ceil(bytes_per_row);
    let spacing_y = ui.spacing().item_spacing.y;

    let modified = tab.doc.modified_ranges();
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let layout = RowLayout {
        bytes_per_row,
        offset_digits: offset_width(tab.doc.len()),
        char_width: ui.ctx().fonts_mut(|fonts| fonts.glyph_width(&font, '0')),
        settings,
        modified: &modified,
        block,
        context,
    };

    // A very large document has its scroll bar left of the rows.
    let windowed = row_count > SCROLL_AREA_ROWS_MAX;
    let indent = if windowed {
        scroll_bar_width(ui) + ui.spacing().item_spacing.x
    } else {
        0.0
    };
    // The header is laid out like a row, so it gives the rows' height.
    let row_height = draw_header(ui, &layout, indent);
    let viewport_height = ui.available_height();

    if windowed {
        let visible = ((viewport_height / (row_height + spacing_y)) as usize).max(1);
        draw_window(ui, tab, &layout, row_count, visible, row_height + spacing_y);
        return;
    }

    let mut scroll = egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .id_salt("hex_grid_scroll");
    if tab.scroll_to_cursor {
        let row = tab.cursor / bytes_per_row;
        let target = row as f32 * (row_height + spacing_y);
        let offset = (target - viewport_height / 2.0 + row_height).max(0.0);
        scroll = scroll.vertical_scroll_offset(offset);
        tab.scroll_to_cursor = false;
    }
    scroll.show_rows(ui, row_height, row_count, |ui, rows| {
        ui.spacing_mut().item_spacing.x = CELL_SPACING;
        for row in rows {
            draw_row(ui, tab, &layout, row);
        }
    });
}

/// The grid of a very large document: only the rows from `tab.top_row` on,
/// moved by the mouse wheel and a scroll bar that counts rows exactly.
fn draw_window(
    ui: &mut egui::Ui,
    tab: &mut Tab,
    layout: &RowLayout,
    row_count: usize,
    visible: usize,
    row_step: f32,
) {
    let top_max = row_count.saturating_sub(visible);
    if tab.scroll_to_cursor {
        let row = tab.cursor / layout.bytes_per_row;
        if row < tab.top_row || row >= tab.top_row.saturating_add(visible) {
            tab.top_row = row.saturating_sub(visible / 2);
        }
        tab.scroll_to_cursor = false;
    }
    if ui.rect_contains_pointer(ui.available_rect_before_wrap()) {
        tab.wheel_rows -= ui.input(|input| input.smooth_scroll_delta.y) / row_step;
        let whole = tab.wheel_rows.trunc();
        tab.wheel_rows -= whole;
        tab.top_row = tab.top_row.saturating_add_signed(whole as isize);
    }
    tab.top_row = tab.top_row.min(top_max);

    ui.horizontal_top(|ui| {
        // A vertical slider has its minimum at the bottom.
        let mut from_end = top_max - tab.top_row;
        ui.spacing_mut().slider_width = ui.available_height();
        let bar = egui::Slider::new(&mut from_end, 0..=top_max)
            .vertical()
            .show_value(false);
        let size = egui::vec2(scroll_bar_width(ui), ui.available_height());
        if ui.add_sized(size, bar).changed() {
            tab.top_row = top_max - from_end.min(top_max);
        }
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.x = CELL_SPACING;
            for row in tab.top_row..(tab.top_row + visible).min(row_count) {
                draw_row(ui, tab, layout, row);
            }
        });
    });
}

fn scroll_bar_width(ui: &egui::Ui) -> f32 {
    ui.spacing().interact_size.y
}

/// What every row of one frame shares.
struct RowLayout<'a> {
    bytes_per_row: usize,
    offset_digits: usize,
    char_width: f32,
    settings: &'a ViewSettings,
    modified: &'a [std::ops::Range<usize>],
    block: Option<&'a BlockSelection>,
    /// Where a secondary click landed, when the caller wants a context menu.
    context: Option<&'a std::cell::Cell<Option<egui::Pos2>>>,
}

/// The column numbers above the grid, which stay put while the rows scroll.
/// Returns the height of the row they are in.
fn draw_header(ui: &mut egui::Ui, layout: &RowLayout, indent: f32) -> f32 {
    let color = ui.visuals().weak_text_color();
    let heading = |ui: &mut egui::Ui, text: String| {
        ui.label(egui::RichText::new(text).monospace().color(color));
    };
    let header = ui.horizontal(|ui| {
        ui.add_space(indent);
        ui.spacing_mut().item_spacing.x = CELL_SPACING;
        let width = layout.offset_digits;
        heading(ui, format!("{:<width$}", "Offset"));
        ui.add_space(OFFSET_GAP);
        hex_columns(ui, layout, |ui, column| {
            heading(ui, format!("{column:02X}"));
        });
        if layout.settings.show_ascii {
            text_column_divider(ui);
            heading(ui, layout.settings.charset.label().to_string());
        }
    });
    ui.separator();
    header.response.rect.height()
}

/// Call `cell` for each column of a row's hex bytes, in the order shown, and
/// put the gaps between the groups.
fn hex_columns(ui: &mut egui::Ui, layout: &RowLayout, mut cell: impl FnMut(&mut egui::Ui, usize)) {
    let settings = layout.settings;
    let mut col = 0;
    while col < layout.bytes_per_row {
        let group_len = settings.group_size.min(layout.bytes_per_row - col);
        for position in crate::app::group_indices(group_len, settings.reverse_groups) {
            cell(ui, col + position);
        }
        col += group_len;
        if col < layout.bytes_per_row {
            ui.add_space(GROUP_GAP);
            if col.is_multiple_of(8) {
                ui.add_space(EIGHT_GAP);
            }
        }
    }
}

fn text_column_divider(ui: &mut egui::Ui) {
    ui.add_space(GROUP_GAP);
    ui.separator();
    ui.add_space(GROUP_GAP);
}

fn draw_row(ui: &mut egui::Ui, tab: &mut Tab, layout: &RowLayout, row: usize) {
    let &RowLayout {
        bytes_per_row,
        offset_digits,
        char_width,
        settings,
        modified,
        block,
        context,
    } = layout;
    let base = row * bytes_per_row;
    let block = block.map(|block| block.normalized());
    let mut block_hex = Vec::new();
    let mut block_ascii = Vec::new();
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("{base:0offset_digits$X}"))
                .monospace()
                .color(ui.visuals().weak_text_color()),
        );
        ui.add_space(OFFSET_GAP);
        hex_columns(ui, layout, |ui, column| {
            let index = base + column;
            if index < tab.doc.len() {
                let byte = tab.doc.get(index);
                let text = match byte {
                    Some(byte) if settings.uppercase => format!("{byte:02X}"),
                    Some(byte) => format!("{byte:02x}"),
                    // The file could not be read here.
                    None => "??".to_string(),
                };
                let marks = Marks {
                    modified: in_ranges(modified, index),
                    zero: byte == Some(0),
                };
                let in_block = block.is_some_and(|block| block.contains(row, column));
                let response = cell(
                    ui,
                    tab,
                    index,
                    EditColumn::Hex,
                    &text,
                    marks,
                    in_block,
                    context,
                );
                if in_block {
                    block_hex.push(response.rect);
                }
            } else {
                ui.add_space(char_width * 2.0);
            }
        });
        if settings.show_ascii {
            text_column_divider(ui);
            let bytes = tab.doc.read_range(base..base + bytes_per_row);
            let bytes = bytes.unwrap_or_default();
            let display = settings.charset.display_column(&bytes);
            for col in 0..bytes_per_row {
                let index = base + col;
                if index < tab.doc.len() {
                    let shown = display.get(col).copied().unwrap_or(' ');
                    let marks = Marks {
                        modified: in_ranges(modified, index),
                        // UTF-16 BE and UTF-32 BE put a letter on a zero byte.
                        zero: bytes.get(col) == Some(&0) && shown == '.',
                    };
                    let in_block = block.is_some_and(|block| block.contains(row, col));
                    let response = cell(
                        ui,
                        tab,
                        index,
                        EditColumn::Ascii,
                        &shown.to_string(),
                        marks,
                        in_block,
                        context,
                    );
                    if in_block {
                        block_ascii.push(response.rect);
                    }
                } else {
                    ui.add_space(char_width);
                }
            }
        }
    });
    if let Some(block) = block {
        let stroke = egui::Stroke::new(1.0, block_outline_color(ui.visuals()));
        let first_row = row == block.anchor_row;
        let last_row = row == block.cursor_row;
        paint_block_outline(ui, &block_hex, first_row, last_row, stroke);
        paint_block_outline(ui, &block_ascii, first_row, last_row, stroke);
    }
}

/// Outline one row's run of block cells: vertical edges on every row, the top
/// edge on the block's first row and the bottom edge on its last.
fn paint_block_outline(
    ui: &egui::Ui,
    rects: &[egui::Rect],
    first_row: bool,
    last_row: bool,
    stroke: egui::Stroke,
) {
    let Some((first, rest)) = rects.split_first() else {
        return;
    };
    let bounds = rest.iter().fold(*first, |bounds, rect| bounds.union(*rect));
    let painter = ui.painter();
    if first_row {
        painter.line_segment([bounds.left_top(), bounds.right_top()], stroke);
    }
    if last_row {
        painter.line_segment([bounds.left_bottom(), bounds.right_bottom()], stroke);
    }
    // Meet the neighbouring row's edges across the row spacing.
    let gap = ui.spacing().item_spacing.y / 2.0;
    let top = if first_row {
        bounds.top()
    } else {
        bounds.top() - gap
    };
    let bottom = if last_row {
        bounds.bottom()
    } else {
        bounds.bottom() + gap
    };
    painter.line_segment(
        [
            egui::pos2(bounds.left(), top),
            egui::pos2(bounds.left(), bottom),
        ],
        stroke,
    );
    painter.line_segment(
        [
            egui::pos2(bounds.right(), top),
            egui::pos2(bounds.right(), bottom),
        ],
        stroke,
    );
}

/// Number of hex digits needed for offsets in a file of `len` bytes.
fn offset_width(len: usize) -> usize {
    if len > 0xFFFF_FFFF { 16 } else { 8 }
}

fn in_ranges(ranges: &[std::ops::Range<usize>], index: usize) -> bool {
    let slot = ranges.partition_point(|range| range.end <= index);
    ranges.get(slot).is_some_and(|range| range.contains(&index))
}

/// What sets a byte's text apart when it is not highlighted.
#[derive(Clone, Copy)]
struct Marks {
    modified: bool,
    zero: bool,
}

fn cell(
    ui: &mut egui::Ui,
    tab: &mut Tab,
    index: usize,
    column: EditColumn,
    text: &str,
    marks: Marks,
    block: bool,
    context: Option<&std::cell::Cell<Option<egui::Pos2>>>,
) -> egui::Response {
    let cursor = index == tab.cursor;
    let selected = tab.anchor.is_some() && tab.selection().contains(index);
    let search_hit = tab.is_search_hit(index);

    let colors = if cursor {
        cell_colors(ui.visuals(), true, selected, search_hit)
    } else if block {
        block_cell_colors(ui.visuals())
    } else {
        cell_colors(ui.visuals(), false, selected, search_hit)
    };
    let mut rich = egui::RichText::new(text)
        .monospace()
        .background_color(colors.background);
    if let Some(color) = colors.text {
        rich = rich.color(color);
    } else if marks.modified && colors.background == egui::Color32::TRANSPARENT {
        // WinHex shows changed bytes in blue; use a link colour that stays
        // readable on the theme's background.
        rich = rich.color(modified_text_color(ui.visuals()));
    } else if marks.zero && colors.background == egui::Color32::TRANSPARENT {
        rich = rich.color(ui.visuals().weak_text_color());
    }
    if cursor {
        rich = rich.strong();
        if tab.pending_nibble.is_some() && column == EditColumn::Hex {
            rich = rich.underline();
        }
    }
    let response = ui.add(egui::Label::new(rich).sense(egui::Sense::click_and_drag()));
    handle_cell(ui, tab, &response, index, column);
    if let Some(context) = context
        && response.secondary_clicked()
    {
        let pos = response
            .interact_pointer_pos()
            .unwrap_or_else(|| response.rect.center());
        context.set(Some(pos));
    }
    response
}

fn handle_cell(
    ui: &egui::Ui,
    tab: &mut Tab,
    response: &egui::Response,
    index: usize,
    column: EditColumn,
) {
    let modifiers = ui.input(|i| i.modifiers);
    if response.drag_started() {
        if modifiers.shift {
            if tab.anchor.is_none() {
                tab.anchor = Some(tab.cursor);
            }
        } else {
            tab.anchor = Some(index);
        }
        tab.cursor = index;
        tab.column = column;
        tab.pending_nibble = None;
        tab.dragging = true;
    } else if tab.dragging && response.contains_pointer() && ui.input(|i| i.pointer.primary_down())
    {
        tab.cursor = index;
    } else if response.clicked() {
        if modifiers.shift {
            if tab.anchor.is_none() {
                tab.anchor = Some(tab.cursor);
            }
        } else {
            tab.anchor = None;
        }
        tab.cursor = index;
        tab.column = column;
        tab.pending_nibble = None;
    }
    if response.drag_stopped() {
        tab.dragging = false;
    }
}
