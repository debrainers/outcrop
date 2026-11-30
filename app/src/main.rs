#![windows_subsystem = "windows"]

slint::include_modules!();

use outcrop_core::{
    BulkReplaceReport, FileInfo, HashInfo, PeSummary, ResourceNode, ResourceTree, Session,
    bulk_replace, collect_files,
};
use slint::{
    ComponentHandle as _, Model, ModelNotify, ModelRc, ModelTracker, Timer, TimerMode, VecModel,
};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;
use slint::winit_030::WinitWindowAccessor;

const ROW_BYTES: u64 = 16;
const ROW_HEIGHT: f32 = 22.0;
const MAX_RECENTS: usize = 8;
const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Hex line model
// ---------------------------------------------------------------------------

struct HexSection {
    start: u64,
    end: u64,
    name: String,
    color: slint::Color,
}

#[derive(Clone, Copy)]
struct HexLayoutRow {
    start: u64,
    gap: u64,
    fill: u8,
}

struct HexModel {
    session: Rc<RefCell<Session>>,
    notify: ModelNotify,
    rows: Cell<usize>,
    layout: RefCell<Vec<HexLayoutRow>>,
    filter: Cell<bool>,
    min_run: Cell<u64>,
    sections: RefCell<Vec<HexSection>>,
}

impl HexModel {
    fn new(session: Rc<RefCell<Session>>) -> Self {
        Self {
            session,
            notify: ModelNotify::default(),
            rows: Cell::new(0),
            layout: RefCell::new(Vec::new()),
            filter: Cell::new(false),
            min_run: Cell::new(16),
            sections: RefCell::new(Vec::new()),
        }
    }

    fn reset(&self, len: u64) {
        self.rebuild(len);
    }

    fn rebuild(&self, len: u64) {
        let layout = if self.filter.get() && len > 0 {
            build_filtered_layout(&self.session.borrow(), len, self.min_run.get())
        } else {
            (0..len.div_ceil(ROW_BYTES))
                .map(|row| HexLayoutRow {
                    start: row * ROW_BYTES,
                    gap: 0,
                    fill: 0,
                })
                .collect()
        };
        self.rows.set(layout.len());
        *self.layout.borrow_mut() = layout;
        self.notify.reset();
    }

    fn set_filter(&self, on: bool) {
        self.filter.set(on);
        let len = self.session.borrow().data_len();
        self.rebuild(len);
    }

    fn set_min_run(&self, min_run: u64) {
        self.min_run.set(min_run.clamp(16, 4096));
        let len = self.session.borrow().data_len();
        self.rebuild(len);
    }

    fn set_sections(&self, sections: Vec<HexSection>) {
        *self.sections.borrow_mut() = sections;
        self.notify.reset();
    }

    fn notify_byte(&self, offset: u64) {
        if self.filter.get() {
            self.notify.reset();
        } else {
            self.notify.row_changed((offset / ROW_BYTES) as usize);
        }
    }

    fn display_row_for(&self, offset: u64) -> usize {
        let layout = self.layout.borrow();
        if layout.is_empty() {
            return 0;
        }
        let index = layout
            .partition_point(|row| row.start <= offset)
            .saturating_sub(1);
        index.min(layout.len() - 1)
    }

    fn display_start(&self, row: usize) -> u64 {
        self.layout
            .borrow()
            .get(row)
            .map(|item| item.start)
            .unwrap_or(0)
    }

    fn display_len(&self, row: usize) -> u64 {
        self.layout
            .borrow()
            .get(row)
            .map(|item| {
                if item.gap > 0 {
                    item.gap
                } else {
                    ROW_BYTES
                }
            })
            .unwrap_or(ROW_BYTES)
    }
}

impl Model for HexModel {
    type Data = HexLine;

    fn row_count(&self) -> usize {
        self.rows.get()
    }

    fn row_data(&self, row: usize) -> Option<HexLine> {
        if row >= self.rows.get() {
            return None;
        }
        let item = *self.layout.borrow().get(row)?;
        let mut hex = String::with_capacity(48);
        let mut ascii = String::with_capacity(16);
        let mut hex_bytes = Vec::with_capacity(16);
        let mut text_bytes = Vec::with_capacity(16);

        if item.gap > 0 {
            let end = item.start.saturating_add(item.gap);
            let kind = if item.fill == 0 {
                "zero".to_string()
            } else {
                format!("0x{:02X}", item.fill)
            };
            let gap_text = format!(
                "0x{:08X} to 0x{:08X}, {} of {} padding ({} bytes)",
                item.start,
                end.saturating_sub(1),
                human_size(item.gap),
                kind,
                item.gap
            );
            for _ in 0..16 {
                hex_bytes.push("  ".into());
                text_bytes.push(" ".into());
            }
            return Some(HexLine {
                index: row as i32,
                start: item.start as i32,
                offset: format!("{:08X}", item.start).into(),
                hex: "".into(),
                ascii: "".into(),
                hex_bytes: ModelRc::new(VecModel::from(hex_bytes)),
                text_bytes: ModelRc::new(VecModel::from(text_bytes)),
                gap: true,
                gap_text: gap_text.into(),
                section: "".into(),
                section_color: slint::Color::from_argb_u8(0, 0, 0, 0),
                sectioned: false,
            });
        }

        let bytes = self
            .session
            .borrow()
            .read_chunk(item.start, ROW_BYTES)
            .ok()?;
        for index in 0..ROW_BYTES as usize {
            if index == 8 {
                hex.push(' ');
            }
            if let Some(byte) = bytes.get(index) {
                hex.push_str(&format!("{byte:02X}"));
                ascii.push(if (0x20..=0x7E).contains(byte) {
                    *byte as char
                } else {
                    '.'
                });
                hex_bytes.push(format!("{byte:02X}").into());
                text_bytes.push(
                    (if (0x20..=0x7E).contains(byte) {
                        *byte as char
                    } else {
                        '.'
                    })
                    .to_string()
                    .into(),
                );
            } else {
                hex.push_str("  ");
                ascii.push(' ');
                hex_bytes.push("  ".into());
                text_bytes.push(" ".into());
            }
            if index != 15 {
                hex.push(' ');
            }
        }
        let row_end = item.start + ROW_BYTES;
        let sections = self.sections.borrow();
        let active = sections
            .iter()
            .find(|section| section.start <= item.start && item.start < section.end);
        let label = sections
            .iter()
            .find(|section| section.start >= item.start && section.start < row_end);
        Some(HexLine {
            index: row as i32,
            start: item.start as i32,
            offset: format!("{:08X}", item.start).into(),
            hex: hex.into(),
            ascii: ascii.into(),
            hex_bytes: ModelRc::new(VecModel::from(hex_bytes)),
            text_bytes: ModelRc::new(VecModel::from(text_bytes)),
            gap: false,
            gap_text: "".into(),
            section: label
                .map(|section| section.name.clone())
                .unwrap_or_default()
                .into(),
            section_color: active
                .map(|section| section.color)
                .unwrap_or_else(|| slint::Color::from_argb_u8(0, 0, 0, 0)),
            sectioned: active.is_some(),
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
}

fn build_filtered_layout(session: &Session, len: u64, min_run: u64) -> Vec<HexLayoutRow> {
    let mut out = Vec::new();
    let mut run_start = 0u64;
    let mut run_len = 0u64;
    let mut run_fill = 0u8;
    let mut offset = 0u64;

    while offset < len {
        let chunk_len = (64 * 1024).min(len - offset);
        let chunk = match session.read_chunk(offset, chunk_len) {
            Ok(chunk) => chunk,
            Err(_) => break,
        };
        for (index, row) in chunk.chunks(16).enumerate() {
            let start = offset + index as u64 * 16;
            let fill = if row.len() == 16
                && row.iter().all(|byte| *byte == row[0])
            {
                Some(row[0])
            } else {
                None
            };
            match fill {
                Some(value) => {
                    if run_len > 0 && run_fill != value {
                        flush_padding_run(&mut out, run_start, run_len, run_fill, min_run);
                        run_len = 0;
                    }
                    if run_len == 0 {
                        run_start = start;
                        run_fill = value;
                    }
                    run_len += 16;
                }
                None => {
                    flush_padding_run(&mut out, run_start, run_len, run_fill, min_run);
                    run_len = 0;
                    out.push(HexLayoutRow {
                        start,
                        gap: 0,
                        fill: 0,
                    });
                }
            }
        }
        offset += chunk_len;
    }
    flush_padding_run(&mut out, run_start, run_len, run_fill, min_run);
    out
}

fn flush_padding_run(
    out: &mut Vec<HexLayoutRow>,
    start: u64,
    len: u64,
    fill: u8,
    min_run: u64,
) {
    if len == 0 {
        return;
    }
    if len >= min_run.max(16) {
        out.push(HexLayoutRow {
            start,
            gap: len,
            fill,
        });
    } else {
        for row in 0..len / 16 {
            out.push(HexLayoutRow {
                start: start + row * 16,
                gap: 0,
                fill: 0,
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Application state
// ---------------------------------------------------------------------------

struct AppState {
    file: Option<FileInfo>,
    pe: Option<PeSummary>,
    cursor: u64,
    anchor: u64,
    sel_start: Option<u64>,
    sel_end: Option<u64>,
    pending_high: bool,
    pending_high_changed: bool,
    text_mode: bool,
    theme_dark: bool,
    recents: Vec<PathBuf>,
    hashes: Option<HashInfo>,
    resources: Option<ResourceTree>,
    resource_expanded: HashSet<String>,
    selected_resource: Option<(String, String, u32)>,
    search_hits: Vec<u64>,
    search_hit_lengths: Vec<u64>,
    search_hit_encodings: Vec<String>,
    search_index: usize,
    search_pattern_len: u64,
    search_signature: String,
    search_truncated: bool,
    strings: Vec<outcrop_core::ExtractedString>,
    strings_limit: usize,
    selected_string: Option<u64>,
    selected_strings: HashSet<u64>,
    strings_visible: Vec<u64>,
    strings_model: Option<Rc<VecModel<StringRow>>>,
    focus_start: Option<u64>,
    focus_end: Option<u64>,
    focus_color: slint::Color,
    drag_anchor: Option<u64>,
    dragging: bool,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            file: None,
            pe: None,
            cursor: 0,
            anchor: 0,
            sel_start: None,
            sel_end: None,
            pending_high: false,
            pending_high_changed: false,
            text_mode: false,
            theme_dark: true,
            recents: Vec::new(),
            hashes: None,
            resources: None,
            resource_expanded: HashSet::new(),
            selected_resource: None,
            search_hits: Vec::new(),
            search_hit_lengths: Vec::new(),
            search_hit_encodings: Vec::new(),
            search_index: 0,
            search_pattern_len: 1,
            search_signature: String::new(),
            search_truncated: false,
            strings: Vec::new(),
            strings_limit: 20_000,
            selected_string: None,
            selected_strings: HashSet::new(),
            strings_visible: Vec::new(),
            strings_model: None,
            focus_start: None,
            focus_end: None,
            focus_color: slint::Color::from_argb_u8(0, 0, 0, 0),
            drag_anchor: None,
            dragging: false,
        }
    }
}

#[derive(Clone)]
struct Ctx {
    ui: slint::Weak<AppWindow>,
    session: Rc<RefCell<Session>>,
    hex: Rc<HexModel>,
    state: Rc<RefCell<AppState>>,
    resource_fields: Rc<VecModel<ResourceField>>,
    resource_original_fields: Rc<RefCell<Vec<(String, String)>>>,
    resource_original_text: Rc<RefCell<String>>,
    hash_timer: Rc<Timer>,
    toast_timer: Rc<Timer>,
}

impl Ctx {
    fn ui(&self) -> Option<AppWindow> {
        self.ui.upgrade()
    }

    fn toast(&self, message: impl Into<String>) {
        if let Some(ui) = self.ui() {
            ui.set_toast(message.into().into());
            self.toast_timer.restart();
        }
    }

    fn open_dialog(&self) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Open a binary")
            .add_filter(
                "Binaries",
                &[
                    "exe", "dll", "sys", "ocx", "cpl", "scr", "bin", "dat", "rom", "iso", "img",
                    "efi", "com", "mui", "resources", "pak",
                ],
            )
            .add_filter("All files", &["*"])
            .pick_file()
        {
            self.open_path(path);
        }
    }

    fn open_path(&self, path: PathBuf) {
        if !self.confirm_discard() {
            return;
        }
        let result = self.session.borrow_mut().open(path.clone());
        match result {
            Ok(info) => {
                self.load(info);
                self.add_recent(path);
            }
            Err(error) => self.toast(error),
        }
    }

    fn confirm_discard(&self) -> bool {
        if !self.flush_resource_edit() {
            return false;
        }
        if !self.session.borrow().is_dirty() {
            return true;
        }
        let answer = rfd::MessageDialog::new()
            .set_title("Unsaved changes")
            .set_description("Save your changes before continuing?")
            .set_buttons(rfd::MessageButtons::YesNoCancel)
            .show();
        match answer {
            rfd::MessageDialogResult::Yes => self.save(false),
            rfd::MessageDialogResult::No => true,
            _ => false,
        }
    }

    fn load(&self, info: FileInfo) {
        let Some(ui) = self.ui() else {
            return;
        };
        let pe = self.session.borrow().pe_summary().ok();
        {
            let mut state = self.state.borrow_mut();
            state.file = Some(info.clone());
            state.pe = pe;
            state.cursor = 0;
            state.anchor = 0;
            state.sel_start = None;
            state.sel_end = None;
            state.pending_high = false;
            state.pending_high_changed = false;
            state.hashes = None;
            state.resources = None;
            state.resource_expanded.clear();
            state.selected_resource = None;
            state.search_hits.clear();
            state.search_hit_lengths.clear();
            state.search_hit_encodings.clear();
            state.search_index = 0;
            state.selected_string = None;
            state.selected_strings.clear();
            state.strings_visible.clear();
            state.strings_model = None;
            state.strings_limit = 20_000;
            state.focus_start = None;
            state.focus_end = None;
            state.drag_anchor = None;
            state.dragging = false;
        }
        self.hex.reset(info.size);
        ui.set_has_file(true);
        ui.set_view(0);
        ui.set_scroll_y(0.0);
        ui.set_string_rows(ModelRc::new(VecModel::from(Vec::<StringRow>::new())));
        ui.set_string_count(0);
        ui.set_string_scanned(false);
        ui.set_string_truncated(false);
        ui.set_string_status("".into());
        ui.set_string_filter("".into());
        ui.set_string_selected_offset(-1);
        ui.set_string_selected_offsets(ModelRc::new(VecModel::from(Vec::<i32>::new())));
        ui.set_string_replace_hint("".into());
        self.refresh_props();
        self.refresh_resources(true);
        self.refresh_pe_view();
        self.apply_sections();
        self.apply_selection();
        self.apply_focus();
        self.update_hashes();
        ui.set_status_left(format!("Opened {}", info.name).into());
    }

    fn refresh_props(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let info = self.session.borrow().info();
        let Some(info) = info else {
            return;
        };
        self.state.borrow_mut().file = Some(info.clone());
        ui.set_file_name(info.name.clone().into());
        ui.set_file_kind(info.kind.clone().into());
        ui.set_file_path(info.path.clone().into());
        ui.set_file_size_text(human_size(info.size).into());
        ui.set_dirty(info.dirty);
        ui.set_can_undo(info.undo_depth > 0);
        ui.set_can_redo(info.redo_depth > 0);
        ui.set_resource_hex_blocked(info.hex_edited);
        ui.set_resource_dirty(info.resources_dirty);
        self.update_status_right();
        let status = if info.resources_dirty {
            "Resource changes pending · the PE rebuilds on save"
        } else if info.hex_edited {
            "Hex edits pending · Ctrl Z to undo"
        } else {
            "No pending changes"
        };
        ui.set_status_left(status.into());
    }

    fn clear(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        {
            let mut state = self.state.borrow_mut();
            state.file = None;
            state.pe = None;
            state.cursor = 0;
            state.anchor = 0;
            state.sel_start = None;
            state.sel_end = None;
            state.pending_high = false;
            state.pending_high_changed = false;
            state.hashes = None;
            state.resources = None;
            state.resource_expanded.clear();
            state.selected_resource = None;
            state.search_hits.clear();
            state.search_hit_lengths.clear();
            state.search_hit_encodings.clear();
            state.search_index = 0;
            state.strings.clear();
            state.selected_string = None;
            state.selected_strings.clear();
            state.strings_visible.clear();
            state.strings_model = None;
            state.strings_limit = 20_000;
            state.focus_start = None;
            state.focus_end = None;
            state.drag_anchor = None;
            state.dragging = false;
        }
        self.hex.reset(0);
        ui.set_has_file(false);
        ui.set_file_name("".into());
        ui.set_file_kind("".into());
        ui.set_file_path("".into());
        ui.set_file_size_text("".into());
        ui.set_dirty(false);
        ui.set_can_undo(false);
        ui.set_can_redo(false);
        ui.set_sections(ModelRc::new(VecModel::from(Vec::new())));
        ui.set_sel_start(-1);
        ui.set_sel_end(-1);
        ui.set_cursor(-1);
        ui.set_selection_text("None".into());
        ui.set_data_rows(ModelRc::new(VecModel::from(Vec::<DataRow>::new())));
        ui.set_string_rows(ModelRc::new(VecModel::from(Vec::<StringRow>::new())));
        ui.set_string_count(0);
        ui.set_string_scanned(false);
        ui.set_string_truncated(false);
        ui.set_string_status("".into());
        ui.set_string_filter("".into());
        ui.set_string_selected_offset(-1);
        ui.set_string_selected_offsets(ModelRc::new(VecModel::from(Vec::<i32>::new())));
        ui.set_string_replace("".into());
        ui.set_string_replace_hint("".into());
        ui.set_focus_start(-1);
        ui.set_focus_end(-1);
        ui.set_focus_color(slint::Color::from_argb_u8(0, 0, 0, 0));
        ui.set_focus_summary("".into());
        ui.set_goto_open(false);
        ui.set_goto_error("".into());
        ui.set_sha256("".into());
        ui.set_crc32("".into());
        ui.set_status_left("Ready".into());
        ui.set_status_right("".into());
        ui.set_scroll_y(0.0);
        ui.set_view(0);
        ui.set_toast("".into());
        self.clear_resource_selection();
        ui.set_resource_rows(ModelRc::new(VecModel::from(Vec::new())));
        ui.set_resource_is_pe(false);
        ui.set_resource_count(0);
        ui.set_resource_dirty(false);
        ui.set_resource_hex_blocked(false);
        clear_pe_props(&ui);
    }

    fn close_file(&self) {
        if !self.confirm_discard() {
            return;
        }
        let _ = self.session.borrow_mut().close(true);
        self.clear();
    }

    fn close_window(&self) {
        if self.confirm_discard() {
            std::process::exit(0);
        }
    }

    fn save(&self, save_as: bool) -> bool {
        if !self.flush_resource_edit() {
            return false;
        }
        let info = self.session.borrow().info();
        let Some(info) = info else {
            return false;
        };
        if !info.dirty {
            self.toast("No changes to save.");
            return true;
        }

        let target = if save_as {
            let mut dialog = rfd::FileDialog::new()
                .set_title("Save a copy")
                .set_file_name(&info.name);
            if let Some(parent) = Path::new(&info.path).parent() {
                dialog = dialog.set_directory(parent);
            }
            let Some(path) = dialog.save_file() else {
                return false;
            };
            path
        } else {
            PathBuf::from(&info.path)
        };

        if info.resources_dirty {
            let signed = self
                .session
                .borrow()
                .pe_summary()
                .map(|pe| pe.has_signature)
                .unwrap_or(false);
            if signed {
                let answer = rfd::MessageDialog::new()
                    .set_title("This rebuild invalidates the signature")
                    .set_description(
                        "Outcrop rebuilds the PE resource directory from scratch. The existing \
                         Authenticode signature will no longer verify.\n\nSave the rebuilt file?",
                    )
                    .set_buttons(rfd::MessageButtons::YesNo)
                    .show();
                if !matches!(answer, rfd::MessageDialogResult::Yes) {
                    return false;
                }
            }
        }

        let backup_before = self.session.borrow().backup_path();
        let result = if save_as {
            self.session.borrow_mut().save_as(target.clone())
        } else {
            self.session.borrow_mut().save()
        };

        match result {
            Ok(info) => {
                self.hex.reset(info.size);
                self.refresh_props();
                let pe = self.session.borrow().pe_summary().ok();
                self.state.borrow_mut().pe = pe;
                self.refresh_resources(false);
                self.refresh_pe_view();
                self.apply_sections();
                self.apply_selection();
                self.update_hashes();
                self.invalidate_search();
                if save_as {
                    self.add_recent(target.clone());
                }
                let backup_after = self.session.borrow().backup_path();
                let message = match &backup_after {
                    Some(backup) if backup_before.as_ref() != Some(backup) => format!(
                        "Saved {} · original kept as {}",
                        info.name,
                        backup
                            .file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                            .unwrap_or_else(|| backup.display().to_string())
                    ),
                    _ => format!("Saved {}", info.name),
                };
                if let Some(ui) = self.ui() {
                    ui.set_status_left(format!("Saved {}", info.name).into());
                }
                self.toast(message);
                true
            }
            Err(error) => {
                self.toast(error);
                false
            }
        }
    }

    fn undo(&self) {
        let result = self.session.borrow_mut().undo();
        match result {
            Ok(Some(offset)) => {
                let len = self.session.borrow().data_len();
                self.hex.reset(len);
                self.clear_focus();
                self.restore_cursor(offset, len);
                self.invalidate_search();
                self.refresh_props();
                self.apply_selection();
                self.scroll_to_cursor();
                self.schedule_hash();
            }
            Ok(None) => self.toast("Nothing to undo."),
            Err(error) => self.toast(error),
        }
    }

    fn redo(&self) {
        let result = self.session.borrow_mut().redo();
        match result {
            Ok(Some(offset)) => {
                let len = self.session.borrow().data_len();
                self.hex.reset(len);
                self.clear_focus();
                self.restore_cursor(offset, len);
                self.invalidate_search();
                self.refresh_props();
                self.apply_selection();
                self.scroll_to_cursor();
                self.schedule_hash();
            }
            Ok(None) => self.toast("Nothing to redo."),
            Err(error) => self.toast(error),
        }
    }

    fn restore_cursor(&self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let offset = offset.min(len - 1);
        let mut state = self.state.borrow_mut();
        state.cursor = offset;
        state.anchor = offset;
        state.sel_start = Some(offset);
        state.sel_end = Some(offset + 1);
        state.pending_high = false;
                state.pending_high_changed = false;
    }

    fn select_all(&self) {
        let len = self.session.borrow().data_len();
        if len == 0 {
            return;
        }
        self.clear_focus();
        {
            let mut state = self.state.borrow_mut();
            state.cursor = len - 1;
            state.anchor = 0;
            state.sel_start = Some(0);
            state.sel_end = Some(len);
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        self.apply_selection();
    }

    fn copy_bounds(&self) -> Option<(u64, u64)> {
        let (start, end) = {
            let state = self.state.borrow();
            match (state.sel_start, state.sel_end) {
                (Some(start), Some(end)) if end > start => (start, end),
                _ => (state.cursor, state.cursor + 1),
            }
        };
        let len = self.session.borrow().data_len();
        if len == 0 || start >= len {
            return None;
        }
        Some((start, end.min(len)))
    }

    /// Copy the current selection in one of seven shapes. The mode numbers are
    /// shared with the Slint menus:
    /// 0 offset, 1 hex, 2 text, 3 offset+hex, 4 offset+text, 5 hex+text,
    /// 6 offset+hex+text.
    fn copy_selection_mode(&self, mode: i32) {
        let Some((start, end)) = self.copy_bounds() else {
            self.toast("Open a file and select bytes first.");
            return;
        };
        let bytes = self
            .session
            .borrow()
            .read_chunk(start, end - start)
            .unwrap_or_default();
        if bytes.is_empty() {
            self.toast("The selection is empty.");
            return;
        }
        let offset = format!("0x{start:08X} to 0x{:08X}", end - 1);
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        let rows = selection_hex_rows(&bytes, start);
        let output = match mode {
            0 => offset,
            1 => hex,
            2 => match selection_text(&bytes) {
                Some(text) => text,
                None => {
                    self.toast("No readable text in the selection.");
                    return;
                }
            },
            3 => rows
                .iter()
                .map(|(row, hex, _)| format!("0x{row:08X}  {hex}"))
                .collect::<Vec<_>>()
                .join("\n"),
            4 => rows
                .iter()
                .map(|(row, _, ascii)| format!("0x{row:08X}  {ascii}"))
                .collect::<Vec<_>>()
                .join("\n"),
            5 => rows
                .iter()
                .map(|(_, hex, ascii)| format!("{hex}  {ascii}"))
                .collect::<Vec<_>>()
                .join("\n"),
            6 => rows
                .iter()
                .map(|(row, hex, ascii)| format!("0x{row:08X}  {hex}  {ascii}"))
                .collect::<Vec<_>>()
                .join("\n"),
            _ => hex,
        };
        self.copy_text(output);
    }

    fn copy_text(&self, text: String) {
        if text.is_empty() {
            return;
        }
        match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set_text(text)) {
            Ok(()) => self.toast("Copied to the clipboard."),
            Err(error) => self.toast(format!("Could not use the clipboard: {error}")),
        }
    }

    fn copy_section_range(&self, start: i32, end: i32) {
        let start = start.max(0) as u64;
        let end = end.max(0) as u64;
        if end <= start {
            self.toast("That section is empty.");
            return;
        }
        self.copy_text(format!(
            "0x{start:08X} to 0x{:08X}",
            end.saturating_sub(1)
        ));
    }

    fn accent_color(&self) -> slint::Color {
        if self.state.borrow().theme_dark {
            slint::Color::from_rgb_u8(0x77, 0xB7, 0xAA)
        } else {
            slint::Color::from_rgb_u8(0x1E, 0x5B, 0x53)
        }
    }

    fn apply_focus(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let state = self.state.borrow();
        let (start, end, color, summary) = match (state.focus_start, state.focus_end) {
            (Some(start), Some(end)) if end > start => (
                start as i32,
                end as i32,
                state.focus_color,
                format!(
                    "0x{start:08X} to 0x{:08X}, {} bytes",
                    end - 1,
                    end - start
                ),
            ),
            _ => (-1, -1, slint::Color::from_argb_u8(0, 0, 0, 0), String::new()),
        };
        drop(state);
        ui.set_focus_start(start);
        ui.set_focus_end(end);
        ui.set_focus_color(color);
        ui.set_focus_summary(summary.into());
    }

    fn set_focus_range(&self, start: u64, end: u64, color: slint::Color) {
        {
            let mut state = self.state.borrow_mut();
            if end > start {
                state.focus_start = Some(start);
                state.focus_end = Some(end);
                state.focus_color = color;
            } else {
                state.focus_start = None;
                state.focus_end = None;
            }
        }
        self.apply_focus();
    }

    fn clear_focus(&self) {
        let had_focus = {
            let mut state = self.state.borrow_mut();
            let had_start = state.focus_start.take().is_some();
            let had_end = state.focus_end.take().is_some();
            had_start || had_end
        };
        if had_focus {
            self.apply_focus();
        }
    }

    fn update_status_right(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let mode = if self.state.borrow().text_mode {
            "TEXT"
        } else {
            "HEX"
        };
        match self.session.borrow().info() {
            Some(info) => {
                ui.set_status_right(format!("{} · {} · {mode}", info.magic, human_size(info.size)).into())
            }
            None => ui.set_status_right("".into()),
        }
    }

    fn hex_pressed(&self, row: i32, x: f32, text_column: bool, shift: bool, _control: bool) {
        let len = self.session.borrow().data_len();
        if len == 0 {
            return;
        }
        let start = self.hex.display_start(row.max(0) as usize);
        let column = if text_column {
            (((x - 452.0) / 8.25).floor() as i64).clamp(0, 15) as u64
        } else {
            column_from_x(x)
        };
        let byte = (start + column).min(len - 1);
        self.clear_focus();
        {
            let mut state = self.state.borrow_mut();
            state.cursor = byte;
            state.text_mode = text_column;
            state.pending_high = false;
            state.pending_high_changed = false;
            state.drag_anchor = Some(if shift {
                state.anchor.min(len - 1)
            } else {
                byte
            });
            state.dragging = true;
            if shift {
                let anchor = state.anchor.min(len - 1);
                state.sel_start = Some(anchor.min(byte));
                state.sel_end = Some(anchor.max(byte) + 1);
            } else {
                state.anchor = byte;
                state.sel_start = Some(byte);
                state.sel_end = Some(byte + 1);
            }
        }
        if let Some(ui) = self.ui() {
            ui.set_hex_text_mode(text_column);
        }
        self.update_status_right();
        self.apply_selection();
        self.scroll_to_cursor();
    }

    fn hex_drag(&self, row: i32, x: f32, _text_column: bool) {
        let len = self.session.borrow().data_len();
        if len == 0 {
            return;
        }
        let (dragging, anchor, text_mode) = {
            let state = self.state.borrow();
            (state.dragging, state.drag_anchor, state.text_mode)
        };
        if !dragging {
            return;
        }
        let Some(anchor) = anchor else {
            return;
        };
        let start = self.hex.display_start(row.max(0) as usize);
        let column = if text_mode {
            (((x - 452.0) / 8.25).floor() as i64).clamp(0, 15) as u64
        } else {
            column_from_x(x)
        };
        let byte = (start + column).min(len - 1);
        {
            let mut state = self.state.borrow_mut();
            state.cursor = byte;
            state.anchor = anchor.min(len - 1);
            state.sel_start = Some(anchor.min(byte));
            state.sel_end = Some(anchor.max(byte) + 1);
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        self.apply_selection();
        self.scroll_to_cursor();
    }

    fn hex_drag_end(&self) {
        let mut state = self.state.borrow_mut();
        state.dragging = false;
        state.drag_anchor = None;
    }

    fn hex_select_row(&self, row: i32) {
        let len = self.session.borrow().data_len();
        if len == 0 {
            return;
        }
        let start = self.hex.display_start(row.max(0) as usize);
        let end = start
            .saturating_add(self.hex.display_len(row.max(0) as usize))
            .min(len);
        self.clear_focus();
        {
            let mut state = self.state.borrow_mut();
            state.cursor = start.min(len - 1);
            state.anchor = start;
            state.sel_start = Some(start);
            state.sel_end = Some(end);
            state.dragging = false;
            state.drag_anchor = None;
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        self.apply_selection();
        self.scroll_to_cursor();
    }

    fn hex_mode_set(&self, text_mode: bool) {
        let Some(ui) = self.ui() else {
            return;
        };
        self.state.borrow_mut().text_mode = text_mode;
        ui.set_hex_text_mode(text_mode);
        self.update_status_right();
    }

    fn hex_key(&self, text: &str, shift: bool, _control: bool, _alt: bool, insert: bool) {
        if text.is_empty() {
            return;
        }
        let len = self.session.borrow().data_len();
        if len == 0 {
            return;
        }
        self.clear_focus();
        let (cursor, text_mode) = {
            let state = self.state.borrow();
            (state.cursor.min(len), state.text_mode)
        };
        let row = cursor.min(len.saturating_sub(1)) / ROW_BYTES;
        let line_start = row * ROW_BYTES;
        let line_end = if text_mode {
            (line_start + ROW_BYTES).min(len)
        } else {
            (line_start + ROW_BYTES - 1).min(len - 1)
        };
        let page = self.visible_rows() as u64 * ROW_BYTES;

        if key_is(text, slint::platform::Key::Escape) {
            let mut state = self.state.borrow_mut();
            state.sel_start = None;
            state.sel_end = None;
            drop(state);
            self.apply_selection();
            return;
        }
        if key_is(text, slint::platform::Key::Backspace) {
            self.delete_selection_or(true);
            return;
        }
        if key_is(text, slint::platform::Key::Delete) {
            self.delete_selection_or(false);
            return;
        }
        if text_mode && key_is(text, slint::platform::Key::Return) {
            self.type_hex_bytes(&[0x0D, 0x0A], insert);
            return;
        }
        if text_mode && key_is(text, slint::platform::Key::Tab) {
            self.type_hex_bytes(&[0x09], insert);
            return;
        }

        let target = if key_is(text, slint::platform::Key::LeftArrow) {
            Some(cursor.saturating_sub(1))
        } else if key_is(text, slint::platform::Key::RightArrow) {
            Some((cursor + 1).min(len))
        } else if key_is(text, slint::platform::Key::UpArrow) {
            Some(cursor.saturating_sub(ROW_BYTES))
        } else if key_is(text, slint::platform::Key::DownArrow) {
            Some((cursor + ROW_BYTES).min(len))
        } else if key_is(text, slint::platform::Key::PageUp) {
            Some(cursor.saturating_sub(page))
        } else if key_is(text, slint::platform::Key::PageDown) {
            Some((cursor + page).min(len))
        } else if key_is(text, slint::platform::Key::Home) {
            Some(line_start)
        } else if key_is(text, slint::platform::Key::End) {
            Some(line_end)
        } else {
            None
        };
        if let Some(target) = target {
            self.move_cursor(target, shift);
            return;
        }

        if text_mode {
            if text.chars().all(|ch| !ch.is_control()) {
                let mut bytes = Vec::new();
                for ch in text.chars() {
                    let mut buffer = [0u8; 4];
                    bytes.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
                }
                self.type_hex_bytes(&bytes, insert);
            }
        } else if text.chars().count() == 1 {
            let ch = text.chars().next().unwrap_or(' ');
            if let Some(digit) = ch.to_digit(16) {
                self.apply_nibble(digit as u8);
            }
        }
    }

    fn selection_range(&self) -> Option<(u64, u64)> {
        let state = self.state.borrow();
        match (state.sel_start, state.sel_end) {
            (Some(start), Some(end)) if end > start => Some((start, end)),
            _ => None,
        }
    }

    fn delete_selection_or(&self, backspace: bool) {
        let len = self.session.borrow().data_len();
        if len == 0 {
            return;
        }
        if let Some((start, end)) = self.selection_range()
            && end > start + 1
        {
            self.delete_hex_range(start, end - start);
            return;
        }
        let cursor = self.state.borrow().cursor.min(len);
        let (start, length) = if backspace {
            if cursor == 0 {
                return;
            }
            (cursor - 1, 1)
        } else {
            if cursor >= len {
                return;
            }
            (cursor, 1)
        };
        self.delete_hex_range(start, length);
    }

    fn delete_hex_range(&self, start: u64, length: u64) {
        let result = self.session.borrow_mut().delete_bytes(start, length);
        if let Err(error) = result {
            self.toast(error);
            return;
        }
        let new_len = self.session.borrow().data_len();
        self.hex.reset(new_len);
        self.invalidate_search();
        {
            let mut state = self.state.borrow_mut();
            let cursor = start.min(new_len);
            state.cursor = cursor;
            state.anchor = cursor;
            state.sel_start = Some(cursor.min(new_len));
            state.sel_end = Some((cursor + 1).min(new_len));
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        self.refresh_props();
        self.apply_selection();
        self.scroll_to_cursor();
        self.schedule_hash();
    }

    fn move_cursor(&self, target: u64, extend: bool) {
        let len = self.session.borrow().data_len();
        if len == 0 {
            return;
        }
        let target = target.min(len);
        {
            let mut state = self.state.borrow_mut();
            state.cursor = target;
            state.pending_high = false;
            state.pending_high_changed = false;
            if extend {
                let anchor = state.anchor.min(len);
                state.sel_start = Some(anchor.min(target));
                state.sel_end = Some(anchor.max(target));
            } else if target == len {
                state.anchor = target;
                state.sel_start = Some(target);
                state.sel_end = Some(target);
            } else {
                state.anchor = target;
                state.sel_start = Some(target);
                state.sel_end = Some(target + 1);
            }
        }
        self.apply_selection();
        self.scroll_to_cursor();
    }

    fn apply_nibble(&self, digit: u8) {
        let len = self.session.borrow().data_len();
        let cursor = self.state.borrow().cursor;
        if len == 0 || cursor >= len {
            return;
        }
        let old = self
            .session
            .borrow()
            .read_chunk(cursor, 1)
            .ok()
            .and_then(|bytes| bytes.first().copied())
            .unwrap_or(0);
        let high = self.state.borrow().pending_high;
        let new_byte = if high {
            (old & 0xF0) | digit
        } else {
            (digit << 4) | (old & 0x0F)
        };
        let changed = new_byte != old;
        let result = if high && self.state.borrow().pending_high_changed {
            // The high nibble is already one undo step. Fold the low nibble
            // into the same byte so one undo restores the whole byte.
            let _ = self.session.borrow_mut().undo();
            self.session.borrow_mut().apply_edit(cursor, &[new_byte])
        } else {
            self.session.borrow_mut().apply_edit(cursor, &[new_byte])
        };
        if let Err(error) = result {
            self.toast(error);
            return;
        }
        self.invalidate_search();
        {
            let mut state = self.state.borrow_mut();
            if high {
                let next = (cursor + 1).min(len - 1);
                state.cursor = next;
                state.anchor = next;
                state.sel_start = Some(next);
                state.sel_end = Some(next + 1);
                state.pending_high = false;
            state.pending_high_changed = false;
            } else {
                state.anchor = cursor;
                state.sel_start = Some(cursor);
                state.sel_end = Some(cursor + 1);
                state.pending_high = true;
                state.pending_high_changed = changed;
            }
        }
        self.hex.notify_byte(cursor);
        self.refresh_props();
        self.apply_selection();
        self.scroll_to_cursor();
        self.schedule_hash();
    }

    fn type_hex_bytes(&self, bytes: &[u8], insert: bool) -> Option<u64> {
        if bytes.is_empty() {
            return None;
        }
        self.clear_focus();
        let mut start = {
            let len = self.session.borrow().data_len();
            self.state.borrow().cursor.min(len)
        };
        if let Some((sel_start, sel_end)) = self.selection_range()
            && sel_end > sel_start + 1
        {
            if let Err(error) = self
                .session
                .borrow_mut()
                .delete_bytes(sel_start, sel_end - sel_start)
            {
                self.toast(error);
                return None;
            }
            start = sel_start;
        }
        let result = self.session.borrow_mut().write_bytes(start, bytes, insert);
        if let Err(error) = result {
            self.toast(error);
            return None;
        }
        let new_len = self.session.borrow().data_len();
        self.hex.reset(new_len);
        self.invalidate_search();
        {
            let mut state = self.state.borrow_mut();
            let cursor = start.saturating_add(bytes.len() as u64).min(new_len);
            state.cursor = cursor;
            state.anchor = cursor;
            state.sel_start = Some(cursor.min(new_len));
            state.sel_end = Some((cursor + 1).min(new_len));
            state.text_mode = true;
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        if let Some(ui) = self.ui() {
            ui.set_hex_text_mode(true);
        }
        self.refresh_props();
        self.apply_selection();
        self.scroll_to_cursor();
        self.schedule_hash();
        Some(start)
    }

    fn hex_write_text(&self, text: &str, insert: bool) {
        let bytes = text.as_bytes();
        let Some(start) = self.type_hex_bytes(bytes, insert) else {
            return;
        };
        self.toast(format!(
            "Wrote {} byte{} at 0x{start:08X}.",
            bytes.len(),
            if bytes.len() == 1 { "" } else { "s" }
        ));
    }

    fn toggle_hex_junk(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let on = !self.hex.filter.get();
        self.hex.set_filter(on);
        ui.set_hex_junk(on);
        self.apply_selection();
        self.scroll_to_cursor();
    }

    fn cycle_hex_junk_min(&self) {
        const STEPS: [u64; 6] = [16, 32, 64, 128, 256, 512];
        let current = self.hex.min_run.get();
        let next = STEPS
            .iter()
            .copied()
            .find(|step| *step > current)
            .unwrap_or(STEPS[0]);
        self.hex.set_min_run(next);
        if let Some(ui) = self.ui() {
            ui.set_hex_junk_min(next as i32);
        }
        save_junk_min(next);
        self.apply_selection();
        self.scroll_to_cursor();
    }

    fn hex_add_bytes(&self, count: &str, fill: &str, insert: bool) {
        self.clear_focus();
        let Some(count) = parse_byte_count(count) else {
            self.toast("Enter how many bytes to add, for example 16.");
            return;
        };
        if count == 0 || count > 1024 * 1024 {
            self.toast("Add between 1 byte and 1 MB at a time.");
            return;
        }
        let Some(fill) = parse_hex_byte(fill) else {
            self.toast("Fill must be one hex byte, for example 00 or FF.");
            return;
        };
        let len = self.session.borrow().data_len();
        let offset = if insert {
            self.state.borrow().cursor.min(len)
        } else {
            len
        };
        if let Err(error) = self
            .session
            .borrow_mut()
            .write_bytes(offset, &vec![fill; count], true)
        {
            self.toast(error);
            return;
        }
        let new_len = self.session.borrow().data_len();
        self.hex.reset(new_len);
        self.invalidate_search();
        let end = (offset as usize + count).min(new_len as usize);
        let cursor = end.saturating_sub(1) as u64;
        {
            let mut state = self.state.borrow_mut();
            state.cursor = cursor;
            state.anchor = cursor;
            state.sel_start = Some(cursor);
            state.sel_end = Some((cursor + 1).min(new_len));
            state.text_mode = false;
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        self.refresh_props();
        self.apply_selection();
        self.scroll_to_cursor_top();
        self.schedule_hash();
        self.toast(format!(
            "Added {count} byte{} of {fill:02X} at 0x{offset:08X}.",
            if count == 1 { "" } else { "s" }
        ));
    }

    fn hex_fill_selection(&self, fill: &str) {
        self.clear_focus();
        let Some(fill) = parse_hex_byte(fill) else {
            self.toast("Fill must be one hex byte, for example 00 or FF.");
            return;
        };
        let Some((start, end)) = self
            .state
            .borrow()
            .sel_start
            .zip(self.state.borrow().sel_end)
        else {
            self.toast("Select bytes in Hex first.");
            return;
        };
        if end <= start + 1 {
            self.toast("Select two or more bytes to fill.");
            return;
        }
        let count = (end - start) as usize;
        if let Err(error) = self
            .session
            .borrow_mut()
            .write_bytes(start, &vec![fill; count], false)
        {
            self.toast(error);
            return;
        }
        {
            let mut state = self.state.borrow_mut();
            state.cursor = start;
            state.anchor = start;
            state.sel_start = Some(start);
            state.sel_end = Some(end);
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        self.refresh_props();
        self.apply_selection();
        self.scroll_to_cursor();
        self.schedule_hash();
        self.toast(format!(
            "Filled {count} bytes with {fill:02X}."
        ));
    }

    fn hex_focus_changed(&self, focused: bool) {
        if let Some(ui) = self.ui() {
            ui.set_hex_focused(focused);
        }
    }

    fn apply_selection(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let state = self.state.borrow();
        let has_file = state.file.is_some();
        ui.set_cursor(if has_file { state.cursor as i32 } else { -1 });
        ui.set_sel_start(
            state
                .sel_start
                .map(|value| value as i32)
                .unwrap_or(-1),
        );
        ui.set_sel_end(
            state
                .sel_end
                .map(|value| value as i32)
                .unwrap_or(-1),
        );
        let text = match (state.sel_start, state.sel_end) {
            (Some(start), Some(end)) if end == start + 1 => {
                format!("0x{start:08X}, 1 byte")
            }
            (Some(start), Some(end)) if end > start => {
                let rows = (end - start).div_ceil(ROW_BYTES) + (start % ROW_BYTES != 0) as u64;
                format!(
                    "0x{start:08X} to 0x{:08X}, {} bytes, {rows} rows",
                    end - 1,
                    end - start
                )
            }
            _ => "None".to_string(),
        };
        ui.set_selection_summary(if text == "None" {
            "".into()
        } else {
            text.clone().into()
        });
        ui.set_selection_text(text.into());
        let rows = self.data_rows();
        ui.set_data_rows(ModelRc::new(VecModel::from(rows)));
    }

    fn visible_rows(&self) -> usize {
        let Some(ui) = self.ui() else {
            return 28;
        };
        let height = ui.window().size().height as f32 / ui.window().scale_factor();
        ((height - 140.0) / ROW_HEIGHT).max(4.0) as usize
    }

    fn scroll_to_cursor(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let state = self.state.borrow();
        if state.file.is_none() {
            return;
        }
        let len = self.session.borrow().data_len();
        if len == 0 {
            return;
        }
        let row = self.hex.display_row_for(state.cursor.min(len - 1));
        let row_top = row as f32 * ROW_HEIGHT;
        let view_height = self.visible_rows() as f32 * ROW_HEIGHT;
        let total_height = self.hex.rows.get() as f32 * ROW_HEIGHT;
        let max_offset = (total_height - view_height).max(0.0);
        // ScrollView.content-y is negative when scrolled down; work in positive
        // offsets here and flip the sign only when writing it back.
        let current = (-ui.get_scroll_y()).max(0.0);
        let mut offset = current;
        if row_top < current {
            offset = row_top;
        } else if row_top + ROW_HEIGHT > current + view_height {
            offset = row_top + ROW_HEIGHT - view_height;
        }
        ui.set_scroll_y(-offset.clamp(0.0, max_offset));
    }

    fn jump_to_range(&self, start: i32, end: i32) {
        let len = self.session.borrow().data_len();
        if len == 0 {
            return;
        }
        self.clear_focus();
        let start = (start.max(0) as u64).min(len - 1);
        let end = (end.max(0) as u64).clamp(start + 1, len);
        {
            let mut state = self.state.borrow_mut();
            state.cursor = start;
            state.anchor = start;
            state.sel_start = Some(start);
            state.sel_end = Some(end);
            state.dragging = false;
            state.drag_anchor = None;
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        if let Some(ui) = self.ui() {
            ui.set_view(0);
        }
        self.apply_selection();
        self.scroll_to_cursor_top();
        let ctx = self.clone();
        Timer::single_shot(Duration::from_millis(30), move || {
            ctx.scroll_to_cursor_top();
        });
    }

    fn view_range(&self, start: i32, end: i32, color: slint::Color) {
        let len = self.session.borrow().data_len();
        if len == 0 {
            return;
        }
        let start = (start.max(0) as u64).min(len - 1);
        let end = (end.max(0) as u64).clamp(start + 1, len);
        {
            let mut state = self.state.borrow_mut();
            state.cursor = start;
            state.anchor = start;
            state.sel_start = None;
            state.sel_end = None;
            state.focus_start = Some(start);
            state.focus_end = Some(end);
            state.focus_color = color;
            state.dragging = false;
            state.drag_anchor = None;
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        if let Some(ui) = self.ui() {
            ui.set_view(0);
        }
        self.apply_selection();
        self.apply_focus();
        self.scroll_to_cursor_top();
        let ctx = self.clone();
        Timer::single_shot(Duration::from_millis(30), move || {
            ctx.scroll_to_cursor_top();
        });
    }

    fn scroll_to_cursor_top(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let state = self.state.borrow();
        if state.file.is_none() {
            return;
        }
        let len = self.session.borrow().data_len();
        if len == 0 {
            return;
        }
        let row = self.hex.display_row_for(state.cursor.min(len - 1));
        let row_top = row as f32 * ROW_HEIGHT;
        let view_height = self.visible_rows() as f32 * ROW_HEIGHT;
        let total_height = self.hex.rows.get() as f32 * ROW_HEIGHT;
        let max_offset = (total_height - view_height).max(0.0);
        ui.set_scroll_y(-row_top.clamp(0.0, max_offset));
    }

    fn toggle_theme(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let dark = {
            let mut state = self.state.borrow_mut();
            state.theme_dark = !state.theme_dark;
            state.theme_dark
        };
        ui.set_dark(dark);
        save_theme(dark);
        self.apply_sections();
        self.refresh_pe_view();
    }

    fn apply_sections(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let state = self.state.borrow();
        let size = state.file.as_ref().map(|file| file.size).unwrap_or(0);
        let rows = build_sections(state.pe.as_ref(), size, state.theme_dark);
        drop(state);
        let spans = rows
            .iter()
            .map(|row| HexSection {
                start: row.start.max(0) as u64,
                end: row.end.max(row.start + 1) as u64,
                name: row.name.to_string(),
                color: row.color,
            })
            .collect();
        self.hex.set_sections(spans);
        ui.set_sections(ModelRc::new(VecModel::from(rows)));
    }

    fn update_hashes(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let size = self
            .state
            .borrow()
            .file
            .as_ref()
            .map(|file| file.size)
            .unwrap_or(0);
        if size > MAX_HASH_BYTES {
            ui.set_sha256("Skipped for files over 256 MB".into());
            ui.set_crc32("".into());
            return;
        }
        match self.session.borrow().hashes() {
            Ok(hashes) => {
                self.state.borrow_mut().hashes = Some(hashes.clone());
                ui.set_sha256(hashes.sha256.into());
                ui.set_crc32(hashes.crc32.into());
            }
            Err(_) => {
                ui.set_sha256("".into());
                ui.set_crc32("".into());
            }
        }
    }

    fn schedule_hash(&self) {
        self.hash_timer.restart();
    }

    fn add_recent(&self, path: PathBuf) {
        let rows = {
            let mut state = self.state.borrow_mut();
            state.recents.retain(|existing| existing != &path);
            state.recents.insert(0, path);
            state.recents.truncate(MAX_RECENTS);
            recent_rows(&state.recents)
        };
        save_recents(&self.state.borrow().recents);
        if let Some(ui) = self.ui() {
            ui.set_recents(ModelRc::new(VecModel::from(rows)));
        }
    }

    // -----------------------------------------------------------------------
    // Resources
    // -----------------------------------------------------------------------

    fn refresh_resources(&self, reset_expansion: bool) {
        let Some(ui) = self.ui() else {
            return;
        };
        let is_pe = self
            .state
            .borrow()
            .file
            .as_ref()
            .map(|file| file.is_pe)
            .unwrap_or(false);
        ui.set_resource_is_pe(is_pe);
        if !is_pe {
            let mut state = self.state.borrow_mut();
            state.resources = None;
            state.resource_expanded.clear();
            state.selected_resource = None;
            drop(state);
            ui.set_resource_rows(ModelRc::new(VecModel::from(Vec::new())));
            ui.set_resource_count(0);
            ui.set_resource_dirty(false);
            self.clear_resource_selection();
            return;
        }

        let result = self.session.borrow_mut().resource_tree();
        match result {
            Ok(tree) => {
                let count = tree.count;
                let dirty = tree.dirty;
                let rows = {
                    let mut state = self.state.borrow_mut();
                    if reset_expansion {
                        state.resource_expanded.clear();
                    }
                    state.resources = Some(tree);
                    let tree = state.resources.as_ref().expect("resource tree");
                    build_resource_rows(tree, &state.resource_expanded)
                };
                ui.set_resource_rows(ModelRc::new(VecModel::from(rows)));
                ui.set_resource_count(count as i32);
                ui.set_resource_dirty(dirty);
            }
            Err(error) => {
                self.state.borrow_mut().resources = None;
                ui.set_resource_rows(ModelRc::new(VecModel::from(Vec::new())));
                ui.set_resource_count(0);
                ui.set_resource_dirty(false);
                self.clear_resource_selection();
                self.toast(error);
            }
        }
    }

    fn apply_resource_tree(&self, tree: ResourceTree, preview_selected: bool) {
        let Some(ui) = self.ui() else {
            return;
        };
        let count = tree.count;
        let dirty = tree.dirty;
        let rows = {
            let mut state = self.state.borrow_mut();
            state.resources = Some(tree);
            let tree = state.resources.as_ref().expect("resource tree");
            build_resource_rows(tree, &state.resource_expanded)
        };
        ui.set_resource_rows(ModelRc::new(VecModel::from(rows)));
        ui.set_resource_count(count as i32);
        ui.set_resource_dirty(dirty);
        self.refresh_props();
        if preview_selected {
            let selected = self.state.borrow().selected_resource.clone();
            if let Some((type_key, name_key, lang)) = selected {
                self.preview_resource(&type_key, &name_key, lang);
            }
        }
    }

    fn resource_clicked(&self, key: &str, leaf: bool) {
        if !leaf {
            self.toggle_resource(key);
            return;
        }
        let Some((type_key, name_key, lang)) = resource_key_parts(key) else {
            return;
        };
        if !self.flush_resource_edit() {
            return;
        }
        {
            let mut state = self.state.borrow_mut();
            state.selected_resource = Some((type_key.clone(), name_key.clone(), lang));
        }
        if let Some(ui) = self.ui() {
            ui.set_resource_selected_key(key.into());
            ui.set_resource_selected_leaf(true);
        }
        self.preview_resource(&type_key, &name_key, lang);
    }

    fn toggle_resource(&self, key: &str) {
        let rows = {
            let mut state = self.state.borrow_mut();
            if !state.resource_expanded.remove(key) {
                state.resource_expanded.insert(key.to_string());
            }
            let Some(tree) = state.resources.as_ref() else {
                return;
            };
            build_resource_rows(tree, &state.resource_expanded)
        };
        if let Some(ui) = self.ui() {
            ui.set_resource_rows(ModelRc::new(VecModel::from(rows)));
        }
    }

    fn preview_resource(&self, type_key: &str, name_key: &str, lang: u32) {
        let Some(ui) = self.ui() else {
            return;
        };
        let result = self
            .session
            .borrow_mut()
            .resource_preview(type_key, name_key, lang);
        let preview = match result {
            Ok(preview) => preview,
            Err(error) => {
                self.toast(error);
                return;
            }
        };
        let live = matches!(
            preview.kind.as_str(),
            "manifest" | "html" | "rcdata" | "version" | "strings"
        );
        let meta = format!(
            "{} · codepage {}",
            human_size(preview.size),
            preview.codepage
        );
        self.resource_fields.set_vec(
            preview
                .fields
                .iter()
                .map(|field| ResourceField {
                    key: field.key.as_str().into(),
                    label: field.label.as_str().into(),
                    value: field.value.as_str().into(),
                })
                .collect::<Vec<_>>(),
        );
        ui.set_resource_fields(ModelRc::from(self.resource_fields.clone()));
        *self.resource_original_fields.borrow_mut() = preview
            .fields
            .iter()
            .map(|field| (field.key.clone(), field.value.clone()))
            .collect();
        *self.resource_original_text.borrow_mut() =
            preview.text.clone().unwrap_or_default();
        ui.set_resource_preview_title(preview.label.clone().into());
        ui.set_resource_preview_meta(meta.into());
        ui.set_resource_preview_kind(preview.kind.clone().into());
        ui.set_resource_preview_note(preview.note.clone().unwrap_or_default().into());
        ui.set_resource_live_editable(live);
        ui.set_resource_edit_text(
            if matches!(preview.kind.as_str(), "manifest" | "html" | "rcdata") {
                preview.text.clone().unwrap_or_default()
            } else {
                String::new()
            }
            .into(),
        );
        if preview.kind == "image"
            && let Some(image) = preview
                .data_url
                .as_deref()
                .and_then(image_from_data_url)
        {
            let size = image.size();
            ui.set_resource_image_info(
                format!("{} × {} px · {}", size.width, size.height, human_size(preview.size))
                    .into(),
            );
            ui.set_resource_hex_lines(ModelRc::new(VecModel::from(Vec::<HexLine>::new())));
            ui.set_resource_hex_lines_8(ModelRc::new(VecModel::from(Vec::<HexLine>::new())));
            ui.set_resource_preview_image(image);
            ui.set_resource_preview_has_image(true);
            ui.set_resource_preview_text("".into());
            ui.set_resource_preview_visible(true);
            return;
        }
        ui.set_resource_preview_has_image(false);
        ui.set_resource_image_info("".into());
        if preview.kind == "hex" {
            let (wide, narrow) = self
                .session
                .borrow_mut()
                .resource_bytes(type_key, name_key, lang)
                .map(|(bytes, _)| {
                    (
                        resource_hex_lines(&bytes, 4096, 16),
                        resource_hex_lines(&bytes, 4096, 8),
                    )
                })
                .unwrap_or_default();
            ui.set_resource_hex_lines(ModelRc::new(VecModel::from(wide)));
            ui.set_resource_hex_lines_8(ModelRc::new(VecModel::from(narrow)));
        } else {
            ui.set_resource_hex_lines(ModelRc::new(VecModel::from(Vec::<HexLine>::new())));
            ui.set_resource_hex_lines_8(ModelRc::new(VecModel::from(Vec::<HexLine>::new())));
        }
        let text = preview.text.unwrap_or(preview.hex);
        ui.set_resource_preview_text(text.into());
        ui.set_resource_preview_visible(true);
    }

    fn clear_resource_selection(&self) {
        if let Some(ui) = self.ui() {
            ui.set_resource_selected_key("".into());
            ui.set_resource_selected_leaf(false);
            ui.set_resource_preview_visible(false);
            ui.set_resource_preview_has_image(false);
            ui.set_resource_preview_text("".into());
            ui.set_resource_preview_title("".into());
            ui.set_resource_preview_meta("".into());
            ui.set_resource_preview_kind("".into());
            ui.set_resource_preview_note("".into());
            ui.set_resource_live_editable(false);
            ui.set_resource_edit_text("".into());
            self.resource_fields.set_vec(Vec::<ResourceField>::new());
            ui.set_resource_fields(ModelRc::from(self.resource_fields.clone()));
            self.resource_original_fields.borrow_mut().clear();
            self.resource_original_text.borrow_mut().clear();
        }
    }

    fn resource_field_edited(&self, index: i32, value: &str) {
        if index < 0 {
            return;
        }
        let index = index as usize;
        let Some(row) = self.resource_fields.row_data(index) else {
            return;
        };
        if row.value.as_str() == value {
            return;
        }
        self.resource_fields.set_row_data(
            index,
            ResourceField {
                value: value.into(),
                ..row
            },
        );
    }

    /// Commit the current live editor into the in-memory resource tree.
    /// Returns false only when a real edit failed; having nothing to commit
    /// counts as success so callers can chain save/switch operations.
    fn flush_resource_edit(&self) -> bool {
        let Some(ui) = self.ui() else {
            return false;
        };
        let Some((type_key, name_key, lang)) = self.state.borrow().selected_resource.clone() else {
            return true;
        };
        let kind = ui.get_resource_preview_kind().to_string();
        let result = if matches!(kind.as_str(), "manifest" | "html" | "rcdata") {
            let text = ui.get_resource_edit_text().to_string();
            if text == *self.resource_original_text.borrow() {
                return true;
            }
            self.session
                .borrow_mut()
                .replace_resource_text(&type_key, &name_key, lang, &text)
        } else if matches!(kind.as_str(), "version" | "strings") {
            let fields = self
                .resource_fields
                .iter()
                .map(|field| outcrop_core::ResourceField {
                    key: field.key.to_string(),
                    label: field.label.to_string(),
                    value: field.value.to_string(),
                })
                .collect::<Vec<_>>();
            let current = fields
                .iter()
                .map(|field| (field.key.clone(), field.value.clone()))
                .collect::<Vec<_>>();
            if current == *self.resource_original_fields.borrow() {
                return true;
            }
            self.session
                .borrow_mut()
                .replace_resource_fields(&type_key, &name_key, lang, &fields)
        } else {
            return true;
        };
        match result {
            Ok(tree) => {
                self.apply_resource_tree(tree, true);
                self.invalidate_search();
                true
            }
            Err(error) => {
                self.toast(error);
                false
            }
        }
    }

    fn resource_edit_hex(&self) {
        if !self.flush_resource_edit() {
            return;
        }
        let Some((type_key, name_key, lang)) = self.state.borrow().selected_resource.clone() else {
            return;
        };
        if self
            .state
            .borrow()
            .file
            .as_ref()
            .map(|file| file.resources_dirty)
            .unwrap_or(false)
        {
            self.toast("Save the resource changes before editing their bytes in Hex.");
            return;
        }
        let result = self
            .session
            .borrow_mut()
            .resource_offset(&type_key, &name_key, lang);
        match result {
            Ok((offset, length)) => {
                self.jump_to_range(offset as i32, (offset + length) as i32);
                self.toast(format!(
                    "Selected {} resource bytes at 0x{offset:08X}.",
                    human_size(length)
                ));
            }
            Err(error) => self.toast(error),
        }
    }

    fn resource_replace_file(&self) {
        if !self.flush_resource_edit() {
            return;
        }
        let Some((type_key, name_key, lang)) = self.state.borrow().selected_resource.clone() else {
            self.toast("Select a resource first.");
            return;
        };
        let Some(path) = rfd::FileDialog::new()
            .set_title("Replace resource")
            .pick_file()
        else {
            return;
        };
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.toast(format!("Could not read {}: {error}", path.display()));
                return;
            }
        };
        let type_id = resource_type_id(&type_key);
        let result = if type_id == Some(14) && is_ico(&bytes) {
            self.session
                .borrow_mut()
                .replace_icon_group(&type_key, &name_key, lang, &bytes)
        } else {
            let payload = normalize_resource_payload(type_id, bytes);
            self.session
                .borrow_mut()
                .replace_resource(&type_key, &name_key, lang, payload)
        };
        match result {
            Ok(tree) => {
                self.apply_resource_tree(tree, true);
                self.invalidate_search();
                self.toast("Resource replaced. Save to rebuild the PE.");
            }
            Err(error) => self.toast(error),
        }
    }

    fn resource_add_start(&self) {
        if let Some(ui) = self.ui() {
            ui.set_resource_add_type("#10".into());
            ui.set_resource_add_name("101".into());
            ui.set_resource_add_lang("1033".into());
            ui.set_resource_add_path("".into());
            ui.set_resource_add_open(true);
        }
    }

    fn resource_add_cancel(&self) {
        if let Some(ui) = self.ui() {
            ui.set_resource_add_open(false);
        }
    }

    fn resource_add_pick(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let type_id = resource_type_id(&ui.get_resource_add_type().to_string());
        let mut dialog = rfd::FileDialog::new().set_title("Choose a resource payload");
        if matches!(type_id, Some(3) | Some(14)) {
            dialog = dialog.add_filter("Icons", &["ico", "png"]);
        } else if type_id == Some(2) {
            dialog = dialog.add_filter("Bitmaps", &["bmp"]);
        }
        if let Some(path) = dialog.pick_file() {
            ui.set_resource_add_path(path.to_string_lossy().into_owned().into());
        }
    }

    fn resource_add_confirm(&self, type_text: &str, name_text: &str, lang_text: &str, path: &str) {
        let type_key = normalize_resource_key(type_text);
        if type_key.is_empty() {
            self.toast("Enter a resource type, for example #10.");
            return;
        }
        let name_key = normalize_resource_key(name_text);
        if name_key.is_empty() {
            self.toast("Enter a resource name, for example 101.");
            return;
        }
        let lang = lang_text
            .trim()
            .trim_start_matches('#')
            .parse::<u32>()
            .unwrap_or(1033);
        let path = PathBuf::from(path);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.toast(format!("Could not read {}: {error}", path.display()));
                return;
            }
        };
        let type_id = resource_type_id(&type_key);
        let result = if type_id == Some(14) && is_ico(&bytes) {
            self.session
                .borrow_mut()
                .replace_icon_group(&type_key, &name_key, lang, &bytes)
        } else {
            let payload = normalize_resource_payload(type_id, bytes);
            self.session
                .borrow_mut()
                .replace_resource(&type_key, &name_key, lang, payload)
        };
        let tree = match result {
            Ok(tree) => tree,
            Err(error) => {
                self.toast(error);
                return;
            }
        };
        {
            let mut state = self.state.borrow_mut();
            state.selected_resource = Some((type_key.clone(), name_key.clone(), lang));
            state.resource_expanded.insert(type_key.clone());
            state
                .resource_expanded
                .insert(format!("{type_key}/{name_key}"));
        }
        self.apply_resource_tree(tree, false);
        if let Some(ui) = self.ui() {
            ui.set_resource_add_open(false);
            ui.set_resource_selected_key(format!("{type_key}/{name_key}/#{lang}").into());
            ui.set_resource_selected_leaf(true);
        }
        self.preview_resource(&type_key, &name_key, lang);
        self.invalidate_search();
        self.toast("Resource added. Save to rebuild the PE.");
    }

    fn export_resource(&self) {
        if !self.flush_resource_edit() {
            return;
        }
        let Some((type_key, name_key, lang)) = self.state.borrow().selected_resource.clone() else {
            return;
        };
        let result = self
            .session
            .borrow_mut()
            .export_resource(&type_key, &name_key, lang);
        match result {
            Ok(exported) => {
                let Some(path) = rfd::FileDialog::new()
                    .set_title("Export resource")
                    .set_file_name(&exported.file_name)
                    .save_file()
                else {
                    return;
                };
                match std::fs::write(&path, exported.bytes) {
                    Ok(()) => self.toast(format!("{} · {}", exported.note, path.display())),
                    Err(error) => self.toast(format!("Could not write {}: {error}", path.display())),
                }
            }
            Err(error) => self.toast(error),
        }
    }

    fn delete_resource(&self) {
        if !self.flush_resource_edit() {
            return;
        }
        let Some((type_key, name_key, lang)) = self.state.borrow().selected_resource.clone() else {
            return;
        };
        let answer = rfd::MessageDialog::new()
            .set_title("Delete this resource?")
            .set_description(
                "The resource is removed when you save. The original file is not touched until then.",
            )
            .set_buttons(rfd::MessageButtons::YesNo)
            .show();
        if !matches!(answer, rfd::MessageDialogResult::Yes) {
            return;
        }
        let result = self
            .session
            .borrow_mut()
            .delete_resource(&type_key, &name_key, lang);
        match result {
            Ok(tree) => {
                self.state.borrow_mut().selected_resource = None;
                self.apply_resource_tree(tree, false);
                self.clear_resource_selection();
                self.invalidate_search();
                self.toast("Resource deleted. Save to rebuild the PE.");
            }
            Err(error) => self.toast(error),
        }
    }

    fn revert_resources(&self) {
        let answer = rfd::MessageDialog::new()
            .set_title("Discard resource changes?")
            .set_description("Every pending resource replacement and deletion is discarded.")
            .set_buttons(rfd::MessageButtons::YesNo)
            .show();
        if !matches!(answer, rfd::MessageDialogResult::Yes) {
            return;
        }
        let result = self.session.borrow_mut().discard_resource_changes();
        match result {
            Ok(tree) => {
                self.state.borrow_mut().selected_resource = None;
                self.apply_resource_tree(tree, false);
                self.clear_resource_selection();
                self.invalidate_search();
                self.toast("Resource changes discarded.");
            }
            Err(error) => self.toast(error),
        }
    }

    // -----------------------------------------------------------------------
    // PE view
    // -----------------------------------------------------------------------

    fn detection_rows(&self, pe: Option<&PeSummary>) -> Vec<DetectionRow> {
        self.session
            .borrow()
            .detect(pe)
            .map(|report| {
                report
                    .fields
                    .into_iter()
                    .map(|field| DetectionRow {
                        label: field.label.into(),
                        value: field.value.into(),
                        detail: field.detail.into(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn refresh_pe_view(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let state = self.state.borrow();
        let Some(pe) = state.pe.as_ref() else {
            drop(state);
            clear_pe_props(&ui);
            let detection = self.detection_rows(None);
            ui.set_pe_detection(ModelRc::new(VecModel::from(detection)));
            return;
        };
        let dark = state.theme_dark;
        let file_size = state.file.as_ref().map(|file| file.size).unwrap_or(0);

        let sections: Vec<PeSectionRow> = pe
            .sections
            .iter()
            .map(|section| {
                let start = section.raw_offset.min(file_size);
                let end = start.saturating_add(section.raw_size).min(file_size);
                PeSectionRow {
                    name: section.name.clone().into(),
                    color: section_color(&section.name, dark),
                    start: start as i32,
                    end: end.max(start + 1) as i32,
                    va: format!("{:08X}", section.virtual_address).into(),
                    vsize: human_size(section.virtual_size).into(),
                    raw: format!("{:08X}", section.raw_offset).into(),
                    rsize: human_size(section.raw_size).into(),
                    entropy: format!("{:.2}", section.entropy).into(),
                    flags: section.flags.join(" ").into(),
                }
            })
            .collect();

        let directories: Vec<PeDirRow> = pe
            .data_directories
            .iter()
            .map(|directory| PeDirRow {
                name: directory.name.clone().into(),
                rva: format!("{:08X}", directory.rva).into(),
                size: human_size(directory.size).into(),
                offset: directory
                    .offset
                    .map(|offset| format!("{offset:08X}"))
                    .unwrap_or_else(|| "none".into())
                    .into(),
            })
            .collect();

        let imports: Vec<PeImportRow> = pe
            .imports
            .iter()
            .map(|group| {
                let functions = if group.functions.len() > 160 {
                    format!(
                        "{} … +{} more",
                        group.functions[..160].join(", "),
                        group.functions.len() - 160
                    )
                } else {
                    group.functions.join(", ")
                };
                PeImportRow {
                    library: group.library.clone().into(),
                    count: format!(
                        "{} function{}",
                        group.functions.len(),
                        if group.functions.len() == 1 { "" } else { "s" }
                    )
                    .into(),
                    functions: functions.into(),
                }
            })
            .collect();

        let exports: Vec<PeExportRow> = pe
            .exports
            .iter()
            .map(|export| PeExportRow {
                name: export.name.clone().into(),
                rva: format!("{:08X}", export.rva).into(),
                offset: export
                    .offset
                    .map(|offset| format!("{offset:08X}"))
                    .unwrap_or_else(|| "none".into())
                    .into(),
            })
            .collect();

        let resource_note = pe
            .resource_error
            .clone()
            .unwrap_or_else(|| format!("{} resources", pe.resource_count));

        let format = pe.format.clone();
        let machine = pe.machine.clone();
        let subsystem = pe.subsystem.clone();
        let timestamp = format_pe_time(pe.timestamp);
        let image_base = format!("0x{:X}", pe.image_base);
        let entry = format!("0x{:X}", pe.entry_point);
        let checksum = format!("0x{:08X}", pe.checksum);
        let headers_size = human_size(pe.headers_size);
        let image_size = human_size(pe.image_size);
        let signed = pe.has_signature;
        let dotnet = pe.is_dotnet;
        let dll = pe.is_dll;
        let detection = self.detection_rows(Some(pe));
        drop(state);

        ui.set_pe_format(format.into());
        ui.set_pe_machine(machine.into());
        ui.set_pe_subsystem(subsystem.into());
        ui.set_pe_timestamp(timestamp.into());
        ui.set_pe_image_base(image_base.into());
        ui.set_pe_entry(entry.into());
        ui.set_pe_checksum(checksum.into());
        ui.set_pe_headers_size(headers_size.into());
        ui.set_pe_image_size(image_size.into());
        ui.set_pe_signed(signed);
        ui.set_pe_dotnet(dotnet);
        ui.set_pe_dll(dll);
        ui.set_pe_resource_note(resource_note.into());
        ui.set_pe_sections(ModelRc::new(VecModel::from(sections)));
        ui.set_pe_directories(ModelRc::new(VecModel::from(directories)));
        ui.set_pe_imports(ModelRc::new(VecModel::from(imports)));
        ui.set_pe_exports(ModelRc::new(VecModel::from(exports)));
        ui.set_pe_detection(ModelRc::new(VecModel::from(detection)));
    }

    // -----------------------------------------------------------------------
    // IPS patches
    // -----------------------------------------------------------------------

    fn pick_patch_original(&self) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Choose the original file")
            .pick_file()
            && let Some(ui) = self.ui()
        {
            ui.set_patch_original(path.to_string_lossy().to_string().into());
        }
    }

    fn pick_patch_modified(&self) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Choose the modified file")
            .pick_file()
            && let Some(ui) = self.ui()
        {
            ui.set_patch_modified(path.to_string_lossy().to_string().into());
        }
    }

    fn pick_patch_output(&self) {
        let base = self
            .ui()
            .map(|ui| ui.get_patch_modified().to_string())
            .unwrap_or_default();
        let mut dialog = rfd::FileDialog::new().set_title("Save the IPS patch");
        if base.is_empty() {
            dialog = dialog.set_file_name("patch.ips");
        } else {
            let suggested = ips_path_for(&base);
            if let Some(parent) = suggested.parent() {
                dialog = dialog.set_directory(parent);
            }
            if let Some(name) = suggested.file_name() {
                dialog = dialog.set_file_name(name.to_string_lossy());
            }
        }
        if let Some(path) = dialog.save_file()
            && let Some(ui) = self.ui()
        {
            ui.set_patch_output(path.to_string_lossy().to_string().into());
        }
    }

    fn pick_patch_file(&self) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Choose an IPS patch")
            .add_filter("IPS patches", &["ips", "ips32"])
            .pick_file()
            && let Some(ui) = self.ui()
        {
            ui.set_patch_file(path.to_string_lossy().to_string().into());
        }
    }

    fn pick_patch_target(&self) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Choose the file to patch")
            .pick_file()
            && let Some(ui) = self.ui()
        {
            ui.set_patch_target(path.to_string_lossy().to_string().into());
        }
    }

    fn pick_patch_apply_output(&self) {
        let base = self
            .ui()
            .map(|ui| ui.get_patch_target().to_string())
            .unwrap_or_default();
        let mut dialog = rfd::FileDialog::new().set_title("Save the patched file");
        if base.is_empty() {
            dialog = dialog.set_file_name("patched.bin");
        } else {
            let suggested = patched_path_for(&base);
            if let Some(parent) = suggested.parent() {
                dialog = dialog.set_directory(parent);
            }
            if let Some(name) = suggested.file_name() {
                dialog = dialog.set_file_name(name.to_string_lossy());
            }
        }
        if let Some(path) = dialog.save_file()
            && let Some(ui) = self.ui()
        {
            ui.set_patch_apply_output(path.to_string_lossy().to_string().into());
        }
    }

    fn create_patch(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let original = ui.get_patch_original().to_string();
        let modified = ui.get_patch_modified().to_string();
        if original.is_empty() || modified.is_empty() {
            self.set_patch_status(false, "Choose both the original and the modified file.");
            return;
        }
        let output = if ui.get_patch_output().is_empty() {
            ips_path_for(&modified).to_string_lossy().into_owned()
        } else {
            ui.get_patch_output().to_string()
        };
        match outcrop_core::create_ips(&original, &modified, &output) {
            Ok(result) => {
                ui.set_patch_output(result.out_path.clone().into());
                let mut message = format!(
                    "Wrote {} · {} {} · {} changed bytes",
                    result.out_path,
                    result.records,
                    if result.records == 1 { "record" } else { "records" },
                    result.changed_bytes
                );
                if let Some(note) = result.note {
                    message.push_str(" · ");
                    message.push_str(&note);
                }
                self.set_patch_status(true, &message);
            }
            Err(error) => self.set_patch_status(false, &error),
        }
    }

    fn apply_patch(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let patch = ui.get_patch_file().to_string();
        let target = ui.get_patch_target().to_string();
        if patch.is_empty() || target.is_empty() {
            self.set_patch_status(false, "Choose both the patch and the target file.");
            return;
        }
        let output = if ui.get_patch_apply_output().is_empty() {
            patched_path_for(&target).to_string_lossy().into_owned()
        } else {
            ui.get_patch_apply_output().to_string()
        };
        match outcrop_core::apply_ips(&patch, &target, &output) {
            Ok(result) => {
                ui.set_patch_apply_output(result.out_path.clone().into());
                self.set_patch_status(
                    true,
                    &format!(
                        "Wrote {} · {} {} · {} changed bytes",
                        result.out_path,
                        result.records,
                        if result.records == 1 { "record" } else { "records" },
                        result.changed_bytes
                    ),
                );
            }
            Err(error) => self.set_patch_status(false, &error),
        }
    }

    fn compare_patch_files(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let original = ui.get_patch_original().to_string();
        let modified = ui.get_patch_modified().to_string();
        if original.is_empty() || modified.is_empty() {
            self.set_patch_status(false, "Choose both files to compare.");
            return;
        }
        match outcrop_core::diff_paths(&original, &modified) {
            Ok(diff) => {
                let rows: Vec<DiffRow> = diff
                    .hunks
                    .iter()
                    .map(|hunk| DiffRow {
                        offset: format!("{:08X}", hunk.offset).into(),
                        old: hunk.old.clone().into(),
                        new: hunk.new.clone().into(),
                    })
                    .collect();
                ui.set_diff_rows(ModelRc::new(VecModel::from(rows)));
                ui.set_diff_visible(true);
                if diff.identical {
                    ui.set_diff_summary("The files are byte-identical.".into());
                    self.set_patch_status(true, "No differences found.");
                } else {
                    let mut summary = format!(
                        "{} changed bytes · original {} · modified {}",
                        diff.changed_bytes,
                        human_size(diff.original_size),
                        human_size(diff.modified_size)
                    );
                    if let Some(note) = &diff.note {
                        summary.push_str(" · ");
                        summary.push_str(note);
                    }
                    ui.set_diff_summary(summary.clone().into());
                    self.set_patch_status(
                        true,
                        &format!(
                            "{} change {} in {} hunks.",
                            diff.changed_bytes,
                            if diff.changed_bytes == 1 { "byte" } else { "bytes" },
                            diff.hunks.len()
                        ),
                    );
                }
            }
            Err(error) => {
                ui.set_diff_visible(false);
                self.set_patch_status(false, &error);
            }
        }
    }

    fn set_patch_status(&self, ok: bool, message: &str) {
        if let Some(ui) = self.ui() {
            ui.set_patch_ok(ok);
            ui.set_patch_status(message.into());
        }
    }

    // -----------------------------------------------------------------------
    // Search
    // -----------------------------------------------------------------------

    fn toggle_search(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        if !ui.get_has_file() {
            return;
        }
        let open = !ui.get_search_open();        ui.set_search_open(open);
        if open {
            let weak = ui.as_weak();
            slint::Timer::single_shot(Duration::from_millis(40), move || {
                if let Some(ui) = weak.upgrade() {
                    ui.invoke_focus_search();
                }
            });
        }
    }

    fn search_run(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let query = ui.get_search_query().to_string();
        if query.trim().is_empty() {
            ui.set_search_status("".into());
            return;
        }
        let mode = ui.get_search_mode();
        let encoding = ui.get_search_encoding();
        let width = ui.get_search_width();
        let big_endian = ui.get_search_big_endian();
        let case_sensitive = ui.get_search_case();
        let text_only = ui.get_search_text_only();
        let signature = format!(
            "{query}\u{1f}{mode}\u{1f}{encoding}\u{1f}{width}\u{1f}{big_endian}\u{1f}{case_sensitive}\u{1f}{text_only}"
        );
        let advance = {
            let state = self.state.borrow();
            state.search_signature == signature && !state.search_hits.is_empty()
        };
        if advance {
            self.search_step(1);
            return;
        }

        let spec = match build_search_spec(
            &query,
            mode,
            encoding,
            width,
            big_endian,
            case_sensitive,
        ) {
            Ok(spec) => spec,
            Err(error) => {
                ui.set_search_status(error.into());
                ui.set_search_has_hits(false);
                return;
            }
        };
        let options = outcrop_core::SearchOptions {
            query: spec.core_query,
            mode: spec.core_mode.into(),
            case_sensitive: spec.case_sensitive,
            text_only,
            start: 0,
            limit: 5000,
        };
        match self.session.borrow().search(&options) {
            Ok(result) => {
                let count = result.hits.len();
                let cursor = self.state.borrow().cursor;
                let index = result
                    .hits
                    .iter()
                    .position(|hit| *hit >= cursor)
                    .unwrap_or(0);
                {
                    let mut state = self.state.borrow_mut();
                    state.search_hits = result.hits;
                    state.search_hit_lengths = result
                        .hit_lengths
                        .iter()
                        .map(|length| *length as u64)
                        .collect();
                    state.search_hit_encodings = result.hit_encodings;
                    state.search_index = index;
                    state.search_pattern_len = result.pattern_len.max(1) as u64;
                    state.search_signature = signature;
                    state.search_truncated = result.truncated;
                }
                if count == 0 {
                    {
                        let mut state = self.state.borrow_mut();
                        state.sel_start = None;
                        state.sel_end = None;
                    }
                    self.apply_selection();
                    ui.set_search_status("No matches".into());
                    ui.set_search_has_hits(false);
                } else {
                    self.search_jump_index();
                }
            }
            Err(error) => {
                let mut state = self.state.borrow_mut();
                state.search_hits.clear();
            state.search_hit_lengths.clear();
            state.search_hit_encodings.clear();
                state.search_index = 0;
                state.search_signature.clear();
                ui.set_search_status(error.into());
                ui.set_search_has_hits(false);
            }
        }
    }

    fn search_replace(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let query = ui.get_search_query().to_string();
        if query.trim().is_empty() {
            self.toast("Search for something before replacing.");
            return;
        }
        let mode = ui.get_search_mode();
        let encoding = ui.get_search_encoding();
        let width = ui.get_search_width();
        let big_endian = ui.get_search_big_endian();
        let replace_text = ui.get_search_replace().to_string();
        self.search_rescan();
        let (offset, old_len, total, hit_encoding) = {
            let state = self.state.borrow();
            let len = state.search_hits.len();
            if len == 0 {
                return;
            }
            let index = state.search_index.min(len - 1);
            (
                state.search_hits[index],
                state
                    .search_hit_lengths
                    .get(index)
                    .copied()
                    .unwrap_or(state.search_pattern_len)
                    .max(1),
                len,
                state
                    .search_hit_encodings
                    .get(index)
                    .cloned()
                    .unwrap_or_default(),
            )
        };
        let replacement = match build_replace_bytes(
            &replace_text,
            &query,
            mode,
            encoding,
            width,
            big_endian,
            &hit_encoding,
        ) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.toast(error);
                return;
            }
        };
        let result = self
            .session
            .borrow_mut()
            .replace_bytes(offset, old_len, &replacement);
        if let Err(error) = result {
            self.toast(error);
            return;
        }
        self.after_replace(offset, replacement.len());
        self.toast(format!(
            "Replaced 1 of {total} match{} at 0x{offset:08X} · {}.",
            if total == 1 { "" } else { "es" },
            search_encoding_label(&hit_encoding)
        ));
        self.search_run();
    }

    fn search_replace_all(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let query = ui.get_search_query().to_string();
        if query.trim().is_empty() {
            self.toast("Search for something before replacing.");
            return;
        }
        let mode = ui.get_search_mode();
        let encoding = ui.get_search_encoding();
        let width = ui.get_search_width();
        let big_endian = ui.get_search_big_endian();
        let replace_text = ui.get_search_replace().to_string();
        self.search_rescan();
        let hits = {
            let state = self.state.borrow();
            state
                .search_hits
                .iter()
                .enumerate()
                .map(|(index, offset)| {
                    (
                        *offset,
                        state
                            .search_hit_lengths
                            .get(index)
                            .copied()
                            .unwrap_or(state.search_pattern_len)
                            .max(1),
                        state
                            .search_hit_encodings
                            .get(index)
                            .cloned()
                            .unwrap_or_default(),
                    )
                })
                .collect::<Vec<_>>()
        };
        if hits.is_empty() {
            return;
        }
        let total = hits.len();
        let mut replaced = 0usize;
        let mut first: Option<(u64, usize)> = None;
        for (offset, old_len, hit_encoding) in hits.iter().rev() {
            let replacement = match build_replace_bytes(
                &replace_text,
                &query,
                mode,
                encoding,
                width,
                big_endian,
                hit_encoding,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    self.toast(error);
                    return;
                }
            };
            match self
                .session
                .borrow_mut()
                .replace_bytes(*offset, *old_len, &replacement)
            {
                Ok(_) => {
                    replaced += 1;
                    first.get_or_insert((*offset, replacement.len()));
                }
                Err(error) => {
                    self.toast(error);
                    break;
                }
            }
        }
        if let Some((first, written)) = first {
            self.after_replace(first, written);
        }
        self.toast(format!(
            "Replaced {replaced} of {total} match{} · each hit kept its own encoding.",
            if total == 1 { "" } else { "es" }
        ));
        self.search_run();
    }

    fn after_replace(&self, offset: u64, written: usize) {
        let new_len = self.session.borrow().data_len();
        self.hex.reset(new_len);
        self.invalidate_search();
        {
            let mut state = self.state.borrow_mut();
            let cursor = offset.saturating_add(written as u64).min(new_len.saturating_sub(1));
            state.cursor = cursor;
            state.anchor = cursor;
            state.sel_start = Some(cursor);
            state.sel_end = Some((cursor + 1).min(new_len));
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        self.refresh_props();
        self.apply_selection();
        self.scroll_to_cursor();
        self.schedule_hash();
    }

    fn search_rescan(&self) {
        self.invalidate_search();
        self.search_run();
    }

    fn search_step(&self, delta: i32) {
        {
            let mut state = self.state.borrow_mut();
            let len = state.search_hits.len();
            if len == 0 {
                return;
            }
            let index =
                (state.search_index as i64 + delta as i64).rem_euclid(len as i64) as usize;
            state.search_index = index;
        }
        self.search_jump_index();
    }

    fn invalidate_search(&self) {
        {
            let mut state = self.state.borrow_mut();
            state.search_hits.clear();
            state.search_hit_lengths.clear();
            state.search_hit_encodings.clear();
            state.search_index = 0;
            state.search_signature.clear();
            state.search_truncated = false;
        }
        if let Some(ui) = self.ui()
            && ui.get_search_open()
        {
            ui.set_search_status("".into());
            ui.set_search_has_hits(false);
        }
    }

    fn search_jump_index(&self) {
        let (offset, position, len, pattern_len, truncated, encoding) = {
            let state = self.state.borrow();
            let len = state.search_hits.len();
            if len == 0 {
                return;
            }
            let index = state.search_index.min(len - 1);
            (
                state.search_hits[index],
                index + 1,
                len,
                state
                    .search_hit_lengths
                    .get(index)
                    .copied()
                    .unwrap_or(state.search_pattern_len),
                state.search_truncated,
                state
                    .search_hit_encodings
                    .get(index)
                    .cloned()
                    .unwrap_or_default(),
            )
        };
        let data_len = self.session.borrow().data_len();
        let end = offset
            .saturating_add(pattern_len)
            .min(data_len)
            .max(offset.saturating_add(1));
        self.jump_to_range(offset as i32, end as i32);
        if let Some(ui) = self.ui() {
            let more = if truncated { "+" } else { "" };
            let encoding = if encoding.is_empty() {
                String::new()
            } else {
                format!(" · {}", search_encoding_label(&encoding))
            };
            ui.set_search_status(
                format!("{position} / {len}{more} · 0x{offset:08X}{encoding}").into(),
            );
            ui.set_search_has_hits(true);
        }
    }

    fn strings_scan(&self) {
        let limit = self.state.borrow().strings_limit;
        self.strings_scan_with_limit(limit);
    }

    fn strings_scan_more(&self) {
        let limit = self
            .state
            .borrow()
            .strings_limit
            .saturating_add(20_000)
            .min(2_000_000);
        self.strings_scan_with_limit(limit);
    }

    fn strings_scan_with_limit(&self, limit: usize) {
        let Some(ui) = self.ui() else {
            return;
        };
        let options = outcrop_core::StringScanOptions {
            min_length: ui.get_string_min().clamp(1, 4096) as usize,
            ascii: ui.get_string_ascii(),
            utf16: ui.get_string_utf16(),
            limit,
        };
        match self.session.borrow().strings(&options) {
            Ok(found) => {
                {
                    let mut state = self.state.borrow_mut();
                    state.strings = found;
                    state.strings_limit = limit;
                }
                ui.set_string_scanned(true);
                self.strings_refresh();
            }
            Err(error) => {
                ui.set_string_status(error.into());
            }
        }
    }

    fn strings_refresh(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let filter = ui.get_string_filter().to_lowercase();
        let min = ui.get_string_min();
        let (rows, total, selected_offsets, primary, limit) = {
            let mut state = self.state.borrow_mut();
            let mut visible = Vec::new();
            let rows = state
                .strings
                .iter()
                .filter(|item| string_matches(item, &filter))
                .map(|item| {
                    visible.push(item.offset);
                    StringRow {
                        offset: item.offset as i32,
                        offset_text: format!("0x{:08X}", item.offset).into(),
                        size: item.size as i32,
                        text: item.text.clone().into(),
                        encoding: item.encoding.into(),
                        selected: state.selected_strings.contains(&item.offset),
                    }
                })
                .collect::<Vec<_>>();
            let visible_set: HashSet<u64> = visible.iter().copied().collect();
            state.selected_strings.retain(|offset| visible_set.contains(offset));
            state.strings_visible = visible;
            let mut offsets = state.selected_strings.iter().copied().collect::<Vec<_>>();
            offsets.sort_unstable();
            let primary = state
                .selected_string
                .filter(|offset| state.selected_strings.contains(offset))
                .or_else(|| offsets.first().copied());
            state.selected_string = primary;
            (rows, state.strings.len(), offsets, primary, state.strings_limit)
        };
        let shown = rows.len();
        let truncated = total >= limit;
        let status = if total == 0 {
            "No readable runs at this minimum length.".to_string()
        } else if filter.is_empty() {
            if truncated {
                format!("{total} runs · scan limit {limit} reached · Scan more for the rest")
            } else {
                format!("{total} runs · min {min} chars")
            }
        } else {
            format!("{shown} of {total} runs match \"{filter}\"")
        };
        let model = Rc::new(VecModel::from(rows));
        self.state.borrow_mut().strings_model = Some(model.clone());
        ui.set_string_rows(ModelRc::from(model));
        ui.set_string_selected_offset(primary.map(|offset| offset as i32).unwrap_or(-1));
        ui.set_string_selected_offsets(ModelRc::new(VecModel::from(
            selected_offsets
                .iter()
                .map(|offset| *offset as i32)
                .collect::<Vec<_>>(),
        )));
        ui.set_string_count(shown as i32);
        ui.set_string_status(status.into());
        ui.set_string_truncated(truncated);
        self.update_strings_replace_hint(&ui, primary);
    }

    /// Push the current selection into the existing row model in place so the
    /// list keeps its scroll position while multi-selecting.
    fn sync_string_selection(&self, ui: &AppWindow) {
        let (selected_offsets, primary, selected_set) = {
            let mut state = self.state.borrow_mut();
            let visible_set: HashSet<u64> = state.strings_visible.iter().copied().collect();
            state.selected_strings.retain(|offset| visible_set.contains(offset));
            let mut offsets = state.selected_strings.iter().copied().collect::<Vec<_>>();
            offsets.sort_unstable();
            let primary = state
                .selected_string
                .filter(|offset| state.selected_strings.contains(offset))
                .or_else(|| offsets.first().copied());
            state.selected_string = primary;
            (offsets, primary, state.selected_strings.clone())
        };
        let model = self.state.borrow().strings_model.clone();
        if let Some(model) = model {
            for index in 0..model.row_count() {
                if let Some(mut row) = model.row_data(index) {
                    let selected = selected_set.contains(&(row.offset as u64));
                    if row.selected != selected {
                        row.selected = selected;
                        model.set_row_data(index, row);
                    }
                }
            }
        }
        ui.set_string_selected_offset(primary.map(|offset| offset as i32).unwrap_or(-1));
        ui.set_string_selected_offsets(ModelRc::new(VecModel::from(
            selected_offsets
                .iter()
                .map(|offset| *offset as i32)
                .collect::<Vec<_>>(),
        )));
        self.update_strings_replace_hint(ui, primary);
    }

    fn update_strings_replace_hint(&self, ui: &AppWindow, primary: Option<u64>) {
        let replacement = ui.get_string_replace().to_string();
        let state = self.state.borrow();
        let count = state.selected_strings.len();
        let hint = if count == 0 {
            "Select one or more runs above to replace them.".to_string()
        } else if count == 1 {
            primary
                .and_then(|offset| state.strings.iter().find(|item| item.offset == offset))
                .map(|item| self.string_replace_hint(item, &replacement))
                .unwrap_or_else(|| "Select a run above to replace it.".to_string())
        } else {
            let mut old_total = 0usize;
            let mut new_total = 0usize;
            for offset in &state.selected_strings {
                if let Some(item) = state.strings.iter().find(|item| item.offset == *offset) {
                    old_total += outcrop_core::encode_string(&item.text, item.encoding).len();
                    new_total += outcrop_core::encode_string(&replacement, item.encoding).len();
                }
            }
            let delta = new_total as i64 - old_total as i64;
            let shift = if delta == 0 {
                "same length".to_string()
            } else if delta > 0 {
                format!("+{delta} B, later bytes shift")
            } else {
                format!("{delta} B, later bytes shift")
            };
            format!("{count} runs · {old_total} B → {new_total} B · {shift}")
        };
        ui.set_string_replace_hint(hint.into());
    }

    fn strings_text(&self) -> String {
        let Some(ui) = self.ui() else {
            return String::new();
        };
        let filter = ui.get_string_filter().to_lowercase();
        let state = self.state.borrow();
        let mut out = String::new();
        for item in &state.strings {
            if string_matches(item, &filter) {
                out.push_str(&format!(
                    "0x{:08X}\t{}\t{}\n",
                    item.offset, item.encoding, item.text
                ));
            }
        }
        out
    }

    fn strings_copy_all(&self) {
        let text = self.strings_text();
        if text.is_empty() {
            self.toast("Scan for strings first.");
            return;
        }
        self.copy_text(text);
    }

    fn strings_export(&self) {
        let body = self.strings_text();
        if body.is_empty() {
            self.toast("Scan for strings first.");
            return;
        }
        let info = self.state.borrow().file.clone();
        let stem = info
            .as_ref()
            .and_then(|info| {
                Path::new(&info.path)
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "strings".into());
        let Some(path) = rfd::FileDialog::new()
            .set_title("Export strings")
            .set_file_name(format!("{stem}.strings.txt"))
            .save_file()
        else {
            return;
        };
        let source = info
            .map(|info| info.path)
            .unwrap_or_else(|| "open file".into());
        let header = format!("; Outcrop strings\n; {source}\n; offset\tencoding\ttext\n");
        match std::fs::write(&path, format!("{header}{body}")) {
            Ok(()) => self.toast(format!("Exported strings to {}", path.display())),
            Err(error) => self.toast(format!("Could not write {}: {error}", path.display())),
        }
    }

    fn string_replace_hint(&self, item: &outcrop_core::ExtractedString, replacement: &str) -> String {
        let old = outcrop_core::encode_string(&item.text, item.encoding).len();
        let new = outcrop_core::encode_string(replacement, item.encoding).len();
        let shift = if new == old {
            "same length".to_string()
        } else if new > old {
            format!("+{} B, later bytes shift", new - old)
        } else {
            format!("-{} B, later bytes shift", old - new)
        };
        format!("{} · {old} B → {new} B · {shift}", item.encoding)
    }

    fn strings_select(&self, offset: i32, shift: bool, ctrl: bool) {
        let Some(ui) = self.ui() else {
            return;
        };
        let offset = offset.max(0) as u64;
        let item = {
            let state = self.state.borrow();
            state
                .strings
                .iter()
                .find(|item| item.offset == offset)
                .cloned()
        };
        let Some(item) = item else {
            return;
        };
        let color = self.accent_color();
        {
            let mut state = self.state.borrow_mut();
            let visible = state.strings_visible.clone();
            if shift {
                let anchor = state.selected_string.unwrap_or(offset);
                if let (Some(anchor_index), Some(clicked_index)) = (
                    visible.iter().position(|value| *value == anchor),
                    visible.iter().position(|value| *value == offset),
                ) {
                    let (low, high) = if anchor_index <= clicked_index {
                        (anchor_index, clicked_index)
                    } else {
                        (clicked_index, anchor_index)
                    };
                    if !ctrl {
                        state.selected_strings.clear();
                    }
                    for value in &visible[low..=high] {
                        state.selected_strings.insert(*value);
                    }
                } else {
                    state.selected_strings.insert(offset);
                }
            } else if ctrl {
                if !state.selected_strings.remove(&offset) {
                    state.selected_strings.insert(offset);
                }
            } else {
                state.selected_strings.clear();
                state.selected_strings.insert(offset);
            }
            state.selected_string = if state.selected_strings.contains(&offset) {
                Some(offset)
            } else {
                state.selected_strings.iter().copied().min()
            };
            state.cursor = offset;
            state.anchor = offset;
            state.sel_start = None;
            state.sel_end = None;
            state.focus_start = Some(offset);
            state.focus_end = Some(offset.saturating_add(item.size).max(offset + 1));
            state.focus_color = color;
            state.drag_anchor = None;
            state.dragging = false;
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        if !shift && !ctrl {
            ui.set_string_replace(item.text.clone().into());
        }
        self.sync_string_selection(&ui);
        self.apply_selection();
        self.apply_focus();
    }

    fn strings_select_all(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        {
            let mut state = self.state.borrow_mut();
            state.selected_strings = state.strings_visible.iter().copied().collect();
            state.selected_string = state.strings_visible.first().copied();
        }
        self.sync_string_selection(&ui);
    }

    fn strings_clear_selection(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        {
            let mut state = self.state.borrow_mut();
            state.selected_strings.clear();
            state.selected_string = None;
        }
        self.sync_string_selection(&ui);
    }

    fn strings_jump(&self, offset: i32) {
        let (start, size) = {
            let state = self.state.borrow();
            let offset = offset.max(0) as u64;
            state
                .strings
                .iter()
                .find(|item| item.offset == offset)
                .map(|item| (item.offset, item.size))
                .unwrap_or((offset, 1))
        };
        self.strings_select(start as i32, false, false);
        self.view_range(
            start as i32,
            start.saturating_add(size) as i32,
            self.accent_color(),
        );
    }

    fn strings_replace_changed(&self, _text: &str) {
        let Some(ui) = self.ui() else {
            return;
        };
        let primary = self.state.borrow().selected_string;
        self.update_strings_replace_hint(&ui, primary);
    }

    fn strings_replace(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        let replacement = ui.get_string_replace().to_string();
        let selected = {
            let state = self.state.borrow();
            let mut offsets = state.selected_strings.iter().copied().collect::<Vec<_>>();
            offsets.sort_unstable();
            offsets
        };
        if selected.is_empty() {
            self.toast("Select one or more string rows first.");
            return;
        }
        let items = {
            let state = self.state.borrow();
            selected
                .iter()
                .filter_map(|offset| {
                    state
                        .strings
                        .iter()
                        .find(|item| item.offset == *offset)
                        .cloned()
                })
                .collect::<Vec<_>>()
        };
        if items.len() != selected.len() {
            self.toast("Some selected runs are no longer in the scan. Rescanning strings.");
            self.strings_scan();
            return;
        }
        let mut edits: Vec<(u64, usize, Vec<u8>, String)> = Vec::new();
        for item in items {
            let old = outcrop_core::encode_string(&item.text, item.encoding);
            let new = outcrop_core::encode_string(&replacement, item.encoding);
            if old.is_empty() {
                self.toast("A selected run has no replaceable bytes.");
                return;
            }
            if new == old {
                continue;
            }
            let current = self
                .session
                .borrow()
                .read_chunk(item.offset, old.len() as u64)
                .unwrap_or_default();
            if current != old {
                self.toast("The file changed since the scan. Rescanning strings.");
                self.strings_scan();
                return;
            }
            edits.push((item.offset, old.len(), new, item.encoding.to_string()));
        }
        if edits.is_empty() {
            self.toast("The replacement is identical to every selected run.");
            return;
        }
        let mut order = (0..edits.len()).collect::<Vec<_>>();
        order.sort_by_key(|index| std::cmp::Reverse(edits[*index].0));
        for index in order {
            let (offset, old_len, bytes, _) = &edits[index];
            if let Err(error) = self
                .session
                .borrow_mut()
                .replace_bytes(*offset, *old_len as u64, bytes)
            {
                self.toast(error);
                return;
            }
        }
        let mut reselect = Vec::new();
        let mut cumulative = 0i64;
        let mut focus = None;
        for (offset, old_len, bytes, encoding) in &edits {
            let new_offset = (*offset as i64 + cumulative) as u64;
            if !bytes.is_empty() {
                reselect.push((new_offset, encoding.clone()));
            }
            if focus.is_none() {
                focus = Some((new_offset, bytes.len().max(1) as u64));
            }
            cumulative += bytes.len() as i64 - *old_len as i64;
        }
        let new_len = self.session.borrow().data_len();
        self.hex.reset(new_len);
        self.invalidate_search();
        self.refresh_props();
        self.apply_sections();
        {
            let mut state = self.state.borrow_mut();
            state.selected_strings.clear();
            state.selected_string = None;
            state.sel_start = None;
            state.sel_end = None;
            state.pending_high = false;
            state.pending_high_changed = false;
        }
        self.apply_selection();
        self.strings_scan();
        let found = {
            let state = self.state.borrow();
            reselect
                .iter()
                .filter_map(|(offset, encoding)| {
                    state
                        .strings
                        .iter()
                        .any(|item| {
                            item.offset == *offset
                                && item.encoding == *encoding
                                && item.text == replacement
                        })
                        .then_some(*offset)
                })
                .collect::<Vec<_>>()
        };
        {
            let mut state = self.state.borrow_mut();
            state.selected_strings = found.iter().copied().collect();
            state.selected_string = found.first().copied();
        }
        self.strings_refresh();
        if let Some((offset, length)) = focus {
            self.set_focus_range(
                offset,
                offset.saturating_add(length).min(new_len),
                self.accent_color(),
            );
        }
        self.toast(format!(
            "Replaced {} of {} selected run{} · each kept its encoding.",
            edits.len(),
            selected.len(),
            if selected.len() == 1 { "" } else { "s" }
        ));
    }

    fn strings_cycle_min(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        const STEPS: [i32; 8] = [3, 4, 6, 8, 12, 16, 24, 32];
        let current = ui.get_string_min();
        let next = STEPS
            .iter()
            .copied()
            .find(|step| *step > current)
            .unwrap_or(STEPS[0]);
        ui.set_string_min(next);
        if ui.get_string_scanned() {
            self.strings_scan();
        }
    }

    fn strings_toggle_ascii(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        ui.set_string_ascii(!ui.get_string_ascii());
        if ui.get_string_scanned() {
            self.strings_scan();
        }
    }

    fn strings_toggle_utf16(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        ui.set_string_utf16(!ui.get_string_utf16());
        if ui.get_string_scanned() {
            self.strings_scan();
        }
    }

    fn strings_filter_changed(&self, _text: &str) {
        self.strings_refresh();
    }

    fn goto_open(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        if ui.get_has_file() {
            let cursor = self.state.borrow().cursor;
            ui.set_goto_value(format!("{cursor:X}").into());
        } else {
            ui.set_goto_value("".into());
        }
        ui.set_goto_error("".into());
        ui.set_goto_open(true);
    }

    fn goto_confirm(&self, text: &str) {
        let Some(ui) = self.ui() else {
            return;
        };
        let len = self.session.borrow().data_len();
        let offset = match parse_offset(text) {
            Ok(offset) => offset,
            Err(error) => {
                ui.set_goto_error(error.into());
                return;
            }
        };
        if len == 0 {
            ui.set_goto_error("Open a file first.".into());
            return;
        }
        if offset >= len {
            ui.set_goto_error(
                format!(
                    "0x{offset:X} is past the end of the file (0x{:X} bytes).",
                    len
                )
                .into(),
            );
            return;
        }
        ui.set_goto_open(false);
        ui.set_goto_error("".into());
        self.jump_to_range(offset as i32, offset.saturating_add(1) as i32);
    }

    fn goto_cancel(&self) {
        if let Some(ui) = self.ui() {
            ui.set_goto_open(false);
            ui.set_goto_error("".into());
        }
    }

    fn data_rows(&self) -> Vec<DataRow> {
        let start = {
            let state = self.state.borrow();
            if state.file.is_none() {
                return Vec::new();
            }
            match (state.sel_start, state.sel_end) {
                (Some(start), Some(end)) => start.min(end),
                _ => state.cursor,
            }
        };
        let bytes = self
            .session
            .borrow()
            .read_chunk(start, 8)
            .unwrap_or_default();
        if bytes.is_empty() {
            return Vec::new();
        }
        let mut rows = vec![
            DataRow {
                label: "Offset".into(),
                value: format!("0x{start:08X}").into(),
            },
            DataRow {
                label: "Byte".into(),
                value: format!(
                    "0x{:02X} · {} · '{}'",
                    bytes[0],
                    bytes[0],
                    printable_byte(bytes[0])
                )
                .into(),
            },
            DataRow {
                label: "Int8".into(),
                value: (bytes[0] as i8).to_string().into(),
            },
        ];
        if bytes.len() >= 2 {
            let le = u16::from_le_bytes([bytes[0], bytes[1]]);
            rows.push(DataRow {
                label: "UInt16".into(),
                value: format!("{le} · 0x{le:04X}").into(),
            });
            rows.push(DataRow {
                label: "Int16".into(),
                value: (le as i16).to_string().into(),
            });
        }
        if bytes.len() >= 4 {
            let le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            rows.push(DataRow {
                label: "UInt32".into(),
                value: format!("{le} · 0x{le:08X}").into(),
            });
            rows.push(DataRow {
                label: "Int32".into(),
                value: (le as i32).to_string().into(),
            });
            rows.push(DataRow {
                label: "Float32".into(),
                value: format!("{:?}", f32::from_bits(le)).into(),
            });
        }
        if bytes.len() >= 8 {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[..8]);
            let le = u64::from_le_bytes(raw);
            rows.push(DataRow {
                label: "UInt64".into(),
                value: format!("{le} · 0x{le:016X}").into(),
            });
            rows.push(DataRow {
                label: "Int64".into(),
                value: (le as i64).to_string().into(),
            });
            rows.push(DataRow {
                label: "Float64".into(),
                value: format!("{:?}", f64::from_bits(le)).into(),
            });
        }
        let ascii = bytes
            .iter()
            .map(|byte| printable_byte(*byte))
            .collect::<String>();
        rows.push(DataRow {
            label: "ASCII".into(),
            value: ascii.into(),
        });
        if bytes.len() >= 2 {
            let wide = bytes
                .chunks_exact(2)
                .map(|pair| {
                    if pair[1] == 0 && (0x20..=0x7E).contains(&pair[0]) {
                        pair[0] as char
                    } else {
                        '·'
                    }
                })
                .collect::<String>();
            rows.push(DataRow {
                label: "UTF-16LE".into(),
                value: wide.into(),
            });
        }
        rows
    }

    fn bulk_pick_folder(&self) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Choose a folder to scan")
            .pick_folder()
        {
            if let Some(ui) = self.ui() {
                ui.set_bulk_folder(path.to_string_lossy().into_owned().into());
                ui.set_bulk_scanned(false);
                ui.set_bulk_has_results(false);
                ui.set_bulk_rows(ModelRc::new(VecModel::from(Vec::<BulkRow>::new())));
                ui.set_bulk_status("Folder selected. Press Scan to preview matches.".into());
            }
        }
    }

    fn bulk_toggle_recursive(&self) {
        if let Some(ui) = self.ui() {
            let recursive = !ui.get_bulk_recursive();
            ui.set_bulk_recursive(recursive);
        }
    }

    fn bulk_scan(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        if ui.get_bulk_busy() {
            return;
        }
        let folder = PathBuf::from(ui.get_bulk_folder().to_string());
        if !folder.is_dir() {
            self.toast("Choose a folder to scan first.");
            return;
        }
        let find = match parse_bulk_pattern(ui.get_bulk_find().as_str(), ui.get_bulk_hex()) {
            Ok(find) => find,
            Err(error) => {
                self.toast(error);
                return;
            }
        };
        let filters = split_bulk_filters(ui.get_bulk_filters().as_str());
        let recursive = ui.get_bulk_recursive();
        let open_path = self
            .state
            .borrow()
            .file
            .as_ref()
            .map(|file| PathBuf::from(&file.path));
        ui.set_bulk_busy(true);
        ui.set_bulk_status("Scanning…".into());
        let weak = self.ui.clone();
        std::thread::spawn(move || {
            let result = collect_files(&folder, recursive, &filters, 20_000).map(|files| {
                let mut files = files;
                let skipped_open = skip_open_file(&mut files, open_path.as_deref());
                let scanned = files.len();
                (scanned, skipped_open, bulk_replace(&files, &find, &[], true))
            });
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_bulk_busy(false);
                match result {
                    Ok((scanned, skipped_open, report)) => {
                        let rows = bulk_rows(&report, false);
                        let has_results = !rows.is_empty();
                        let errors = bulk_error_count(&report);
                        let mut status = if report.total_matches == 0 {
                            format!("No matches in {scanned} file{}.", plural(scanned))
                        } else {
                            format!(
                                "{} match{} in {} of {scanned} file{} · press Replace all to write",
                                report.total_matches,
                                plural(report.total_matches),
                                report.files_matched,
                                plural(scanned)
                            )
                        };
                        if errors > 0 {
                            status.push_str(&format!(" · {errors} error{}", plural(errors)));
                        }
                        if skipped_open {
                            status.push_str(" · skipped the open file");
                        }
                        if scanned >= 20_000 {
                            status.push_str(" · stopped at 20,000 files");
                        }
                        ui.set_bulk_rows(ModelRc::new(VecModel::from(rows)));
                        ui.set_bulk_scanned(true);
                        ui.set_bulk_has_results(has_results);
                        ui.set_bulk_status(status.into());
                    }
                    Err(error) => {
                        ui.set_bulk_scanned(false);
                        ui.set_bulk_has_results(false);
                        ui.set_bulk_rows(ModelRc::new(VecModel::from(Vec::<BulkRow>::new())));
                        ui.set_bulk_status(error.into());
                    }
                }
            });
        });
    }

    fn bulk_apply(&self) {
        let Some(ui) = self.ui() else {
            return;
        };
        if ui.get_bulk_busy() {
            return;
        }
        let folder = PathBuf::from(ui.get_bulk_folder().to_string());
        if !folder.is_dir() {
            self.toast("Choose a folder to scan first.");
            return;
        }
        let hex = ui.get_bulk_hex();
        let find = match parse_bulk_pattern(ui.get_bulk_find().as_str(), hex) {
            Ok(find) => find,
            Err(error) => {
                self.toast(error);
                return;
            }
        };
        let replace = match parse_bulk_replacement(ui.get_bulk_replace().as_str(), hex) {
            Ok(replace) => replace,
            Err(error) => {
                self.toast(error);
                return;
            }
        };
        if find == replace {
            self.toast("The find and replace patterns are identical.");
            return;
        }
        let filters = split_bulk_filters(ui.get_bulk_filters().as_str());
        let recursive = ui.get_bulk_recursive();
        let open_path = self
            .state
            .borrow()
            .file
            .as_ref()
            .map(|file| PathBuf::from(&file.path));
        ui.set_bulk_busy(true);
        ui.set_bulk_status("Replacing…".into());
        let weak = self.ui.clone();
        std::thread::spawn(move || {
            let result = collect_files(&folder, recursive, &filters, 20_000).map(|files| {
                let mut files = files;
                let skipped_open = skip_open_file(&mut files, open_path.as_deref());
                let scanned = files.len();
                (
                    scanned,
                    skipped_open,
                    bulk_replace(&files, &find, &replace, false),
                )
            });
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_bulk_busy(false);
                match result {
                    Ok((scanned, skipped_open, report)) => {
                        let rows = bulk_rows(&report, true);
                        let errors = bulk_error_count(&report);
                        let has_results = report.files_changed > 0 || errors > 0;
                        let mut status = format!(
                            "{} file{} changed · {} replacement{} · {scanned} scanned",
                            report.files_changed,
                            plural(report.files_changed),
                            report.total_matches,
                            plural(report.total_matches)
                        );
                        if errors > 0 {
                            status.push_str(&format!(" · {errors} error{}", plural(errors)));
                        }
                        if skipped_open {
                            status.push_str(" · skipped the open file");
                        }
                        ui.set_bulk_rows(ModelRc::new(VecModel::from(rows)));
                        ui.set_bulk_scanned(true);
                        ui.set_bulk_has_results(has_results);
                        ui.set_bulk_status(status.into());
                    }
                    Err(error) => {
                        ui.set_bulk_scanned(false);
                        ui.set_bulk_has_results(false);
                        ui.set_bulk_rows(ModelRc::new(VecModel::from(Vec::<BulkRow>::new())));
                        ui.set_bulk_status(error.into());
                    }
                }
            });
        });
    }

    fn bulk_open_result(&self, path: &str) {
        let path = PathBuf::from(path);
        if !path.is_file() {
            self.toast("That file no longer exists.");
            return;
        }
        self.open_path(path.clone());
        let opened = self
            .state
            .borrow()
            .file
            .as_ref()
            .map(|file| Path::new(&file.path) == path.as_path())
            .unwrap_or(false);
        if opened {
            self.set_view(0);
        }
    }

    fn set_view(&self, view: i32) {
        if let Some(ui) = self.ui() {
            ui.set_view(view);
            if view != 0 {
                ui.set_hex_focused(false);
            }
            if view == 5 && ui.get_has_file() {
                self.strings_scan();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn resource_key_parts(key: &str) -> Option<(String, String, u32)> {
    let mut parts = key.split('/');
    let type_key = parts.next()?.to_string();
    let name_key = parts.next()?.to_string();
    let lang = parts.next()?.trim_start_matches('#').parse().ok()?;
    Some((type_key, name_key, lang))
}

fn resource_type_id(key: &str) -> Option<u32> {
    key.strip_prefix('#')?.parse().ok()
}

fn normalize_resource_key(value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        return String::new();
    }
    if let Some(rest) = value.strip_prefix('#') {
        return if rest.parse::<u32>().is_ok() {
            format!("#{rest}")
        } else {
            value.to_string()
        };
    }
    if value.chars().all(|ch| ch.is_ascii_digit()) {
        format!("#{value}")
    } else {
        value.to_string()
    }
}

fn is_ico(bytes: &[u8]) -> bool {
    bytes.len() >= 6
        && bytes[0..2] == [0, 0]
        && bytes[2..4] == [1, 0]
}

fn ico_largest_frame(bytes: &[u8]) -> Option<Vec<u8>> {
    if !is_ico(bytes) {
        return None;
    }
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    if count == 0 || count > 64 || bytes.len() < 6 + count * 16 {
        return None;
    }
    let mut best: Option<(u32, usize, usize)> = None;
    for index in 0..count {
        let entry = 6 + index * 16;
        let width = if bytes[entry] == 0 { 256 } else { bytes[entry] as u32 };
        let height = if bytes[entry + 1] == 0 { 256 } else { bytes[entry + 1] as u32 };
        let size = u32::from_le_bytes([
            bytes[entry + 8],
            bytes[entry + 9],
            bytes[entry + 10],
            bytes[entry + 11],
        ]) as usize;
        let offset = u32::from_le_bytes([
            bytes[entry + 12],
            bytes[entry + 13],
            bytes[entry + 14],
            bytes[entry + 15],
        ]) as usize;
        if size == 0 || offset.checked_add(size)? > bytes.len() {
            continue;
        }
        let area = width * height;
        if best.map(|(best_area, _, _)| area > best_area).unwrap_or(true) {
            best = Some((area, offset, size));
        }
    }
    best.map(|(_, offset, size)| bytes[offset..offset + size].to_vec())
}

fn normalize_resource_payload(type_id: Option<u32>, bytes: Vec<u8>) -> Vec<u8> {
    match type_id {
        Some(3) => ico_largest_frame(&bytes).unwrap_or(bytes),
        Some(2) if bytes.len() > 14 && bytes.starts_with(b"BM") => bytes[14..].to_vec(),
        _ => bytes,
    }
}

fn build_resource_rows(tree: &ResourceTree, expanded: &HashSet<String>) -> Vec<ResourceRow> {
    let mut rows = Vec::new();
    walk_resources(&tree.nodes, "", 0, expanded, &mut rows);
    rows
}

fn walk_resources(
    nodes: &[ResourceNode],
    prefix: &str,
    depth: usize,
    expanded: &HashSet<String>,
    out: &mut Vec<ResourceRow>,
) {
    for node in nodes {
        let key = if prefix.is_empty() {
            node.key.clone()
        } else {
            format!("{prefix}/{}", node.key)
        };
        let leaf = node.children.is_empty();
        let is_expanded = expanded.contains(&key);
        let type_key = if prefix.is_empty() {
            node.key.as_str()
        } else {
            prefix.split('/').next().unwrap_or(node.key.as_str())
        };
        let detail = if leaf {
            let mut parts = Vec::new();
            if let Some(size) = node.size {
                parts.push(human_size(size));
            }
            if let Some(codepage) = node.codepage
                && codepage != 0
            {
                parts.push(format!("cp {codepage}"));
            }
            parts.join(" · ")
        } else {
            String::new()
        };
        out.push(ResourceRow {
            key: key.clone().into(),
            label: node.label.clone().into(),
            detail: detail.into(),
            depth: depth as i32,
            expanded: is_expanded,
            leaf,
            count: if leaf { 0 } else { node.children.len() as i32 },
            kind: resource_kind(type_key),
        });
        if !leaf && is_expanded {
            walk_resources(&node.children, &key, depth + 1, expanded, out);
        }
    }
}

fn string_matches(item: &outcrop_core::ExtractedString, filter: &str) -> bool {
    filter.is_empty()
        || item.text.to_lowercase().contains(filter)
        || item.encoding.to_lowercase().contains(filter)
}

/// Decode a selected byte run for the clipboard. UTF-16LE is detected by its
/// NUL-interleaved layout, which is how most Windows resources store text.
/// Anything with control bytes or invalid text is rejected instead of being
/// pasted as replacement characters.
fn selection_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() >= 4 && bytes.len() % 2 == 0 {
        let pairs = bytes.chunks_exact(2).collect::<Vec<_>>();
        let units = pairs
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        let trimmed_len = units
            .iter()
            .rposition(|unit| *unit != 0)
            .map(|index| index + 1)
            .unwrap_or(0);
        if trimmed_len >= 2 {
            let text_units = &units[..trimmed_len];
            let printable = text_units.iter().all(|unit| text_unit(*unit));
            let high_nul = pairs[..trimmed_len]
                .iter()
                .filter(|pair| pair[1] == 0)
                .count();
            if printable && high_nul * 4 >= trimmed_len * 3 {
                if let Ok(text) = String::from_utf16(text_units) {
                    if !text.trim().is_empty() {
                        return Some(text);
                    }
                }
            }
        }
    }

    let text = std::str::from_utf8(bytes).ok()?.trim_end_matches('\0');
    if text.trim().is_empty() {
        return None;
    }
    let printable = text.chars().all(|ch| {
        ch == '\t'
            || ch == '\n'
            || ch == '\r'
            || (!ch.is_control() && ch != '\u{FFFD}')
    });
    printable.then(|| text.to_string())
}

fn text_unit(unit: u16) -> bool {
    unit == b'\t' as u16
        || unit == b'\n' as u16
        || unit == b'\r' as u16
        || (0x20..=0x7E).contains(&unit)
        || unit >= 0xA0
}

/// One hex-view row per 16 bytes, with the hex column padded so the ASCII
/// column lines up and the copied text reads the same way as the view.
fn selection_hex_rows(bytes: &[u8], start: u64) -> Vec<(u64, String, String)> {
    bytes
        .chunks(ROW_BYTES as usize)
        .enumerate()
        .map(|(index, chunk)| {
            let row = start + index as u64 * ROW_BYTES;
            let hex = chunk
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
            let ascii = chunk
                .iter()
                .map(|byte| printable_byte(*byte))
                .collect::<String>();
            (row, format!("{hex:<47}"), ascii)
        })
        .collect()
}

fn printable_byte(byte: u8) -> char {
    if (0x20..=0x7E).contains(&byte) {
        byte as char
    } else {
        '.'
    }
}

fn parse_offset(text: &str) -> Result<u64, String> {
    let raw = text.trim().replace('_', "").replace(' ', "");
    if raw.is_empty() {
        return Err("Enter a hex offset, for example 1A2B or 0x1A2B.".into());
    }
    let body = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .or_else(|| raw.strip_prefix('$'))
        .unwrap_or(&raw);
    let body = body
        .strip_suffix('h')
        .or_else(|| body.strip_suffix('H'))
        .unwrap_or(body);
    u64::from_str_radix(body, 16)
        .map_err(|_| format!("\"{text}\" is not a hex offset."))
}

fn resource_kind(type_key: &str) -> i32 {
    let id = resource_type_id(type_key).or_else(|| {
        Some(match type_key.to_ascii_uppercase().as_str() {
            "CURSOR" => 1,
            "BITMAP" => 2,
            "ICON" => 3,
            "MENU" => 4,
            "DIALOG" => 5,
            "STRING" | "STRINGTABLE" => 6,
            "FONTDIR" => 7,
            "FONT" => 8,
            "ACCELERATOR" => 9,
            "RCDATA" => 10,
            "MESSAGETABLE" => 11,
            "GROUP_CURSOR" => 12,
            "GROUP_ICON" => 14,
            "VERSION" => 16,
            "DLGINCLUDE" => 17,
            "HTML" => 23,
            "MANIFEST" => 24,
            _ => return None,
        })
    });
    match id {
        Some(1 | 2 | 3 | 12 | 14) => 1,
        Some(6 | 11 | 16 | 23 | 24) => 2,
        Some(4 | 5 | 9 | 17) => 3,
        Some(7 | 8) => 4,
        _ => 0,
    }
}

fn resource_hex_lines(bytes: &[u8], cap: usize, columns: usize) -> Vec<HexLine> {
    let columns = columns.clamp(1, 16);
    bytes
        .chunks(columns)
        .take(cap.div_ceil(columns))
        .enumerate()
        .map(|(index, chunk)| {
            let mut hex_bytes = Vec::with_capacity(columns);
            let mut text_bytes = Vec::with_capacity(columns);
            for position in 0..columns {
                if let Some(byte) = chunk.get(position) {
                    hex_bytes.push(format!("{byte:02X}").into());
                    text_bytes.push(
                        (if (0x20..=0x7E).contains(byte) {
                            *byte as char
                        } else {
                            '.'
                        })
                        .to_string()
                        .into(),
                    );
                } else {
                    hex_bytes.push("  ".into());
                    text_bytes.push(" ".into());
                }
            }
            HexLine {
                index: index as i32,
                start: (index * columns) as i32,
                offset: format!("{:08X}", index * columns).into(),
                hex: "".into(),
                ascii: "".into(),
                hex_bytes: ModelRc::new(VecModel::from(hex_bytes)),
                text_bytes: ModelRc::new(VecModel::from(text_bytes)),
                gap: false,
                gap_text: "".into(),
                section: "".into(),
                section_color: slint::Color::from_argb_u8(0, 0, 0, 0),
                sectioned: false,
            }
        })
        .collect()
}

fn image_from_data_url(url: &str) -> Option<slint::Image> {
    use base64::Engine as _;
    let (_, encoded) = url.split_once("base64,")?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let image = image::load_from_memory_with_format(&bytes, image::ImageFormat::Png)
        .ok()?
        .to_rgba8();
    let (width, height) = image.dimensions();
    let buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
        image.as_raw(),
        width,
        height,
    );
    Some(slint::Image::from_rgba8(buffer))
}

fn clear_pe_props(ui: &AppWindow) {
    ui.set_pe_format("".into());
    ui.set_pe_machine("".into());
    ui.set_pe_subsystem("".into());
    ui.set_pe_timestamp("".into());
    ui.set_pe_image_base("".into());
    ui.set_pe_entry("".into());
    ui.set_pe_checksum("".into());
    ui.set_pe_headers_size("".into());
    ui.set_pe_image_size("".into());
    ui.set_pe_signed(false);
    ui.set_pe_dotnet(false);
    ui.set_pe_dll(false);
    ui.set_pe_resource_note("".into());
    ui.set_pe_sections(ModelRc::new(VecModel::from(Vec::new())));
    ui.set_pe_directories(ModelRc::new(VecModel::from(Vec::new())));
    ui.set_pe_imports(ModelRc::new(VecModel::from(Vec::new())));
    ui.set_pe_exports(ModelRc::new(VecModel::from(Vec::new())));
    ui.set_pe_detection(ModelRc::new(VecModel::from(Vec::new())));
}

fn format_pe_time(timestamp: u32) -> String {
    let days = timestamp as i64 / 86_400;
    let secs = timestamp % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    )
}

fn ips_path_for(base: &str) -> PathBuf {
    let mut path = PathBuf::from(base);
    path.set_extension("ips");
    path
}

fn patched_path_for(base: &str) -> PathBuf {
    let mut path = PathBuf::from(base);
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output.bin".into());
    path.set_file_name(format!("{name}.patched"));
    path
}

fn key_is(text: &str, key: slint::platform::Key) -> bool {
    let character: char = key.into();
    let mut buffer = [0u8; 4];
    text == character.encode_utf8(&mut buffer)
}

fn column_from_x(x: f32) -> u64 {
    let x = x.max(0.0);
    let character = 8.25f32;
    let column = if x >= 25.0 * character {
        ((x - character) / (3.0 * character)).floor() as i64
    } else {
        (x / (3.0 * character)).floor() as i64
    };
    column.clamp(0, 15) as u64
}

fn human_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let value = bytes as f64;
    if value < KB {
        format!("{bytes} B")
    } else if value < MB {
        format!("{:.1} KB", value / KB)
    } else if value < GB {
        format!("{:.1} MB", value / MB)
    } else {
        format!("{:.2} GB", value / GB)
    }
}

fn parse_hex_byte(text: &str) -> Option<u8> {
    let text = text.trim();
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if text.is_empty() || text.len() > 2 {
        return None;
    }
    u8::from_str_radix(text, 16).ok()
}

fn parse_hex_pattern(text: &str) -> Result<Vec<u8>, String> {
    let cleaned = text.replace("0x", "").replace("0X", "");
    let mut digits = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        if ch.is_ascii_hexdigit() {
            digits.push(ch);
        } else if ch.is_ascii_whitespace() || matches!(ch, ',' | ';' | '-' | ':' | '|' | '_') {
            continue;
        } else {
            return Err(format!("“{ch}” is not a hex digit."));
        }
    }
    if digits.is_empty() {
        return Ok(Vec::new());
    }
    if digits.len() % 2 != 0 {
        return Err("Hex patterns need an even number of digits, for example 4D 5A.".into());
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    let bytes = digits.as_bytes();
    for index in (0..bytes.len()).step_by(2) {
        let high = (bytes[index] as char).to_digit(16).expect("checked hex");
        let low = (bytes[index + 1] as char).to_digit(16).expect("checked hex");
        out.push((high * 16 + low) as u8);
    }
    Ok(out)
}

struct SearchSpec {
    core_query: String,
    core_mode: &'static str,
    case_sensitive: bool,
}

fn build_search_spec(
    query: &str,
    mode: i32,
    encoding: i32,
    width: i32,
    big_endian: bool,
    case_sensitive: bool,
) -> Result<SearchSpec, String> {
    if query.trim().is_empty() {
        return Err("Type something to search for.".into());
    }
    match mode {
        1 => {
            let needle = parse_hex_pattern(query)?;
            if needle.is_empty() {
                return Err("Enter at least one hex byte, for example 4D 5A.".into());
            }
            Ok(SearchSpec {
                core_query: query.to_string(),
                core_mode: "hex",
                case_sensitive: true,
            })
        }
        2 => {
            let needle = encode_integer(query, width, big_endian)?;
            Ok(SearchSpec {
                core_query: hex_bytes_text(&needle),
                core_mode: "hex",
                case_sensitive: true,
            })
        }
        3 => {
            let needle = encode_float(query, width, big_endian)?;
            Ok(SearchSpec {
                core_query: hex_bytes_text(&needle),
                core_mode: "hex",
                case_sensitive: true,
            })
        }
        _ => {
            if looks_like_spaced_hex(query) {
                return Ok(SearchSpec {
                    core_query: query.to_string(),
                    core_mode: "hex",
                    case_sensitive: true,
                });
            }
            Ok(SearchSpec {
                core_query: query.to_string(),
                core_mode: match encoding {
                    1 => "utf16",
                    2 => "ansi",
                    _ => "auto",
                },
                case_sensitive,
            })
        }
    }
}

fn search_encoding_label(encoding: &str) -> &'static str {
    match encoding {
        "utf16" => "UTF-16LE",
        "ansi" => "ANSI",
        "hex" => "HEX",
        "text" => "UTF-8",
        _ => "AUTO",
    }
}

/// A text query made of two-digit byte tokens is almost certainly a pasted
/// hex dump. Accept spaces, dashes, colons, commas, and underscores as
/// separators so `4C 00 49 00`, `4C-00-49-00`, and `4C:00:49:00` all work.
fn looks_like_spaced_hex(query: &str) -> bool {
    let mut tokens = 0usize;
    let mut current = String::new();
    let mut saw_separator = false;
    for ch in query.chars() {
        if ch.is_ascii_hexdigit() || ch == '?' {
            current.push(ch);
        } else if ch.is_whitespace() || matches!(ch, '-' | ':' | ',' | '_') {
            if !current.is_empty() {
                if current.len() != 2 {
                    return false;
                }
                tokens += 1;
                current.clear();
            }
            saw_separator = true;
        } else {
            return false;
        }
    }
    if !current.is_empty() {
        if current.len() != 2 {
            return false;
        }
        tokens += 1;
    }
    tokens >= 2 && saw_separator
}

fn build_replace_bytes(
    replacement: &str,
    search_query: &str,
    mode: i32,
    encoding: i32,
    width: i32,
    big_endian: bool,
    hit_encoding: &str,
) -> Result<Vec<u8>, String> {
    match mode {
        1 => parse_hex_pattern(replacement),
        2 => encode_integer(replacement, width, big_endian),
        3 => encode_float(replacement, width, big_endian),
        _ => {
            if encoding == 0 && looks_like_spaced_hex(search_query) {
                return parse_hex_pattern(replacement);
            }
            let hit_encoding = match hit_encoding {
                "utf16" => 1,
                "ansi" => 2,
                _ => encoding,
            };
            Ok(encode_text(replacement, hit_encoding))
        }
    }
}

fn encode_text(text: &str, encoding: i32) -> Vec<u8> {
    match encoding {
        1 => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        2 => text
            .chars()
            .map(|ch| if (ch as u32) <= 0xFF { ch as u8 } else { b'?' })
            .collect(),
        _ => text.as_bytes().to_vec(),
    }
}

fn encode_integer(text: &str, width: i32, big_endian: bool) -> Result<Vec<u8>, String> {
    let width = width.clamp(1, 8) as usize;
    let raw = text.trim().replace('_', "");
    let (negative, body) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest)
    } else {
        (false, raw.as_str())
    };
    let (radix, digits) = if let Some(rest) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        (16, rest)
    } else {
        (10, body)
    };
    if digits.is_empty() {
        return Err("Type an integer, for example 1234 or 0x4D5A.".into());
    }
    let magnitude = u128::from_str_radix(digits, radix)
        .map_err(|_| format!("{text} is not a valid integer."))?;
    let value = if negative {
        0u128.wrapping_sub(magnitude)
    } else {
        magnitude
    };
    let be = value.to_be_bytes();
    let le = value.to_le_bytes();
    Ok(if big_endian {
        be[16 - width..].to_vec()
    } else {
        le[..width].to_vec()
    })
}

fn encode_float(text: &str, width: i32, big_endian: bool) -> Result<Vec<u8>, String> {
    let raw = text.trim();
    if width <= 4 {
        let value: f32 = raw
            .parse()
            .map_err(|_| format!("{text} is not a valid 32-bit float."))?;
        Ok(if big_endian {
            value.to_be_bytes().to_vec()
        } else {
            value.to_le_bytes().to_vec()
        })
    } else {
        let value: f64 = raw
            .parse()
            .map_err(|_| format!("{text} is not a valid 64-bit float."))?;
        Ok(if big_endian {
            value.to_be_bytes().to_vec()
        } else {
            value.to_le_bytes().to_vec()
        })
    }
}

fn hex_bytes_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_bulk_pattern(text: &str, hex: bool) -> Result<Vec<u8>, String> {
    let value = if hex {
        parse_hex_pattern(text)?
    } else {
        text.as_bytes().to_vec()
    };
    if value.is_empty() {
        return Err("Enter a pattern to find.".into());
    }
    Ok(value)
}

fn parse_bulk_replacement(text: &str, hex: bool) -> Result<Vec<u8>, String> {
    if hex {
        parse_hex_pattern(text)
    } else {
        Ok(text.as_bytes().to_vec())
    }
}

fn split_bulk_filters(text: &str) -> Vec<String> {
    text.split(|ch: char| ch == ';' || ch == ',' || ch.is_whitespace())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string())
        .collect()
}

fn skip_open_file(files: &mut Vec<PathBuf>, open_path: Option<&Path>) -> bool {
    let Some(open_path) = open_path else {
        return false;
    };
    let open = open_path.to_string_lossy();
    let Some(index) = files
        .iter()
        .position(|path| path.to_string_lossy().eq_ignore_ascii_case(&open))
    else {
        return false;
    };
    files.remove(index);
    true
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

fn bulk_error_count(report: &BulkReplaceReport) -> usize {
    report
        .results
        .iter()
        .filter(|result| result.error.is_some())
        .count()
}

fn bulk_rows(report: &BulkReplaceReport, applied: bool) -> Vec<BulkRow> {
    report
        .results
        .iter()
        .take(1000)
        .map(|result| {
            let name = result
                .path
                .file_name()
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_else(|| result.path.to_string_lossy().into_owned());
            let (state, detail) = if let Some(error) = result.error.as_deref() {
                ("error", error.to_string())
            } else if applied {
                let backup = result
                    .backup
                    .as_ref()
                    .and_then(|path| path.file_name())
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let detail = if backup.is_empty() {
                    format!("{} replaced", result.replaced)
                } else {
                    format!("{} replaced · backup {backup}", result.replaced)
                };
                ("changed", detail)
            } else {
                (
                    "match",
                    format!(
                        "{} match{}",
                        result.matches,
                        plural(result.matches)
                    ),
                )
            };
            BulkRow {
                name: name.into(),
                path: result.path.to_string_lossy().into_owned().into(),
                detail: detail.into(),
                state: state.into(),
            }
        })
        .collect()
}

fn parse_byte_count(text: &str) -> Option<usize> {
    let text = text.trim();
    let (digits, radix) = if let Some(hex) = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
    {
        (hex, 16)
    } else {
        (text, 10)
    };
    if digits.is_empty() {
        return None;
    }
    usize::from_str_radix(digits, radix).ok()
}

fn section_color(name: &str, dark: bool) -> slint::Color {
    let lower = name.to_ascii_lowercase();
    let rgb = if lower.contains("header") {
        if dark { (0x7F, 0x84, 0x7E) } else { (0x8B, 0x8E, 0x88) }
    } else if lower.contains("text") || lower.contains("code") {
        if dark { (0xD3, 0xA4, 0x5C) } else { (0xB5, 0x7B, 0x2E) }
    } else if lower.contains("rsrc") || lower.contains("resource") {
        if dark { (0xC4, 0x7E, 0x68) } else { (0x9C, 0x55, 0x41) }
    } else if lower.contains("reloc") {
        if dark { (0x9A, 0xA9, 0x68) } else { (0x74, 0x82, 0x3F) }
    } else if lower.contains("data") || lower.contains("rdata") {
        if dark { (0x6F, 0xA0, 0xBF) } else { (0x47, 0x7A, 0x99) }
    } else {
        if dark { (0xA7, 0x9B, 0xC0) } else { (0x82, 0x75, 0x9B) }
    };
    slint::Color::from_rgb_u8(rgb.0, rgb.1, rgb.2)
}

fn build_sections(pe: Option<&PeSummary>, size: u64, dark: bool) -> Vec<SectionRow> {
    if size == 0 {
        return Vec::new();
    }
    let mut rows = Vec::new();
    if let Some(pe) = pe {
        if pe.headers_size > 0 {
            let length = pe.headers_size.min(size);
            rows.push(SectionRow {
                name: "Headers".into(),
                start: 0,
                end: length as i32,
                size: length as i32,
                color: section_color("headers", dark),
                detail: format!("{:06X} to {:06X}", 0, length).into(),
                band_y: 0.0,
                band_h: ((length as f32 / size as f32) * 168.0).max(1.0),
            });
        }
        for section in &pe.sections {
            let offset = section.raw_offset.min(size);
            let length = section.raw_size.min(size - offset);
            if length == 0 {
                continue;
            }
            rows.push(SectionRow {
                name: section.name.clone().into(),
                start: offset as i32,
                end: (offset + length) as i32,
                size: length as i32,
                color: section_color(&section.name, dark),
                detail: format!("{:06X} to {:06X}", offset, offset + length).into(),
                band_y: (offset as f32 / size as f32) * 168.0,
                band_h: ((length as f32 / size as f32) * 168.0).max(1.0),
            });
        }
    }
    if rows.is_empty() {
        rows.push(SectionRow {
            name: "File".into(),
            start: 0,
            end: size as i32,
            size: size as i32,
            color: section_color("data", dark),
            detail: format!("{:06X} to {:06X}", 0, size).into(),
            band_y: 0.0,
            band_h: 168.0,
        });
    }
    rows.sort_by_key(|row| row.start);
    rows
}

fn recent_kind(path: &Path) -> String {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match extension.as_str() {
        "exe" | "dll" | "sys" | "ocx" | "cpl" | "scr" | "efi" => "PE",
        "ips" | "bps" | "ups" => "PATCH",
        "png" | "jpg" | "jpeg" | "gif" | "webp" => "IMAGE",
        "bin" | "dat" | "rom" | "iso" | "img" | "pak" => "BIN",
        "" => "FILE",
        other => {
            return other.to_ascii_uppercase();
        }
    }
    .to_string()
}

fn recent_rows(paths: &[PathBuf]) -> Vec<RecentRow> {
    paths
        .iter()
        .filter_map(|path| {
            let name = path.file_name()?.to_string_lossy().into_owned();
            Some(RecentRow {
                name: name.into(),
                path: path.to_string_lossy().replace('\\', "/").into(),
                kind: recent_kind(path).into(),
            })
        })
        .collect()
}

fn config_dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Outcrop")
}

fn load_recents() -> Vec<PathBuf> {
    let path = config_dir().join("recent.txt");
    let Ok(contents) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_file())
        .take(MAX_RECENTS)
        .collect()
}

fn save_recents(paths: &[PathBuf]) {
    let dir = config_dir();
    let _ = std::fs::create_dir_all(&dir);
    let text = paths
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let _ = std::fs::write(dir.join("recent.txt"), text);
}

fn load_theme() -> bool {
    std::fs::read_to_string(config_dir().join("theme.txt"))
        .map(|value| value.trim() != "light")
        .unwrap_or(true)
}

fn save_theme(dark: bool) {
    let dir = config_dir();
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(
        dir.join("theme.txt"),
        if dark { "dark" } else { "light" },
    );
}

fn load_junk_min() -> u64 {
    std::fs::read_to_string(config_dir().join("junk-min.txt"))
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|value| value.clamp(16, 4096))
        .unwrap_or(16)
}

fn save_junk_min(value: u64) {
    let dir = config_dir();
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("junk-min.txt"), value.to_string());
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() -> Result<(), slint::PlatformError> {
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .select()?;

    let ui = AppWindow::new()?;
    let session = Rc::new(RefCell::new(Session::new()));
    let hex = Rc::new(HexModel::new(session.clone()));
    let state = Rc::new(RefCell::new(AppState::default()));
    let resource_fields = Rc::new(VecModel::from(Vec::<ResourceField>::new()));
    let resource_original_fields = Rc::new(RefCell::new(Vec::<(String, String)>::new()));
    let resource_original_text = Rc::new(RefCell::new(String::new()));

    let dark = load_theme();
    {
        let mut state = state.borrow_mut();
        state.theme_dark = dark;
        state.recents = load_recents();
    }
    ui.set_dark(dark);
    let junk_min = load_junk_min();
    hex.set_min_run(junk_min);
    ui.set_hex_junk_min(junk_min as i32);
    ui.set_lines(ModelRc::new(hex.clone()));
    let initial_recents = {
        let state = state.borrow();
        recent_rows(&state.recents)
    };
    ui.set_recents(ModelRc::new(VecModel::from(initial_recents)));
    ui.set_cursor(-1);
    ui.set_sel_start(-1);
    ui.set_sel_end(-1);

    let hash_timer = Rc::new(Timer::default());
    let toast_timer = Rc::new(Timer::default());

    let ctx = Ctx {
        ui: ui.as_weak(),
        session: session.clone(),
        hex: hex.clone(),
        state: state.clone(),
        resource_fields: resource_fields.clone(),
        resource_original_fields: resource_original_fields.clone(),
        resource_original_text: resource_original_text.clone(),
        hash_timer: hash_timer.clone(),
        toast_timer: toast_timer.clone(),
    };

    {
        let ctx = ctx.clone();
        hash_timer.start(TimerMode::SingleShot, Duration::from_millis(450), move || {
            ctx.update_hashes();
        });
    }
    {
        let weak = ui.as_weak();
        toast_timer.start(TimerMode::SingleShot, Duration::from_millis(3400), move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_toast("".into());
            }
        });
    }

    {
        let ctx = ctx.clone();
        ui.on_open_file(move || ctx.open_dialog());
    }
    {
        let ctx = ctx.clone();
        ui.on_open_recent(move |path| ctx.open_path(PathBuf::from(path.to_string())));
    }
    {
        let ctx = ctx.clone();
        ui.on_save_file(move || {
            ctx.save(false);
        });
    }
    {
        let ctx = ctx.clone();
        ui.on_save_as(move || {
            ctx.save(true);
        });
    }
    {
        let ctx = ctx.clone();
        ui.on_close_file(move || ctx.close_file());
    }
    {
        let ctx = ctx.clone();
        ui.on_undo(move || ctx.undo());
    }
    {
        let ctx = ctx.clone();
        ui.on_redo(move || ctx.redo());
    }
    {
        let ctx = ctx.clone();
        ui.on_toggle_theme(move || ctx.toggle_theme());
    }
    {
        let ctx = ctx.clone();
        ui.on_set_view(move |view| ctx.set_view(view));
    }
    {
        let ctx = ctx.clone();
        ui.on_jump_to(move |start, end| ctx.jump_to_range(start, end));
    }
    {
        let ctx = ctx.clone();
        ui.on_view_range(move |start, end, color| ctx.view_range(start, end, color));
    }
    {
        let ctx = ctx.clone();
        ui.on_view_clear(move || ctx.clear_focus());
    }
    {
        let ctx = ctx.clone();
        ui.on_hex_write_text(move |text, insert| {
            ctx.hex_write_text(text.as_str(), insert)
        });
    }
    {
        let ctx = ctx.clone();
        ui.on_hex_pressed(move |start, x, text_column, shift, control| {
            ctx.hex_pressed(start, x, text_column, shift, control)
        });
    }
    {
        let ctx = ctx.clone();
        ui.on_hex_drag(move |row, x, text_column| ctx.hex_drag(row, x, text_column));
    }
    {
        let ctx = ctx.clone();
        ui.on_hex_drag_end(move || ctx.hex_drag_end());
    }
    {
        let ctx = ctx.clone();
        ui.on_hex_select_row(move |row| ctx.hex_select_row(row));
    }
    {
        let ctx = ctx.clone();
        ui.on_hex_key(move |text, shift, control, alt, insert| {
            ctx.hex_key(text.as_str(), shift, control, alt, insert)
        });
    }
    {
        let ctx = ctx.clone();
        ui.on_toggle_hex_junk(move || ctx.toggle_hex_junk());
    }
    {
        let ctx = ctx.clone();
        ui.on_cycle_hex_junk_min(move || ctx.cycle_hex_junk_min());
    }
    {
        let ctx = ctx.clone();
        ui.on_hex_add_bytes(move |count, fill, insert| {
            ctx.hex_add_bytes(count.as_str(), fill.as_str(), insert)
        });
    }
    {
        let ctx = ctx.clone();
        ui.on_hex_fill_selection(move |fill| ctx.hex_fill_selection(fill.as_str()));
    }
    {
        let ctx = ctx.clone();
        ui.on_hex_focus_changed(move |focused| ctx.hex_focus_changed(focused));
    }
    {
        let ctx = ctx.clone();
        ui.on_hex_mode_set(move |text_mode| ctx.hex_mode_set(text_mode));
    }
    {
        let ctx = ctx.clone();
        ui.on_copy_selection_mode(move |mode| ctx.copy_selection_mode(mode));
    }
    {
        let ctx = ctx.clone();
        ui.on_copy_text(move |text| ctx.copy_text(text.to_string()));
    }
    {
        let ctx = ctx.clone();
        ui.on_copy_section(move |start, end| ctx.copy_section_range(start, end));
    }
    {
        let ctx = ctx.clone();
        ui.on_drag_window(move || {
            if let Some(ui) = ctx.ui() {
                ui.window().with_winit_window(|window| {
                    let _ = window.drag_window();
                });
            }
        });
    }
    {
        let ctx = ctx.clone();
        ui.on_close_window(move || ctx.close_window());
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_clicked(move |key, leaf| ctx.resource_clicked(key.as_str(), leaf));
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_toggle(move |key| ctx.toggle_resource(key.as_str()));
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_export(move || ctx.export_resource());
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_delete(move || ctx.delete_resource());
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_revert(move || ctx.revert_resources());
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_field_edited(move |index, value| {
            ctx.resource_field_edited(index, value.as_str())
        });
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_edit_hex(move || ctx.resource_edit_hex());
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_replace(move || ctx.resource_replace_file());
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_add_start(move || ctx.resource_add_start());
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_add_cancel(move || ctx.resource_add_cancel());
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_add_pick(move || ctx.resource_add_pick());
    }
    {
        let ctx = ctx.clone();
        ui.on_resource_add_confirm(move |type_key, name, lang, path| {
            ctx.resource_add_confirm(
                type_key.as_str(),
                name.as_str(),
                lang.as_str(),
                path.as_str(),
            )
        });
    }
    {
        let ctx = ctx.clone();
        ui.on_patch_pick_original(move || ctx.pick_patch_original());
    }
    {
        let ctx = ctx.clone();
        ui.on_patch_pick_modified(move || ctx.pick_patch_modified());
    }
    {
        let ctx = ctx.clone();
        ui.on_patch_pick_output(move || ctx.pick_patch_output());
    }
    {
        let ctx = ctx.clone();
        ui.on_patch_pick_file(move || ctx.pick_patch_file());
    }
    {
        let ctx = ctx.clone();
        ui.on_patch_pick_target(move || ctx.pick_patch_target());
    }
    {
        let ctx = ctx.clone();
        ui.on_patch_pick_apply_output(move || ctx.pick_patch_apply_output());
    }
    {
        let ctx = ctx.clone();
        ui.on_patch_create(move || ctx.create_patch());
    }
    {
        let ctx = ctx.clone();
        ui.on_patch_apply(move || ctx.apply_patch());
    }
    {
        let ctx = ctx.clone();
        ui.on_patch_compare(move || ctx.compare_patch_files());
    }
    {
        let ctx = ctx.clone();
        ui.on_bulk_pick_folder(move || ctx.bulk_pick_folder());
    }
    {
        let ctx = ctx.clone();
        ui.on_bulk_toggle_recursive(move || ctx.bulk_toggle_recursive());
    }
    {
        let ctx = ctx.clone();
        ui.on_bulk_scan(move || ctx.bulk_scan());
    }
    {
        let ctx = ctx.clone();
        ui.on_bulk_apply(move || ctx.bulk_apply());
    }
    {
        let ctx = ctx.clone();
        ui.on_bulk_open_result(move |path| ctx.bulk_open_result(path.as_str()));
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_scan(move || ctx.strings_scan());
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_scan_more(move || ctx.strings_scan_more());
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_select(move |offset, shift, ctrl| {
            ctx.strings_select(offset, shift, ctrl)
        });
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_select_all(move || ctx.strings_select_all());
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_clear_selection(move || ctx.strings_clear_selection());
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_jump(move |offset| ctx.strings_jump(offset));
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_replace(move || ctx.strings_replace());
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_replace_changed(move |text| ctx.strings_replace_changed(text.as_str()));
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_copy(move |text| ctx.copy_text(text.to_string()));
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_copy_all(move || ctx.strings_copy_all());
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_export(move || ctx.strings_export());
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_cycle_min(move || ctx.strings_cycle_min());
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_toggle_ascii(move || ctx.strings_toggle_ascii());
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_toggle_utf16(move || ctx.strings_toggle_utf16());
    }
    {
        let ctx = ctx.clone();
        ui.on_strings_filter_changed(move |text| ctx.strings_filter_changed(text.as_str()));
    }
    {
        let ctx = ctx.clone();
        ui.on_open_goto(move || ctx.goto_open());
    }
    {
        let ctx = ctx.clone();
        ui.on_goto_confirm(move |text| ctx.goto_confirm(text.as_str()));
    }
    {
        let ctx = ctx.clone();
        ui.on_goto_cancel(move || ctx.goto_cancel());
    }
    {
        let ctx = ctx.clone();
        ui.on_toggle_search(move || ctx.toggle_search());
    }
    {
        let ctx = ctx.clone();
        ui.on_search_run(move || ctx.search_run());
    }
    {
        let ctx = ctx.clone();
        ui.on_search_replace_one(move || ctx.search_replace());
    }
    {
        let ctx = ctx.clone();
        ui.on_search_replace_all(move || ctx.search_replace_all());
    }
    {
        let ctx = ctx.clone();
        ui.on_search_next(move || ctx.search_step(1));
    }
    {
        let ctx = ctx.clone();
        ui.on_search_prev(move || ctx.search_step(-1));
    }
    ui.show()?;

    if let Some(path) = std::env::args_os().nth(1) {
        let path = PathBuf::from(path);
        if path.is_file() {
            ctx.open_path(path);
        }
    }
    if let Some(view) = std::env::args_os().nth(2)
        && let Ok(view) = view.to_string_lossy().parse::<i32>()
    {
        ctx.set_view(view);
    }

    let winit_ctx = ctx.clone();
    let modifiers = Rc::new(Cell::new(
        slint::winit_030::winit::keyboard::ModifiersState::empty(),
    ));
    let modifiers_for_handler = modifiers.clone();
    ui.window().on_winit_window_event(move |_window, event| {
        use slint::winit_030::winit::event::{ElementState, WindowEvent};
        use slint::winit_030::winit::keyboard::{KeyCode, ModifiersState, PhysicalKey};

        match event {
            WindowEvent::ModifiersChanged(state) => {
                modifiers_for_handler.set(state.state());
                slint::winit_030::EventResult::Propagate
            }
            WindowEvent::HoveredFile(_) => {
                if let Some(ui) = winit_ctx.ui() {
                    ui.set_drag_hover(true);
                }
                slint::winit_030::EventResult::Propagate
            }
            WindowEvent::HoveredFileCancelled => {
                if let Some(ui) = winit_ctx.ui() {
                    ui.set_drag_hover(false);
                }
                slint::winit_030::EventResult::Propagate
            }
            WindowEvent::DroppedFile(path) => {
                if let Some(ui) = winit_ctx.ui() {
                    ui.set_drag_hover(false);
                }
                winit_ctx.open_path(path.clone());
                slint::winit_030::EventResult::PreventDefault
            }
            WindowEvent::CloseRequested => {
                winit_ctx.close_window();
                slint::winit_030::EventResult::PreventDefault
            }
            WindowEvent::KeyboardInput { event, .. }
                if event.state == ElementState::Pressed
                    && modifiers_for_handler.get().control_key() =>
            {
                let modifiers: ModifiersState = modifiers_for_handler.get();
                let shift = modifiers.shift_key();
                let (hex_focused, search_open, goto_open) = winit_ctx
                    .ui()
                    .map(|ui| {
                        (
                            ui.get_hex_focused(),
                            ui.get_search_open(),
                            ui.get_goto_open(),
                        )
                    })
                    .unwrap_or((false, false, false));
                let handled = match event.physical_key {
                    PhysicalKey::Code(KeyCode::KeyO) => {
                        winit_ctx.open_dialog();
                        true
                    }
                    PhysicalKey::Code(KeyCode::KeyS) => {
                        winit_ctx.save(shift);
                        true
                    }
                    PhysicalKey::Code(KeyCode::KeyZ) if !hex_focused => false,
                    PhysicalKey::Code(KeyCode::KeyY) if !hex_focused => false,
                    PhysicalKey::Code(KeyCode::KeyA) if !hex_focused => false,
                    PhysicalKey::Code(KeyCode::KeyC) if !hex_focused || search_open || goto_open => {
                        false
                    }
                    PhysicalKey::Code(KeyCode::KeyZ) if shift => {
                        winit_ctx.redo();
                        true
                    }
                    PhysicalKey::Code(KeyCode::KeyZ) => {
                        winit_ctx.undo();
                        true
                    }
                    PhysicalKey::Code(KeyCode::KeyY) => {
                        winit_ctx.redo();
                        true
                    }
                    PhysicalKey::Code(KeyCode::KeyA) => {
                        winit_ctx.select_all();
                        true
                    }
                    PhysicalKey::Code(KeyCode::KeyC) if shift => {
                        winit_ctx.copy_selection_mode(2);
                        true
                    }
                    PhysicalKey::Code(KeyCode::KeyC) => {
                        winit_ctx.copy_selection_mode(1);
                        true
                    }
                    PhysicalKey::Code(KeyCode::KeyW) | PhysicalKey::Code(KeyCode::KeyQ) => {
                        winit_ctx.close_window();
                        true
                    }
                    PhysicalKey::Code(KeyCode::KeyF) => {
                        winit_ctx.toggle_search();
                        true
                    }
                    PhysicalKey::Code(KeyCode::KeyG) => {
                        winit_ctx.goto_open();
                        true
                    }
                    _ => false,
                };
                if handled {
                    slint::winit_030::EventResult::PreventDefault
                } else {
                    slint::winit_030::EventResult::Propagate
                }
            }
            WindowEvent::KeyboardInput { event, .. }
                if event.state == ElementState::Pressed =>
            {
                let shift = modifiers_for_handler.get().shift_key();
                let handled = match event.physical_key {
                    PhysicalKey::Code(KeyCode::F3) => {
                        winit_ctx.search_step(if shift { -1 } else { 1 });
                        true
                    }
                    PhysicalKey::Code(KeyCode::Escape) => {
                        let goto_open = winit_ctx
                            .ui()
                            .map(|ui| ui.get_goto_open())
                            .unwrap_or(false);
                        if goto_open {
                            winit_ctx.goto_cancel();
                            true
                        } else {
                            let search_open = winit_ctx
                                .ui()
                                .map(|ui| ui.get_search_open())
                                .unwrap_or(false);
                            if search_open {
                                if let Some(ui) = winit_ctx.ui() {
                                    ui.set_search_open(false);
                                }
                                true
                            } else {
                                false
                            }
                        }
                    }
                    _ => false,
                };
                if handled {
                    slint::winit_030::EventResult::PreventDefault
                } else {
                    slint::winit_030::EventResult::Propagate
                }
            }
            _ => slint::winit_030::EventResult::Propagate,
        }
    });

    ui.run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_and_text_bulk_patterns() {
        assert_eq!(parse_hex_pattern("4D 5A, 90").unwrap(), vec![0x4D, 0x5A, 0x90]);
        assert_eq!(parse_hex_pattern("0x41_0x42").unwrap(), vec![0x41, 0x42]);
        assert!(parse_hex_pattern("4D 5").is_err());
        assert!(parse_hex_pattern("zz").is_err());
        assert!(parse_bulk_pattern("", true).is_err());
        assert_eq!(parse_bulk_pattern("MZ", false).unwrap(), b"MZ".to_vec());
        assert_eq!(parse_bulk_replacement("", false).unwrap(), Vec::<u8>::new());
        assert_eq!(
            split_bulk_filters("exe; .dll,*.sys  "),
            vec!["exe".to_string(), ".dll".to_string(), "*.sys".to_string()]
        );
    }

    #[test]
    fn parses_offsets_and_search_modes() {
        assert_eq!(parse_offset("1A2B").unwrap(), 0x1A2B);
        assert_eq!(parse_offset("0x1a2b").unwrap(), 0x1A2B);
        assert_eq!(parse_offset("$FF").unwrap(), 0xFF);
        assert_eq!(parse_offset("10h").unwrap(), 0x10);
        assert_eq!(parse_offset("1_000").unwrap(), 0x1000);
        assert!(parse_offset("xyz").is_err());
        assert!(parse_offset("").is_err());

        let hex = build_search_spec("4D 5A", 1, 0, 4, false, false).unwrap();
        assert_eq!(hex.core_mode, "hex");
        assert_eq!(hex.core_query, "4D 5A");

        let little = build_search_spec("0x1234", 2, 0, 2, false, false).unwrap();
        assert_eq!(little.core_mode, "hex");
        assert_eq!(little.core_query, "34 12");
        let big = build_search_spec("0x1234", 2, 0, 2, true, false).unwrap();
        assert_eq!(big.core_query, "12 34");

        let wide = build_search_spec("hi", 0, 1, 4, false, false).unwrap();
        assert_eq!(wide.core_mode, "utf16");
        let ansi = build_search_spec("hi", 0, 2, 4, false, false).unwrap();
        assert_eq!(ansi.core_mode, "ansi");
        let spaced = build_search_spec("4D 5A 90", 0, 0, 4, false, false).unwrap();
        assert_eq!(spaced.core_mode, "hex");
        assert_eq!(spaced.core_query, "4D 5A 90");
    }

    #[test]
    fn selection_text_detects_utf16_and_ascii() {
        assert_eq!(
            selection_text(b"L\0i\0c\0e\0n\0s\0e\0").as_deref(),
            Some("License")
        );
        assert_eq!(selection_text(b"hello").as_deref(), Some("hello"));
        assert_eq!(selection_text(b"AB\0\0").as_deref(), Some("AB"));
        assert_eq!(selection_text(&[0, 0, 0, 0]), None);
        assert_eq!(selection_text(b"AB\x01CD"), None);
        assert_eq!(selection_text(&[0x1B, 0x00, 0x01, 0x7F]), None);

        let rows = selection_hex_rows(&[0x41; 17], 0x10);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, 0x10);
        assert_eq!(rows[1].0, 0x20);
        assert_eq!(rows[0].1.len(), 47);
        assert_eq!(rows[1].2, "A");
    }

    #[test]
    fn resource_keys_and_payload_normalization() {
        assert_eq!(normalize_resource_key("101"), "#101");
        assert_eq!(normalize_resource_key("#101"), "#101");
        assert_eq!(normalize_resource_key("CUSTOM"), "CUSTOM");
        assert_eq!(
            resource_key_parts("#14/#1/#1033"),
            Some(("#14".to_string(), "#1".to_string(), 1033))
        );
        assert_eq!(resource_type_id("#14"), Some(14));
        assert_eq!(resource_type_id("CUSTOM"), None);

        let ico = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../assets/outcrop.ico"),
        )
        .expect("read test icon");
        assert!(is_ico(&ico));
        let frame = ico_largest_frame(&ico).expect("largest icon frame");
        assert!(!frame.is_empty());
        assert_eq!(normalize_resource_payload(Some(3), ico.clone()), frame);
        assert_eq!(normalize_resource_payload(Some(3), b"raw".to_vec()), b"raw");

        let mut bmp = b"BM".to_vec();
        bmp.extend_from_slice(&[0u8; 12]);
        bmp.extend_from_slice(b"DIBDATA");
        assert_eq!(
            normalize_resource_payload(Some(2), bmp),
            b"DIBDATA".to_vec()
        );
        assert_eq!(
            normalize_resource_payload(Some(2), b"not a bmp".to_vec()),
            b"not a bmp".to_vec()
        );
    }

    #[test]
    fn bulk_skips_the_open_file() {
        let mut files = vec![
            PathBuf::from(r"C:\work\one.exe"),
            PathBuf::from(r"C:\work\two.exe"),
        ];
        assert!(skip_open_file(
            &mut files,
            Some(Path::new(r"c:\WORK\ONE.EXE"))
        ));
        assert_eq!(files, vec![PathBuf::from(r"C:\work\two.exe")]);
        assert!(!skip_open_file(
            &mut files,
            Some(Path::new(r"C:\work\three.exe"))
        ));
        assert!(!skip_open_file(&mut files, None));
    }

    #[test]
    fn bulk_scan_and_replace_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "outcrop-bulk-e2e-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        let first = dir.join("first.exe");
        let second = dir.join("nested/second.exe");
        std::fs::write(&first, b"MZ....MZ").unwrap();
        std::fs::write(&second, b"no match").unwrap();
        std::fs::write(dir.join("first_original.exe"), b"MZ").unwrap();

        let find = parse_bulk_pattern("4D 5A", true).unwrap();
        let replace = parse_bulk_replacement("41 41", true).unwrap();
        let files = collect_files(&dir, true, &split_bulk_filters("exe"), 100).unwrap();
        assert_eq!(files.len(), 2, "backup files must be skipped");

        let preview = bulk_replace(&files, &find, &replace, true);
        assert_eq!(preview.files_matched, 1);
        assert_eq!(preview.total_matches, 2);
        assert_eq!(std::fs::read(&first).unwrap(), b"MZ....MZ");
        assert!(!dir.join("first_original_2.exe").exists());

        let applied = bulk_replace(&files, &find, &replace, false);
        assert_eq!(applied.files_changed, 1);
        assert_eq!(applied.results[0].replaced, 2);
        assert_eq!(std::fs::read(&first).unwrap(), b"AA....AA");
        assert_eq!(std::fs::read(&second).unwrap(), b"no match");
        assert_eq!(std::fs::read(dir.join("first_original_2.exe")).unwrap(), b"MZ....MZ");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
