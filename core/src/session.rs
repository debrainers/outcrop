use crate::model::{
    DetectionReport, DiffResult, FileInfo, HashInfo, PatchResult, PeSummary, ResourceField,
    ResourcePreview, ResourceTree, SearchOptions, SearchResult,
};
use crate::pe::{self, PeLayout, ResourceData, ResourceEntry};
use crate::preview;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_CHUNK_BYTES: u64 = 1024 * 1024;
const MAX_UNDO_EDITS: usize = 256;
const MAX_EDIT_BYTES: usize = 64 * 1024 * 1024;

struct UndoEdit {
    offset: usize,
    before: Vec<u8>,
    after: Vec<u8>,
}

struct Document {
    path: PathBuf,
    data: Vec<u8>,
    saved_undo: usize,
    resources_dirty: bool,
    entries: Option<Vec<ResourceEntry>>,
    undo: Vec<UndoEdit>,
    redo: Vec<UndoEdit>,
    backup: Option<PathBuf>,
}

fn hex_dirty(doc: &Document) -> bool {
    doc.undo.len() != doc.saved_undo
}

fn push_undo(doc: &mut Document, edit: UndoEdit) {
    doc.undo.push(edit);
    if doc.undo.len() > MAX_UNDO_EDITS {
        let excess = doc.undo.len() - MAX_UNDO_EDITS;
        doc.undo.drain(0..excess);
        doc.saved_undo = doc.saved_undo.saturating_sub(excess);
    }
    doc.redo.clear();
    doc.entries = None;
}

/// Reject length-changing splices inside the PE image. The loader maps
/// sections by file offset, so moving bytes there shifts `.reloc` and the
/// overlay and produces a file Windows refuses to start.
fn ensure_length_change_is_safe(
    data: &[u8],
    start: usize,
    removed: usize,
    added: usize,
) -> Result<(), String> {
    if removed == added || start.saturating_add(removed) >= data.len() {
        return Ok(());
    }
    let Ok(layout) = PeLayout::parse(data) else {
        return Ok(());
    };
    let overlay = layout.overlay_offset();
    if start < overlay {
        return Err(format!(
            "That edit changes the file length inside the executable image (before the overlay at 0x{overlay:X}). It would shift the PE sections and break the program. Same-length edits and edits after the overlay are allowed."
        ));
    }
    Ok(())
}

pub struct Edit {
    pub offset: u64,
    pub bytes: Vec<u8>,
}

#[derive(Default)]
pub struct Session {
    doc: Option<Document>,
}

impl Session {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open(&mut self, path: PathBuf) -> Result<FileInfo, String> {
        if let Some(doc) = self.doc.as_ref()
            && (hex_dirty(doc) || doc.resources_dirty)
        {
            return Err("Save or discard the current changes before opening another file.".into());
        }
        let data = read_file(&path)?;
        self.doc = Some(Document {
            path,
            data,
            saved_undo: 0,
            resources_dirty: false,
            entries: None,
            undo: Vec::new(),
            redo: Vec::new(),
            backup: None,
        });
        Ok(file_info(self.doc.as_ref().expect("document was just set")))
    }

    pub fn close(&mut self, force: bool) -> Result<(), String> {
        if let Some(doc) = self.doc.as_ref()
            && (hex_dirty(doc) || doc.resources_dirty)
            && !force
        {
            return Err("The file has unsaved changes.".into());
        }
        self.doc = None;
        Ok(())
    }

    pub fn info(&self) -> Option<FileInfo> {
        self.doc.as_ref().map(file_info)
    }

    pub fn is_dirty(&self) -> bool {
        self.doc
            .as_ref()
            .map(|doc| hex_dirty(doc) || doc.resources_dirty)
            .unwrap_or(false)
    }

    pub fn data_len(&self) -> u64 {
        self.doc
            .as_ref()
            .map(|doc| doc.data.len() as u64)
            .unwrap_or(0)
    }

    pub fn read_chunk(&self, offset: u64, length: u64) -> Result<Vec<u8>, String> {
        let doc = self.doc.as_ref().ok_or_else(|| "No file is open.".to_string())?;
        if offset > doc.data.len() as u64 {
            return Err("Read starts past the end of the file.".into());
        }
        let start = offset as usize;
        let len = length.min(MAX_CHUNK_BYTES).max(1) as usize;
        let end = start.saturating_add(len).min(doc.data.len());
        Ok(doc.data[start..end].to_vec())
    }

    pub fn read_span(&self, offset: u64, length: u64) -> Result<Vec<u8>, String> {
        self.read_chunk(offset, length)
    }

    pub fn apply_edit(&mut self, offset: u64, bytes: &[u8]) -> Result<FileInfo, String> {
        if bytes.is_empty() {
            return Err("Nothing to write.".into());
        }
        if bytes.len() > MAX_EDIT_BYTES {
            return Err("A single edit cannot be larger than 64 MB.".into());
        }
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if doc.resources_dirty {
            return Err(
                "Save your pending resource changes before editing hex. Outcrop keeps them separate so you never overwrite one kind of edit with the other."
                    .into(),
            );
        }
        if offset > doc.data.len() as u64 {
            return Err("Edit starts past the end of the file.".into());
        }
        let start = offset as usize;
        let end = start
            .checked_add(bytes.len())
            .ok_or_else(|| "Edit offset overflow.".to_string())?;
        if end > doc.data.len() {
            return Err("Edit runs past the end of the file.".into());
        }
        if doc.data[start..end] == *bytes {
            return Ok(file_info(doc));
        }
        let before = doc.data[start..end].to_vec();
        doc.data[start..end].copy_from_slice(bytes);
        push_undo(
            doc,
            UndoEdit {
                offset: start,
                before,
                after: bytes.to_vec(),
            },
        );
        Ok(file_info(doc))
    }

    /// Write bytes at `offset`. Overwrite replaces existing bytes and appends
    /// any overflow at end of file; insert shifts the tail to make room.
    pub fn write_bytes(
        &mut self,
        offset: u64,
        bytes: &[u8],
        insert: bool,
    ) -> Result<FileInfo, String> {
        if insert {
            return self.insert_bytes(offset, bytes);
        }
        if bytes.is_empty() {
            return Err("Nothing to write.".into());
        }
        if bytes.len() > MAX_EDIT_BYTES {
            return Err("A single edit cannot be larger than 64 MB.".into());
        }
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if doc.resources_dirty {
            return Err(
                "Save your pending resource changes before editing hex. Outcrop keeps them separate so you never overwrite one kind of edit with the other."
                    .into(),
            );
        }
        if offset > doc.data.len() as u64 {
            return Err("Edit starts past the end of the file.".into());
        }
        let start = offset as usize;
        if start == doc.data.len() {
            return self.insert_bytes(offset, bytes);
        }
        let available = doc.data.len() - start;
        let remove = bytes.len().min(available);
        if remove == bytes.len() && doc.data[start..start + remove] == *bytes {
            return Ok(file_info(doc));
        }
        ensure_length_change_is_safe(&doc.data, start, remove, bytes.len())?;
        let before = doc.data[start..start + remove].to_vec();
        doc.data.splice(start..start + remove, bytes.iter().copied());
        push_undo(
            doc,
            UndoEdit {
                offset: start,
                before,
                after: bytes.to_vec(),
            },
        );
        Ok(file_info(doc))
    }

    pub fn insert_bytes(&mut self, offset: u64, bytes: &[u8]) -> Result<FileInfo, String> {
        if bytes.is_empty() {
            return Err("Nothing to write.".into());
        }
        if bytes.len() > MAX_EDIT_BYTES {
            return Err("A single edit cannot be larger than 64 MB.".into());
        }
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if doc.resources_dirty {
            return Err(
                "Save your pending resource changes before editing hex. Outcrop keeps them separate so you never overwrite one kind of edit with the other."
                    .into(),
            );
        }
        if offset > doc.data.len() as u64 {
            return Err("Edit starts past the end of the file.".into());
        }
        let start = offset as usize;
        ensure_length_change_is_safe(&doc.data, start, 0, bytes.len())?;
        doc.data.splice(start..start, bytes.iter().copied());
        push_undo(
            doc,
            UndoEdit {
                offset: start,
                before: Vec::new(),
                after: bytes.to_vec(),
            },
        );
        Ok(file_info(doc))
    }

    pub fn delete_bytes(&mut self, offset: u64, length: u64) -> Result<FileInfo, String> {
        if length == 0 {
            return Err("There are no bytes to delete.".into());
        }
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if doc.resources_dirty {
            return Err(
                "Save your pending resource changes before editing hex. Outcrop keeps them separate so you never overwrite one kind of edit with the other."
                    .into(),
            );
        }
        if offset >= doc.data.len() as u64 {
            return Err("Delete starts past the end of the file.".into());
        }
        let start = offset as usize;
        let end = start
            .saturating_add(length.min(MAX_EDIT_BYTES as u64) as usize)
            .min(doc.data.len());
        ensure_length_change_is_safe(&doc.data, start, end - start, 0)?;
        let before = doc.data[start..end].to_vec();
        doc.data.drain(start..end);
        push_undo(
            doc,
            UndoEdit {
                offset: start,
                before,
                after: Vec::new(),
            },
        );
        Ok(file_info(doc))
    }

    /// Replace `old_len` bytes at `offset` with `bytes`, even when the lengths
    /// differ. One undo step covers the whole replacement.
    pub fn replace_bytes(
        &mut self,
        offset: u64,
        old_len: u64,
        bytes: &[u8],
    ) -> Result<FileInfo, String> {
        if old_len == 0 && bytes.is_empty() {
            return Err("Nothing to replace.".into());
        }
        if bytes.len() > MAX_EDIT_BYTES {
            return Err("A single edit cannot be larger than 64 MB.".into());
        }
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if doc.resources_dirty {
            return Err(
                "Save your pending resource changes before editing hex. Outcrop keeps them separate so you never overwrite one kind of edit with the other."
                    .into(),
            );
        }
        if offset > doc.data.len() as u64 {
            return Err("Replace starts past the end of the file.".into());
        }
        let start = offset as usize;
        let end = start
            .saturating_add(old_len.min(MAX_EDIT_BYTES as u64) as usize)
            .min(doc.data.len());
        let before = doc.data[start..end].to_vec();
        if before == bytes {
            return Ok(file_info(doc));
        }
        ensure_length_change_is_safe(&doc.data, start, end - start, bytes.len())?;
        doc.data.splice(start..end, bytes.iter().copied());
        push_undo(
            doc,
            UndoEdit {
                offset: start,
                before,
                after: bytes.to_vec(),
            },
        );
        Ok(file_info(doc))
    }

    pub fn apply_edits(&mut self, edits: &[Edit]) -> Result<FileInfo, String> {
        if edits.is_empty() {
            return Err("There are no pending edits to apply.".into());
        }
        let mut prepared: Vec<(usize, Vec<u8>)> = Vec::with_capacity(edits.len());
        let mut total = 0usize;
        for edit in edits {
            total += edit.bytes.len();
            if total > MAX_EDIT_BYTES {
                return Err("A single edit batch cannot be larger than 64 MB.".into());
            }
            let offset = usize::try_from(edit.offset)
                .map_err(|_| "Edit offset does not fit this system.".to_string())?;
            prepared.push((offset, edit.bytes.clone()));
        }
        prepared.sort_by_key(|(offset, _)| *offset);

        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if doc.resources_dirty {
            return Err(
                "Save your pending resource changes before editing hex. Outcrop keeps them separate so you never overwrite one kind of edit with the other."
                    .into(),
            );
        }
        let file_len = doc.data.len();
        let mut previous_end = 0usize;
        for (offset, bytes) in &prepared {
            if *offset < previous_end {
                return Err("Pending edits overlap. Select fewer bytes and try again.".into());
            }
            let end = offset
                .checked_add(bytes.len())
                .ok_or_else(|| "Edit offset overflow.".to_string())?;
            if end > file_len {
                return Err("An edit runs past the end of the file.".into());
            }
            previous_end = end;
        }

        for (offset, bytes) in prepared {
            let end = offset + bytes.len();
            if doc.data[offset..end] == bytes {
                continue;
            }
            let before = doc.data[offset..end].to_vec();
            doc.data[offset..end].copy_from_slice(&bytes);
            push_undo(
                doc,
                UndoEdit {
                    offset,
                    before,
                    after: bytes,
                },
            );
        }
        Ok(file_info(doc))
    }

    pub fn undo(&mut self) -> Result<Option<u64>, String> {
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if doc.resources_dirty {
            return Err("Save your pending resource changes before undoing hex edits.".into());
        }
        let Some(edit) = doc.undo.pop() else {
            return Ok(None);
        };
        let end = edit.offset + edit.after.len();
        doc.data
            .splice(edit.offset..end, edit.before.iter().copied());
        doc.redo.push(UndoEdit {
            offset: edit.offset,
            before: edit.before,
            after: edit.after,
        });
        doc.entries = None;
        Ok(Some(edit.offset as u64))
    }

    pub fn redo(&mut self) -> Result<Option<u64>, String> {
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if doc.resources_dirty {
            return Err("Save your pending resource changes before redoing hex edits.".into());
        }
        let Some(edit) = doc.redo.pop() else {
            return Ok(None);
        };
        let end = edit.offset + edit.before.len();
        doc.data
            .splice(edit.offset..end, edit.after.iter().copied());
        doc.undo.push(UndoEdit {
            offset: edit.offset,
            before: edit.before,
            after: edit.after,
        });
        doc.entries = None;
        Ok(Some(edit.offset as u64))
    }

    pub fn save(&mut self) -> Result<FileInfo, String> {
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        let path = doc.path.clone();
        let dirty = hex_dirty(doc) || doc.resources_dirty;
        if dirty && doc.backup.is_none() && path.is_file() {
            let backup = unique_backup_path(&path);
            std::fs::copy(&path, &backup).map_err(|error| {
                format!(
                    "Could not back up {} as {}: {error}",
                    path.display(),
                    backup.display()
                )
            })?;
            doc.backup = Some(backup);
        }
        save_document(doc, path)?;
        Ok(file_info(doc))
    }

    pub fn save_as(&mut self, path: PathBuf) -> Result<FileInfo, String> {
        if self
            .doc
            .as_ref()
            .map(|doc| doc.path == path)
            .unwrap_or(false)
        {
            return self.save();
        }
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        save_document(doc, path)?;
        // A copy has its own original on disk from now on.
        doc.backup = None;
        Ok(file_info(doc))
    }

    pub fn backup_path(&self) -> Option<PathBuf> {
        self.doc.as_ref().and_then(|doc| doc.backup.clone())
    }

    pub fn search(&self, options: &SearchOptions) -> Result<SearchResult, String> {
        let doc = self.doc.as_ref().ok_or_else(|| "No file is open.".to_string())?;
        search_data(&doc.data, options)
    }

    /// Pull human-readable runs out of the open file.
    pub fn strings(
        &self,
        options: &crate::strings::StringScanOptions,
    ) -> Result<Vec<crate::strings::ExtractedString>, String> {
        let doc = self.doc.as_ref().ok_or_else(|| "No file is open.".to_string())?;
        Ok(crate::strings::extract_strings(&doc.data, options))
    }

    pub fn hashes(&self) -> Result<HashInfo, String> {
        let doc = self.doc.as_ref().ok_or_else(|| "No file is open.".to_string())?;
        Ok(hash_data(&doc.data))
    }

    pub fn pe_summary(&self) -> Result<PeSummary, String> {
        let doc = self.doc.as_ref().ok_or_else(|| "No file is open.".to_string())?;
        pe::build_summary(&doc.data)
    }

    pub fn detect(&self, pe: Option<&PeSummary>) -> Option<DetectionReport> {
        self.doc
            .as_ref()
            .map(|doc| crate::detect::detect(&doc.data, pe))
    }

    pub fn resource_tree(&mut self) -> Result<ResourceTree, String> {
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        parse_entries(doc)?;
        Ok(resource_tree(doc))
    }

    pub fn discard_resource_changes(&mut self) -> Result<ResourceTree, String> {
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        doc.resources_dirty = false;
        doc.entries = None;
        parse_entries(doc)?;
        Ok(resource_tree(doc))
    }

    pub fn resource_preview(
        &mut self,
        type_key: &str,
        name_key: &str,
        lang: u32,
    ) -> Result<ResourcePreview, String> {
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        parse_entries(doc)?;
        let entries = doc.entries.as_ref().expect("parsed entries");
        preview::resource_preview(entries, type_key, name_key, lang)
    }

    pub fn resource_bytes(
        &mut self,
        type_key: &str,
        name_key: &str,
        lang: u32,
    ) -> Result<(Vec<u8>, String), String> {
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        parse_entries(doc)?;
        let entries = doc.entries.as_ref().expect("parsed entries");
        let data = pe::find_data(entries, type_key, name_key, lang)
            .ok_or_else(|| "That resource is no longer available.".to_string())?;
        let safe = |value: &str| {
            value
                .trim_start_matches('#')
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
                .collect::<String>()
        };
        Ok((
            data.bytes.clone(),
            format!("{}_{}_{}.bin", safe(type_key), safe(name_key), lang),
        ))
    }

    /// Export a resource as a usable file: icon groups become `.ico`/`.cur`,
    /// bitmaps regain their file header, and text resources become UTF-8.
    pub fn export_resource(
        &mut self,
        type_key: &str,
        name_key: &str,
        lang: u32,
    ) -> Result<crate::export::ExportedResource, String> {
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        parse_entries(doc)?;
        let entries = doc.entries.as_ref().expect("parsed entries");
        crate::export::export_resource(entries, type_key, name_key, lang)
    }

    pub fn replace_resource_text(
        &mut self,
        type_key: &str,
        name_key: &str,
        lang: u32,
        text: &str,
    ) -> Result<ResourceTree, String> {
        let bytes = {
            let doc = self
                .doc
                .as_mut()
                .ok_or_else(|| "No file is open.".to_string())?;
            if hex_dirty(doc) {
                return Err("Save or undo your hex edits before editing resource text.".into());
            }
            parse_entries(doc)?;
            let entries = doc.entries.as_ref().expect("parsed entries");
            let data = pe::find_data(entries, type_key, name_key, lang)
                .ok_or_else(|| "That resource is no longer available.".to_string())?;
            preview::encode_text_like(&data.bytes, text)?
        };
        self.replace_resource(type_key, name_key, lang, bytes)
    }

    /// Rebuild a structured resource (VERSIONINFO or STRING table) from the
    /// values supplied by the field editor.
    pub fn replace_resource_fields(
        &mut self,
        type_key: &str,
        name_key: &str,
        lang: u32,
        fields: &[ResourceField],
    ) -> Result<ResourceTree, String> {
        let bytes = {
            let doc = self
                .doc
                .as_mut()
                .ok_or_else(|| "No file is open.".to_string())?;
            if hex_dirty(doc) {
                return Err("Save or undo your hex edits before editing resources.".into());
            }
            parse_entries(doc)?;
            let entries = doc.entries.as_ref().expect("parsed entries");
            let data = pe::find_data(entries, type_key, name_key, lang)
                .ok_or_else(|| "That resource is no longer available.".to_string())?;
            let type_id = match pe::ResName::from_key(type_key) {
                pe::ResName::Id(id) => id,
                pe::ResName::Name(_) => 0,
            };
            match type_id {
                16 => preview::encode_version_like(&data.bytes, fields)?,
                6 => preview::encode_string_like(&data.bytes, fields)?,
                _ => return Err("This resource does not have structured fields.".into()),
            }
        };
        self.replace_resource(type_key, name_key, lang, bytes)
    }

    /// Replace an RT_GROUP_ICON resource with the frames from a Windows .ico
    /// file. Each frame becomes an RT_ICON payload and the group directory is
    /// rebuilt with the new sizes and IDs.
    pub fn replace_icon_group(
        &mut self,
        type_key: &str,
        name_key: &str,
        lang: u32,
        ico: &[u8],
    ) -> Result<ResourceTree, String> {
        let frames = parse_ico_frames(ico)?;
        if frames.len() > u16::MAX as usize {
            return Err("The icon file has too many frames.".into());
        }
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if hex_dirty(doc) {
            return Err("Save or undo your hex edits before replacing resources.".into());
        }
        parse_entries(doc)?;
        let entries = doc.entries.as_mut().expect("parsed entries");
        let existing = pe::find_data(entries, type_key, name_key, lang)
            .map(|data| group_icon_ids(&data.bytes))
            .unwrap_or_default();
        let ids = if existing.len() == frames.len() && existing.iter().all(|id| *id != 0) {
            existing
        } else {
            let highest = entries
                .iter()
                .find(|entry| entry.name == pe::ResName::Id(3))
                .map(|entry| {
                    entry
                        .children
                        .iter()
                        .filter_map(|child| match child.name {
                            pe::ResName::Id(id) => Some(id),
                            pe::ResName::Name(_) => None,
                        })
                        .max()
                        .unwrap_or(0)
                })
                .unwrap_or(0);
            (1..=frames.len() as u32)
                .map(|index| {
                    u16::try_from(highest.saturating_add(index)).unwrap_or(u16::MAX)
                })
                .collect::<Vec<_>>()
        };
        let mut seen = std::collections::HashSet::new();
        if !ids.iter().all(|id| seen.insert(*id)) {
            return Err("The icon group contains duplicate frame IDs.".into());
        }
        let mut group = Vec::with_capacity(6 + frames.len() * 14);
        group.extend_from_slice(&0u16.to_le_bytes());
        group.extend_from_slice(&1u16.to_le_bytes());
        group.extend_from_slice(&(frames.len() as u16).to_le_bytes());
        for (frame, id) in frames.iter().zip(ids.iter()) {
            group.push(frame.width);
            group.push(frame.height);
            group.push(frame.colors);
            group.push(0);
            group.extend_from_slice(&frame.planes.to_le_bytes());
            group.extend_from_slice(&frame.bit_count.to_le_bytes());
            group.extend_from_slice(&(frame.payload.len() as u32).to_le_bytes());
            group.extend_from_slice(&id.to_le_bytes());
            pe::set_resource(
                entries,
                "#3",
                &format!("#{id}"),
                lang,
                ResourceData {
                    bytes: frame.payload.clone(),
                    codepage: 0,
                    offset: 0,
                },
            );
        }
        pe::set_resource(
            entries,
            type_key,
            name_key,
            lang,
            ResourceData {
                bytes: group,
                codepage: 0,
                offset: 0,
            },
        );
        doc.resources_dirty = true;
        Ok(resource_tree(doc))
    }

    /// File offset and length of a resource payload in the current document.
    pub fn resource_offset(
        &mut self,
        type_key: &str,
        name_key: &str,
        lang: u32,
    ) -> Result<(u64, u64), String> {
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if doc.resources_dirty {
            return Err("Save the resource changes before editing their bytes.".into());
        }
        parse_entries(doc)?;
        let entries = doc.entries.as_ref().expect("parsed entries");
        let data = pe::find_data(entries, type_key, name_key, lang)
            .ok_or_else(|| "That resource is no longer available.".to_string())?;
        Ok((data.offset, data.bytes.len() as u64))
    }

    pub fn replace_resource(
        &mut self,
        type_key: &str,
        name_key: &str,
        lang: u32,
        bytes: Vec<u8>,
    ) -> Result<ResourceTree, String> {
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if hex_dirty(doc) {
            return Err("Save or undo your hex edits before replacing resources.".into());
        }
        parse_entries(doc)?;
        let entries = doc.entries.as_mut().expect("parsed entries");
        let existing = pe::find_data(entries, type_key, name_key, lang);
        let codepage = existing.map(|data| data.codepage).unwrap_or(0);
        let offset = existing.map(|data| data.offset).unwrap_or(0);
        if existing.map(|data| data.bytes == bytes).unwrap_or(false) {
            return Ok(resource_tree(doc));
        }
        pe::set_resource(
            entries,
            type_key,
            name_key,
            lang,
            ResourceData {
                bytes,
                codepage,
                offset,
            },
        );
        doc.resources_dirty = true;
        Ok(resource_tree(doc))
    }

    pub fn delete_resource(
        &mut self,
        type_key: &str,
        name_key: &str,
        lang: u32,
    ) -> Result<ResourceTree, String> {
        let doc = self.doc.as_mut().ok_or_else(|| "No file is open.".to_string())?;
        if hex_dirty(doc) {
            return Err("Save or undo your hex edits before deleting resources.".into());
        }
        parse_entries(doc)?;
        let entries = doc.entries.as_mut().expect("parsed entries");
        if !pe::remove_resource(entries, type_key, name_key, lang) {
            return Err("That resource no longer exists.".into());
        }
        doc.resources_dirty = true;
        Ok(resource_tree(doc))
    }
}

struct IcoFrame {
    width: u8,
    height: u8,
    colors: u8,
    planes: u16,
    bit_count: u16,
    payload: Vec<u8>,
}

fn parse_ico_frames(data: &[u8]) -> Result<Vec<IcoFrame>, String> {
    if data.len() < 6 {
        return Err("That file is too short to be an icon.".into());
    }
    let reserved = u16::from_le_bytes([data[0], data[1]]);
    let kind = u16::from_le_bytes([data[2], data[3]]);
    if reserved != 0 || kind != 1 {
        return Err("That file is not a Windows .ico icon.".into());
    }
    let count = u16::from_le_bytes([data[4], data[5]]) as usize;
    if count == 0 || count > 64 {
        return Err("The icon file has an unreasonable frame count.".into());
    }
    if data.len() < 6 + count * 16 {
        return Err("The icon directory is truncated.".into());
    }
    let mut frames = Vec::with_capacity(count);
    for index in 0..count {
        let entry = 6 + index * 16;
        let width = data[entry];
        let height = data[entry + 1];
        let colors = data[entry + 2];
        let planes = u16::from_le_bytes([data[entry + 4], data[entry + 5]]);
        let bit_count = u16::from_le_bytes([data[entry + 6], data[entry + 7]]);
        let size = u32::from_le_bytes([
            data[entry + 8],
            data[entry + 9],
            data[entry + 10],
            data[entry + 11],
        ]) as usize;
        let offset = u32::from_le_bytes([
            data[entry + 12],
            data[entry + 13],
            data[entry + 14],
            data[entry + 15],
        ]) as usize;
        if size == 0 {
            return Err("The icon file contains an empty frame.".into());
        }
        let end = offset
            .checked_add(size)
            .ok_or_else(|| "Icon frame offset overflow.".to_string())?;
        if end > data.len() {
            return Err("An icon frame extends past the end of the file.".into());
        }
        frames.push(IcoFrame {
            width,
            height,
            colors,
            planes: if planes == 0 { 1 } else { planes },
            bit_count,
            payload: data[offset..end].to_vec(),
        });
    }
    Ok(frames)
}

fn group_icon_ids(bytes: &[u8]) -> Vec<u16> {
    if bytes.len() < 6 {
        return Vec::new();
    }
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    if count == 0 || 6 + count * 14 > bytes.len() {
        return Vec::new();
    }
    (0..count)
        .map(|index| {
            let entry = 6 + index * 14;
            u16::from_le_bytes([bytes[entry + 12], bytes[entry + 13]])
        })
        .collect()
}

pub fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("Could not read {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err("That path is not a regular file.".into());
    }
    if metadata.len() > MAX_FILE_BYTES {
        return Err(format!(
            "{} is {:.1} GB. Outcrop currently opens files up to 1 GB.",
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string()),
            metadata.len() as f64 / (1024.0 * 1024.0 * 1024.0)
        ));
    }
    std::fs::read(path).map_err(|error| format!("Could not read {}: {error}", path.display()))
}

fn file_info(doc: &Document) -> FileInfo {
    let (kind, magic, is_pe) = sniff(&doc.data);
    FileInfo {
        path: doc.path.to_string_lossy().replace('\\', "/"),
        name: doc
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "untitled".into()),
        size: doc.data.len() as u64,
        dirty: hex_dirty(doc) || doc.resources_dirty,
        is_pe,
        kind,
        magic,
        hex_edited: hex_dirty(doc),
        resources_dirty: doc.resources_dirty,
        undo_depth: doc.undo.len(),
        redo_depth: doc.redo.len(),
    }
}

pub fn sniff(data: &[u8]) -> (String, String, bool) {
    if let Ok(layout) = PeLayout::parse(data) {
        let kind = if layout.characteristics & 0x2000 != 0 {
            "Dynamic library"
        } else {
            "Executable"
        };
        return (kind.into(), layout.format().into(), true);
    }
    if data.starts_with(b"MZ") {
        return ("DOS executable".into(), "MZ".into(), false);
    }
    let prefix = |magic: &[u8]| data.starts_with(magic);
    let named = if prefix(b"\x89PNG\r\n\x1a\n") {
        Some(("PNG image", "PNG"))
    } else if prefix(&[0xff, 0xd8, 0xff]) {
        Some(("JPEG image", "JPEG"))
    } else if prefix(b"GIF89a") || prefix(b"GIF87a") {
        Some(("GIF image", "GIF"))
    } else if prefix(b"%PDF-") {
        Some(("PDF document", "PDF"))
    } else if prefix(b"PK\x03\x04") || prefix(b"PK\x05\x06") {
        Some(("ZIP archive", "ZIP"))
    } else if prefix(b"7z\xbc\xaf\x27\x1c") {
        Some(("7-Zip archive", "7z"))
    } else if prefix(b"Rar!\x1a\x07") {
        Some(("RAR archive", "RAR"))
    } else if prefix(&[0x1f, 0x8b]) {
        Some(("Gzip stream", "GZIP"))
    } else if prefix(b"\x7fELF") {
        Some(("ELF binary", "ELF"))
    } else if prefix(b"SQLite format 3\0") {
        Some(("SQLite database", "SQLite"))
    } else if prefix(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
        Some(("OLE compound file", "OLE"))
    } else if prefix(&[0xca, 0xfe, 0xba, 0xbe]) {
        Some(("Java class", "CLASS"))
    } else if prefix(b"\0asm") {
        Some(("WebAssembly module", "WASM"))
    } else if prefix(b"ID3") {
        Some(("MP3 audio", "ID3"))
    } else if data.len() >= 12 && &data[4..8] == b"ftyp" {
        Some(("ISO media", "MP4"))
    } else if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        Some(("WebP image", "WEBP"))
    } else {
        None
    };
    if let Some((kind, magic)) = named {
        return (kind.into(), magic.into(), false);
    }
    let magic = if data.is_empty() {
        "zero bytes".to_string()
    } else {
        data.iter()
            .take(4)
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    ("Binary file".into(), magic, false)
}

fn unique_backup_path(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_stem()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let extension = path
        .extension()
        .map(|value| format!(".{}", value.to_string_lossy()))
        .unwrap_or_default();
    for suffix in 1u32.. {
        let name = if suffix == 1 {
            format!("{stem}_original{extension}")
        } else {
            format!("{stem}_original_{suffix}{extension}")
        };
        let candidate = parent.join(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!("backup suffix space is effectively unbounded")
}

fn save_document(doc: &mut Document, path: PathBuf) -> Result<(), String> {
    let rebuilt = if doc.resources_dirty {
        let entries = doc
            .entries
            .as_ref()
            .ok_or_else(|| "Resource changes are missing. Reopen the file.".to_string())?;
        Some(pe::rebuild_with_resources(&doc.data, entries)?)
    } else {
        None
    };
    let payload = rebuilt.as_deref().unwrap_or(&doc.data);
    write_atomic(&path, payload)?;
    if let Some(rebuilt) = rebuilt {
        doc.data = rebuilt;
        doc.entries = None;
        doc.resources_dirty = false;
        // A rebuild moves resource data and rewrites the directory, so old byte
        // offsets no longer describe the file. Drop the history with it.
        doc.undo.clear();
        doc.redo.clear();
        doc.saved_undo = 0;
    } else {
        // Keep the byte history: saving does not make the last edit un-undoable.
        doc.saved_undo = doc.undo.len();
    }
    doc.path = path;
    Ok(())
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| "Save path has no parent directory.".to_string())?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "outcrop-output.bin".into());
    let temp = dir.join(format!(".{file_name}.outcrop-{}.tmp", std::process::id()));
    match std::fs::write(&temp, data) {
        Ok(()) => match std::fs::rename(&temp, path) {
            Ok(()) => Ok(()),
            Err(_) => {
                let _ = std::fs::remove_file(&temp);
                std::fs::write(path, data)
                    .map_err(|error| format!("Could not write {}: {error}", path.display()))
            }
        },
        Err(_) => std::fs::write(path, data)
            .map_err(|error| format!("Could not write {}: {error}", path.display())),
    }
}

fn parse_entries(doc: &mut Document) -> Result<(), String> {
    if doc.entries.is_none() {
        if !doc.data.starts_with(b"MZ") {
            doc.entries = Some(Vec::new());
        } else {
            doc.entries = Some(pe::parse_resources(&doc.data)?);
        }
    }
    Ok(())
}

fn resource_tree(doc: &Document) -> ResourceTree {
    let nodes = doc
        .entries
        .as_ref()
        .map(|entries| pe::to_nodes(entries))
        .unwrap_or_default();
    let count = doc
        .entries
        .as_ref()
        .map(|entries| pe::count_resources(entries))
        .unwrap_or(0);
    ResourceTree {
        nodes,
        count,
        dirty: doc.resources_dirty,
    }
}

fn search_data(data: &[u8], options: &SearchOptions) -> Result<SearchResult, String> {
    let mode = options.mode.to_ascii_lowercase();
    let start = (options.start.min(data.len() as u64)) as usize;
    let limit = options.limit.clamp(1, 50_000);
    let mut hits: Vec<u64> = Vec::new();
    let mut hit_lengths: Vec<usize> = Vec::new();
    let mut hit_encodings: Vec<String> = Vec::new();
    let mut truncated = false;

    if mode == "auto" {
        if options.query.is_empty() {
            return Err("Type something to search for.".into());
        }
        let needles = [
            ("text", options.query.as_bytes().to_vec(), false),
            (
                "utf16",
                options
                    .query
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<_>>(),
                true,
            ),
            (
                "ansi",
                options
                    .query
                    .chars()
                    .map(|ch| if (ch as u32) <= 0xFF { ch as u8 } else { b'?' })
                    .collect::<Vec<_>>(),
                false,
            ),
        ];
        let mut found: Vec<(u64, usize, String)> = Vec::new();
        for (encoding, needle, utf16) in needles {
            if needle.is_empty() {
                continue;
            }
            let (mut enc_hits, enc_truncated) = find_encoded_hits(
                data,
                &needle,
                start,
                limit,
                options.case_sensitive,
                options.text_only,
                utf16,
                encoding,
            );
            truncated |= enc_truncated;
            found.append(&mut enc_hits);
        }
        // Prefer the longest match at a given offset. This keeps a UTF-16LE
        // hit from being replaced by a shorter single-byte ANSI hit.
        found.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
        let mut seen = std::collections::HashSet::new();
        for (offset, length, encoding) in found {
            if !seen.insert(offset) {
                continue;
            }
            hits.push(offset);
            hit_lengths.push(length);
            hit_encodings.push(encoding);
            if hits.len() >= limit {
                truncated = true;
                break;
            }
        }
        let pattern_len = hit_lengths.first().copied().unwrap_or(1);
        return Ok(SearchResult {
            hits,
            hit_lengths,
            hit_encodings,
            truncated,
            scanned: (data.len() - start) as u64,
            pattern_len,
        });
    }

    let pattern_len = if mode == "hex" {
        let pattern = parse_hex_pattern(&options.query)?;
        if pattern.iter().all(Option::is_none) {
            return Err("A hex search needs at least one fixed byte.".into());
        }
        let anchor = pattern
            .iter()
            .position(Option::is_some)
            .expect("checked at least one fixed byte");
        let anchor_byte = pattern[anchor].expect("anchor");
        let mut pos = start;
        while pos + pattern.len() <= data.len() {
            let Some(relative) = memchr::memchr(anchor_byte, &data[pos + anchor..]) else {
                break;
            };
            let candidate = pos + anchor + relative;
            if candidate + pattern.len() > data.len() {
                break;
            }
            let matches = pattern.iter().enumerate().all(|(index, expected)| {
                expected
                    .map(|byte| data[candidate + index] == byte)
                    .unwrap_or(true)
            });
            if matches
                && (!options.text_only
                    || text_window_ok(data, candidate, pattern.len(), false))
            {
                hits.push(candidate as u64);
                hit_lengths.push(pattern.len());
                hit_encodings.push("hex".into());
                if hits.len() >= limit {
                    truncated = candidate + pattern.len() < data.len();
                    break;
                }
            }
            pos = candidate + 1;
        }
        pattern.len()
    } else {
        let (needle, utf16) = match mode.as_str() {
            "utf16" => (
                options
                    .query
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<_>>(),
                true,
            ),
            "ansi" => (
                options
                    .query
                    .chars()
                    .map(|ch| if (ch as u32) <= 0xFF { ch as u8 } else { b'?' })
                    .collect::<Vec<_>>(),
                false,
            ),
            _ => (options.query.as_bytes().to_vec(), false),
        };
        if needle.is_empty() {
            return Err("Type something to search for.".into());
        }
        let case_sensitive = options.case_sensitive || !matches!(mode.as_str(), "text" | "ansi");
        let (mut found, enc_truncated) = find_encoded_hits(
            data,
            &needle,
            start,
            limit,
            case_sensitive,
            options.text_only,
            utf16,
            &mode,
        );
        truncated = enc_truncated;
        hits.extend(found.iter().map(|(offset, _, _)| *offset));
        hit_lengths.extend(found.iter().map(|(_, length, _)| *length));
        hit_encodings.extend(found.drain(..).map(|(_, _, encoding)| encoding));
        needle.len()
    };

    Ok(SearchResult {
        hits,
        hit_lengths,
        hit_encodings,
        truncated,
        scanned: (data.len() - start) as u64,
        pattern_len,
    })
}

fn find_encoded_hits(
    data: &[u8],
    needle: &[u8],
    start: usize,
    limit: usize,
    case_sensitive: bool,
    text_only: bool,
    utf16: bool,
    encoding: &str,
) -> (Vec<(u64, usize, String)>, bool) {
    let mut hits = Vec::new();
    let mut truncated = false;
    if needle.is_empty() {
        return (hits, truncated);
    }
    let mut pos = start;
    while pos + needle.len() <= data.len() {
        let candidate = if case_sensitive {
            let Some(relative) = memchr::memchr(needle[0], &data[pos..]) else {
                break;
            };
            pos + relative
        } else {
            let Some(relative) = memchr::memchr2(
                needle[0].to_ascii_lowercase(),
                needle[0].to_ascii_uppercase(),
                &data[pos..],
            ) else {
                break;
            };
            pos + relative
        };
        if candidate + needle.len() > data.len() {
            break;
        }
        let matches = if utf16 {
            needle
                .chunks_exact(2)
                .enumerate()
                .all(|(index, unit)| {
                    let actual = u16::from_le_bytes([
                        data[candidate + index * 2],
                        data[candidate + index * 2 + 1],
                    ]);
                    let expected = u16::from_le_bytes([unit[0], unit[1]]);
                    utf16_unit_eq(actual, expected, case_sensitive)
                })
        } else if case_sensitive {
            data[candidate..candidate + needle.len()] == needle[..]
        } else {
            data[candidate..candidate + needle.len()].eq_ignore_ascii_case(needle)
        };
        if matches
            && (!text_only || text_window_ok(data, candidate, needle.len(), utf16))
        {
            hits.push((candidate as u64, needle.len(), encoding.to_string()));
            if hits.len() >= limit {
                truncated = candidate + needle.len() < data.len();
                break;
            }
        }
        pos = candidate + 1;
    }
    (hits, truncated)
}

fn utf16_unit_eq(actual: u16, expected: u16, case_sensitive: bool) -> bool {
    if case_sensitive || actual >= 0x80 || expected >= 0x80 {
        actual == expected
    } else {
        (actual as u8).to_ascii_lowercase() == (expected as u8).to_ascii_lowercase()
    }
}

/// The "Text only" search filter skips matches that sit inside binary data.
/// A match qualifies when its surrounding window is free of NUL bytes and is
/// at least 92% printable text (including UTF-8 high bytes and common
/// whitespace). UTF-16 matches are checked as decoded 16-bit units.
fn text_window_ok(data: &[u8], candidate: usize, length: usize, utf16: bool) -> bool {
    // Matches can sit at the start of a text run, so look further ahead than
    // behind. This still rejects headers and other zero-heavy binary regions.
    const BEFORE: usize = 4;
    const AFTER: usize = 16;
    if utf16 {
        let start = (candidate.saturating_sub(BEFORE)) & !1;
        let end = (candidate.saturating_add(length).saturating_add(AFTER)).min(data.len()) & !1;
        if start >= end {
            return false;
        }
        let mut total = 0usize;
        let mut printable = 0usize;
        for pair in data[start..end].chunks_exact(2) {
            let unit = u16::from_le_bytes([pair[0], pair[1]]);
            total += 1;
            if unit == 0 {
                return false;
            }
            let ok = matches!(unit, 9 | 10 | 13)
                || (0x20..=0x7E).contains(&unit)
                || (0xA0..=0xD7FF).contains(&unit)
                || (0xE000..=0xFFFD).contains(&unit);
            if ok {
                printable += 1;
            }
        }
        return total > 0 && printable * 100 >= total * 92;
    }

    let start = candidate.saturating_sub(BEFORE);
    let end = candidate
        .saturating_add(length)
        .saturating_add(AFTER)
        .min(data.len());
    if start >= end {
        return false;
    }
    let mut printable = 0usize;
    for &byte in &data[start..end] {
        if byte == 0 {
            return false;
        }
        if matches!(byte, 9 | 10 | 13) || (0x20..=0x7E).contains(&byte) || byte >= 0x80 {
            printable += 1;
        }
    }
    printable * 100 >= (end - start) * 92
}

fn parse_hex_pattern(input: &str) -> Result<Vec<Option<u8>>, String> {
    let mut cleaned = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_hexdigit() || ch == '?' {
            cleaned.push(ch.to_ascii_uppercase());
        } else if ch.is_whitespace() || ch == '-' || ch == ':' || ch == ',' || ch == '_' {
            continue;
        } else {
            return Err(format!("Unexpected character in hex search: {ch}"));
        }
    }
    if cleaned.len() % 2 != 0 {
        return Err("Hex search needs two characters per byte, e.g. 4D 5A ?? 00.".into());
    }
    if cleaned.is_empty() {
        return Err("Type a hex pattern to search for.".into());
    }
    let bytes = cleaned.as_bytes();
    let mut pattern = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        if pair[0] == b'?' && pair[1] == b'?' {
            pattern.push(None);
        } else {
            let text = std::str::from_utf8(pair).map_err(|_| "Invalid hex pattern.".to_string())?;
            let value =
                u8::from_str_radix(text, 16).map_err(|_| "Invalid hex pattern.".to_string())?;
            pattern.push(Some(value));
        }
    }
    Ok(pattern)
}

fn hash_data(data: &[u8]) -> HashInfo {
    let md5 = format!("{:X}", Md5::digest(data));
    let sha1 = format!("{:X}", Sha1::digest(data));
    let sha256 = format!("{:X}", Sha256::digest(data));
    let crc = crc32fast::hash(data);
    HashInfo {
        md5,
        sha1,
        sha256,
        crc32: format!("{crc:08X}"),
    }
}

pub fn create_ips(
    original_path: &str,
    modified_path: &str,
    out_path: &str,
) -> Result<PatchResult, String> {
    let original = read_file(Path::new(original_path))?;
    let modified = read_file(Path::new(modified_path))?;
    let patch = crate::ips::create_patch(&original, &modified)?;
    std::fs::write(out_path, &patch.bytes)
        .map_err(|error| format!("Could not write {out_path}: {error}"))?;
    Ok(PatchResult {
        out_path: out_path.to_string(),
        size: patch.bytes.len() as u64,
        records: patch.records,
        changed_bytes: patch.changed_bytes,
        format: patch.format.into(),
        note: patch.note,
    })
}

pub fn apply_ips(
    patch_path: &str,
    target_path: &str,
    out_path: &str,
) -> Result<PatchResult, String> {
    let patch = read_file(Path::new(patch_path))?;
    let target = read_file(Path::new(target_path))?;
    let applied = crate::ips::apply_patch(&patch, &target)?;
    if PeLayout::parse(&target).is_ok() {
        pe::validate_patch_output(&applied.data)?;
    }
    std::fs::write(out_path, &applied.data)
        .map_err(|error| format!("Could not write {out_path}: {error}"))?;
    Ok(PatchResult {
        out_path: out_path.to_string(),
        size: applied.data.len() as u64,
        records: applied.records,
        changed_bytes: applied.changed_bytes,
        format: applied.format.into(),
        note: None,
    })
}

pub fn diff_paths(original_path: &str, modified_path: &str) -> Result<DiffResult, String> {
    let original = read_file(Path::new(original_path))?;
    let modified = read_file(Path::new(modified_path))?;
    Ok(crate::ips::diff(&original, &modified))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ResourceNode;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

    fn temp_file(contents: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "outcrop-session-{}-{}.bin",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, contents).expect("write temp file");
        path
    }

    #[test]
    fn search_text_only_skips_binary_matches() {
        let mut data = vec![0u8; 32];
        data[0] = b'M';
        data[1] = b'Z';
        data.extend_from_slice(b"hello MZ world");
        let options = SearchOptions {
            query: "MZ".into(),
            ..SearchOptions::default()
        };
        let all = search_data(&data, &options).expect("search");
        assert_eq!(all.hits, vec![0, 38]);
        let filtered = search_data(
            &data,
            &SearchOptions {
                text_only: true,
                ..options
            },
        )
        .expect("filtered search");
        assert_eq!(filtered.hits, vec![38]);
    }

    #[test]
    fn auto_search_finds_utf16_and_ascii() {
        let mut data = Vec::new();
        data.extend_from_slice(b"header License here");
        data.extend_from_slice(&[0u8; 4]);
        let wide_offset = data.len() as u64;
        data.extend_from_slice(
            &"License"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        );
        let result = search_data(
            &data,
            &SearchOptions {
                query: "License".into(),
                mode: "auto".into(),
                ..SearchOptions::default()
            },
        )
        .expect("search");
        assert_eq!(result.hits.len(), 2);
        assert_eq!(result.hits[0], 7);
        assert_eq!(result.hit_lengths[0], 7);
        assert_eq!(result.hits[1], wide_offset);
        assert_eq!(result.hit_lengths[1], 14);
        assert_eq!(result.hit_encodings[1], "utf16");
    }

    #[test]
    fn extracts_strings_from_an_open_file() {
        let mut data = vec![0u8, 0, 0];
        data.extend_from_slice(b"readable label\0");
        let wide: Vec<u8> = "wide label"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        data.extend_from_slice(&wide);
        let path = temp_file(&data);
        let mut session = Session::new();
        session.open(path.clone()).expect("open");
        let found = session
            .strings(&crate::strings::StringScanOptions::default())
            .expect("scan");
        assert_eq!(
            found
                .iter()
                .map(|item| (item.offset, item.text.as_str()))
                .collect::<Vec<_>>(),
            vec![(3, "readable label"), (18, "wide label")]
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn insert_and_delete_round_trip() {
        let path = temp_file(b"abcdef");
        let mut session = Session::new();
        session.open(path.clone()).expect("open");
        session.insert_bytes(3, b"XYZ").expect("insert");
        assert_eq!(session.read_chunk(0, 9).unwrap(), b"abcXYZdef");
        assert_eq!(session.undo().unwrap(), Some(3));
        assert_eq!(session.read_chunk(0, 6).unwrap(), b"abcdef");
        assert_eq!(session.redo().unwrap(), Some(3));
        assert_eq!(session.read_chunk(0, 9).unwrap(), b"abcXYZdef");
        session.delete_bytes(2, 4).expect("delete");
        assert_eq!(session.read_chunk(0, 5).unwrap(), b"abdef");
        assert_eq!(session.undo().unwrap(), Some(2));
        assert_eq!(session.read_chunk(0, 9).unwrap(), b"abcXYZdef");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn write_bytes_overwrites_and_appends_overflow() {
        let path = temp_file(b"abcdef");
        let mut session = Session::new();
        session.open(path.clone()).expect("open");
        session.write_bytes(4, b"WXYZ", false).expect("append");
        assert_eq!(session.read_chunk(0, 8).unwrap(), b"abcdWXYZ");
        session.write_bytes(1, b"12", false).expect("overwrite");
        assert_eq!(session.read_chunk(0, 8).unwrap(), b"a12dWXYZ");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn rejects_length_changing_edits_inside_a_pe_image() {
        let data = crate::pe::test_pe(false);
        let overlay = crate::pe::PeLayout::parse(&data)
            .expect("parse test PE")
            .overlay_offset() as u64;
        let path = temp_file(&data);
        let mut session = Session::new();
        session.open(path.clone()).expect("open");

        assert!(session.insert_bytes(0x300, b"X").is_err());
        assert!(session.delete_bytes(0x300, 1).is_err());
        assert!(session.replace_bytes(0x300, 2, b"X").is_err());
        assert!(session.replace_bytes(0x300, 1, b"XY").is_err());

        session
            .replace_bytes(0x300, 2, b"AB")
            .expect("same-length edit");
        session
            .insert_bytes(overlay, b"overlay")
            .expect("overlay edit");
        assert_eq!(session.read_chunk(overlay, 7).unwrap(), b"overlay");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn apply_ips_rejects_a_broken_resource_directory() {
        let original = crate::pe::test_pe_with_resources(false);
        let layout = PeLayout::parse(&original).expect("parse");
        let base = layout
            .rva_to_offset(&original, layout.resource_rva)
            .expect("resource offset");
        let mut broken = original.clone();
        broken[base + 12..base + 16].fill(0xFF);
        let patch = crate::ips::create_patch(&original, &broken).expect("patch");
        let patch_path = temp_file(&patch.bytes);
        let target_path = temp_file(&original);
        let out_path = temp_file(b"untouched");

        let result = apply_ips(
            patch_path.to_str().unwrap(),
            target_path.to_str().unwrap(),
            out_path.to_str().unwrap(),
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read(&out_path).unwrap(), b"untouched");

        let _ = std::fs::remove_file(patch_path);
        let _ = std::fs::remove_file(target_path);
        let _ = std::fs::remove_file(out_path);
    }

    #[test]
    fn apply_ips_accepts_a_clean_patch() {
        let original = crate::pe::test_pe(false);
        let mut modified = original.clone();
        modified[0x210..0x214].copy_from_slice(b"DONE");
        let patch = crate::ips::create_patch(&original, &modified).expect("patch");
        let patch_path = temp_file(&patch.bytes);
        let target_path = temp_file(&original);
        let out_path = temp_file(b"");

        apply_ips(
            patch_path.to_str().unwrap(),
            target_path.to_str().unwrap(),
            out_path.to_str().unwrap(),
        )
        .expect("apply");
        assert_eq!(std::fs::read(&out_path).unwrap(), modified);

        let _ = std::fs::remove_file(patch_path);
        let _ = std::fs::remove_file(target_path);
        let _ = std::fs::remove_file(out_path);
    }

    #[test]
    fn save_creates_one_backup_per_document() {
        let path = temp_file(b"original");
        let mut session = Session::new();
        session.open(path.clone()).expect("open");
        session.apply_edit(0, b"O").expect("edit");
        session.save().expect("save");
        let backup = session.backup_path().expect("backup path");
        assert_eq!(std::fs::read(&backup).unwrap(), b"original");
        assert_eq!(std::fs::read(&path).unwrap(), b"Original");

        session.apply_edit(1, b"R").expect("second edit");
        session.save().expect("second save");
        assert_eq!(session.backup_path().unwrap(), backup);
        assert_eq!(std::fs::read(&backup).unwrap(), b"original");

        let _ = std::fs::remove_file(&backup);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    #[ignore = "set OUTCROP_TEST_PE to a real executable to exercise save, backup, and reopen"]
    fn save_real_pe_creates_backup_and_reopens() {
        let source = std::env::var("OUTCROP_TEST_PE")
            .expect("OUTCROP_TEST_PE should point at a Windows executable");
        let dir = std::env::temp_dir().join(format!("outcrop-real-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        let path = dir.join("outcrop-real-save.exe");
        std::fs::copy(&source, &path).expect("copy test executable");
        let original = std::fs::read(&path).expect("read test executable");
        assert!(original.len() > 0x210, "test executable is too small");

        let offset = 0x200u64;
        let before = original[offset as usize];
        let changed = before ^ 0xFF;
        let mut session = Session::new();
        session.open(path.clone()).expect("open test executable");
        session
            .write_bytes(offset, &[changed], false)
            .expect("edit test executable");
        session.save().expect("save test executable");

        let backup = session.backup_path().expect("backup path");
        assert_eq!(
            backup.file_name().unwrap().to_string_lossy(),
            "outcrop-real-save_original.exe"
        );
        assert_eq!(std::fs::read(&backup).unwrap(), original);
        let saved = std::fs::read(&path).unwrap();
        assert_eq!(saved.len(), original.len());
        assert_eq!(saved[offset as usize], changed);

        let second = original[offset as usize + 1] ^ 0xFF;
        session
            .write_bytes(offset + 1, &[second], false)
            .expect("second edit");
        session.save().expect("second save");
        assert_eq!(session.backup_path().unwrap(), backup);
        assert_eq!(std::fs::read(&backup).unwrap(), original);

        let mut reopened = Session::new();
        reopened.open(path.clone()).expect("reopen edited file");
        assert_eq!(
            reopened.read_chunk(offset, 2).unwrap(),
            &[changed, second]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "set OUTCROP_TEST_PE to a real executable to exercise resource text save, backup, and reopen"]
    fn save_real_pe_resource_text_creates_backup_and_reopens() {
        let source = std::env::var("OUTCROP_TEST_PE")
            .expect("OUTCROP_TEST_PE should point at a Windows executable");
        let dir = std::env::temp_dir().join(format!("outcrop-real-resource-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        let path = dir.join("outcrop-real-resource.exe");
        std::fs::copy(&source, &path).expect("copy test executable");
        let original = std::fs::read(&path).expect("read test executable");

        let mut session = Session::new();
        session.open(path.clone()).expect("open test executable");
        let tree = session.resource_tree().expect("resource tree");
        let manifest = tree
            .nodes
            .iter()
            .find(|node| node.label == "MANIFEST")
            .and_then(first_resource_leaf)
            .expect("a manifest resource");
        let (type_key, name_key, lang) = manifest;
        let preview = session
            .resource_preview(&type_key, &name_key, lang)
            .expect("manifest preview");
        let text = preview.text.expect("manifest text preview");
        let marker = "<!-- OUTCROP-RESOURCE-SAVE-TEST -->";
        let edited = format!("{text}\n{marker}");
        session
            .replace_resource_text(&type_key, &name_key, lang, &edited)
            .expect("replace manifest text");
        session.save().expect("save rebuilt executable");

        let backup = session.backup_path().expect("backup path");
        assert_eq!(
            backup.file_name().unwrap().to_string_lossy(),
            "outcrop-real-resource_original.exe"
        );
        assert_eq!(std::fs::read(&backup).unwrap(), original);

        let mut reopened = Session::new();
        reopened.open(path.clone()).expect("reopen rebuilt file");
        let preview = reopened
            .resource_preview(&type_key, &name_key, lang)
            .expect("reopened manifest preview");
        assert!(
            preview.text.unwrap_or_default().contains(marker),
            "reopened manifest should contain the edited marker"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "set OUTCROP_TEST_PE to a real executable to exercise VERSIONINFO field editing"]
    fn save_real_pe_version_fields_round_trip() {
        let source = std::env::var("OUTCROP_TEST_PE")
            .expect("OUTCROP_TEST_PE should point at a Windows executable");
        let dir = std::env::temp_dir().join(format!("outcrop-real-version-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        let path = dir.join("outcrop-real-version.exe");
        std::fs::copy(&source, &path).expect("copy test executable");
        let original = std::fs::read(&path).expect("read test executable");

        let mut session = Session::new();
        session.open(path.clone()).expect("open test executable");
        let tree = session.resource_tree().expect("resource tree");
        let version = tree
            .nodes
            .iter()
            .find(|node| node.label == "VERSIONINFO")
            .and_then(first_resource_leaf)
            .expect("a VERSIONINFO resource");
        let (type_key, name_key, lang) = version;

        let (offset, length) = session
            .resource_offset(&type_key, &name_key, lang)
            .expect("resource offset");
        let (bytes, _) = session
            .resource_bytes(&type_key, &name_key, lang)
            .expect("resource bytes");
        assert_eq!(length, bytes.len() as u64);
        assert_eq!(session.read_chunk(offset, length).unwrap(), bytes);

        let preview = session
            .resource_preview(&type_key, &name_key, lang)
            .expect("version preview");
        assert_eq!(preview.kind, "version");
        let mut fields = preview.fields;
        assert!(!fields.is_empty(), "VERSIONINFO should expose fields");
        let marker = "Outcrop Test Works";
        let index = fields
            .iter()
            .position(|field| field.key.ends_with("CompanyName"))
            .unwrap_or(0);
        fields[index].value = marker.to_string();
        session
            .replace_resource_fields(&type_key, &name_key, lang, &fields)
            .expect("replace version fields");
        session.save().expect("save rebuilt executable");

        let backup = session.backup_path().expect("backup path");
        assert_eq!(
            backup.file_name().unwrap().to_string_lossy(),
            "outcrop-real-version_original.exe"
        );
        assert_eq!(std::fs::read(&backup).unwrap(), original);

        let mut reopened = Session::new();
        reopened.open(path.clone()).expect("reopen rebuilt file");
        let preview = reopened
            .resource_preview(&type_key, &name_key, lang)
            .expect("reopened version preview");
        assert!(
            preview.fields.iter().any(|field| field.value == marker),
            "reopened VERSIONINFO should contain the edited value"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn first_resource_leaf(node: &ResourceNode) -> Option<(String, String, u32)> {
        let mut path = vec![node.key.clone()];
        let mut current = node;
        while !current.children.is_empty() {
            current = current.children.first()?;
            path.push(current.key.clone());
        }
        if path.len() != 3 {
            return None;
        }
        let lang = path[2].trim_start_matches('#').parse().ok()?;
        Some((path[0].clone(), path[1].clone(), lang))
    }

    #[test]
    fn backup_names_do_not_overwrite_existing_files() {
        let path = temp_file(b"data");
        let original = path.with_file_name(format!(
            "{}_original.bin",
            path.file_stem().unwrap().to_string_lossy()
        ));
        std::fs::write(&original, b"already here").unwrap();
        let candidate = unique_backup_path(&path);
        assert_eq!(
            candidate.file_name().unwrap().to_string_lossy(),
            format!(
                "{}_original_2.bin",
                path.file_stem().unwrap().to_string_lossy()
            )
        );
        let _ = std::fs::remove_file(&original);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    #[ignore = "set OUTCROP_TEST_PE to a real executable to exercise icon replacement"]
    fn save_real_pe_icon_group_round_trip() {
        let source = std::env::var("OUTCROP_TEST_PE")
            .expect("OUTCROP_TEST_PE should point at a Windows executable");
        let ico = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../assets/outcrop.ico"),
        )
        .expect("read test icon");
        let frame_count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
        assert!(frame_count > 1, "test icon should have several frames");

        let dir = std::env::temp_dir().join(format!("outcrop-real-icon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        let path = dir.join("outcrop-real-icon.exe");
        std::fs::copy(&source, &path).expect("copy test executable");

        let mut session = Session::new();
        session.open(path.clone()).expect("open test executable");
        let tree = session.resource_tree().expect("resource tree");
        let group = tree
            .nodes
            .iter()
            .find(|node| node.key == "#14")
            .and_then(|node| node.children.first())
            .expect("an icon group");
        let name_key = group.key.clone();
        let lang = group
            .children
            .first()
            .and_then(|node| node.lang)
            .expect("icon group language");

        let updated = session
            .replace_icon_group("#14", &name_key, lang, &ico)
            .expect("replace icon group");
        let group_node = updated
            .nodes
            .iter()
            .find(|node| node.key == "#14")
            .and_then(|node| {
                node.children
                    .iter()
                    .find(|child| child.key == name_key)
            })
            .and_then(|node| node.children.iter().find(|child| child.lang == Some(lang)))
            .expect("replaced group leaf");
        assert_eq!(group_node.size, Some((6 + frame_count * 14) as u64));

        let group_bytes = session
            .resource_bytes("#14", &name_key, lang)
            .expect("read group")
            .0;
        assert_eq!(group_bytes.len(), 6 + frame_count * 14);
        let ids: Vec<u16> = (0..frame_count)
            .map(|index| {
                let entry = 6 + index * 14;
                u16::from_le_bytes([group_bytes[entry + 12], group_bytes[entry + 13]])
            })
            .collect();
        for id in &ids {
            let (bytes, _) = session
                .resource_bytes("#3", &format!("#{id}"), lang)
                .expect("read icon frame");
            assert!(!bytes.is_empty(), "icon frame {id} is empty");
        }

        let added = session
            .replace_icon_group("#14", "#9999", lang, &ico)
            .expect("add icon group");
        let added_node = added
            .nodes
            .iter()
            .find(|node| node.key == "#14")
            .and_then(|node| node.children.iter().find(|child| child.key == "#9999"))
            .and_then(|node| node.children.iter().find(|child| child.lang == Some(lang)))
            .expect("added group leaf");
        assert_eq!(added_node.size, Some((6 + frame_count * 14) as u64));
        let added_bytes = session
            .resource_bytes("#14", "#9999", lang)
            .expect("read added group")
            .0;
        assert_eq!(added_bytes.len(), 6 + frame_count * 14);

        session.save().expect("save replaced icon");
        let backup = session.backup_path().expect("backup path");
        assert_eq!(
            std::fs::read(&backup).unwrap(),
            std::fs::read(&source).unwrap()
        );

        let mut reopened = Session::new();
        reopened.open(path.clone()).expect("reopen replaced icon");
        let preview = reopened
            .resource_preview("#14", &name_key, lang)
            .expect("preview replaced group");
        assert_eq!(preview.kind, "image");
        assert!(preview.data_url.is_some());
        let (added_after, _) = reopened
            .resource_bytes("#14", "#9999", lang)
            .expect("read reopened added group");
        assert_eq!(added_after.len(), 6 + frame_count * 14);
        for id in &ids {
            let (bytes, _) = reopened
                .resource_bytes("#3", &format!("#{id}"), lang)
                .expect("read reopened icon frame");
            assert!(!bytes.is_empty());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
