use crate::model::{
    DataDirInfo, ExportInfo, ImportGroup, PeSummary, ResourceNode, SectionInfo,
};
use std::collections::{BTreeMap, HashSet};

const MAX_RESOURCE_BYTES: usize = 512 * 1024 * 1024;
const MAX_RESOURCE_ENTRIES: usize = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResName {
    Id(u32),
    Name(String),
}

impl ResName {
    pub fn key(&self) -> String {
        match self {
            ResName::Id(id) => format!("#{id}"),
            ResName::Name(name) => name.clone(),
        }
    }

    pub fn from_key(key: &str) -> Self {
        if let Some(raw) = key.strip_prefix('#') {
            if let Ok(id) = raw.parse::<u32>() {
                return ResName::Id(id);
            }
        }
        ResName::Name(key.to_string())
    }

    fn is_named(&self) -> bool {
        matches!(self, ResName::Name(_))
    }

    fn sort_value(&self) -> (u8, String, u32) {
        match self {
            ResName::Name(name) => (0, name.to_lowercase(), 0),
            ResName::Id(id) => (1, String::new(), *id),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ResourceData {
    pub bytes: Vec<u8>,
    pub codepage: u32,
    /// File offset of the resource payload in the document the entries were
    /// parsed from. Zero for synthetic resources that are not written yet.
    pub offset: u64,
}

#[derive(Clone, Debug)]
pub struct ResourceEntry {
    pub name: ResName,
    pub children: Vec<ResourceEntry>,
    pub data: Option<ResourceData>,
}

#[derive(Clone, Debug)]
pub struct PeSection {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_ptr: u32,
    pub characteristics: u32,
}

impl PeSection {
    fn label(&self) -> String {
        let raw = String::from_utf8_lossy(&self.name);
        let trimmed = raw.trim_end_matches('\0').trim();
        if trimmed.is_empty() {
            "unnamed".to_string()
        } else {
            trimmed.to_string()
        }
    }
}

#[derive(Clone, Debug)]
pub struct PeLayout {
    pub e_lfanew: usize,
    pub opt_start: usize,
    pub opt_size: usize,
    pub magic: u16,
    pub num_sections: u16,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub size_of_initialized_data: u32,
    pub subsystem: u16,
    pub machine: u16,
    pub timestamp: u32,
    pub characteristics: u16,
    pub sections: Vec<PeSection>,
    pub data_dir_start: usize,
    pub num_data_dirs: usize,
    pub resource_rva: u32,
    pub resource_size: u32,
    pub has_signature: bool,
    pub is_dotnet: bool,
}

impl PeLayout {
    pub fn is_64(&self) -> bool {
        self.magic == 0x20b
    }

    pub fn format(&self) -> &'static str {
        if self.is_64() {
            "PE32+"
        } else {
            "PE32"
        }
    }

    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if read_u16(data, 0)? != 0x5a4d {
            return Err("Missing MZ signature".into());
        }
        let e_lfanew = read_u32(data, 0x3c)? as usize;
        if read_u32(data, e_lfanew)? != 0x0000_4550 {
            return Err("Missing PE signature".into());
        }
        let coff = e_lfanew + 4;
        let machine = read_u16(data, coff)?;
        let num_sections = read_u16(data, coff + 2)?;
        let timestamp = read_u32(data, coff + 4)?;
        let opt_size = read_u16(data, coff + 16)? as usize;
        let characteristics = read_u16(data, coff + 18)?;
        if num_sections == 0 || num_sections > 512 {
            return Err(format!("Unusual section count: {num_sections}"));
        }
        if opt_size < 64 {
            return Err("Optional header is too small".into());
        }
        let opt_start = coff + 20;
        let magic = read_u16(data, opt_start)?;
        if magic != 0x10b && magic != 0x20b {
            return Err(format!("Unsupported optional header magic: 0x{magic:04x}"));
        }
        let is_64 = magic == 0x20b;
        let data_dir_start = opt_start + if is_64 { 112 } else { 96 };
        let num_dirs = read_u32(data, opt_start + if is_64 { 108 } else { 92 })?
            .min(32) as usize;
        let checksum = read_u32(data, opt_start + 64)?;
        let size_of_initialized_data = read_u32(data, opt_start + 8)?;
        let subsection_alignment = read_u32(data, opt_start + 32)?;
        let file_alignment = read_u32(data, opt_start + 36)?;
        let size_of_image = read_u32(data, opt_start + 56)?;
        let size_of_headers = read_u32(data, opt_start + 60)?;
        let subsystem = read_u16(data, opt_start + 68)?;

        let section_table = opt_start + opt_size;
        let mut sections = Vec::with_capacity(num_sections as usize);
        for i in 0..num_sections as usize {
            let off = section_table + i * 40;
            if off + 40 > data.len() {
                return Err("Section table extends past end of file".into());
            }
            let mut name = [0u8; 8];
            name.copy_from_slice(&data[off..off + 8]);
            sections.push(PeSection {
                name,
                virtual_size: read_u32(data, off + 8)?,
                virtual_address: read_u32(data, off + 12)?,
                raw_size: read_u32(data, off + 16)?,
                raw_ptr: read_u32(data, off + 20)?,
                characteristics: read_u32(data, off + 36)?,
            });
        }

        let mut resource_rva = 0;
        let mut resource_size = 0;
        let mut has_signature = false;
        let mut is_dotnet = false;
        if num_dirs > 2 {
            resource_rva = read_u32(data, data_dir_start + 16)?;
            resource_size = read_u32(data, data_dir_start + 20)?;
        }
        if num_dirs > 4 {
            let cert_size = read_u32(data, data_dir_start + 36)?;
            has_signature = cert_size > 0;
        }
        if num_dirs > 14 {
            let clr_size = read_u32(data, data_dir_start + 14 * 8 + 4)?;
            is_dotnet = clr_size > 0;
        }

        Ok(Self {
            e_lfanew,
            opt_start,
            opt_size,
            magic,
            num_sections,
            section_alignment: subsection_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            checksum,
            size_of_initialized_data,
            subsystem,
            machine,
            timestamp,
            characteristics,
            sections,
            data_dir_start,
            num_data_dirs: num_dirs,
            resource_rva,
            resource_size,
            has_signature,
            is_dotnet,
        })
    }

    pub fn rva_to_offset(&self, data: &[u8], rva: u32) -> Option<usize> {
        if rva == 0 {
            return None;
        }
        if self.size_of_headers > 0
            && rva < self.size_of_headers
            && (rva as usize) < data.len()
        {
            return Some(rva as usize);
        }
        for section in &self.sections {
            let span = section.virtual_size.max(section.raw_size);
            if rva >= section.virtual_address
                && rva < section.virtual_address.saturating_add(span)
            {
                let delta = rva - section.virtual_address;
                if delta < section.raw_size {
                    let offset = section.raw_ptr as usize + delta as usize;
                    if offset < data.len() {
                        return Some(offset);
                    }
                }
            }
        }
        None
    }

    pub fn data_directory(&self, data: &[u8], index: usize) -> Option<(u32, u32)> {
        if index >= self.num_data_dirs {
            return None;
        }
        let off = self.data_dir_start + index * 8;
        if off + 8 > data.len() {
            return None;
        }
        Some((read_u32(data, off).ok()?, read_u32(data, off + 4).ok()?))
    }

    /// File offset where the loader-mapped image ends and appended data
    /// (the overlay) begins.
    pub fn overlay_offset(&self) -> usize {
        self.sections
            .iter()
            .map(|section| {
                (section.raw_ptr as usize).saturating_add(section.raw_size as usize)
            })
            .max()
            .unwrap_or(0)
            .max(self.size_of_headers as usize)
    }

    fn header_end(&self) -> usize {
        self.opt_start + self.opt_size + self.num_sections as usize * 40
    }

    fn max_section_end(&self) -> u64 {
        self.sections
            .iter()
            .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
            .max()
            .unwrap_or(0)
    }

    fn can_add_section(&self, data: &[u8]) -> bool {
        let header_end = self.header_end();
        let first_raw = self
            .sections
            .iter()
            .filter(|s| s.raw_ptr > 0)
            .map(|s| s.raw_ptr as usize)
            .min()
            .unwrap_or(data.len());
        let header_limit = if self.size_of_headers > 0 {
            (self.size_of_headers as usize).min(first_raw)
        } else {
            first_raw
        };
        header_end + 40 <= header_limit && header_end + 40 <= data.len()
    }
}

fn read_u16(data: &[u8], off: usize) -> Result<u16, String> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| format!("Read past end of file at 0x{off:x}"))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, String> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| format!("Read past end of file at 0x{off:x}"))
}

fn write_u16(data: &mut [u8], off: usize, value: u16) {
    data[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(data: &mut [u8], off: usize, value: u32) {
    data[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn align_usize(value: usize, alignment: u32) -> Result<usize, String> {
    if alignment == 0 {
        return Err("Binary has a zero file alignment".into());
    }
    let alignment = alignment as usize;
    Ok((value + alignment - 1) / alignment * alignment)
}

fn align_u32(value: u64, alignment: u32) -> Result<u32, String> {
    if alignment == 0 {
        return Err("Binary has a zero section alignment".into());
    }
    let alignment = alignment as u64;
    let aligned = (value + alignment - 1) / alignment * alignment;
    if aligned > u32::MAX as u64 {
        return Err("Rebuilt image would be too large".into());
    }
    Ok(aligned as u32)
}

pub fn parse_resources(data: &[u8]) -> Result<Vec<ResourceEntry>, String> {
    let layout = PeLayout::parse(data)?;
    if layout.resource_rva == 0 || layout.resource_size == 0 {
        return Ok(Vec::new());
    }
    let base = layout
        .rva_to_offset(data, layout.resource_rva)
        .ok_or_else(|| "Resource directory points outside file data".to_string())?;
    let end = base
        .checked_add(layout.resource_size as usize)
        .ok_or_else(|| "Resource directory size overflow".to_string())?;
    if end > data.len() {
        return Err("Resource directory extends past end of file".into());
    }
    let mut visited = HashSet::new();
    let mut count = 0usize;
    parse_dir(data, &layout, base, 0, 0, &mut visited, &mut count)
}

fn parse_dir(
    data: &[u8],
    layout: &PeLayout,
    base: usize,
    rel: u32,
    depth: usize,
    visited: &mut HashSet<u32>,
    count: &mut usize,
) -> Result<Vec<ResourceEntry>, String> {
    if depth > 8 {
        return Err("Resource directory nesting is too deep".into());
    }
    if !visited.insert(rel) {
        return Err("Resource directory contains a cycle".into());
    }
    let abs = base
        .checked_add(rel as usize)
        .ok_or_else(|| "Resource directory offset overflow".to_string())?;
    if abs + 16 > data.len() {
        return Err("Resource directory header is truncated".into());
    }
    let named = read_u16(data, abs + 12)? as usize;
    let ids = read_u16(data, abs + 14)? as usize;
    let total = named
        .checked_add(ids)
        .ok_or_else(|| "Resource entry count overflow".to_string())?;
    if total > 8192 {
        return Err(format!("Unreasonable resource entry count: {total}"));
    }
    let entries_start = abs + 16;
    if entries_start + total * 8 > data.len() {
        return Err("Resource entry table is truncated".into());
    }

    let mut entries = Vec::with_capacity(total);
    for i in 0..total {
        if *count > MAX_RESOURCE_ENTRIES {
            return Err("Too many resource entries".into());
        }
        let entry_off = entries_start + i * 8;
        let name_field = read_u32(data, entry_off)?;
        let offset_field = read_u32(data, entry_off + 4)?;

        let name = if name_field & 0x8000_0000 != 0 {
            let name_rel = (name_field & 0x7fff_ffff) as usize;
            let name_abs = base
                .checked_add(name_rel)
                .ok_or_else(|| "Resource name offset overflow".to_string())?;
            if name_abs + 2 > data.len() {
                return Err("Resource name is truncated".into());
            }
            let len = read_u16(data, name_abs)? as usize;
            if len > 1024 {
                return Err("Resource name is unreasonably long".into());
            }
            let byte_len = len * 2;
            if name_abs + 2 + byte_len > data.len() {
                return Err("Resource name extends past end of file".into());
            }
            let units: Vec<u16> = data[name_abs + 2..name_abs + 2 + byte_len]
                .chunks_exact(2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .collect();
            ResName::Name(String::from_utf16_lossy(&units))
        } else {
            ResName::Id(name_field)
        };

        let entry = if offset_field & 0x8000_0000 != 0 {
            let child_rel = offset_field & 0x7fff_ffff;
            let children = parse_dir(data, layout, base, child_rel, depth + 1, visited, count)?;
            ResourceEntry {
                name,
                children,
                data: None,
            }
        } else {
            let data_entry = base
                .checked_add(offset_field as usize)
                .ok_or_else(|| "Resource data entry offset overflow".to_string())?;
            if data_entry + 16 > data.len() {
                return Err("Resource data entry is truncated".into());
            }
            let data_rva = read_u32(data, data_entry)?;
            let size = read_u32(data, data_entry + 4)? as usize;
            let codepage = read_u32(data, data_entry + 8)?;
            if size > MAX_RESOURCE_BYTES {
                return Err("Resource is too large to load safely".into());
            }
            let data_off = layout.rva_to_offset(data, data_rva).ok_or_else(|| {
                format!("Resource data RVA 0x{data_rva:x} points outside file data")
            })?;
            let end = data_off
                .checked_add(size)
                .ok_or_else(|| "Resource data size overflow".to_string())?;
            if end > data.len() {
                return Err("Resource data extends past end of file".into());
            }
            *count += 1;
            ResourceEntry {
                name,
                children: Vec::new(),
                data: Some(ResourceData {
                    bytes: data[data_off..end].to_vec(),
                    codepage,
                    offset: data_off as u64,
                }),
            }
        };
        entries.push(entry);
    }
    Ok(entries)
}

/// Check the structure a Windows loader needs after an arbitrary patch:
/// section bounds, the resource tree, and base relocations.
pub fn validate_patch_output(data: &[u8]) -> Result<(), String> {
    let layout = PeLayout::parse(data)
        .map_err(|error| format!("Patched file is not a valid PE: {error}"))?;
    if layout.size_of_headers as usize > data.len() {
        return Err("Patched headers extend past the end of the file.".into());
    }
    for section in &layout.sections {
        if section.raw_size > 0
            && (section.raw_ptr as usize).saturating_add(section.raw_size as usize) > data.len()
        {
            return Err(format!(
                "Patched section {} extends past the end of the file.",
                section.label()
            ));
        }
    }
    parse_resources(data)
        .map_err(|error| format!("Patched resource directory is invalid: {error}"))?;
    validate_relocations(data, &layout)?;
    Ok(())
}

fn validate_relocations(data: &[u8], layout: &PeLayout) -> Result<(), String> {
    let Some((rva, size)) = layout.data_directory(data, 5) else {
        return Ok(());
    };
    if rva == 0 || size == 0 {
        return Ok(());
    }
    let start = layout
        .rva_to_offset(data, rva)
        .ok_or_else(|| "Base relocation directory points outside file data".to_string())?;
    let end = start
        .checked_add(size as usize)
        .ok_or_else(|| "Base relocation directory size overflow".to_string())?;
    if end > data.len() {
        return Err("Base relocation directory extends past end of file".into());
    }
    let mut pos = start;
    while pos < end {
        if pos + 8 > end {
            return Err("Base relocation block header is truncated".into());
        }
        let page = read_u32(data, pos)?;
        let block = read_u32(data, pos + 4)? as usize;
        if block < 8 || block % 4 != 0 || pos.saturating_add(block) > end {
            return Err(format!(
                "Base relocation block at 0x{pos:X} has an invalid size"
            ));
        }
        if page >= layout.size_of_image {
            return Err(format!(
                "Base relocation block at 0x{pos:X} points outside the image"
            ));
        }
        pos += block;
    }
    Ok(())
}

pub fn to_nodes(entries: &[ResourceEntry]) -> Vec<ResourceNode> {
    nodes_at(entries, 0)
}

fn nodes_at(entries: &[ResourceEntry], depth: usize) -> Vec<ResourceNode> {
    let mut ordered: Vec<&ResourceEntry> = entries.iter().collect();
    ordered.sort_by(|left, right| match (&left.name, &right.name) {
        (ResName::Id(a), ResName::Id(b)) => a.cmp(b),
        (ResName::Id(_), ResName::Name(_)) => std::cmp::Ordering::Less,
        (ResName::Name(_), ResName::Id(_)) => std::cmp::Ordering::Greater,
        (ResName::Name(a), ResName::Name(b)) => a.to_lowercase().cmp(&b.to_lowercase()),
    });
    ordered
        .into_iter()
        .map(|entry| {
            let (label, name_kind) = match depth {
                0 => (
                    match &entry.name {
                        ResName::Id(id) => {
                            let label = type_name(*id);
                            if label == "RESOURCE" {
                                format!("RESOURCE #{id}")
                            } else {
                                label.to_string()
                            }
                        }
                        ResName::Name(name) => name.clone(),
                    },
                    "type",
                ),
                1 => (
                    match &entry.name {
                        ResName::Id(id) => format!("#{id}"),
                        ResName::Name(name) => name.clone(),
                    },
                    "name",
                ),
                _ => (
                    match &entry.name {
                        ResName::Id(id) => format!("{} · {}", id, language_name(*id)),
                        ResName::Name(name) => name.clone(),
                    },
                    "lang",
                ),
            };
            let (id, name) = match &entry.name {
                ResName::Id(id) => (Some(*id), None),
                ResName::Name(name) => (None, Some(name.clone())),
            };
            let lang = if depth >= 2 {
                match entry.name {
                    ResName::Id(id) => Some(id),
                    _ => None,
                }
            } else {
                None
            };
            ResourceNode {
                key: entry.name.key(),
                label,
                name_kind: name_kind.to_string(),
                id,
                name,
                lang,
                size: entry.data.as_ref().map(|d| d.bytes.len() as u64),
                codepage: entry.data.as_ref().map(|d| d.codepage),
                children: nodes_at(&entry.children, depth + 1),
            }
        })
        .collect()
}

pub fn count_resources(entries: &[ResourceEntry]) -> usize {
    entries
        .iter()
        .map(|entry| {
            let own = usize::from(entry.data.is_some());
            own + count_resources(&entry.children)
        })
        .sum()
}

pub fn find_data<'a>(
    entries: &'a [ResourceEntry],
    type_key: &str,
    name_key: &str,
    lang: u32,
) -> Option<&'a ResourceData> {
    let type_name = ResName::from_key(type_key);
    let name = ResName::from_key(name_key);
    entries
        .iter()
        .find(|entry| entry.name == type_name)?
        .children
        .iter()
        .find(|entry| entry.name == name)?
        .children
        .iter()
        .find(|entry| entry.name == ResName::Id(lang))?
        .data
        .as_ref()
}

fn ensure_child<'a>(entries: &'a mut Vec<ResourceEntry>, name: ResName) -> &'a mut ResourceEntry {
    if let Some(index) = entries.iter().position(|entry| entry.name == name) {
        return &mut entries[index];
    }
    entries.push(ResourceEntry {
        name,
        children: Vec::new(),
        data: None,
    });
    entries.last_mut().expect("just pushed")
}

pub fn set_resource(
    entries: &mut Vec<ResourceEntry>,
    type_key: &str,
    name_key: &str,
    lang: u32,
    data: ResourceData,
) {
    let type_entry = ensure_child(entries, ResName::from_key(type_key));
    let name_entry = ensure_child(&mut type_entry.children, ResName::from_key(name_key));
    name_entry.data = None;
    if let Some(existing) = name_entry
        .children
        .iter_mut()
        .find(|entry| entry.name == ResName::Id(lang))
    {
        existing.data = Some(data);
        existing.children.clear();
    } else {
        name_entry.children.push(ResourceEntry {
            name: ResName::Id(lang),
            children: Vec::new(),
            data: Some(data),
        });
    }
}

pub fn remove_resource(
    entries: &mut Vec<ResourceEntry>,
    type_key: &str,
    name_key: &str,
    lang: u32,
) -> bool {
    let type_name = ResName::from_key(type_key);
    let name = ResName::from_key(name_key);
    let Some(type_index) = entries.iter().position(|entry| entry.name == type_name) else {
        return false;
    };
    let Some(name_index) = entries[type_index]
        .children
        .iter()
        .position(|entry| entry.name == name)
    else {
        return false;
    };
    let name_entry = &mut entries[type_index].children[name_index];
    let before = name_entry.children.len();
    name_entry
        .children
        .retain(|entry| entry.name != ResName::Id(lang));
    let removed = name_entry.children.len() != before;
    if name_entry.children.is_empty() {
        entries[type_index].children.remove(name_index);
    }
    if entries[type_index].children.is_empty() {
        entries.remove(type_index);
    }
    removed
}

pub fn rebuild_with_resources(
    original: &[u8],
    entries: &[ResourceEntry],
) -> Result<Vec<u8>, String> {
    let layout = PeLayout::parse(original)?;
    if !layout.can_add_section(original) {
        return Err(
            "This executable has no room for another section header. Outcrop rebuilds resources by adding a new PE section, so it cannot safely edit this binary yet."
                .into(),
        );
    }
    if layout.section_alignment == 0 || layout.file_alignment == 0 {
        return Err("Binary has invalid alignment values".into());
    }
    let new_va = align_u32(
        (layout.size_of_image as u64)
            .max(layout.max_section_end())
            .max(1),
        layout.section_alignment,
    )?;
    let raw_ptr = align_usize(original.len(), layout.file_alignment)?;
    if raw_ptr > u32::MAX as usize {
        return Err("File is too large to extend".into());
    }

    let (arena, _root) = build_arena(entries);
    let mut sorted: Vec<Vec<usize>> = Vec::with_capacity(arena.len());
    for dir in &arena {
        let mut indices: Vec<usize> = (0..dir.entries.len()).collect();
        indices.sort_by_key(|&i| dir.entries[i].name.sort_value());
        sorted.push(indices);
    }

    let mut dir_offsets = vec![0usize; arena.len()];
    let mut cursor = 0usize;
    for (i, dir) in arena.iter().enumerate() {
        dir_offsets[i] = cursor;
        cursor = align_usize(cursor + 16 + dir.entries.len() * 8, 4)?;
    }

    let mut name_offsets: Vec<Vec<Option<usize>>> = arena
        .iter()
        .map(|dir| vec![None; dir.entries.len()])
        .collect();
    for (di, dir) in arena.iter().enumerate() {
        for &ei in &sorted[di] {
            if let ResName::Name(name) = &dir.entries[ei].name {
                name_offsets[di][ei] = Some(cursor);
                cursor = align_usize(
                    cursor + 2 + name.encode_utf16().count() * 2,
                    4,
                )?;
            }
        }
    }

    let mut data_entry_offsets: Vec<Vec<Option<usize>>> = arena
        .iter()
        .map(|dir| vec![None; dir.entries.len()])
        .collect();
    for (di, dir) in arena.iter().enumerate() {
        for &ei in &sorted[di] {
            if dir.entries[ei].data.is_some() {
                data_entry_offsets[di][ei] = Some(cursor);
                cursor = align_usize(cursor + 16, 4)?;
            }
        }
    }

    let mut data_offsets: Vec<Vec<Option<usize>>> = arena
        .iter()
        .map(|dir| vec![None; dir.entries.len()])
        .collect();
    for (di, dir) in arena.iter().enumerate() {
        for &ei in &sorted[di] {
            if let Some(data) = &dir.entries[ei].data {
                cursor = align_usize(cursor, 8)?;
                data_offsets[di][ei] = Some(cursor);
                cursor = cursor
                    .checked_add(data.bytes.len())
                    .ok_or_else(|| "Resource section size overflow".to_string())?;
            }
        }
    }
    let blob_len = align_usize(cursor, 4)?;
    if blob_len > u32::MAX as usize || new_va as u64 + blob_len as u64 > u32::MAX as u64 {
        return Err("Rebuilt resource section is too large".into());
    }
    if data_offsets.iter().flatten().flatten().any(|&off| {
        new_va
            .checked_add(off as u32)
            .map(|rva| rva as u64 + 16 > u32::MAX as u64)
            .unwrap_or(true)
    }) {
        return Err("Resource RVAs overflow the 32-bit address space".into());
    }

    let mut blob = vec![0u8; blob_len];
    for (di, dir) in arena.iter().enumerate() {
        let dir_off = dir_offsets[di];
        let named = dir
            .entries
            .iter()
            .filter(|entry| entry.name.is_named())
            .count() as u16;
        let ids = dir.entries.len() as u16 - named;
        write_u16(&mut blob, dir_off + 12, named);
        write_u16(&mut blob, dir_off + 14, ids);
        write_u16(&mut blob, dir_off + 8, 4);
        for (slot, &ei) in sorted[di].iter().enumerate() {
            let entry_off = dir_off + 16 + slot * 8;
            let entry = &dir.entries[ei];
            let name_field = match &entry.name {
                ResName::Name(_) => 0x8000_0000
                    | name_offsets[di][ei].ok_or_else(|| {
                        "Missing resource name offset".to_string()
                    })? as u32,
                ResName::Id(id) => *id,
            };
            write_u32(&mut blob, entry_off, name_field);
            let offset_field = if let Some(child) = entry.dir {
                0x8000_0000 | dir_offsets[child] as u32
            } else {
                data_entry_offsets[di][ei].ok_or_else(|| {
                    "Missing resource data entry offset".to_string()
                })? as u32
            };
            write_u32(&mut blob, entry_off + 4, offset_field);
        }
    }

    for (di, dir) in arena.iter().enumerate() {
        for &ei in &sorted[di] {
            if let ResName::Name(name) = &dir.entries[ei].name {
                let off = name_offsets[di][ei].expect("named entry has offset");
                let units: Vec<u16> = name.encode_utf16().collect();
                if units.len() > u16::MAX as usize {
                    return Err("Resource name is too long".into());
                }
                write_u16(&mut blob, off, units.len() as u16);
                for (i, unit) in units.iter().enumerate() {
                    write_u16(&mut blob, off + 2 + i * 2, *unit);
                }
            }
        }
    }

    for (di, dir) in arena.iter().enumerate() {
        for &ei in &sorted[di] {
            if let Some(data) = &dir.entries[ei].data {
                let entry_off = data_entry_offsets[di][ei].expect("data has entry");
                let data_off = data_offsets[di][ei].expect("data has offset");
                let rva = new_va + data_off as u32;
                write_u32(&mut blob, entry_off, rva);
                write_u32(&mut blob, entry_off + 4, data.bytes.len() as u32);
                write_u32(&mut blob, entry_off + 8, data.codepage);
                write_u32(&mut blob, entry_off + 12, 0);
                blob[data_off..data_off + data.bytes.len()].copy_from_slice(&data.bytes);
            }
        }
    }

    let raw_size = align_usize(blob_len, layout.file_alignment)?;
    if raw_size > u32::MAX as usize {
        return Err("Resource section is too large".into());
    }
    let new_image_size = align_u32(new_va as u64 + blob_len as u64, layout.section_alignment)?;
    let header_off = layout.header_end();
    if raw_ptr + raw_size > u32::MAX as usize {
        return Err("Output file would be too large".into());
    }

    let mut out = original.to_vec();
    out.resize(raw_ptr, 0);
    out.extend_from_slice(&blob);
    out.resize(raw_ptr + raw_size, 0);

    write_u16(&mut out, layout.e_lfanew + 6, layout.num_sections + 1);
    let initialized = layout.size_of_initialized_data.saturating_add(raw_size as u32);
    write_u32(&mut out, layout.opt_start + 8, initialized);
    write_u32(&mut out, layout.opt_start + 56, new_image_size);
    write_u32(&mut out, layout.opt_start + 64, 0);
    if layout.num_data_dirs > 2 {
        write_u32(&mut out, layout.data_dir_start + 16, new_va);
        write_u32(&mut out, layout.data_dir_start + 20, blob_len as u32);
    }

    let name = b".brc\0\0\0\0";
    out[header_off..header_off + 8].copy_from_slice(name);
    write_u32(&mut out, header_off + 8, blob_len as u32);
    write_u32(&mut out, header_off + 12, new_va);
    write_u32(&mut out, header_off + 16, raw_size as u32);
    write_u32(&mut out, header_off + 20, raw_ptr as u32);
    write_u32(&mut out, header_off + 24, 0);
    write_u32(&mut out, header_off + 28, 0);
    write_u16(&mut out, header_off + 32, 0);
    write_u16(&mut out, header_off + 34, 0);
    write_u32(&mut out, header_off + 36, 0x4000_0040);

    Ok(out)
}

struct ArenaDir {
    entries: Vec<ArenaEntry>,
}

struct ArenaEntry {
    name: ResName,
    dir: Option<usize>,
    data: Option<ResourceData>,
}

fn build_arena(entries: &[ResourceEntry]) -> (Vec<ArenaDir>, usize) {
    let mut arena = Vec::new();
    let root = build_arena_dir(entries, &mut arena);
    (arena, root)
}

fn build_arena_dir(entries: &[ResourceEntry], arena: &mut Vec<ArenaDir>) -> usize {
    let index = arena.len();
    arena.push(ArenaDir {
        entries: Vec::new(),
    });
    for entry in entries {
        let dir = if !entry.children.is_empty() {
            Some(build_arena_dir(&entry.children, arena))
        } else {
            None
        };
        arena[index].entries.push(ArenaEntry {
            name: entry.name.clone(),
            dir,
            data: if dir.is_none() {
                entry.data.clone()
            } else {
                None
            },
        });
    }
    index
}

pub fn build_summary(data: &[u8]) -> Result<PeSummary, String> {
    let pe = goblin::pe::PE::parse(data).map_err(|e| format!("PE parse failed: {e}"))?;
    let layout = PeLayout::parse(data)?;
    let mut sections = Vec::with_capacity(layout.sections.len());
    for section in &layout.sections {
        sections.push(SectionInfo {
            name: section.label(),
            virtual_address: section.virtual_address as u64,
            virtual_size: section.virtual_size as u64,
            raw_offset: section.raw_ptr as u64,
            raw_size: section.raw_size as u64,
            characteristics: section.characteristics,
            flags: section_flags(section.characteristics),
            entropy: section_entropy(section, data),
        });
    }

    let mut import_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for imp in &pe.imports {
        let library = if imp.dll.is_empty() {
            "unknown.dll".to_string()
        } else {
            imp.dll.to_string()
        };
        let name = if imp.name.is_empty() {
            format!("#{}", imp.ordinal)
        } else {
            imp.name.to_string()
        };
        let list = import_map.entry(library).or_default();
        if list.len() < 600 {
            list.push(name);
        }
    }
    let imports = import_map
        .into_iter()
        .map(|(library, functions)| ImportGroup { library, functions })
        .collect();

    let exports = pe
        .exports
        .iter()
        .take(2000)
        .map(|export| ExportInfo {
            name: export
                .name
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("#{:x}", export.rva)),
            rva: export.rva as u64,
            offset: u32::try_from(export.rva)
                .ok()
                .and_then(|rva| layout.rva_to_offset(data, rva))
                .map(|value| value as u64),
        })
        .collect();

    let mut data_directories = Vec::new();
    for index in 0..layout.num_data_dirs.min(16) {
        if let Some((rva, size)) = layout.data_directory(data, index) {
            if size > 0 {
                data_directories.push(DataDirInfo {
                    index,
                    name: data_directory_name(index).to_string(),
                    rva: rva as u64,
                    size: size as u64,
                    offset: layout.rva_to_offset(data, rva).map(|value| value as u64),
                });
            }
        }
    }

    let (resources, resource_count, resource_error) = match parse_resources(data) {
        Ok(entries) => {
            let count = count_resources(&entries);
            (to_nodes(&entries), count, None)
        }
        Err(error) => (Vec::new(), 0, Some(error)),
    };

    Ok(PeSummary {
        format: layout.format().to_string(),
        machine: machine_name(layout.machine),
        subsystem: subsystem_name(layout.subsystem),
        timestamp: layout.timestamp,
        image_base: pe.image_base,
        entry_point: pe.entry as u64,
        image_size: layout.size_of_image as u64,
        headers_size: layout.size_of_headers as u64,
        checksum: layout.checksum,
        sections,
        imports,
        exports,
        data_directories,
        resources,
        resource_count,
        resource_error,
        has_signature: layout.has_signature,
        is_dll: layout.characteristics & 0x2000 != 0,
        is_dotnet: layout.is_dotnet,
    })
}

fn section_entropy(section: &PeSection, data: &[u8]) -> f32 {
    let start = section.raw_ptr as usize;
    let end = start
        .saturating_add(section.raw_size as usize)
        .min(data.len());
    if start >= end {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for byte in &data[start..end] {
        counts[*byte as usize] += 1;
    }
    let len = (end - start) as f32;
    let mut entropy = 0.0f32;
    for count in counts {
        if count > 0 {
            let p = count as f32 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn section_flags(characteristics: u32) -> Vec<String> {
    let mut flags = Vec::new();
    for (mask, label) in [
        (0x0000_0020, "CODE"),
        (0x0000_0040, "DATA"),
        (0x0000_0080, "BSS"),
        (0x0200_0000, "DISCARD"),
        (0x0400_0000, "NO_CACHE"),
        (0x0800_0000, "NO_PAGE"),
        (0x1000_0000, "SHARED"),
        (0x2000_0000, "EXEC"),
        (0x4000_0000, "READ"),
        (0x8000_0000, "WRITE"),
    ] {
        if characteristics & mask != 0 {
            flags.push(label.to_string());
        }
    }
    flags
}

fn machine_name(machine: u16) -> String {
    match machine {
        0x014c => "x86",
        0x8664 => "x86-64",
        0xaa64 => "ARM64",
        0x01c0 | 0x01c2 | 0x01c4 => "ARM",
        0x0200 => "IA64",
        0x5032 => "RISC-V 32",
        0x5064 => "RISC-V 64",
        0x6232 => "LoongArch 32",
        0x6264 => "LoongArch 64",
        other => return format!("0x{other:04x}"),
    }
    .to_string()
}

fn subsystem_name(subsystem: u16) -> String {
    match subsystem {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows CUI",
        5 => "OS/2 CUI",
        7 => "POSIX CUI",
        9 => "Windows CE",
        10 => "EFI Application",
        11 => "EFI Boot Driver",
        12 => "EFI Runtime Driver",
        13 => "EFI ROM",
        14 => "Xbox",
        16 => "Windows Boot Application",
        other => return format!("0x{other:04x}"),
    }
    .to_string()
}

fn data_directory_name(index: usize) -> &'static str {
    const NAMES: [&str; 16] = [
        "Export",
        "Import",
        "Resource",
        "Exception",
        "Certificate",
        "Base relocation",
        "Debug",
        "Architecture",
        "Global pointer",
        "TLS",
        "Load config",
        "Bound import",
        "Import address table",
        "Delay import",
        "CLR runtime",
        "Reserved",
    ];
    NAMES.get(index).copied().unwrap_or("Unknown")
}

pub fn type_name(id: u32) -> &'static str {
    match id {
        1 => "CURSOR",
        2 => "BITMAP",
        3 => "ICON",
        4 => "MENU",
        5 => "DIALOG",
        6 => "STRINGTABLE",
        7 => "FONT DIR",
        8 => "FONT",
        9 => "ACCELERATOR",
        10 => "RCDATA",
        11 => "MESSAGE TABLE",
        12 => "CURSOR GROUP",
        14 => "ICON GROUP",
        16 => "VERSIONINFO",
        17 => "DLGINCLUDE",
        19 => "PLUGPLAY",
        20 => "VXD",
        21 => "ANICURSOR",
        22 => "ANIICON",
        23 => "HTML",
        24 => "MANIFEST",
        _ => "RESOURCE",
    }
}

pub fn language_name(id: u32) -> &'static str {
    match id {
        0 => "neutral",
        1024 => "ar",
        1025 => "ar-SA",
        1029 => "cs-CZ",
        1030 => "da-DK",
        1031 => "de-DE",
        1032 => "el-GR",
        1033 => "en-US",
        1034 => "es-ES",
        1035 => "fi-FI",
        1036 => "fr-FR",
        1037 => "he-IL",
        1038 => "hu-HU",
        1040 => "it-IT",
        1041 => "ja-JP",
        1042 => "ko-KR",
        1043 => "nl-NL",
        1044 => "nb-NO",
        1045 => "pl-PL",
        1046 => "pt-BR",
        1048 => "ro-RO",
        1049 => "ru-RU",
        1051 => "sk-SK",
        1053 => "sv-SE",
        1055 => "tr-TR",
        1058 => "uk-UA",
        2052 => "zh-CN",
        2057 => "en-GB",
        2070 => "pt-PT",
        3082 => "es-ES",
        _ => "lang",
    }
}

#[cfg(test)]
pub(crate) fn test_pe(with_reloc: bool) -> Vec<u8> {
    let sections: u16 = if with_reloc { 2 } else { 1 };
    let mut data = vec![0u8; if with_reloc { 0x600 } else { 0x400 }];
    data[0..2].copy_from_slice(b"MZ");
    write_u32(&mut data, 0x3c, 0x80);
    data[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    write_u16(&mut data, coff, 0x8664);
    write_u16(&mut data, coff + 2, sections);
    write_u16(&mut data, coff + 16, 0xF0);
    write_u16(&mut data, coff + 18, 0x0022);
    let opt = coff + 20;
    write_u16(&mut data, opt, 0x20b);
    write_u32(&mut data, opt + 32, 0x1000);
    write_u32(&mut data, opt + 36, 0x200);
    write_u32(&mut data, opt + 56, 0x3000);
    write_u32(&mut data, opt + 60, 0x200);
    write_u16(&mut data, opt + 68, 3);
    write_u32(&mut data, opt + 108, 16);
    let table = opt + 0xF0;
    data[table..table + 8].copy_from_slice(b".text\0\0\0");
    write_u32(&mut data, table + 8, 0x100);
    write_u32(&mut data, table + 12, 0x1000);
    write_u32(&mut data, table + 16, 0x200);
    write_u32(&mut data, table + 20, 0x200);
    write_u32(&mut data, table + 36, 0x6000_0020);
    data[0x210..0x214].copy_from_slice(b"MARK");
    if with_reloc {
        let table = table + 40;
        data[table..table + 8].copy_from_slice(b".reloc\0\0");
        write_u32(&mut data, table + 8, 12);
        write_u32(&mut data, table + 12, 0x2000);
        write_u32(&mut data, table + 16, 0x200);
        write_u32(&mut data, table + 20, 0x400);
        write_u32(&mut data, table + 36, 0x4200_0040);
        write_u32(&mut data, 0x400, 0x1000);
        write_u32(&mut data, 0x404, 12);
        write_u16(&mut data, 0x408, 0x3010);
        write_u32(&mut data, opt + 112 + 5 * 8, 0x2000);
        write_u32(&mut data, opt + 112 + 5 * 8 + 4, 12);
    }
    data
}

#[cfg(test)]
pub(crate) fn test_pe_with_resources(with_reloc: bool) -> Vec<u8> {
    let base = test_pe(with_reloc);
    let mut entries = Vec::new();
    set_resource(
        &mut entries,
        "#10",
        "#1",
        1033,
        ResourceData {
            bytes: b"hello".to_vec(),
            codepage: 0,
            offset: 0,
        },
    );
    rebuild_with_resources(&base, &entries).expect("test PE rebuild")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_keys_round_trip() {
        assert_eq!(ResName::from_key("#3"), ResName::Id(3));
        assert_eq!(ResName::from_key("MANIFEST"), ResName::Name("MANIFEST".into()));
        assert_eq!(ResName::Id(3).key(), "#3");
    }

    #[test]
    fn rejects_non_pe() {
        assert!(PeLayout::parse(b"not a pe").is_err());
        assert!(parse_resources(b"not a pe").is_err());
    }

    #[test]
    fn overlay_starts_after_the_last_section() {
        let data = test_pe(false);
        let layout = PeLayout::parse(&data).expect("parse");
        assert_eq!(layout.overlay_offset(), 0x400);

        let mut with_overlay = data.clone();
        with_overlay.extend_from_slice(b"OVL");
        let layout = PeLayout::parse(&with_overlay).expect("parse");
        assert_eq!(layout.overlay_offset(), 0x400);
    }

    #[test]
    fn patch_validation_rejects_broken_resources() {
        let clean = test_pe_with_resources(false);
        validate_patch_output(&clean).expect("clean PE");

        let layout = PeLayout::parse(&clean).expect("parse");
        let base = layout
            .rva_to_offset(&clean, layout.resource_rva)
            .expect("resource offset");
        let mut broken = clean.clone();
        broken[base + 12..base + 16].fill(0xFF);
        assert!(validate_patch_output(&broken).is_err());
    }

    #[test]
    fn patch_validation_rejects_broken_relocations() {
        let clean = test_pe_with_resources(true);
        validate_patch_output(&clean).expect("clean PE");

        let layout = PeLayout::parse(&clean).expect("parse");
        let (rva, _) = layout.data_directory(&clean, 5).expect("reloc directory");
        let off = layout.rva_to_offset(&clean, rva).expect("reloc offset");
        let mut broken = clean.clone();
        write_u32(&mut broken, off + 4, 0xFFFF);
        assert!(validate_patch_output(&broken).is_err());
    }

    #[test]
    fn resource_set_and_remove() {
        let mut entries = Vec::new();
        set_resource(
            &mut entries,
            "#10",
            "#1",
            1033,
            ResourceData {
                bytes: b"hello".to_vec(),
                codepage: 0,
                offset: 0,
            },
        );
        assert_eq!(
            find_data(&entries, "#10", "#1", 1033).map(|d| d.bytes.as_slice()),
            Some(&b"hello"[..])
        );
        assert!(remove_resource(&mut entries, "#10", "#1", 1033));
        assert!(entries.is_empty());
    }

    #[test]
    #[ignore = "set OUTCROP_TEST_PE to a real executable to exercise a full resource rebuild"]
    fn rebuild_real_pe_round_trip() {
        let path = std::env::var("OUTCROP_TEST_PE")
            .expect("OUTCROP_TEST_PE should point at a Windows executable");
        let original = std::fs::read(path).expect("read test executable");
        let entries = parse_resources(&original).expect("parse resources");
        let count = count_resources(&entries);
        assert!(count > 0, "test executable has no resources");

        let mut leaf = None;
        find_first_leaf(&entries, &mut Vec::new(), &mut leaf);
        let (path_keys, bytes, codepage) = leaf.expect("a resource leaf");
        println!("first resource leaf: {path_keys:?}");
        let mut mutated = bytes.clone();
        mutated.extend_from_slice(b"OUTCROP");
        let lang = match ResName::from_key(&path_keys[2]) {
            ResName::Id(id) => id,
            ResName::Name(_) => 0,
        };
        let mut edited = entries.clone();
        set_resource(
            &mut edited,
            &path_keys[0],
            &path_keys[1],
            lang,
            ResourceData {
                bytes: mutated.clone(),
                codepage,
                offset: 0,
            },
        );

        let rebuilt = rebuild_with_resources(&original, &edited).expect("rebuild");
        if let Ok(out) = std::env::var("OUTCROP_TEST_PE_OUT") {
            std::fs::write(out, &rebuilt).expect("write rebuilt test image");
        }
        goblin::pe::PE::parse(&rebuilt).expect("rebuilt image parses");
        let reparsed = parse_resources(&rebuilt).expect("reparse resources");
        assert_eq!(count_resources(&reparsed), count);
        let round_tripped = find_data(&reparsed, &path_keys[0], &path_keys[1], lang)
            .expect("edited resource still exists");
        assert_eq!(round_tripped.bytes, mutated);
    }

    fn find_first_leaf(
        entries: &[ResourceEntry],
        path: &mut Vec<String>,
        found: &mut Option<(Vec<String>, Vec<u8>, u32)>,
    ) {
        if found.is_some() {
            return;
        }
        for entry in entries {
            path.push(entry.name.key());
            if let Some(data) = entry.data.as_ref() {
                if path.len() == 3 {
                    *found = Some((path.clone(), data.bytes.clone(), data.codepage));
                }
            } else {
                find_first_leaf(&entry.children, path, found);
            }
            path.pop();
            if found.is_some() {
                return;
            }
        }
    }
}
