use crate::model::{ResourceField, ResourcePreview};
use crate::pe::{self, ResName, ResourceData, ResourceEntry};
use base64::Engine as _;
use std::io::Cursor;

const BASE64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;
const MAX_TEXT_CHARS: usize = 40_000;
const MAX_INLINE_IMAGE: u32 = 768;

pub fn resource_preview(
    entries: &[ResourceEntry],
    type_key: &str,
    name_key: &str,
    lang: u32,
) -> Result<ResourcePreview, String> {
    let data = pe::find_data(entries, type_key, name_key, lang)
        .ok_or_else(|| "That resource is no longer available.".to_string())?;
    let type_id = match ResName::from_key(type_key) {
        ResName::Id(id) => Some(id),
        ResName::Name(_) => None,
    };
    let type_label = type_id
        .map(pe::type_name)
        .unwrap_or("CUSTOM")
        .to_string();
    let name_label = match ResName::from_key(name_key) {
        ResName::Id(id) => format!("#{id}"),
        ResName::Name(name) => name,
    };
    let lang_label = pe::language_name(lang);
    let label = format!("{type_label} · {name_label} · {lang_label}");
    let mut preview = ResourcePreview {
        kind: "hex".into(),
        label,
        text: None,
        data_url: None,
        hex: hex_dump(&data.bytes, 4096),
        size: data.bytes.len() as u64,
        codepage: data.codepage,
        note: None,
        fields: Vec::new(),
    };

    match type_id {
        Some(3) | Some(1) => {
            if let Some(url) = icon_data_url(data, type_id == Some(1)) {
                preview.kind = "image".into();
                preview.data_url = Some(url);
                preview.note = Some("Largest frame rendered from the resource bitmap.".into());
            } else {
                preview.note = Some("Could not decode this image; showing raw bytes.".into());
            }
        }
        Some(14) | Some(12) => {
            let is_cursor = type_id == Some(12);
            match icon_group_data_url(entries, &data.bytes, is_cursor, lang) {
                Ok(Some(url)) => {
                    preview.kind = "image".into();
                    preview.data_url = Some(url);
                    preview.note = Some("Largest frame from this icon group.".into());
                }
                Ok(None) => {
                    preview.note =
                        Some("This group points at images Outcrop could not decode.".into());
                }
                Err(error) => {
                    preview.note = Some(format!("Could not decode icon group: {error}"));
                }
            }
        }
        Some(2) => {
            if let Some(bmp) = bitmap_to_bmp(&data.bytes) {
                match image_data_url(bmp, image::ImageFormat::Bmp) {
                    Ok(url) => {
                        preview.kind = "image".into();
                        preview.data_url = Some(url);
                        preview.note = Some("Bitmap preview.".into());
                    }
                    Err(error) => preview.note = Some(format!("Bitmap preview failed: {error}")),
                }
            } else {
                preview.note = Some("Malformed bitmap header; showing raw bytes.".into());
            }
        }
        Some(6) => {
            let base = match ResName::from_key(name_key) {
                ResName::Id(id) => id.saturating_sub(1) * 16,
                ResName::Name(_) => 0,
            };
            if let Some(fields) = string_fields(&data.bytes, base) {
                preview.kind = "strings".into();
                preview.fields = fields;
                preview.note = Some("Edit a string, then Save to write it back.".into());
            } else {
                preview.note = Some("Not a valid STRING table; showing raw bytes.".into());
            }
        }
        Some(16) => {
            if let Some(fields) = version_fields(&data.bytes) {
                preview.kind = "version".into();
                preview.fields = fields;
                preview.note = Some("Edit a value, then Save to write it back.".into());
            } else {
                preview.note = Some("Unrecognized version block; showing raw bytes.".into());
            }
        }
        Some(24) => text_preview(&mut preview, &data.bytes, "manifest"),
        Some(23) => text_preview(&mut preview, &data.bytes, "html"),
        Some(10) => text_preview(&mut preview, &data.bytes, "rcdata"),
        _ => {}
    }

    if preview.kind == "hex" {
        if let Some(url) = sniff_image_data_url(&data.bytes) {
            preview.kind = "image".into();
            preview.data_url = Some(url);
            preview.note = Some("Image detected from its file signature.".into());
        } else if let Some(bmp) = bitmap_to_bmp(&data.bytes)
            && let Ok(url) = image_data_url(bmp, image::ImageFormat::Bmp)
        {
            preview.kind = "image".into();
            preview.data_url = Some(url);
            preview.note = Some("Bitmap detected from its header.".into());
        }
    }

    Ok(preview)
}

fn text_preview(preview: &mut ResourcePreview, bytes: &[u8], kind: &str) {
    if let Some(text) = decode_text(bytes) {
        preview.kind = kind.into();
        preview.text = Some(text);
    } else {
        preview.note = Some("Binary data; showing raw bytes.".into());
    }
}

enum TextEncoding {
    Utf8 { bom: bool, nul: bool },
    Utf16Le { nul: bool },
}

fn text_encoding(bytes: &[u8]) -> Option<TextEncoding> {
    if bytes.is_empty() {
        return Some(TextEncoding::Utf8 {
            bom: false,
            nul: false,
        });
    }

    let mut utf16_bytes = bytes;
    while utf16_bytes.len() >= 2 && utf16_bytes[utf16_bytes.len() - 2..] == [0, 0] {
        utf16_bytes = &utf16_bytes[..utf16_bytes.len() - 2];
    }
    if utf16_bytes.len() >= 4
        && utf16_bytes.len() % 2 == 0
        && utf16_zero_ratio(utf16_bytes) > 0.3
        && let Some(text) = decode_utf16(utf16_bytes)
        && is_mostly_text(&text)
    {
        return Some(TextEncoding::Utf16Le {
            nul: utf16_bytes.len() != bytes.len(),
        });
    }

    let trimmed = trim_trailing_nul(bytes);
    let text = String::from_utf8_lossy(trimmed);
    if is_mostly_text(&text) {
        return Some(TextEncoding::Utf8 {
            bom: bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
            nul: trimmed.len() != bytes.len(),
        });
    }
    None
}

/// Encode edited text with the same encoding and terminator style as the original resource.
pub fn encode_text_like(original: &[u8], text: &str) -> Result<Vec<u8>, String> {
    let Some(encoding) = text_encoding(original) else {
        return Err("This resource is not plain text. Use Replace to swap the raw bytes.".into());
    };
    let mut out = Vec::new();
    match encoding {
        TextEncoding::Utf8 { bom, nul } => {
            if bom {
                out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            }
            out.extend_from_slice(text.as_bytes());
            if nul {
                out.push(0);
            }
        }
        TextEncoding::Utf16Le { nul } => {
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            if nul {
                out.extend_from_slice(&[0, 0]);
            }
        }
    }
    Ok(out)
}

fn hex_dump(bytes: &[u8], cap: usize) -> String {
    let slice = &bytes[..bytes.len().min(cap)];
    let mut out = String::with_capacity(slice.len() * 4);
    for (row, chunk) in slice.chunks(16).enumerate() {
        let offset = row * 16;
        out.push_str(&format!("{offset:08X}  "));
        for i in 0..16 {
            if i < chunk.len() {
                out.push_str(&format!("{:02X} ", chunk[i]));
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &byte in chunk {
            out.push(if (0x20..0x7f).contains(&byte) {
                byte as char
            } else {
                '.'
            });
        }
        out.push_str("|\n");
    }
    if bytes.len() > cap {
        out.push_str(&format!(
            "… {} more bytes\n",
            bytes.len().saturating_sub(cap)
        ));
    }
    out
}

pub(crate) fn decode_text(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }

    let mut utf16_bytes = bytes;
    while utf16_bytes.len() >= 2 && utf16_bytes[utf16_bytes.len() - 2..] == [0, 0] {
        utf16_bytes = &utf16_bytes[..utf16_bytes.len() - 2];
    }
    if utf16_bytes.len() >= 4
        && utf16_bytes.len() % 2 == 0
        && utf16_zero_ratio(utf16_bytes) > 0.3
        && let Some(text) = decode_utf16(utf16_bytes)
        && is_mostly_text(&text)
    {
        return Some(cap_text(text));
    }

    let trimmed = trim_trailing_nul(bytes);
    let text = String::from_utf8_lossy(trimmed);
    if is_mostly_text(&text) {
        let text = text.trim_start_matches('\u{feff}');
        return Some(cap_text(text.to_string()));
    }
    None
}

fn trim_trailing_nul(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    &bytes[..end]
}

fn utf16_zero_ratio(bytes: &[u8]) -> f32 {
    let pairs = bytes.len() / 2;
    if pairs == 0 {
        return 0.0;
    }
    let zeros = bytes.chunks_exact(2).filter(|pair| pair[1] == 0).count();
    zeros as f32 / pairs as f32
}

fn decode_utf16(bytes: &[u8]) -> Option<String> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let text = String::from_utf16_lossy(&units);
    if text.contains('\u{fffd}') && is_mostly_text(&text) {
        return Some(text);
    }
    Some(text)
}

fn is_mostly_text(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    let mut total = 0usize;
    let mut bad = 0usize;
    for ch in text.chars() {
        total += 1;
        if ch == '\u{fffd}' || (ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t') {
            bad += 1;
        }
        if total >= 8000 {
            break;
        }
    }
    bad as f32 / total.max(1) as f32 <= 0.02
}

fn cap_text(text: String) -> String {
    if text.chars().count() <= MAX_TEXT_CHARS {
        return text;
    }
    let mut out: String = text.chars().take(MAX_TEXT_CHARS).collect();
    out.push_str("\n… preview truncated");
    out
}

fn parse_string_slots(bytes: &[u8]) -> Option<Vec<Option<String>>> {
    let mut pos = 0usize;
    let mut slots = Vec::new();
    while pos + 2 <= bytes.len() {
        if slots.len() > 4096 {
            return None;
        }
        let len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2;
        if len == 0 {
            slots.push(None);
            continue;
        }
        let byte_len = len.checked_mul(2)?;
        if pos + byte_len > bytes.len() {
            return None;
        }
        let units: Vec<u16> = bytes[pos..pos + byte_len]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        pos += byte_len;
        let text = String::from_utf16_lossy(&units);
        slots.push(Some(text.trim_end_matches('\0').to_string()));
    }
    if slots.is_empty() { None } else { Some(slots) }
}

fn string_fields(bytes: &[u8], base: u32) -> Option<Vec<ResourceField>> {
    let slots = parse_string_slots(bytes)?;
    Some(
        slots
            .into_iter()
            .enumerate()
            .map(|(index, value)| ResourceField {
                key: index.to_string(),
                label: format!("#{}", base as usize + index),
                value: value.unwrap_or_default(),
            })
            .collect(),
    )
}

/// Rebuild a STRING bundle, keeping its slot count and replacing the values
/// supplied by the editor.
pub fn encode_string_like(
    original: &[u8],
    fields: &[ResourceField],
) -> Result<Vec<u8>, String> {
    let slots = parse_string_slots(original)
        .ok_or_else(|| "This is not a valid STRING table.".to_string())?;
    let mut values: Vec<Option<String>> = slots;
    for field in fields {
        let Ok(index) = field.key.parse::<usize>() else {
            continue;
        };
        if let Some(slot) = values.get_mut(index) {
            *slot = Some(field.value.clone());
        }
    }
    let mut out = Vec::new();
    for value in values {
        match value {
            None => out.extend_from_slice(&0u16.to_le_bytes()),
            Some(text) => {
                let units: Vec<u16> = text.encode_utf16().collect();
                let length = units.len() + 1;
                if length > u16::MAX as usize {
                    return Err("A string is too long for a STRING table.".into());
                }
                out.extend_from_slice(&(length as u16).to_le_bytes());
                for unit in units {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                out.extend_from_slice(&0u16.to_le_bytes());
            }
        }
    }
    Ok(out)
}

struct VersionNode {
    key: String,
    value_type: u16,
    value: Vec<u8>,
    children: Vec<VersionNode>,
}

fn parse_version_node(data: &[u8], start: usize, limit: usize) -> Option<VersionNode> {
    let limit = limit.min(data.len());
    if start + 6 > limit {
        return None;
    }
    let block_len = u16::from_le_bytes([data[start], data[start + 1]]) as usize;
    if block_len < 6 {
        return None;
    }
    let block_end = start.saturating_add(block_len).min(limit);
    let value_len = u16::from_le_bytes([data[start + 2], data[start + 3]]) as usize;
    let value_type = u16::from_le_bytes([data[start + 4], data[start + 5]]);
    let (key, key_end) = read_utf16z(data, start + 6, block_end);
    let value_start = align4(key_end);
    let value_bytes = if value_type == 1 {
        value_len.saturating_mul(2)
    } else {
        value_len
    };
    if value_start.saturating_add(value_bytes) > block_end {
        return None;
    }
    let value = data[value_start..value_start + value_bytes].to_vec();
    let mut children = Vec::new();
    let mut child = align4(value_start + value_bytes);
    while child + 6 <= block_end {
        let child_len = u16::from_le_bytes([data[child], data[child + 1]]) as usize;
        if child_len < 6 || child + child_len > block_end {
            break;
        }
        let Some(node) = parse_version_node(data, child, child + child_len) else {
            break;
        };
        children.push(node);
        child = align4(child + child_len);
    }
    Some(VersionNode {
        key,
        value_type,
        value,
        children,
    })
}

fn version_fields(bytes: &[u8]) -> Option<Vec<ResourceField>> {
    let root = parse_version_node(bytes, 0, bytes.len())?;
    let mut out = Vec::new();
    collect_version_fields(&root, &mut Vec::new(), &mut out, true);
    if out.is_empty() { None } else { Some(out) }
}

fn collect_version_fields(
    node: &VersionNode,
    path: &mut Vec<String>,
    out: &mut Vec<ResourceField>,
    root: bool,
) {
    if !root && node.value_type == 1 && !node.key.is_empty() {
        let units: Vec<u16> = node
            .value
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let value = String::from_utf16_lossy(&units);
        let value = value.trim_end_matches('\0');
        if out.len() < 512 {
            let label = match path.last() {
                Some(parent) => {
                    let friendly = u32::from_str_radix(parent, 16)
                        .ok()
                        .map(|id| {
                            let lang = if parent.len() == 8 { id >> 16 } else { id };
                            pe::language_name(lang)
                        })
                        .filter(|name| *name != "lang")
                        .unwrap_or(parent);
                    format!("{friendly} · {}", node.key)
                }
                None => node.key.clone(),
            };
            out.push(ResourceField {
                key: format!("{}/{}", path.join("/"), node.key),
                label,
                value: value.to_string(),
            });
        }
    }
    if !root {
        path.push(node.key.clone());
    }
    for child in &node.children {
        collect_version_fields(child, path, out, false);
    }
    if !root {
        path.pop();
    }
}

/// Rewrite the string values of a VS_VERSIONINFO tree while preserving its
/// structure, fixed file info and value types.
pub fn encode_version_like(
    original: &[u8],
    fields: &[ResourceField],
) -> Result<Vec<u8>, String> {
    let mut root = parse_version_node(original, 0, original.len())
        .ok_or_else(|| "This is not a valid VERSIONINFO block.".to_string())?;
    let mut edits = std::collections::HashMap::new();
    for field in fields {
        edits.insert(field.key.as_str(), field.value.as_str());
    }
    let mut matched = 0usize;
    apply_version_fields(&mut root, &mut Vec::new(), &edits, true, &mut matched);
    if matched == 0 && !edits.is_empty() {
        return Err("None of these version fields are editable strings.".into());
    }
    Ok(serialize_version_node(&root))
}

fn apply_version_fields(
    node: &mut VersionNode,
    path: &mut Vec<String>,
    edits: &std::collections::HashMap<&str, &str>,
    root: bool,
    matched: &mut usize,
) {
    if !root && node.value_type == 1 && !node.key.is_empty() {
        let key = format!("{}/{}", path.join("/"), node.key);
        if let Some(value) = edits.get(key.as_str()) {
            let had_nul = node.value.len() >= 2 && node.value.ends_with(&[0, 0]);
            let mut encoded = Vec::new();
            for unit in value.encode_utf16() {
                encoded.extend_from_slice(&unit.to_le_bytes());
            }
            if had_nul || node.value.is_empty() {
                encoded.extend_from_slice(&[0, 0]);
            }
            node.value = encoded;
            *matched += 1;
        }
    }
    if !root {
        path.push(node.key.clone());
    }
    for child in &mut node.children {
        apply_version_fields(child, path, edits, false, matched);
    }
    if !root {
        path.pop();
    }
}

fn serialize_version_node(node: &VersionNode) -> Vec<u8> {
    let mut body = Vec::new();
    for unit in node.key.encode_utf16() {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    body.extend_from_slice(&0u16.to_le_bytes());
    while (6 + body.len()) % 4 != 0 {
        body.push(0);
    }
    body.extend_from_slice(&node.value);
    if !node.children.is_empty() {
        while (6 + body.len()) % 4 != 0 {
            body.push(0);
        }
        for child in &node.children {
            body.extend_from_slice(&serialize_version_node(child));
        }
    }
    while (6 + body.len()) % 4 != 0 {
        body.push(0);
    }
    let value_len = if node.value_type == 1 {
        (node.value.len() / 2) as u16
    } else {
        node.value.len() as u16
    };
    let total = 6 + body.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(total as u16).to_le_bytes());
    out.extend_from_slice(&value_len.to_le_bytes());
    out.extend_from_slice(&node.value_type.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn read_utf16z(data: &[u8], start: usize, end: usize) -> (String, usize) {
    let mut units = Vec::new();
    let mut pos = start;
    while pos + 2 <= end {
        let unit = u16::from_le_bytes([data[pos], data[pos + 1]]);
        pos += 2;
        if unit == 0 {
            break;
        }
        if units.len() < 2048 {
            units.push(unit);
        }
    }
    (String::from_utf16_lossy(&units), pos)
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn icon_group_data_url(
    entries: &[ResourceEntry],
    group: &[u8],
    cursor: bool,
    lang: u32,
) -> Result<Option<String>, String> {
    if group.len() < 6 {
        return Err("Group header is truncated".into());
    }
    let reserved = u16::from_le_bytes([group[0], group[1]]);
    let kind = u16::from_le_bytes([group[2], group[3]]);
    let count = u16::from_le_bytes([group[4], group[5]]) as usize;
    if reserved != 0 || kind != if cursor { 2 } else { 1 } || count == 0 {
        return Err("Group header is not a valid icon directory".into());
    }
    if count > 256 {
        return Err("Group has too many frames".into());
    }
    let entry_size = 14usize;
    if 6 + count * entry_size > group.len() {
        return Err("Group entries are truncated".into());
    }

    struct Frame {
        width: u16,
        height: u16,
        color: u8,
        planes: u16,
        bit_count: u16,
        data: Vec<u8>,
        area: u64,
    }

    let mut frames = Vec::new();
    for i in 0..count {
        let off = 6 + i * entry_size;
        let width = group[off] as u16;
        let height = group[off + 1] as u16;
        let color = group[off + 2];
        // For icons these are planes/bit depth; for cursors they are the
        // hotspot. The ICO writer below uses the same slots either way.
        let planes = u16::from_le_bytes([group[off + 4], group[off + 5]]);
        let bit_count = u16::from_le_bytes([group[off + 6], group[off + 7]]);
        let id = u16::from_le_bytes([group[off + 12], group[off + 13]]);
        let Some(data) = find_image(entries, id, cursor, lang) else {
            continue;
        };
        let width_value = if width == 0 { 256 } else { width as u64 };
        let height_value = if height == 0 { 256 } else { height as u64 };
        frames.push(Frame {
            width,
            height,
            color,
            planes,
            bit_count,
            data: data.bytes.clone(),
            area: width_value * height_value,
        });
    }
    if frames.is_empty() {
        return Ok(None);
    }
    frames.sort_by_key(|frame| std::cmp::Reverse(frame.area));
    let frame = &frames[0];

    let image_type = if cursor { 2u16 } else { 1u16 };
    let mut ico = Vec::with_capacity(22 + frame.data.len());
    ico.extend_from_slice(&0u16.to_le_bytes());
    ico.extend_from_slice(&image_type.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.push(frame.width as u8);
    ico.push(frame.height as u8);
    ico.push(frame.color);
    ico.push(0);
    ico.extend_from_slice(&frame.planes.to_le_bytes());
    ico.extend_from_slice(&frame.bit_count.to_le_bytes());
    ico.extend_from_slice(&(frame.data.len() as u32).to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes());
    ico.extend_from_slice(&frame.data);

    match image_data_url(ico, image::ImageFormat::Ico) {
        Ok(url) => Ok(Some(url)),
        Err(_) if cursor => Ok(None),
        Err(error) => {
            for frame in &frames {
                if let Some(url) = direct_image_data_url(&frame.data) {
                    return Ok(Some(url));
                }
            }
            Err(error)
        }
    }
}

fn icon_data_url(data: &ResourceData, cursor: bool) -> Option<String> {
    // Some RT_ICON payloads are already PNG or ICO files. Decode those
    // directly instead of forcing them through the DIB wrapper.
    if let Some(url) = direct_image_data_url(&data.bytes) {
        return Some(url);
    }
    // A lone RT_ICON is a DIB. Wrapping it in a one-frame ICO lets the image
    // crate apply the AND mask correctly.
    let mut ico = Vec::with_capacity(22 + data.bytes.len());
    ico.extend_from_slice(&0u16.to_le_bytes());
    ico.extend_from_slice(&(if cursor { 2u16 } else { 1u16 }).to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    let (width, height) = dib_dimensions(&data.bytes).unwrap_or((0, 0));
    let planes = if data.bytes.len() >= 16 {
        u16::from_le_bytes([data.bytes[12], data.bytes[13]])
    } else {
        1
    };
    let bit_count = if data.bytes.len() >= 16 {
        u16::from_le_bytes([data.bytes[14], data.bytes[15]])
    } else {
        32
    };
    ico.push(width);
    ico.push(height);
    ico.push(0);
    ico.push(0);
    ico.extend_from_slice(&planes.to_le_bytes());
    ico.extend_from_slice(&bit_count.to_le_bytes());
    ico.extend_from_slice(&(data.bytes.len() as u32).to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes());
    ico.extend_from_slice(&data.bytes);
    image_data_url(ico, image::ImageFormat::Ico).ok()
}

fn dib_dimensions(bytes: &[u8]) -> Option<(u8, u8)> {
    if bytes.len() < 12 {
        return None;
    }
    let width = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let height = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) / 2;
    Some((
        if width >= 256 { 0 } else { width as u8 },
        if height >= 256 { 0 } else { height as u8 },
    ))
}

fn find_image(
    entries: &[ResourceEntry],
    id: u16,
    cursor: bool,
    lang: u32,
) -> Option<&ResourceData> {
    let type_id = if cursor { 1 } else { 3 };
    let type_entry = entries
        .iter()
        .find(|entry| entry.name == ResName::Id(type_id))?;
    let name_entry = type_entry
        .children
        .iter()
        .find(|entry| entry.name == ResName::Id(id as u32))?;
    name_entry
        .children
        .iter()
        .find(|entry| entry.name == ResName::Id(lang))
        .and_then(|entry| entry.data.as_ref())
        .or_else(|| name_entry.children.iter().find_map(|entry| entry.data.as_ref()))
}

pub(crate) fn bitmap_to_bmp(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 40 {
        return None;
    }
    let header_size = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if header_size < 40 || header_size > bytes.len() {
        return None;
    }
    let bit_count = u16::from_le_bytes([bytes[14], bytes[15]]);
    let colors_used = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]) as usize;
    let palette_entries = if colors_used > 0 {
        colors_used
    } else if bit_count <= 8 {
        1usize << bit_count
    } else {
        0
    };
    let offset = 14 + header_size + palette_entries * 4;
    let mut bmp = Vec::with_capacity(14 + bytes.len());
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&((14 + bytes.len()) as u32).to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&(offset as u32).to_le_bytes());
    bmp.extend_from_slice(bytes);
    Some(bmp)
}

fn image_data_url(bytes: Vec<u8>, format: image::ImageFormat) -> Result<String, String> {
    let mut reader = image::ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(4096);
    limits.max_image_height = Some(4096);
    limits.max_alloc = Some(256 * 1024 * 1024);
    reader.limits(limits);
    let image = reader
        .decode()
        .map_err(|error| format!("decode failed: {error}"))?;
    let image = if image.width() > MAX_INLINE_IMAGE || image.height() > MAX_INLINE_IMAGE {
        image.thumbnail(MAX_INLINE_IMAGE, MAX_INLINE_IMAGE)
    } else {
        image
    };
    let mut png = Vec::new();
    image
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .map_err(|error| format!("PNG encode failed: {error}"))?;
    Ok(format!(
        "data:image/png;base64,{}",
        BASE64.encode(&png)
    ))
}

/// Decode a payload only when it starts with a known image signature.
fn direct_image_data_url(bytes: &[u8]) -> Option<String> {
    let format = detect_image_format(bytes)?;
    image_data_url(bytes.to_vec(), format).ok()
}

/// Find an image inside a custom resource. Apps often wrap PNG or ICO data in
/// RCDATA or private resource types, sometimes after a small header.
fn sniff_image_data_url(bytes: &[u8]) -> Option<String> {
    if let Some(url) = direct_image_data_url(bytes) {
        return Some(url);
    }
    let limit = bytes.len().min(128 * 1024);
    let mut offset = 1usize;
    while offset + 8 <= limit {
        let Some(relative) = bytes[offset..limit]
            .iter()
            .position(|byte| matches!(*byte, 0x89 | 0xFF | b'G' | b'B' | 0x00 | b'R'))
        else {
            break;
        };
        let candidate = offset + relative;
        if let Some(url) = direct_image_data_url(&bytes[candidate..]) {
            return Some(url);
        }
        offset = candidate + 1;
    }
    None
}

fn detect_image_format(bytes: &[u8]) -> Option<image::ImageFormat> {
    if bytes.len() >= 8 && bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some(image::ImageFormat::Png)
    } else if bytes.len() >= 3 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(image::ImageFormat::Jpeg)
    } else if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        Some(image::ImageFormat::Gif)
    } else if bytes.len() >= 2 && bytes.starts_with(b"BM") {
        Some(image::ImageFormat::Bmp)
    } else if bytes.len() >= 4
        && (bytes[0..4] == [0, 0, 1, 0] || bytes[0..4] == [0, 0, 2, 0])
    {
        Some(image::ImageFormat::Ico)
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some(image::ImageFormat::WebP)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_and_ascii_text_detection() {
        let ascii = b"Hello, Outcrop!\r\nSecond line.";
        assert_eq!(decode_text(ascii).as_deref(), Some("Hello, Outcrop!\r\nSecond line."));

        let utf16: Vec<u8> = "Version 1.0"
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        assert_eq!(decode_text(&utf16).as_deref(), Some("Version 1.0"));
    }

    #[test]
    fn binary_is_not_text() {
        let bytes: Vec<u8> = (0..=255u8).cycle().take(512).collect();
        assert!(decode_text(&bytes).is_none());
    }

    #[test]
    fn encode_text_preserves_utf8_bom_and_terminator() {
        let original = b"\xEF\xBB\xBF<assembly>\0";
        let encoded = encode_text_like(original, "<assembly>\r\n</assembly>").expect("text");
        assert_eq!(encoded, b"\xEF\xBB\xBF<assembly>\r\n</assembly>\0");
    }

    #[test]
    fn encode_text_preserves_utf16_terminator() {
        let original: Vec<u8> = "Hello"
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .chain([0, 0])
            .collect();
        let encoded = encode_text_like(&original, "Hello, Outcrop!").expect("text");
        let expected: Vec<u8> = "Hello, Outcrop!"
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .chain([0, 0])
            .collect();
        assert_eq!(encoded, expected);
        assert_eq!(
            decode_text(&encoded).as_deref(),
            Some("Hello, Outcrop!")
        );
    }

    #[test]
    fn encode_text_rejects_binary() {
        let bytes: Vec<u8> = (0..=255u8).cycle().take(512).collect();
        assert!(encode_text_like(&bytes, "text").is_err());
    }

    #[test]
    fn string_table_decodes() {
        let mut bytes = Vec::new();
        let value = "Outcrop";
        bytes.extend_from_slice(&(value.encode_utf16().count() as u16 + 1).to_le_bytes());
        for unit in value.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        let fields = string_fields(&bytes, 0).expect("fields");
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].value, "Outcrop");
        assert_eq!(fields[1].value, "");
    }

    #[test]
    fn string_table_round_trips_edits() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0u16.to_le_bytes());
        let value = "Old";
        bytes.extend_from_slice(&(value.encode_utf16().count() as u16 + 1).to_le_bytes());
        for unit in value.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());
        let fields = string_fields(&bytes, 0).expect("fields");
        assert_eq!(fields.len(), 2);
        let edited = vec![
            ResourceField {
                key: "0".into(),
                label: "#0".into(),
                value: "New".into(),
            },
            ResourceField {
                key: "1".into(),
                label: "#1".into(),
                value: "Second".into(),
            },
        ];
        let encoded = encode_string_like(&bytes, &edited).expect("encode");
        let round_trip = string_fields(&encoded, 0).expect("round trip");
        assert_eq!(round_trip[0].value, "New");
        assert_eq!(round_trip[1].value, "Second");
    }

    fn utf16z(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .chain([0, 0])
            .collect()
    }

    #[test]
    fn version_fields_round_trip_edits() {
        let root = VersionNode {
            key: "VS_VERSION_INFO".into(),
            value_type: 0,
            value: vec![0; 52],
            children: vec![VersionNode {
                key: "StringFileInfo".into(),
                value_type: 0,
                value: Vec::new(),
                children: vec![VersionNode {
                    key: "040904B0".into(),
                    value_type: 0,
                    value: Vec::new(),
                    children: vec![
                        VersionNode {
                            key: "CompanyName".into(),
                            value_type: 1,
                            value: utf16z("Old Co"),
                            children: Vec::new(),
                        },
                        VersionNode {
                            key: "FileDescription".into(),
                            value_type: 1,
                            value: utf16z("Old description"),
                            children: Vec::new(),
                        },
                    ],
                }],
            }],
        };
        let bytes = serialize_version_node(&root);
        let fields = version_fields(&bytes).expect("fields");
        assert_eq!(fields.len(), 2);
        assert!(fields.iter().any(|field| field.value == "Old Co"));

        let edited: Vec<ResourceField> = fields
            .into_iter()
            .map(|field| ResourceField {
                value: if field.label.ends_with("CompanyName") {
                    "Outcrop Works".into()
                } else {
                    field.value
                },
                ..field
            })
            .collect();
        let encoded = encode_version_like(&bytes, &edited).expect("encode");
        let round_trip = version_fields(&encoded).expect("round trip");
        assert!(
            round_trip
                .iter()
                .any(|field| field.value == "Outcrop Works")
        );
        assert!(
            round_trip
                .iter()
                .any(|field| field.value == "Old description")
        );
    }

    #[test]
    fn accepts_real_icon_bytes() {
        let cursor: &[u8] = include_bytes!("../icons/32x32.png");
        let png = image_data_url(cursor.to_vec(), image::ImageFormat::Png).expect("png");
        assert!(png.starts_with("data:image/png;base64,"));
    }
}
