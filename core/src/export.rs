//! Type-aware resource export.
//!
//! Resource payloads are stored in formats that are not directly usable as
//! files: icon groups reference separate frame resources, bitmaps lack the
//! 14-byte file header, and string/version tables are binary structures. This
//! module turns each of those into a real `.ico`, `.bmp`, `.txt`, `.html`, or
//! `.manifest` file, and falls back to `.bin` only for opaque data.

use crate::pe::{self, ResName, ResourceEntry};
use crate::preview;

#[derive(Debug, Clone)]
pub struct ExportedResource {
    pub bytes: Vec<u8>,
    pub file_name: String,
    pub note: String,
}

pub fn export_resource(
    entries: &[ResourceEntry],
    type_key: &str,
    name_key: &str,
    lang: u32,
) -> Result<ExportedResource, String> {
    let data = pe::find_data(entries, type_key, name_key, lang)
        .ok_or_else(|| "That resource is no longer available.".to_string())?;
    let type_id = match ResName::from_key(type_key) {
        ResName::Id(id) => Some(id),
        ResName::Name(name) => type_id_from_name(&name),
    };
    let stem = file_stem(name_key);

    match type_id {
        Some(14) => icon_group(entries, &data.bytes, lang, false, &stem),
        Some(12) => icon_group(entries, &data.bytes, lang, true, &stem),
        Some(3) => single_image(&data.bytes, false, &stem),
        Some(1) => single_image(&data.bytes, true, &stem),
        Some(2) => match preview::bitmap_to_bmp(&data.bytes) {
            Some(bmp) => Ok(ExportedResource {
                bytes: bmp,
                file_name: format!("{stem}.bmp"),
                note: "Bitmap with its 14-byte file header restored.".into(),
            }),
            None => Ok(raw(&data.bytes, &stem, "bin", "Malformed bitmap; exported raw bytes.")),
        },
        Some(6) => string_table(entries, type_key, name_key, lang, &stem, &data.bytes),
        Some(16) => version_text(entries, type_key, name_key, lang, &stem, &data.bytes),
        Some(23) => Ok(ExportedResource {
            bytes: data.bytes.clone(),
            file_name: format!("{stem}.html"),
            note: "HTML resource exported as a document.".into(),
        }),
        Some(24) => Ok(ExportedResource {
            bytes: data.bytes.clone(),
            file_name: format!("{stem}.manifest"),
            note: "Manifest exported as XML.".into(),
        }),
        Some(10) => {
            if let Some(text) = preview::decode_text(&data.bytes) {
                Ok(ExportedResource {
                    bytes: text.into_bytes(),
                    file_name: format!("{stem}.txt"),
                    note: "Text RCDATA exported as UTF-8.".into(),
                })
            } else {
                Ok(raw(&data.bytes, &stem, "bin", "Binary RCDATA exported raw."))
            }
        }
        Some(4) | Some(5) | Some(9) | Some(11) | Some(17) => Ok(raw(
            &data.bytes,
            &stem,
            "bin",
            "Template resources are exported as raw bytes.",
        )),
        _ => {
            if let Some(text) = preview::decode_text(&data.bytes) {
                Ok(ExportedResource {
                    bytes: text.into_bytes(),
                    file_name: format!("{stem}.txt"),
                    note: "Text resource exported as UTF-8.".into(),
                })
            } else {
                Ok(raw(&data.bytes, &stem, "bin", "Binary resource exported raw."))
            }
        }
    }
}

fn raw(bytes: &[u8], stem: &str, extension: &str, note: &str) -> ExportedResource {
    ExportedResource {
        bytes: bytes.to_vec(),
        file_name: format!("{stem}.{extension}"),
        note: note.into(),
    }
}

fn string_table(
    entries: &[ResourceEntry],
    type_key: &str,
    name_key: &str,
    lang: u32,
    stem: &str,
    raw_bytes: &[u8],
) -> Result<ExportedResource, String> {
    let preview = preview::resource_preview(entries, type_key, name_key, lang)?;
    if preview.fields.is_empty() {
        return Ok(raw(
            raw_bytes,
            stem,
            "bin",
            "Not a valid string table; exported raw bytes.",
        ));
    }
    let mut text = String::new();
    for field in &preview.fields {
        text.push_str(&field.key);
        text.push('\t');
        text.push_str(&field.value);
        text.push('\n');
    }
    Ok(ExportedResource {
        bytes: text.into_bytes(),
        file_name: format!("{stem}.txt"),
        note: "String table exported as tab-separated UTF-8.".into(),
    })
}

fn version_text(
    entries: &[ResourceEntry],
    type_key: &str,
    name_key: &str,
    lang: u32,
    stem: &str,
    raw_bytes: &[u8],
) -> Result<ExportedResource, String> {
    let preview = preview::resource_preview(entries, type_key, name_key, lang)?;
    if preview.fields.is_empty() {
        return Ok(raw(
            raw_bytes,
            stem,
            "bin",
            "Not a valid version block; exported raw bytes.",
        ));
    }
    let mut text = String::new();
    for field in &preview.fields {
        text.push_str(&field.key);
        text.push_str(": ");
        text.push_str(&field.value);
        text.push('\n');
    }
    Ok(ExportedResource {
        bytes: text.into_bytes(),
        file_name: format!("{stem}.txt"),
        note: "Version fields exported as UTF-8 text.".into(),
    })
}

fn type_id_from_name(name: &str) -> Option<u32> {
    Some(match name.to_ascii_uppercase().as_str() {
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
}

fn file_stem(name_key: &str) -> String {
    let raw = name_key.trim_start_matches('#');
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "resource".into()
    } else {
        cleaned
    }
}

struct Frame {
    width: u8,
    height: u8,
    colors: u8,
    planes: u16,
    bit_count: u16,
    bytes: Vec<u8>,
}

fn icon_group(
    entries: &[ResourceEntry],
    group: &[u8],
    lang: u32,
    cursor: bool,
    stem: &str,
) -> Result<ExportedResource, String> {
    let count = read_u16(group, 4)? as usize;
    if count == 0 || group.len() < 6 + count * 14 {
        return Err("The icon group header is malformed.".into());
    }
    let frame_type = if cursor { "#1" } else { "#3" };
    let mut frames = Vec::with_capacity(count);
    for index in 0..count {
        let entry = 6 + index * 14;
        let id = read_u16(group, entry + 12)?;
        let (bytes, _) = pe::find_data(entries, frame_type, &format!("#{id}"), lang)
            .map(|data| (data.bytes.clone(), data.codepage))
            .ok_or_else(|| format!("Icon frame #{id} is missing from this group."))?;
        let first = read_u16(group, entry + 4)?;
        let second = read_u16(group, entry + 6)?;
        frames.push(Frame {
            width: group[entry],
            height: group[entry + 1],
            colors: group[entry + 2],
            planes: first,
            bit_count: second,
            bytes,
        });
    }
    let bytes = assemble_icon(&frames, cursor)?;
    Ok(ExportedResource {
        bytes,
        file_name: format!("{stem}.{}", if cursor { "cur" } else { "ico" }),
        note: if cursor {
            "Cursor group rebuilt as a .cur file.".into()
        } else {
            "Icon group rebuilt as a .ico file.".into()
        },
    })
}

fn single_image(bytes: &[u8], cursor: bool, stem: &str) -> Result<ExportedResource, String> {
    let Some((width, height, bit_count)) = image_dimensions(bytes) else {
        return Ok(raw(
            bytes,
            stem,
            "bin",
            "Could not read the image header; exported raw bytes.",
        ));
    };
    let frame = Frame {
        width: to_byte_dimension(width),
        height: to_byte_dimension(height),
        colors: 0,
        planes: if cursor { 0 } else { 1 },
        bit_count: if cursor { 0 } else { bit_count },
        bytes: bytes.to_vec(),
    };
    let bytes = assemble_icon(&[frame], cursor)?;
    Ok(ExportedResource {
        bytes,
        file_name: format!("{stem}.{}", if cursor { "cur" } else { "ico" }),
        note: if cursor {
            "Cursor frame wrapped in a .cur file.".into()
        } else {
            "Icon frame wrapped in a .ico file.".into()
        },
    })
}

fn image_dimensions(bytes: &[u8]) -> Option<(u32, u32, u16)> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") && bytes.len() >= 24 {
        let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return Some((width, height, 32));
    }
    if bytes.len() < 16 {
        return None;
    }
    let header = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if header < 12 || header > bytes.len() {
        return None;
    }
    let width = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]).unsigned_abs();
    let height = i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]).unsigned_abs() / 2;
    let bit_count = u16::from_le_bytes([bytes[14], bytes[15]]);
    Some((width, height, bit_count))
}

fn to_byte_dimension(value: u32) -> u8 {
    if value >= 256 {
        0
    } else {
        value as u8
    }
}

fn assemble_icon(frames: &[Frame], cursor: bool) -> Result<Vec<u8>, String> {
    if frames.is_empty() || frames.len() > u16::MAX as usize {
        return Err("An icon needs between 1 and 65535 frames.".into());
    }
    let directory = 6 + frames.len() * 16;
    let mut offset = directory;
    let mut out = Vec::with_capacity(
        directory
            + frames
                .iter()
                .map(|frame| frame.bytes.len())
                .sum::<usize>(),
    );
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(if cursor { 2u16 } else { 1u16 }).to_le_bytes());
    out.extend_from_slice(&(frames.len() as u16).to_le_bytes());
    for frame in frames {
        out.push(frame.width);
        out.push(frame.height);
        out.push(frame.colors);
        out.push(0);
        out.extend_from_slice(&frame.planes.to_le_bytes());
        out.extend_from_slice(&frame.bit_count.to_le_bytes());
        out.extend_from_slice(&(frame.bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += frame.bytes.len();
    }
    for frame in frames {
        out.extend_from_slice(&frame.bytes);
    }
    Ok(out)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, String> {
    bytes
        .get(offset..offset + 2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .ok_or_else(|| "The icon group is truncated.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::ResourceData;

    fn entry(name: ResName, bytes: Option<Vec<u8>>, children: Vec<ResourceEntry>) -> ResourceEntry {
        ResourceEntry {
            name,
            children,
            data: bytes.map(|bytes| ResourceData {
                bytes,
                codepage: 0,
                offset: 0,
            }),
        }
    }

    fn group(ids: &[u16]) -> Vec<u8> {
        let mut out = vec![0, 0, 1, 0];
        out.extend_from_slice(&(ids.len() as u16).to_le_bytes());
        for (index, id) in ids.iter().enumerate() {
            out.push(32);
            out.push(32);
            out.push(0);
            out.push(0);
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&32u16.to_le_bytes());
            out.extend_from_slice(&(16u32 + index as u32).to_le_bytes());
            out.extend_from_slice(&id.to_le_bytes());
        }
        out
    }

    fn dib() -> Vec<u8> {
        let mut dib = vec![0u8; 40];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&32i32.to_le_bytes());
        dib[8..12].copy_from_slice(&64i32.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib.extend_from_slice(&[0u8; 32]);
        dib
    }

    #[test]
    fn builds_a_valid_icon_group() {
        let frame = dib();
        // The group lookup expects type/name/lang nesting.
        let entries = vec![entry(
            ResName::Id(14),
            None,
            vec![entry(
                ResName::Id(1),
                None,
                vec![entry(ResName::Id(1033), Some(group(&[1, 2])), vec![])],
            )],
        ), entry(
            ResName::Id(3),
            None,
            vec![
                entry(
                    ResName::Id(1),
                    None,
                    vec![entry(ResName::Id(1033), Some(frame.clone()), vec![])],
                ),
                entry(
                    ResName::Id(2),
                    None,
                    vec![entry(ResName::Id(1033), Some(frame.clone()), vec![])],
                ),
            ],
        )];
        let exported = export_resource(&entries, "#14", "#1", 1033).expect("export");
        assert_eq!(exported.file_name, "1.ico");
        assert_eq!(&exported.bytes[..6], &[0, 0, 1, 0, 2, 0]);
        assert_eq!(exported.bytes[6], 32);
        assert_eq!(
            u16::from_le_bytes([exported.bytes[12], exported.bytes[13]]),
            32
        );
        let first_size = u32::from_le_bytes([
            exported.bytes[14],
            exported.bytes[15],
            exported.bytes[16],
            exported.bytes[17],
        ]) as usize;
        let first_offset = u32::from_le_bytes([
            exported.bytes[18],
            exported.bytes[19],
            exported.bytes[20],
            exported.bytes[21],
        ]) as usize;
        assert_eq!(first_size, frame.len());
        assert_eq!(first_offset, 6 + 2 * 16);
        assert_eq!(&exported.bytes[first_offset..first_offset + 4], &40u32.to_le_bytes());
    }

    #[test]
    fn bitmap_export_restores_the_file_header() {
        let dib = dib();
        let entries = vec![entry(
            ResName::Id(2),
            None,
            vec![entry(
                ResName::Id(7),
                None,
                vec![entry(ResName::Id(1033), Some(dib.clone()), vec![])],
            )],
        )];
        let exported = export_resource(&entries, "#2", "#7", 1033).expect("export");
        assert_eq!(exported.file_name, "7.bmp");
        assert_eq!(&exported.bytes[..2], b"BM");
        assert_eq!(
            u32::from_le_bytes([exported.bytes[2], exported.bytes[3], exported.bytes[4], exported.bytes[5]])
                as usize,
            14 + dib.len()
        );
        assert_eq!(exported.bytes[14..], dib);
    }

    #[test]
    fn text_resources_export_as_text() {
        let entries = vec![entry(
            ResName::Id(10),
            None,
            vec![entry(
                ResName::Id(9),
                None,
                vec![entry(
                    ResName::Id(1033),
                    Some(b"hello from rcdata\0".to_vec()),
                    vec![],
                )],
            )],
        )];
        let exported = export_resource(&entries, "#10", "#9", 1033).expect("export");
        assert_eq!(exported.file_name, "9.txt");
        assert_eq!(exported.bytes, b"hello from rcdata");
    }
}
