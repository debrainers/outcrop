use crate::model::{DiffHunk, DiffResult};

const GAP_TOLERANCE: usize = 6;
const MAX_RECORD: usize = 0x8000;
const IPS24_LIMIT: usize = 0x100_0000;
const MAX_PATCH_OUTPUT: usize = 1024 * 1024 * 1024;
const MAX_HUNKS: usize = 400;

pub struct Patch {
    pub bytes: Vec<u8>,
    pub records: usize,
    pub changed_bytes: u64,
    pub format: &'static str,
    pub note: Option<String>,
}

pub struct AppliedPatch {
    pub data: Vec<u8>,
    pub records: usize,
    pub changed_bytes: u64,
    pub format: &'static str,
}

pub fn diff_runs(original: &[u8], modified: &[u8]) -> Vec<(usize, usize)> {
    let total = original.len().max(modified.len());
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut start: Option<usize> = None;
    let mut last_diff = 0usize;
    for index in 0..total {
        let differs = match (original.get(index), modified.get(index)) {
            (Some(a), Some(b)) => a != b,
            (None, Some(_)) => true,
            _ => false,
        };
        if differs {
            if start.is_none() {
                start = Some(index);
            }
            last_diff = index;
        } else if let Some(run_start) = start
            && index - last_diff > GAP_TOLERANCE
        {
            runs.push((run_start, last_diff + 1));
            start = None;
        }
    }
    if let Some(run_start) = start {
        runs.push((run_start, last_diff + 1));
    }
    runs
}

pub fn create_patch(original: &[u8], modified: &[u8]) -> Result<Patch, String> {
    let runs = diff_runs(original, modified);
    if runs.is_empty() {
        if original == modified {
            return Err("These files are byte-identical. There is nothing to patch.".into());
        }
        return Err(
            "The modified file only drops trailing bytes. IPS patches cannot express truncation, so Outcrop will not create a patch that silently leaves extra data behind."
                .into(),
        );
    }

    let needs_ips32 = runs.last().map(|(_, end)| *end > IPS24_LIMIT).unwrap_or(false);
    let format = if needs_ips32 { "IPS32" } else { "IPS" };
    let mut out = Vec::new();
    out.extend_from_slice(if needs_ips32 { b"IPS32" } else { b"PATCH" });
    let mut records = 0usize;
    let mut changed_bytes = 0u64;

    for (start, end) in &runs {
        changed_bytes += (end - start) as u64;
        let mut cursor = *start;
        while cursor < *end {
            let len = (*end - cursor).min(MAX_RECORD);
            let chunk = &modified[cursor..cursor + len];
            let rle = len >= 9 && chunk.iter().all(|byte| *byte == chunk[0]);
            if needs_ips32 {
                out.extend_from_slice(&(cursor as u32).to_be_bytes());
            } else {
                out.extend_from_slice(&(cursor as u32).to_be_bytes()[1..]);
            }
            if rle {
                out.extend_from_slice(&0u16.to_be_bytes());
                if needs_ips32 {
                    out.extend_from_slice(&(len as u32).to_be_bytes());
                } else {
                    out.extend_from_slice(&(len as u16).to_be_bytes());
                }
                out.push(chunk[0]);
            } else {
                out.extend_from_slice(&(len as u16).to_be_bytes());
                out.extend_from_slice(chunk);
            }
            records += 1;
            cursor += len;
        }
    }
    out.extend_from_slice(if needs_ips32 { b"EEOF" } else { b"EOF" });

    let note = if modified.len() < original.len() {
        Some(format!(
            "The modified file is {} byte{} shorter. IPS cannot truncate, so applying this patch keeps that trailing data on the target.",
            original.len() - modified.len(),
            if original.len() - modified.len() == 1 { "" } else { "s" }
        ))
    } else {
        None
    };

    Ok(Patch {
        bytes: out,
        records,
        changed_bytes,
        format,
        note,
    })
}

pub fn apply_patch(patch: &[u8], target: &[u8]) -> Result<AppliedPatch, String> {
    let (format, mut pos) = if patch.starts_with(b"PATCH") {
        ("IPS", 5usize)
    } else if patch.starts_with(b"IPS32") {
        ("IPS32", 5usize)
    } else {
        return Err("That file is not an IPS patch (missing PATCH or IPS32 header).".into());
    };
    let ips32 = format == "IPS32";
    if target.len() > MAX_PATCH_OUTPUT {
        return Err("Target is too large to patch in memory.".into());
    }
    let mut output = target.to_vec();
    let mut records = 0usize;
    let mut changed_bytes = 0u64;

    loop {
        if pos >= patch.len() {
            return Err("Patch ended without an EOF marker; it may be truncated.".into());
        }
        if patch[pos..].starts_with(if ips32 { b"EEOF" } else { b"EOF" })
            || (ips32 && patch[pos..].starts_with(b"EOF"))
        {
            pos += if patch[pos..].starts_with(b"EEOF") { 4 } else { 3 };
            break;
        }

        let offset_len = if ips32 { 4 } else { 3 };
        if pos + offset_len + 2 > patch.len() {
            return Err("Patch record is truncated.".into());
        }
        let offset = if ips32 {
            let value = u32::from_be_bytes([patch[pos], patch[pos + 1], patch[pos + 2], patch[pos + 3]]);
            pos += 4;
            value as usize
        } else {
            let value =
                ((patch[pos] as usize) << 16) | ((patch[pos + 1] as usize) << 8) | patch[pos + 2] as usize;
            pos += 3;
            value
        };
        let size = u16::from_be_bytes([patch[pos], patch[pos + 1]]) as usize;
        pos += 2;

        let data: Vec<u8>;
        if size == 0 {
            let count_len = if ips32 { 4 } else { 2 };
            if pos + count_len + 1 > patch.len() {
                return Err("RLE record is truncated.".into());
            }
            let count = if ips32 {
                let value = u32::from_be_bytes([
                    patch[pos],
                    patch[pos + 1],
                    patch[pos + 2],
                    patch[pos + 3],
                ]) as usize;
                pos += 4;
                value
            } else {
                let value = u16::from_be_bytes([patch[pos], patch[pos + 1]]) as usize;
                pos += 2;
                value
            };
            let byte = patch[pos];
            pos += 1;
            data = vec![byte; count];
        } else {
            if pos + size > patch.len() {
                return Err("Patch record payload is truncated.".into());
            }
            data = patch[pos..pos + size].to_vec();
            pos += size;
        }

        let end = offset
            .checked_add(data.len())
            .ok_or_else(|| "Patch offset overflow.".to_string())?;
        if end > MAX_PATCH_OUTPUT {
            return Err("Patch writes past Outcrop's 1 GB in-memory limit.".into());
        }
        if end > output.len() {
            output.resize(end, 0);
        }
        output[offset..end].copy_from_slice(&data);
        records += 1;
        changed_bytes += data.len() as u64;
        if records > 5_000_000 {
            return Err("Patch has an unreasonable number of records.".into());
        }
    }

    if pos != patch.len() {
        return Err("Patch has unexpected data after the EOF marker.".into());
    }

    Ok(AppliedPatch {
        data: output,
        records,
        changed_bytes,
        format,
    })
}

pub fn diff(original: &[u8], modified: &[u8]) -> DiffResult {
    let runs = diff_runs(original, modified);
    let changed_bytes: u64 = runs.iter().map(|(start, end)| (end - start) as u64).sum();
    let hunks = runs
        .iter()
        .take(MAX_HUNKS)
        .map(|(start, end)| DiffHunk {
            offset: *start as u64,
            old: hex_excerpt(original, *start, *end),
            new: hex_excerpt(modified, *start, *end),
        })
        .collect();
    let truncated = runs.len() > MAX_HUNKS;
    let mut note = None;
    if original.len() != modified.len() {
        note = Some(format!(
            "Sizes differ: original {} bytes, modified {} bytes.",
            original.len(),
            modified.len()
        ));
    }
    if truncated {
        note = Some(format!(
            "{} change groups found; showing the first {MAX_HUNKS}.",
            runs.len()
        ));
    }
    DiffResult {
        identical: original == modified,
        original_size: original.len() as u64,
        modified_size: modified.len() as u64,
        changed_bytes,
        hunks,
        truncated,
        note,
    }
}

fn hex_excerpt(bytes: &[u8], start: usize, end: usize) -> String {
    const LIMIT: usize = 32;
    if start >= bytes.len() {
        return String::new();
    }
    let stop = end.min(bytes.len()).min(start + LIMIT);
    let mut out = String::new();
    for (index, byte) in bytes[start..stop].iter().enumerate() {
        if index > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{byte:02X}"));
    }
    if end > start + LIMIT {
        out.push_str(" …");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_merge_close_changes() {
        let mut original = vec![0u8; 40];
        let mut modified = original.clone();
        modified[5] = 1;
        modified[7] = 2;
        modified[20] = 3;
        let runs = diff_runs(&original, &modified);
        assert_eq!(runs, vec![(5, 8), (20, 21)]);
        original[5] = 1;
    }

    #[test]
    fn round_trip_ips() {
        let original: Vec<u8> = (0..500u32).map(|i| (i % 251) as u8).collect();
        let mut modified = original.clone();
        modified[10] = 0xEE;
        modified[11] = 0xEE;
        modified[300] = 0x11;
        modified.extend_from_slice(b"appended!");
        let patch = create_patch(&original, &modified).expect("patch");
        assert_eq!(patch.format, "IPS");
        let applied = apply_patch(&patch.bytes, &original).expect("apply");
        assert_eq!(applied.data, modified);
        assert_eq!(applied.changed_bytes, patch.changed_bytes);
    }

    #[test]
    fn rle_record_round_trip() {
        let original = vec![0u8; 4096];
        let modified = vec![0xAAu8; 4096];
        let patch = create_patch(&original, &modified).expect("patch");
        assert!(patch.bytes.len() < 64, "expected RLE compression");
        let applied = apply_patch(&patch.bytes, &original).expect("apply");
        assert_eq!(applied.data, modified);
    }

    #[test]
    fn ips32_round_trip() {
        let mut original = vec![0u8; IPS24_LIMIT + 512];
        original[IPS24_LIMIT + 128] = 1;
        let mut modified = original.clone();
        modified[IPS24_LIMIT + 128] = 9;
        let patch = create_patch(&original, &modified).expect("patch");
        assert_eq!(patch.format, "IPS32");
        let applied = apply_patch(&patch.bytes, &original).expect("apply");
        assert_eq!(applied.data, modified);
    }

    #[test]
    fn truncated_patch_is_rejected() {
        assert!(apply_patch(b"PATCH\x00\x00\x01\x00\x02A", b"hello").is_err());
        assert!(apply_patch(b"nonsense", b"hello").is_err());
        assert!(apply_patch(b"PATCH\x00\x00\x01\x00\x01X", b"hello").is_err());
    }

    #[test]
    fn rejects_identical_and_truncation_only() {
        assert!(create_patch(b"abc", b"abc").is_err());
        assert!(create_patch(b"abcdef", b"abc").is_err());
    }

    #[test]
    fn diff_reports_hunks() {
        let result = diff(b"abcdef", b"abXdef");
        assert!(!result.identical);
        assert_eq!(result.changed_bytes, 1);
        assert_eq!(result.hunks.len(), 1);
        assert_eq!(result.hunks[0].offset, 2);
        assert_eq!(result.hunks[0].old, "63");
        assert_eq!(result.hunks[0].new, "58");
    }

    #[test]
    fn zero_length_records_are_harmless() {
        let patch = b"PATCH\x00\x00\x01\x00\x00\x00\x00\x00EOF";
        let applied = apply_patch(patch, b"hi").expect("apply");
        assert_eq!(applied.data, b"hi");
    }
}
