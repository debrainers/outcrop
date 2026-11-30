//! Useful-text extraction ("strings").
//!
//! Binary files are full of human-readable runs that never show up in a
//! normal text preview because they are surrounded by machine data. This
//! scanner finds three common shapes:
//!
//! * printable ASCII / UTF-8 runs (labels, paths, URLs, messages)
//! * UTF-16LE runs (Win32 wide strings and most localized resources)
//!
//! The results keep their file offset and byte length, so the UI can jump
//! straight back to the hex view.

#[derive(Debug, Clone)]
pub struct StringScanOptions {
    pub min_length: usize,
    pub ascii: bool,
    pub utf16: bool,
    pub limit: usize,
}

impl Default for StringScanOptions {
    fn default() -> Self {
        Self {
            min_length: 4,
            ascii: true,
            utf16: true,
            limit: 20_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedString {
    pub offset: u64,
    pub size: u64,
    pub text: String,
    pub encoding: &'static str,
}

/// Encode replacement text the same way the scanned run was stored.
/// ASCII and UTF-8 runs both use UTF-8 bytes; UTF-16LE runs stay wide.
pub fn encode_string(text: &str, encoding: &str) -> Vec<u8> {
    if encoding.eq_ignore_ascii_case("UTF-16LE") {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    } else {
        text.as_bytes().to_vec()
    }
}

pub fn extract_strings(data: &[u8], options: &StringScanOptions) -> Vec<ExtractedString> {
    let min_length = options.min_length.max(1);
    let limit = options.limit.max(1);
    let mut out = Vec::new();
    let mut index = 0usize;

    while index < data.len() && out.len() < limit {
        if options.utf16 {
            let (text, bytes) = utf16_run(data, index);
            if bytes > 0 {
                if text.chars().count() >= min_length && has_useful_char(&text) {
                    out.push(ExtractedString {
                        offset: index as u64,
                        size: bytes as u64,
                        text,
                        encoding: "UTF-16LE",
                    });
                }
                index += bytes;
                continue;
            }
        }

        if options.ascii {
            let (text, bytes, wide) = text_run(data, index);
            if bytes > 0 {
                if text.chars().count() >= min_length && has_useful_char(&text) {
                    out.push(ExtractedString {
                        offset: index as u64,
                        size: bytes as u64,
                        text,
                        encoding: if wide { "UTF-8" } else { "ASCII" },
                    });
                }
                index += bytes;
                continue;
            }
        }

        index += 1;
    }

    out
}

fn utf16_run(data: &[u8], start: usize) -> (String, usize) {
    if start + 1 >= data.len() {
        return (String::new(), 0);
    }
    // A wide run glued to the tail of an ASCII run usually means we are
    // looking at the ASCII terminator plus the next string, not a real wide
    // string. Requiring a clean boundary keeps "label\0wide" from becoming
    // "hwide".
    if start > 0 && (0x20..=0x7E).contains(&data[start - 1]) {
        return (String::new(), 0);
    }
    // Only ASCII-range wide strings are detected. Treating every pair of
    // bytes as a UTF-16 code unit turns ordinary ASCII into CJK-looking
    // garbage, so the high byte must be zero.
    let mut text = String::new();
    let mut index = start;
    while index + 1 < data.len() {
        let low = data[index];
        let high = data[index + 1];
        if high != 0 || !(0x20..=0x7E).contains(&low) {
            break;
        }
        text.push(low as char);
        index += 2;
    }
    let text = text.trim_end().to_string();
    (text, index - start)
}

fn text_run(data: &[u8], start: usize) -> (String, usize, bool) {
    let mut text = String::new();
    let mut index = start;
    let mut wide = false;
    while index < data.len() {
        let byte = data[index];
        if (0x20..=0x7E).contains(&byte) {
            text.push(byte as char);
            index += 1;
            continue;
        }
        if byte >= 0x80 {
            if let Some((ch, len)) = next_utf8_char(data, index) {
                if ch.is_control() {
                    break;
                }
                wide = true;
                text.push(ch);
                index += len;
                continue;
            }
        }
        break;
    }
    let text = text.trim_end().to_string();
    (text, index - start, wide)
}

fn next_utf8_char(data: &[u8], index: usize) -> Option<(char, usize)> {
    let byte = data[index];
    let len = if byte & 0xE0 == 0xC0 {
        2
    } else if byte & 0xF0 == 0xE0 {
        3
    } else if byte & 0xF8 == 0xF0 {
        4
    } else {
        return None;
    };
    let slice = data.get(index..index + len)?;
    let text = std::str::from_utf8(slice).ok()?;
    let ch = text.chars().next()?;
    Some((ch, len))
}

fn has_useful_char(text: &str) -> bool {
    text.chars().any(|ch| ch.is_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(min_length: usize) -> StringScanOptions {
        StringScanOptions {
            min_length,
            ..StringScanOptions::default()
        }
    }

    #[test]
    fn finds_ascii_utf8_and_utf16_runs() {
        let mut data = vec![0u8, 1, 2];
        data.extend_from_slice(b"Hello, world!");
        data.push(0);
        data.extend_from_slice("café".as_bytes());
        data.push(0);
        let wide: Vec<u8> = "Wide string"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        data.extend_from_slice(&wide);
        data.push(0);

        let found = extract_strings(&data, &options(4));
        assert_eq!(
            found
                .iter()
                .map(|item| (item.offset, item.text.as_str(), item.encoding))
                .collect::<Vec<_>>(),
            vec![
                (3, "Hello, world!", "ASCII"),
                (17, "café", "UTF-8"),
                (23, "Wide string", "UTF-16LE"),
            ]
        );
        assert_eq!(found[0].size, 13);
        assert_eq!(found[2].size, 22);
    }

    #[test]
    fn respects_minimum_length_and_encoding_switches() {
        let mut data = Vec::new();
        data.extend_from_slice(b"abc\0");
        data.extend_from_slice(b"long enough\0");
        let wide: Vec<u8> = "wide".encode_utf16().flat_map(u16::to_le_bytes).collect();
        data.extend_from_slice(&wide);
        data.push(0);

        let short = extract_strings(&data, &options(4));
        assert_eq!(
            short.iter().map(|item| item.text.as_str()).collect::<Vec<_>>(),
            vec!["long enough", "wide"]
        );

        let ascii_only = extract_strings(
            &data,
            &StringScanOptions {
                utf16: false,
                ..options(4)
            },
        );
        assert_eq!(
            ascii_only
                .iter()
                .map(|item| item.text.as_str())
                .collect::<Vec<_>>(),
            vec!["long enough"]
        );

        let utf16_only = extract_strings(
            &data,
            &StringScanOptions {
                ascii: false,
                ..options(4)
            },
        );
        assert_eq!(
            utf16_only
                .iter()
                .map(|item| item.text.as_str())
                .collect::<Vec<_>>(),
            vec!["wide"]
        );
    }

    #[test]
    fn encodes_replacements_like_the_scanned_run() {
        assert_eq!(encode_string("Aé", "ASCII"), vec![0x41, 0xC3, 0xA9]);
        assert_eq!(encode_string("Aé", "UTF-8"), vec![0x41, 0xC3, 0xA9]);
        assert_eq!(encode_string("Ab", "UTF-16LE"), vec![0x41, 0x00, 0x62, 0x00]);
        assert_eq!(
            encode_string("😀", "UTF-16LE"),
            vec![0x3D, 0xD8, 0x00, 0xDE]
        );
    }

    #[test]
    fn ignores_punctuation_only_runs_and_stops_at_the_limit() {
        let mut data = b"---...---".to_vec();
        data.extend_from_slice(b"\0alpha\0beta\0gamma\0");
        let found = extract_strings(
            &data,
            &StringScanOptions {
                limit: 2,
                ..options(3)
            },
        );
        assert_eq!(
            found.iter().map(|item| item.text.as_str()).collect::<Vec<_>>(),
            vec!["alpha", "beta"]
        );
    }

    #[test]
    #[ignore = "set OUTCROP_TEST_PE to a real executable to scan it"]
    fn scans_a_real_pe() {
        let path = std::env::var("OUTCROP_TEST_PE").expect("OUTCROP_TEST_PE");
        let data = std::fs::read(&path).expect("read PE");
        let found = extract_strings(&data, &StringScanOptions::default());
        assert!(!found.is_empty());
        assert!(found.iter().any(|item| item.encoding == "ASCII"));
        println!("{path}: {} runs", found.len());
    }
}
