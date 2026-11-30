use crate::pe;
use std::path::{Path, PathBuf};

const MAX_BULK_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_BULK_FILES: usize = 20_000;

#[derive(Clone, Debug)]
pub struct BulkFileResult {
    pub path: PathBuf,
    pub matches: usize,
    pub replaced: usize,
    pub backup: Option<PathBuf>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct BulkReplaceReport {
    pub files_scanned: usize,
    pub files_matched: usize,
    pub files_changed: usize,
    pub total_matches: usize,
    pub results: Vec<BulkFileResult>,
    pub truncated: bool,
}

/// Collect files below `root`, optionally recursive, filtered by extension.
/// Filters are matched case-insensitively and may be written with or without a
/// leading dot (`exe`, `.dll`, `*.sys`).
pub fn collect_files(
    root: &Path,
    recursive: bool,
    filters: &[String],
    limit: usize,
) -> Result<Vec<PathBuf>, String> {
    let limit = limit.clamp(1, MAX_BULK_FILES);
    let filters: Vec<String> = filters
        .iter()
        .map(|filter| {
            filter
                .trim()
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .to_ascii_lowercase()
        })
        .filter(|filter| !filter.is_empty())
        .collect();
    if !root.is_dir() {
        return Err(format!("{} is not a folder.", root.display()));
    }
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|error| format!("Could not read {}: {error}", dir.display()))?;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => continue,
            };
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(_) => continue,
            };
            if file_type.is_dir() {
                if recursive && depth < 32 {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            if is_backup_name(&path) {
                continue;
            }
            if !filters.is_empty() {
                let extension = path
                    .extension()
                    .map(|value| value.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                if !filters.iter().any(|filter| *filter == extension) {
                    continue;
                }
            }
            out.push(path);
            if out.len() >= limit {
                out.sort();
                return Ok(out);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn is_backup_name(path: &Path) -> bool {
    let Some(stem) = path.file_stem() else {
        return false;
    };
    let stem = stem.to_string_lossy().to_ascii_lowercase();
    if stem.ends_with("_original") {
        return true;
    }
    match stem.rsplit_once("_original_") {
        Some((_, suffix)) => !suffix.is_empty() && suffix.chars().all(|ch| ch.is_ascii_digit()),
        None => false,
    }
}

/// Replace every non-overlapping occurrence of `find` in each file. A backup
/// named `<stem>_original<ext>` is created before the first write to a file.
/// Dry runs only count matches and never touch the disk.
pub fn bulk_replace(files: &[PathBuf], find: &[u8], replace: &[u8], dry_run: bool) -> BulkReplaceReport {
    let mut report = BulkReplaceReport {
        files_scanned: files.len(),
        truncated: files.len() > MAX_BULK_FILES,
        ..BulkReplaceReport::default()
    };
    if find.is_empty() {
        return report;
    }
    for path in files.iter().take(MAX_BULK_FILES) {
        let mut result = BulkFileResult {
            path: path.clone(),
            matches: 0,
            replaced: 0,
            backup: None,
            error: None,
        };
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                result.error = Some(format!("Could not read metadata: {error}"));
                report.results.push(result);
                continue;
            }
        };
        if !metadata.is_file() {
            continue;
        }
        if metadata.len() > MAX_BULK_FILE_BYTES {
            result.error = Some("File is larger than 1 GB.".into());
            report.results.push(result);
            continue;
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                result.error = Some(format!("Could not read: {error}"));
                report.results.push(result);
                continue;
            }
        };
        let matches = count_matches(&data, find);
        if matches == 0 {
            continue;
        }
        result.matches = matches;
        report.files_matched += 1;
        report.total_matches += matches;
        if find.len() != replace.len()
            && let Ok(layout) = pe::PeLayout::parse(&data)
        {
            let overlay = layout.overlay_offset();
            let mut index = 0;
            while index + find.len() <= data.len() {
                if &data[index..index + find.len()] == find {
                    if index < overlay {
                        result.error = Some(format!(
                            "A match at 0x{index:X} is inside the executable image. A different-length replacement there would shift the PE sections and break the program."
                        ));
                        break;
                    }
                    index += find.len();
                } else {
                    index += 1;
                }
            }
            if result.error.is_some() {
                report.results.push(result);
                continue;
            }
        }
        if dry_run || find == replace {
            report.results.push(result);
            continue;
        }
        let backup = match ensure_backup(path) {
            Ok(backup) => backup,
            Err(error) => {
                result.error = Some(error);
                report.results.push(result);
                continue;
            }
        };
        result.backup = Some(backup);
        let replaced = replace_all(&data, find, replace);
        if let Err(error) = std::fs::write(path, &replaced) {
            result.error = Some(format!("Could not write: {error}"));
            report.results.push(result);
            continue;
        }
        result.replaced = matches;
        report.files_changed += 1;
        report.results.push(result);
    }
    report
}

pub fn count_matches(data: &[u8], find: &[u8]) -> usize {
    if find.is_empty() || find.len() > data.len() {
        return 0;
    }
    let mut count = 0;
    let mut index = 0;
    while index + find.len() <= data.len() {
        if &data[index..index + find.len()] == find {
            count += 1;
            index += find.len();
        } else {
            index += 1;
        }
    }
    count
}

fn replace_all(data: &[u8], find: &[u8], replace: &[u8]) -> Vec<u8> {
    if find.is_empty() {
        return data.to_vec();
    }
    let matches = count_matches(data, find);
    let mut out = Vec::with_capacity(
        data.len() + matches.saturating_mul(replace.len().saturating_sub(find.len())),
    );
    let mut index = 0;
    while index < data.len() {
        if index + find.len() <= data.len() && &data[index..index + find.len()] == find {
            out.extend_from_slice(replace);
            index += find.len();
        } else {
            out.push(data[index]);
            index += 1;
        }
    }
    out
}

fn ensure_backup(path: &Path) -> Result<PathBuf, String> {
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
        if candidate.exists() {
            continue;
        }
        std::fs::copy(path, &candidate)
            .map_err(|error| format!("Could not create backup {}: {error}", candidate.display()))?;
        return Ok(candidate);
    }
    unreachable!("backup suffix space exhausted")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "outcrop-bulk-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn replaces_and_backs_up_each_file_once() {
        let dir = temp_dir("replace");
        let first = dir.join("first.exe");
        let second = dir.join("second.bin");
        std::fs::write(&first, b"AAAA----AAAA").unwrap();
        std::fs::write(&second, b"no match here").unwrap();
        let files = vec![first.clone(), second.clone()];
        let report = bulk_replace(&files, b"AAAA", b"BB", false);
        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.files_matched, 1);
        assert_eq!(report.files_changed, 1);
        assert_eq!(report.total_matches, 2);
        assert_eq!(std::fs::read(&first).unwrap(), b"BB----BB");
        assert_eq!(std::fs::read(&second).unwrap(), b"no match here");
        assert!(dir.join("first_original.exe").is_file());
        assert!(!dir.join("first_original_2.exe").exists());
        assert!(!dir.join("second_original.bin").exists());

        let again = bulk_replace(&files, b"BB", b"CC", false);
        assert_eq!(again.files_changed, 1);
        assert!(dir.join("first_original_2.exe").is_file());
        assert_eq!(std::fs::read(&first).unwrap(), b"CC----CC");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dry_run_never_writes() {
        let dir = temp_dir("dry");
        let file = dir.join("sample.bin");
        std::fs::write(&file, [1u8, 2, 3, 1, 2, 3]).unwrap();
        let report = bulk_replace(&[file.clone()], &[1, 2, 3], &[9], true);
        assert_eq!(report.total_matches, 2);
        assert_eq!(report.files_changed, 0);
        assert_eq!(std::fs::read(&file).unwrap(), [1u8, 2, 3, 1, 2, 3]);
        assert!(!dir.join("sample_original.bin").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn collects_by_extension_and_skips_backups() {
        let dir = temp_dir("collect");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("one.exe"), b"x").unwrap();
        std::fs::write(dir.join("two.dll"), b"x").unwrap();
        std::fs::write(dir.join("one_original.exe"), b"x").unwrap();
        std::fs::write(dir.join("one_original_2.exe"), b"x").unwrap();
        std::fs::write(dir.join("sub/three.exe"), b"x").unwrap();
        let flat = collect_files(&dir, false, &["exe".into()], 100).unwrap();
        assert_eq!(flat.len(), 1);
        assert!(flat[0].ends_with("one.exe"));
        let deep = collect_files(&dir, true, &["exe".into(), ".dll".into()], 100).unwrap();
        assert_eq!(deep.len(), 3);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn count_matches_is_non_overlapping() {
        assert_eq!(count_matches(b"aaaaa", b"aa"), 2);
        assert_eq!(count_matches(b"abc", b"abcd"), 0);
        assert_eq!(count_matches(b"", b"a"), 0);
    }

    #[test]
    fn refuses_length_changing_replacements_inside_a_pe_image() {
        let dir = temp_dir("pe-guard");
        let file = dir.join("sample.exe");
        let original = crate::pe::test_pe(false);
        std::fs::write(&file, &original).unwrap();

        let report = bulk_replace(&[file.clone()], b"MARK", b"X", false);
        assert_eq!(report.files_matched, 1);
        assert_eq!(report.files_changed, 0);
        let result = &report.results[0];
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("executable image")
        );
        assert_eq!(std::fs::read(&file).unwrap(), original);
        assert!(!dir.join("sample_original.exe").exists());

        let report = bulk_replace(&[file.clone()], b"MARK", b"DONE", false);
        assert_eq!(report.files_changed, 1);
        assert_eq!(&std::fs::read(&file).unwrap()[0x210..0x214], b"DONE");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
