mod bulk;
mod detect;
mod export;
mod ips;
mod model;
mod pe;
mod preview;
mod session;
mod strings;

pub use bulk::{BulkFileResult, BulkReplaceReport, bulk_replace, collect_files, count_matches};
pub use detect::detect;
pub use export::{ExportedResource, export_resource};
pub use model::*;
pub use session::{
    Edit, MAX_FILE_BYTES, Session, apply_ips, create_ips, diff_paths, read_file, sniff,
};
pub use strings::{ExtractedString, StringScanOptions, encode_string, extract_strings};
