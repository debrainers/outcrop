#[derive(Debug, Clone)]
pub struct FileInfo {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub dirty: bool,
    pub is_pe: bool,
    pub kind: String,
    pub magic: String,
    pub hex_edited: bool,
    pub resources_dirty: bool,
    pub undo_depth: usize,
    pub redo_depth: usize,
}

#[derive(Debug, Clone)]
pub struct ResourceTree {
    pub nodes: Vec<ResourceNode>,
    pub count: usize,
    pub dirty: bool,
}

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub characteristics: u32,
    pub flags: Vec<String>,
    pub entropy: f32,
}

#[derive(Debug, Clone)]
pub struct ImportGroup {
    pub library: String,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ExportInfo {
    pub name: String,
    pub rva: u64,
    pub offset: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct DataDirInfo {
    pub index: usize,
    pub name: String,
    pub rva: u64,
    pub size: u64,
    pub offset: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ResourceNode {
    pub key: String,
    pub label: String,
    pub name_kind: String,
    pub id: Option<u32>,
    pub name: Option<String>,
    pub lang: Option<u32>,
    pub size: Option<u64>,
    pub codepage: Option<u32>,
    pub children: Vec<ResourceNode>,
}

#[derive(Debug, Clone)]
pub struct DetectionField {
    pub label: String,
    pub value: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct DetectionReport {
    pub fields: Vec<DetectionField>,
}

#[derive(Debug, Clone)]
pub struct PeSummary {
    pub format: String,
    pub machine: String,
    pub subsystem: String,
    pub timestamp: u32,
    pub image_base: u64,
    pub entry_point: u64,
    pub image_size: u64,
    pub headers_size: u64,
    pub checksum: u32,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportGroup>,
    pub exports: Vec<ExportInfo>,
    pub data_directories: Vec<DataDirInfo>,
    pub resources: Vec<ResourceNode>,
    pub resource_count: usize,
    pub resource_error: Option<String>,
    pub has_signature: bool,
    pub is_dll: bool,
    pub is_dotnet: bool,
}

#[derive(Debug, Clone)]
pub struct ResourcePreview {
    pub kind: String,
    pub label: String,
    pub text: Option<String>,
    pub data_url: Option<String>,
    pub hex: String,
    pub size: u64,
    pub codepage: u32,
    pub note: Option<String>,
    pub fields: Vec<ResourceField>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceField {
    pub key: String,
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct HashInfo {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub crc32: String,
}

#[derive(Debug, Clone)]
pub struct SearchOptions {
    pub query: String,
    pub mode: String,
    pub case_sensitive: bool,
    pub text_only: bool,
    pub start: u64,
    pub limit: usize,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            query: String::new(),
            mode: "text".into(),
            case_sensitive: false,
            text_only: false,
            start: 0,
            limit: 5000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SearchResult {
    pub hits: Vec<u64>,
    /// Byte length of each hit, in the same order as `hits`.
    pub hit_lengths: Vec<usize>,
    /// Encoding that produced each hit: `text`, `utf16`, `ansi`, or `hex`.
    pub hit_encodings: Vec<String>,
    pub truncated: bool,
    pub scanned: u64,
    pub pattern_len: usize,
}

#[derive(Debug, Clone)]
pub struct DiffHunk {
    pub offset: u64,
    pub old: String,
    pub new: String,
}

#[derive(Debug, Clone)]
pub struct DiffResult {
    pub identical: bool,
    pub original_size: u64,
    pub modified_size: u64,
    pub changed_bytes: u64,
    pub hunks: Vec<DiffHunk>,
    pub truncated: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PatchResult {
    pub out_path: String,
    pub size: u64,
    pub records: usize,
    pub changed_bytes: u64,
    pub format: String,
    pub note: Option<String>,
}
