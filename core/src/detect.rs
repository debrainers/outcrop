//! Lightweight file and toolchain detection. This is intentionally a small
//! signature set, not a full packer database. Each result names the evidence
//! that matched so a wrong guess is easy to spot.

use crate::model::{DetectionField, DetectionReport, PeSummary};
use memchr::memmem;

const SEARCH_HEAD: usize = 4 * 1024 * 1024;
const SEARCH_TAIL: usize = 512 * 1024;

pub fn detect(data: &[u8], summary: Option<&PeSummary>) -> DetectionReport {
    let mut fields = Vec::new();
    let mut notes = Vec::new();

    let mut type_detail = String::new();
    let type_value = match summary {
        Some(pe) => {
            type_detail = format!(
                "{} subsystem, {} sections",
                pe.subsystem,
                pe.sections.len()
            );
            format!(
                "{} {} · {}",
                pe.format,
                if pe.is_dll { "DLL" } else { "executable" },
                pe.machine
            )
        }
        None => generic_type(data),
    };
    fields.push(field("Type", type_value, type_detail));

    let section_names = summary
        .map(|pe| {
            pe.sections
                .iter()
                .map(|section| section.name.to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let (packer, packer_detail) = detect_packer(data, &section_names);
    fields.push(field("Packer", packer.clone(), packer_detail));

    if let Some(pe) = summary {
        let (toolchain, detail) = detect_toolchain(data, pe);
        fields.push(field("Toolchain", toolchain, detail));

        let (installer, detail) = detect_installer(data);
        fields.push(field("Installer", installer, detail));

        let (runtime, detail) = detect_runtime(data, pe);
        fields.push(field("Runtime", runtime, detail));

        fields.push(field(
            "Signature",
            if pe.has_signature {
                "Authenticode".to_string()
            } else {
                "None".to_string()
            },
            if pe.has_signature {
                "Certificate table is present".to_string()
            } else {
                "No certificate table".to_string()
            },
        ));

        let overlay = overlay_size(data, pe);
        fields.push(field(
            "Overlay",
            if overlay == 0 {
                "None".to_string()
            } else {
                human_size(overlay)
            },
            if overlay == 0 {
                String::new()
            } else {
                format!("Appended after the last section at 0x{:08X}", data.len() as u64 - overlay)
            },
        ));

        let hot = pe
            .sections
            .iter()
            .filter(|section| section.entropy >= 7.2)
            .map(|section| section.name.as_str())
            .collect::<Vec<_>>();
        let average = if pe.sections.is_empty() {
            0.0
        } else {
            pe.sections.iter().map(|section| section.entropy).sum::<f32>()
                / pe.sections.len() as f32
        };
        fields.push(field(
            "Entropy",
            format!("{average:.2} average"),
            if hot.is_empty() {
                "No section above 7.2".to_string()
            } else {
                format!("Above 7.2: {}", hot.join(", "))
            },
        ));

        if !hot.is_empty() && packer.starts_with("None") {
            notes.push(format!(
                "High entropy in {} without a known packer. Compression or encryption is possible.",
                hot.join(", ")
            ));
        }
    } else {
        let (installer, detail) = detect_installer(data);
        fields.push(field("Installer", installer, detail));
        fields.push(field(
            "Signature",
            "Not a PE".to_string(),
            "Signature checks apply to PE files".to_string(),
        ));
        notes.push("Not a PE file. These results come from file headers and markers only.".into());
    }

    if !notes.is_empty() {
        fields.push(field("Notes", notes.join(" "), String::new()));
    }

    DetectionReport { fields }
}

fn field(label: &str, value: String, detail: String) -> DetectionField {
    DetectionField {
        label: label.to_string(),
        value,
        detail,
    }
}

fn detect_toolchain(data: &[u8], pe: &PeSummary) -> (String, String) {
    if pe.is_dotnet {
        return (
            "Microsoft .NET".into(),
            "CLR runtime data directory".into(),
        );
    }

    let imports = pe
        .imports
        .iter()
        .flat_map(|group| std::iter::once(group.library.as_str()).chain(group.functions.iter().map(String::as_str)))
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    if has(data, b"rustc")
        || has(data, b"rust_begin_unwind")
        || has(data, b"core::panicking")
        || has(data, b"RUST_BACKTRACE")
        || imports.contains("rust")
    {
        return ("Rust".into(), "rustc or panic strings".into());
    }
    if has(data, b"Go build ID")
        || has(data, b"runtime.main")
        || pe.sections.iter().any(|section| section.name == ".gopclntab")
    {
        return ("Go".into(), "Go build metadata".into());
    }
    if has(data, b"GCC: (")
        || imports.contains("libgcc_s")
        || imports.contains("libstdc++")
        || imports.contains("mingw")
    {
        return ("MinGW-w64 GCC".into(), "GCC strings or runtime imports".into());
    }
    if imports.contains("vcruntime")
        || imports.contains("msvcp")
        || imports.contains("msvcr")
        || has(data, b"Microsoft Visual C++")
        || has_rich_header(data)
    {
        return ("Microsoft Visual C++".into(), "CRT imports or Rich header".into());
    }
    if has(data, b"Embarcadero") || has(data, b"Delphi") || has(data, b"System.SysUtils") {
        return ("Delphi".into(), "Embarcadero or Delphi strings".into());
    }
    if has(data, b"PyInstaller") || has(data, b"pyi-") || imports.contains("python") {
        return ("Python".into(), "PyInstaller or Python strings".into());
    }
    if imports.contains("qt5core") || imports.contains("qt6core") || has(data, b"Qt5Core") {
        return ("Qt".into(), "Qt runtime imports".into());
    }
    ("Unknown".into(), "No common toolchain markers".into())
}

fn detect_packer(data: &[u8], sections: &[String]) -> (String, String) {
    let has_section = |name: &str| sections.iter().any(|section| section == name);

    if has_section(".vmp0") || has_section(".vmp1") || has(data, b"VMProtect") {
        return ("VMProtect".into(), "VMProtect section or marker".into());
    }
    if has_section(".themida") || has(data, b"Themida") || has(data, b"WinLicense") {
        return ("Themida".into(), "Themida section or marker".into());
    }
    if has_section(".enigma1") || has_section(".enigma2") || has(data, b"Enigma protector") {
        return ("Enigma".into(), "Enigma section or marker".into());
    }
    if sections.iter().any(|section| section.starts_with("upx")) || has(data, b"UPX!") {
        return ("UPX".into(), "UPX sections or marker".into());
    }
    if has_section(".aspack") || has_section(".adata") || has(data, b"ASPack") {
        return ("ASPack".into(), "ASPack section or marker".into());
    }
    if has_section(".mpress1") || has_section(".mpress2") || has(data, b"MPRESS") {
        return ("MPRESS".into(), "MPRESS section or marker".into());
    }
    if has_section(".petite") || has(data, b"Petite") {
        return ("Petite".into(), "Petite section or marker".into());
    }
    if has_section(".fsg") || has(data, b"FSG!") {
        return ("FSG".into(), "FSG section or marker".into());
    }
    if has_section(".nsp0") || has(data, b"NsPack") {
        return ("NsPack".into(), "NsPack section or marker".into());
    }
    if has(data, b"PECompact2") {
        return ("PECompact".into(), "PECompact marker".into());
    }
    ("None detected".into(), String::new())
}

fn detect_installer(data: &[u8]) -> (String, String) {
    if has(data, b"Inno Setup") || has(data, b"InnoSetupVersion") {
        return ("Inno Setup".into(), "Inno Setup strings".into());
    }
    if has(data, b"Nullsoft.NSIS") || has(data, b"NSIS Error") || has(data, b"nsis") {
        return ("NSIS".into(), "NSIS strings".into());
    }
    if has(data, b"InstallShield") {
        return ("InstallShield".into(), "InstallShield strings".into());
    }
    if has(data, b"WiX Toolset") {
        return ("WiX".into(), "WiX strings".into());
    }
    ("None detected".into(), String::new())
}

fn detect_runtime(data: &[u8], pe: &PeSummary) -> (String, String) {
    if pe.is_dotnet {
        return (".NET".into(), "CLR runtime".into());
    }
    if has(data, b"Electron")
        || has(data, b"chrome_100_percent.pak")
        || has(data, b"v8_context_snapshot")
    {
        return ("Electron".into(), "Electron or Chromium resource strings".into());
    }
    if has(data, b"PyInstaller") || has(data, b"_MEIPASS") {
        return ("PyInstaller".into(), "PyInstaller strings".into());
    }
    if has(data, b"AU3!") || has(data, b"AutoIt") {
        return ("AutoIt".into(), "AutoIt marker".into());
    }
    if pe
        .imports
        .iter()
        .any(|group| group.library.eq_ignore_ascii_case("jvm.dll"))
    {
        return ("Java".into(), "jvm.dll import".into());
    }
    ("None detected".into(), String::new())
}

fn overlay_size(data: &[u8], pe: &PeSummary) -> u64 {
    let end = pe
        .sections
        .iter()
        .map(|section| section.raw_offset.saturating_add(section.raw_size))
        .max()
        .unwrap_or(0);
    (data.len() as u64).saturating_sub(end)
}

fn has_rich_header(data: &[u8]) -> bool {
    let end = data.len().min(0x400);
    data[..end]
        .windows(4)
        .any(|window| window == b"Rich")
}

fn has(data: &[u8], needle: &[u8]) -> bool {
    if memmem::find(&data[..data.len().min(SEARCH_HEAD)], needle).is_some() {
        return true;
    }
    if data.len() > SEARCH_HEAD {
        let start = data.len().saturating_sub(SEARCH_TAIL);
        if memmem::find(&data[start..], needle).is_some() {
            return true;
        }
    }
    false
}

fn generic_type(data: &[u8]) -> String {
    if data.starts_with(b"MZ") {
        return "DOS executable".into();
    }
    if data.starts_with(b"\x7fELF") {
        let class = data.get(4).copied().unwrap_or(0);
        let endian = data.get(5).copied().unwrap_or(0);
        return format!(
            "ELF {} {}",
            if class == 2 { "64-bit" } else { "32-bit" },
            if endian == 2 { "big-endian" } else { "little-endian" }
        );
    }
    if data.starts_with(b"PK\x03\x04") {
        return "ZIP archive".into();
    }
    if data.starts_with(b"Rar!\x1a\x07") {
        return "RAR archive".into();
    }
    if data.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return "7-Zip archive".into();
    }
    if data.starts_with(b"\x1f\x8b") {
        return "Gzip stream".into();
    }
    if data.starts_with(b"%PDF-") {
        return "PDF document".into();
    }
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "PNG image".into();
    }
    if data.starts_with(b"\xff\xd8\xff") {
        return "JPEG image".into();
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return "GIF image".into();
    }
    if data.starts_with(b"BM") {
        return "BMP image".into();
    }
    if data.starts_with(b"SQLite format 3\0") {
        return "SQLite database".into();
    }
    if data.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return "OLE compound file".into();
    }
    if data.starts_with(b"MSCF") {
        return "CAB archive".into();
    }
    if data.len() >= 4 {
        let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if magic == 0xfeedface || magic == 0xfeedfacf || magic == 0xcefaedfe
            || magic == 0xcffaedfe
        {
            return "Mach-O binary".into();
        }
    }
    if !data.is_empty() && data.iter().all(|byte| *byte == b'\t' || *byte == b'\n' || *byte == b'\r' || (0x20..=0x7e).contains(byte)) {
        return "Text".into();
    }
    "Binary".into()
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_generic_formats() {
        assert_eq!(generic_type(b"PK\x03\x04rest"), "ZIP archive");
        assert_eq!(generic_type(b"hello\nworld"), "Text");
        assert_eq!(generic_type(&[0, 1, 2, 3]), "Binary");
    }

    #[test]
    fn detects_upx_sections() {
        let (name, _) = detect_packer(b"", &["upx0".into(), "upx1".into()]);
        assert_eq!(name, "UPX");
    }

    #[test]
    fn detects_rust_marker() {
        let (name, detail) = detect_toolchain(b"rustc", &PeSummary {
            format: "PE32+".into(),
            machine: "x86-64".into(),
            subsystem: "Windows GUI".into(),
            timestamp: 0,
            image_base: 0,
            entry_point: 0,
            image_size: 0,
            headers_size: 0,
            checksum: 0,
            sections: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            data_directories: Vec::new(),
            resources: Vec::new(),
            resource_count: 0,
            resource_error: None,
            has_signature: false,
            is_dll: false,
            is_dotnet: false,
        });
        assert_eq!(name, "Rust");
        assert!(detail.contains("rustc"));
    }
}
