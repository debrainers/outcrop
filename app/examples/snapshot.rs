// Off-screen renderer for UI review. This example never creates a native window.

slint::include_modules!();

use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PlatformError, WindowAdapter};
use slint::{Color, ModelRc, PhysicalSize, VecModel};
use std::rc::Rc;

struct SnapshotPlatform {
    window: Rc<MinimalSoftwareWindow>,
}

impl Platform for SnapshotPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.window.clone())
    }
}

fn hex_lines(bytes: &[u8], columns: usize) -> Vec<HexLine> {
    let columns = columns.clamp(1, 16);
    bytes
        .chunks(columns)
        .enumerate()
        .map(|(index, chunk)| {
            let mut hex_bytes = Vec::with_capacity(columns);
            let mut text_bytes = Vec::with_capacity(columns);
            for position in 0..columns {
                if let Some(byte) = chunk.get(position) {
                    hex_bytes.push(format!("{byte:02X}").into());
                    text_bytes.push(
                        (if (0x20..=0x7E).contains(byte) {
                            *byte as char
                        } else {
                            '.'
                        })
                        .to_string()
                        .into(),
                    );
                } else {
                    hex_bytes.push("  ".into());
                    text_bytes.push(" ".into());
                }
            }
            HexLine {
                index: index as i32,
                start: (index * columns) as i32,
                offset: format!("{:08X}", index * columns).into(),
                hex: "".into(),
                ascii: "".into(),
                hex_bytes: ModelRc::new(VecModel::from(hex_bytes)),
                text_bytes: ModelRc::new(VecModel::from(text_bytes)),
                gap: false,
                gap_text: "".into(),
                section: "".into(),
                section_color: Color::from_argb_u8(0, 0, 0, 0),
                sectioned: false,
            }
        })
        .collect()
}

fn render(ui: &AppWindow, window: &MinimalSoftwareWindow, path: &str) {
    slint::platform::update_timers_and_animations();
    window.request_redraw();
    let width = window.size().width as usize;
    let height = window.size().height as usize;
    let mut buffer = vec![slint::Rgb8Pixel::default(); width * height];
    window.draw_if_needed(|renderer| {
        renderer.render(&mut buffer, width);
    });
    let mut image = image::RgbImage::new(width as u32, height as u32);
    for (index, pixel) in buffer.iter().enumerate() {
        image.put_pixel(
            (index % width) as u32,
            (index / width) as u32,
            image::Rgb([pixel.r, pixel.g, pixel.b]),
        );
    }
    if let Some(parent) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(parent).expect("snapshot directory");
    }
    image.save(path).expect("snapshot saved");
    let _ = ui;
    println!("wrote {path}");
}

fn main() {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(SnapshotPlatform {
        window: window.clone(),
    }))
    .expect("platform installed");

    let ui = AppWindow::new().expect("app window");
    ui.show().expect("show");
    window.set_size(PhysicalSize::new(1280, 820));
    ui.set_dark(true);

    let sample: Vec<u8> = (0..512u32)
        .map(|index| {
            if index < 64 {
                b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xFF\xFF\x00\x00".get(index as usize).copied().unwrap_or(0)
            } else {
                (index as u8).wrapping_mul(37).wrapping_add(11)
            }
        })
        .collect();

    // Hex view.
    ui.set_has_file(true);
    ui.set_file_name("kernel32.dll".into());
    ui.set_file_kind("PE32+ · DLL".into());
    ui.set_file_path("C:\\Windows\\System32\\kernel32.dll".into());
    ui.set_file_size_text("1.2 MB".into());
    ui.set_view(0);
    ui.set_lines(ModelRc::new(VecModel::from(hex_lines(&sample, 16))));
    ui.set_sel_start(48);
    ui.set_sel_end(96);
    ui.set_cursor(64);
    ui.set_selection_text("0x00000030 to 0x0000005F, 48 bytes".into());
    ui.set_selection_summary("0x00000030 to 0x0000005F, 48 bytes, 3 rows".into());
    ui.set_data_rows(ModelRc::new(VecModel::from(vec![
        DataRow {
            label: "Offset".into(),
            value: "0x00000030".into(),
        },
        DataRow {
            label: "Byte".into(),
            value: "0x00 · 0 · '.'".into(),
        },
        DataRow {
            label: "UInt32".into(),
            value: "16909060 · 0x01020304".into(),
        },
        DataRow {
            label: "Float32".into(),
            value: "0.0".into(),
        },
        DataRow {
            label: "ASCII".into(),
            value: "..Hello,".into(),
        },
    ])));
    ui.set_sha256("9F2A 81C4 77D0 5E33  B118 0C2A 66E9 4F02".into());
    ui.set_crc32("5A3C91E7".into());
    ui.set_hex_junk(false);
    ui.set_hex_junk_min(16);
    ui.set_sections(ModelRc::new(VecModel::from(vec![
        SectionRow {
            name: "Headers".into(),
            start: 0,
            end: 0x40,
            size: 0x40,
            color: Color::from_rgb_u8(0x7F, 0x84, 0x7E),
            detail: "000000-000040".into(),
            band_y: 0.0,
            band_h: 21.0,
        },
        SectionRow {
            name: ".text".into(),
            start: 0x40,
            end: 0x140,
            size: 0x100,
            color: Color::from_rgb_u8(0xD3, 0xA4, 0x5C),
            detail: "000040-000140".into(),
            band_y: 21.0,
            band_h: 84.0,
        },
        SectionRow {
            name: ".rdata".into(),
            start: 0x140,
            end: 0x1C0,
            size: 0x80,
            color: Color::from_rgb_u8(0x6F, 0xA0, 0xBF),
            detail: "000140-0001C0".into(),
            band_y: 105.0,
            band_h: 42.0,
        },
        SectionRow {
            name: ".rsrc".into(),
            start: 0x1C0,
            end: 0x200,
            size: 0x40,
            color: Color::from_rgb_u8(0xC4, 0x7E, 0x68),
            detail: "0001C0-000200".into(),
            band_y: 147.0,
            band_h: 21.0,
        },
    ])));
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\hex.png");

    // Viewing range from a section or string click: left rail only, no selection.
    ui.set_sel_start(-1);
    ui.set_sel_end(-1);
    ui.set_selection_text("".into());
    ui.set_selection_summary("".into());
    ui.set_focus_start(32);
    ui.set_focus_end(80);
    ui.set_focus_color(Color::from_rgb_u8(0x77, 0xB7, 0xAA));
    ui.set_focus_summary("0x00000020 to 0x0000004F, 48 bytes".into());
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\hex-focus.png");
    ui.set_focus_start(-1);
    ui.set_focus_end(-1);
    ui.set_focus_summary("".into());
    ui.set_sel_start(48);
    ui.set_sel_end(96);
    ui.set_selection_text("0x00000030 to 0x0000005F, 48 bytes".into());
    ui.set_selection_summary("0x00000030 to 0x0000005F, 48 bytes, 3 rows".into());

    // TEXT column active, so the header and status make the mode obvious.
    ui.set_hex_text_mode(true);
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\hex-text.png");
    ui.set_hex_text_mode(false);

    // Find/replace bar.
    ui.set_search_open(true);
    ui.set_search_query("MZ".into());
    ui.set_search_replace("PE".into());
    ui.set_search_mode(0);
    ui.set_search_status("1 / 12 at 0x00000000".into());
    ui.set_search_has_hits(true);
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\search.png");
    window.set_size(PhysicalSize::new(1040, 820));
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\search-narrow.png");
    window.set_size(PhysicalSize::new(1280, 820));
    ui.set_search_open(false);

    // Resources view with the new coloured hex preview.
    ui.set_view(1);
    let resource_rows = vec![
        ResourceRow {
            key: "#2".into(),
            label: "BITMAP".into(),
            detail: "4 resources".into(),
            depth: 0,
            expanded: true,
            leaf: false,
            count: 4,
            kind: 1,
        },
        ResourceRow {
            key: "#2/#101".into(),
            label: "101".into(),
            detail: "lang 1033".into(),
            depth: 1,
            expanded: false,
            leaf: false,
            count: 1,
            kind: 1,
        },
        ResourceRow {
            key: "#6".into(),
            label: "STRINGTABLE".into(),
            detail: "1 resource".into(),
            depth: 0,
            expanded: true,
            leaf: false,
            count: 1,
            kind: 2,
        },
        ResourceRow {
            key: "#6/#1".into(),
            label: "1".into(),
            detail: "lang 1033".into(),
            depth: 1,
            expanded: true,
            leaf: false,
            count: 1,
            kind: 2,
        },
        ResourceRow {
            key: "#6/#1/#1033".into(),
            label: "1033".into(),
            detail: "2.4 KB".into(),
            depth: 2,
            expanded: false,
            leaf: true,
            count: 0,
            kind: 2,
        },
    ];
    ui.set_resource_rows(ModelRc::new(VecModel::from(resource_rows)));
    ui.set_resource_is_pe(true);
    ui.set_resource_count(18);
    ui.set_resource_dirty(false);
    ui.set_resource_hex_blocked(false);
    ui.set_resource_selected_key("#6/#1/#1033".into());
    ui.set_resource_selected_leaf(true);
    ui.set_resource_preview_visible(true);
    ui.set_resource_preview_title("STRINGTABLE · 1 · 1033".into());
    ui.set_resource_preview_meta("2.4 KB · lang 1033".into());
    ui.set_resource_preview_kind("hex".into());
    ui.set_resource_preview_note("Byte-accurate preview · edits go through the text or hex views".into());
    ui.set_resource_preview_has_image(false);
    ui.set_resource_image_info("".into());
    ui.set_resource_live_editable(false);
    ui.set_resource_preview_text("".into());
    ui.set_resource_hex_lines(ModelRc::new(VecModel::from(hex_lines(
        b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\
          \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F\
          Hello, Outcrop!  The quick brown fox jumps over the lazy dog.\
          \x00\xFF\x7F\x80\x20\x41\x42\x43\x44\x45\x46",
        16,
    ))));
    ui.set_resource_hex_lines_8(ModelRc::new(VecModel::from(hex_lines(
        b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\
          \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F\
          Hello, Outcrop!  The quick brown fox jumps over the lazy dog.\
          \x00\xFF\x7F\x80\x20\x41\x42\x43\x44\x45\x46",
        8,
    ))));
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\resources.png");

    // VersionInfo editor with a long, wrapped comment field.
    ui.set_resource_preview_kind("version".into());
    ui.set_resource_preview_title("VERSIONINFO · 1 · 1033".into());
    ui.set_resource_preview_meta("1.1 KB · lang 1033".into());
    ui.set_resource_preview_note("Edits apply live to the resource".into());
    ui.set_resource_fields(ModelRc::new(VecModel::from(vec![
        ResourceField {
            key: "FileDescription".into(),
            label: "FileDescription".into(),
            value: "Outcrop binary workbench".into(),
        },
        ResourceField {
            key: "FileVersion".into(),
            label: "FileVersion".into(),
            value: "0.1.0".into(),
        },
        ResourceField {
            key: "ProductName".into(),
            label: "ProductName".into(),
            value: "Outcrop".into(),
        },
        ResourceField {
            key: "Comments".into(),
            label: "Comments".into(),
            value: "A long comment that wraps across several lines so the field stays readable and scrolls when it gets even longer. Built for HxD-style workflows.".into(),
        },
    ])));
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\resources-version.png");
    ui.set_resource_fields(ModelRc::new(VecModel::from(Vec::<ResourceField>::new())));

    // Image preview card.
    let icon = image::open("assets/outcrop-icon-256.png")
        .expect("icon")
        .to_rgba8();
    let (icon_width, icon_height) = icon.dimensions();
    let pixels = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
        icon.as_raw(),
        icon_width,
        icon_height,
    );
    ui.set_resource_preview_image(slint::Image::from_rgba8(pixels));
    ui.set_resource_preview_has_image(true);
    ui.set_resource_preview_kind("image".into());
    ui.set_resource_preview_title("ICON · 1 · 1033".into());
    ui.set_resource_preview_meta("256 × 256 px · 105.4 KB".into());
    ui.set_resource_image_info("256 × 256 px · 105.4 KB".into());
    ui.set_resource_preview_note("Rendered from the resource".into());
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\resources-image.png");

    // Add-resource modal.
    ui.set_resource_preview_has_image(false);
    ui.set_resource_preview_kind("hex".into());
    ui.set_resource_add_open(true);
    ui.set_resource_add_type("#10".into());
    ui.set_resource_add_name("101".into());
    ui.set_resource_add_lang("1033".into());
    ui.set_resource_add_path("C:\\Windows\\System32\\charmap.exe".into());
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\resources-add.png");
    ui.set_resource_add_open(false);

    // Restore the hex preview before the narrow layout snapshot.
    ui.set_resource_preview_kind("hex".into());
    ui.set_resource_preview_title("STRINGTABLE · 1 · 1033".into());
    ui.set_resource_preview_meta("2.4 KB · lang 1033".into());
    ui.set_resource_image_info("".into());
    ui.set_resource_preview_note("Byte-accurate preview · edits go through the text or hex views".into());

    // Narrow resources view, which switches the preview to 8 bytes per row.
    window.set_size(PhysicalSize::new(1040, 820));
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\resources-narrow.png");
    window.set_size(PhysicalSize::new(1280, 820));

    // Bulk view.
    ui.set_has_file(false);
    ui.set_view(4);
    ui.set_bulk_folder("C:\\Build\\release".into());
    ui.set_bulk_recursive(true);
    ui.set_bulk_filters("exe;dll;sys".into());
    ui.set_bulk_find("4D 5A".into());
    ui.set_bulk_hex(true);
    ui.set_bulk_replace("4D 5A".into());
    ui.set_bulk_status("128 matches in 6 of 2418 files · press Replace all to write".into());
    ui.set_bulk_busy(false);
    ui.set_bulk_has_results(true);
    ui.set_bulk_rows(ModelRc::new(VecModel::from(vec![
        BulkRow {
            name: "outcrop.exe".into(),
            path: "C:\\Build\\release\\outcrop.exe".into(),
            detail: "1 match".into(),
            state: "match".into(),
        },
        BulkRow {
            name: "launcher.exe".into(),
            path: "C:\\Build\\release\\launcher.exe".into(),
            detail: "1 match".into(),
            state: "match".into(),
        },
        BulkRow {
            name: "updater.exe".into(),
            path: "C:\\Build\\release\\updater.exe".into(),
            detail: "1 match".into(),
            state: "match".into(),
        },
        BulkRow {
            name: "plugin.dll".into(),
            path: "C:\\Build\\release\\plugin.dll".into(),
            detail: "1 match".into(),
            state: "match".into(),
        },
        BulkRow {
            name: "helper.dll".into(),
            path: "C:\\Build\\release\\helper.dll".into(),
            detail: "1 match".into(),
            state: "match".into(),
        },
        BulkRow {
            name: "service.sys".into(),
            path: "C:\\Build\\release\\service.sys".into(),
            detail: "1 match".into(),
            state: "match".into(),
        },
    ])));
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\bulk.png");

    // Bulk results after a replace.
    ui.set_bulk_status("6 files changed · 128 replacements · 2418 scanned".into());
    ui.set_bulk_rows(ModelRc::new(VecModel::from(vec![
        BulkRow {
            name: "outcrop.exe".into(),
            path: "C:\\Build\\release\\outcrop.exe".into(),
            detail: "1 replaced · backup outcrop_original.exe".into(),
            state: "changed".into(),
        },
        BulkRow {
            name: "launcher.exe".into(),
            path: "C:\\Build\\release\\launcher.exe".into(),
            detail: "1 replaced · backup launcher_original.exe".into(),
            state: "changed".into(),
        },
        BulkRow {
            name: "updater.exe".into(),
            path: "C:\\Build\\release\\updater.exe".into(),
            detail: "1 replaced · backup updater_original.exe".into(),
            state: "changed".into(),
        },
        BulkRow {
            name: "plugin.dll".into(),
            path: "C:\\Build\\release\\plugin.dll".into(),
            detail: "1 replaced · backup plugin_original.dll".into(),
            state: "changed".into(),
        },
        BulkRow {
            name: "helper.dll".into(),
            path: "C:\\Build\\release\\helper.dll".into(),
            detail: "1 replaced · backup helper_original.dll".into(),
            state: "changed".into(),
        },
        BulkRow {
            name: "service.sys".into(),
            path: "C:\\Build\\release\\service.sys".into(),
            detail: "1 replaced · backup service_original.sys".into(),
            state: "changed".into(),
        },
    ])));
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\bulk-done.png");

    // A completed scan with no matches.
    ui.set_bulk_scanned(true);
    ui.set_bulk_has_results(false);
    ui.set_bulk_rows(ModelRc::new(VecModel::from(Vec::<BulkRow>::new())));
    ui.set_bulk_status("No matches in 2418 files.".into());
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\bulk-empty.png");

    // PE inspector with the detection card.
    ui.set_has_file(true);
    ui.set_view(3);
    ui.set_pe_format("PE32+".into());
    ui.set_pe_machine("x86-64".into());
    ui.set_pe_subsystem("Windows GUI".into());
    ui.set_pe_timestamp("2026-11-28 14:22:07 UTC".into());
    ui.set_pe_image_base("0x140000000".into());
    ui.set_pe_entry("0x1A2B0".into());
    ui.set_pe_checksum("0x0005A3C1".into());
    ui.set_pe_headers_size("1.0 KB".into());
    ui.set_pe_image_size("352 KB".into());
    ui.set_pe_signed(true);
    ui.set_pe_dotnet(false);
    ui.set_pe_dll(false);
    ui.set_pe_resource_note("18 resources".into());
    ui.set_pe_sections(ModelRc::new(VecModel::from(vec![
        PeSectionRow {
            name: ".text".into(),
            color: Color::from_rgb_u8(0xD3, 0xA4, 0x5C),
            start: 0x400,
            end: 0x2A400,
            va: "00001000".into(),
            vsize: "284 KB".into(),
            raw: "00000400".into(),
            rsize: "284 KB".into(),
            entropy: "6.18".into(),
            flags: "CODE EXEC READ".into(),
        },
        PeSectionRow {
            name: ".rdata".into(),
            color: Color::from_rgb_u8(0x6F, 0xA0, 0xBF),
            start: 0x2A400,
            end: 0x31C00,
            va: "00045000".into(),
            vsize: "30 KB".into(),
            raw: "0002A400".into(),
            rsize: "30 KB".into(),
            entropy: "5.02".into(),
            flags: "IDATA READ".into(),
        },
        PeSectionRow {
            name: ".data".into(),
            color: Color::from_rgb_u8(0x8F, 0xAE, 0x76),
            start: 0x31C00,
            end: 0x32000,
            va: "0004C000".into(),
            vsize: "1 KB".into(),
            raw: "00031C00".into(),
            rsize: "1 KB".into(),
            entropy: "3.44".into(),
            flags: "IDATA READ WRITE".into(),
        },
        PeSectionRow {
            name: ".rsrc".into(),
            color: Color::from_rgb_u8(0xC4, 0x7E, 0x68),
            start: 0x32000,
            end: 0x35800,
            va: "0004D000".into(),
            vsize: "14 KB".into(),
            raw: "00032000".into(),
            rsize: "14 KB".into(),
            entropy: "7.61".into(),
            flags: "IDATA READ".into(),
        },
        PeSectionRow {
            name: ".reloc".into(),
            color: Color::from_rgb_u8(0x9C, 0x8F, 0xB8),
            start: 0x35800,
            end: 0x35C00,
            va: "00051000".into(),
            vsize: "1 KB".into(),
            raw: "00035800".into(),
            rsize: "1 KB".into(),
            entropy: "4.87".into(),
            flags: "IDATA DISCARD READ".into(),
        },
    ])));
    ui.set_pe_directories(ModelRc::new(VecModel::from(vec![
        PeDirRow {
            name: "Import table".into(),
            rva: "00045000".into(),
            size: "2.1 KB".into(),
            offset: "0002A400".into(),
        },
        PeDirRow {
            name: "Resource directory".into(),
            rva: "0004D000".into(),
            size: "14 KB".into(),
            offset: "00032000".into(),
        },
        PeDirRow {
            name: "Base relocations".into(),
            rva: "00051000".into(),
            size: "1 KB".into(),
            offset: "00035800".into(),
        },
        PeDirRow {
            name: "Debug".into(),
            rva: "0004A000".into(),
            size: "28 B".into(),
            offset: "0002F400".into(),
        },
    ])));
    ui.set_pe_imports(ModelRc::new(VecModel::from(vec![
        PeImportRow {
            library: "KERNEL32.dll".into(),
            count: "14 functions".into(),
            functions: "CloseHandle, CreateFileW, GetLastError, ReadFile, WriteFile, GetFileSizeEx, SetFilePointerEx, VirtualAlloc, VirtualFree".into(),
        },
        PeImportRow {
            library: "USER32.dll".into(),
            count: "3 functions".into(),
            functions: "MessageBoxW, GetDC, ReleaseDC".into(),
        },
        PeImportRow {
            library: "SHELL32.dll".into(),
            count: "1 function".into(),
            functions: "ShellExecuteW".into(),
        },
    ])));
    ui.set_pe_exports(ModelRc::new(VecModel::from(Vec::<PeExportRow>::new())));
    ui.set_pe_detection(ModelRc::new(VecModel::from(vec![
        DetectionRow {
            label: "Type".into(),
            value: "PE32+ executable · x86-64".into(),
            detail: "Windows GUI subsystem, 5 sections".into(),
        },
        DetectionRow {
            label: "Packer".into(),
            value: "None detected".into(),
            detail: "".into(),
        },
        DetectionRow {
            label: "Toolchain".into(),
            value: "Rust".into(),
            detail: "rustc or panic strings".into(),
        },
        DetectionRow {
            label: "Installer".into(),
            value: "None detected".into(),
            detail: "".into(),
        },
        DetectionRow {
            label: "Runtime".into(),
            value: "None detected".into(),
            detail: "".into(),
        },
        DetectionRow {
            label: "Signature".into(),
            value: "Authenticode".into(),
            detail: "Certificate table is present".into(),
        },
        DetectionRow {
            label: "Overlay".into(),
            value: "1.2 MB".into(),
            detail: "Appended after the last section at 0x00035C00".into(),
        },
        DetectionRow {
            label: "Entropy".into(),
            value: "5.42 average".into(),
            detail: "Above 7.2: .rsrc".into(),
        },
    ])));
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\pe.png");

    // Imports with no exports, to check that the empty exports card stays compact.
    ui.set_pe_sections(ModelRc::new(VecModel::from(Vec::<PeSectionRow>::new())));
    ui.set_pe_directories(ModelRc::new(VecModel::from(Vec::<PeDirRow>::new())));
    ui.set_pe_detection(ModelRc::new(VecModel::from(Vec::<DetectionRow>::new())));
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\pe-io.png");

    // Strings view.
    ui.set_view(5);
    ui.set_string_min(4);
    ui.set_string_ascii(true);
    ui.set_string_utf16(true);
    ui.set_string_filter("".into());
    ui.set_string_scanned(true);
    ui.set_string_count(8);
    ui.set_string_status("8 runs · min 4 chars".into());
    ui.set_selection_text("None".into());
    ui.set_selection_summary("".into());
    let mut string_rows = vec![
        StringRow {
            offset: 0x1000,
            offset_text: "0x00001000".into(),
            size: 22,
            text: "C:\\Windows\\System32".into(),
            encoding: "ASCII".into(),
            selected: false,
        },
        StringRow {
            offset: 0x1016,
            offset_text: "0x00001016".into(),
            size: 26,
            text: "Software\\Microsoft\\Windows".into(),
            encoding: "ASCII".into(),
            selected: false,
        },
        StringRow {
            offset: 0x1030,
            offset_text: "0x00001030".into(),
            size: 14,
            text: "café crème".into(),
            encoding: "UTF-8".into(),
            selected: false,
        },
        StringRow {
            offset: 0x1040,
            offset_text: "0x00001040".into(),
            size: 36,
            text: "Wide string from a dialog".into(),
            encoding: "UTF-16LE".into(),
            selected: false,
        },
        StringRow {
            offset: 0x1064,
            offset_text: "0x00001064".into(),
            size: 20,
            text: "Outcrop 0.1.0".into(),
            encoding: "ASCII".into(),
            selected: false,
        },
        StringRow {
            offset: 0x1078,
            offset_text: "0x00001078".into(),
            size: 28,
            text: "https://example.com/help".into(),
            encoding: "ASCII".into(),
            selected: false,
        },
        StringRow {
            offset: 0x1094,
            offset_text: "0x00001094".into(),
            size: 24,
            text: "Could not open the file".into(),
            encoding: "UTF-16LE".into(),
            selected: false,
        },
        StringRow {
            offset: 0x10AC,
            offset_text: "0x000010AC".into(),
            size: 16,
            text: "BUILD-SHA-9F2A81C4".into(),
            encoding: "ASCII".into(),
            selected: false,
        },
    ];
    ui.set_string_rows(ModelRc::new(VecModel::from(string_rows.clone())));
    ui.set_string_replace("".into());
    ui.set_string_selected_offsets(ModelRc::new(VecModel::from(Vec::<i32>::new())));
    ui.set_string_selected_offset(-1);
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\strings.png");

    // Scan limit reached: the Scan more button appears.
    ui.set_string_truncated(true);
    ui.set_string_count(20_000);
    ui.set_string_status("20000 runs · scan limit 20000 reached · Scan more for the rest".into());
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\strings-more.png");
    ui.set_string_truncated(false);
    ui.set_string_count(8);
    ui.set_string_status("8 runs · min 4 chars".into());

    // Multi-select with three runs.
    for row in &mut string_rows {
        row.selected = matches!(row.offset, 0x1016 | 0x1040 | 0x1078);
    }
    ui.set_string_rows(ModelRc::new(VecModel::from(string_rows.clone())));
    ui.set_string_selected_offsets(ModelRc::new(VecModel::from(vec![0x1016, 0x1040, 0x1078])));
    ui.set_string_selected_offset(0x1040);
    ui.set_string_replace("Wide string from a dialog box".into());
    ui.set_string_replace_hint("3 runs · 90 B → 98 B · +8 B, later bytes shift".into());
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\strings-multi.png");

    // Selected run with the replace bar ready.
    for row in &mut string_rows {
        row.selected = row.offset == 0x1040;
    }
    ui.set_string_rows(ModelRc::new(VecModel::from(string_rows)));
    ui.set_string_selected_offsets(ModelRc::new(VecModel::from(vec![0x1040])));
    ui.set_string_selected_offset(0x1040);
    ui.set_string_replace("Wide string from a dialog box".into());
    ui.set_string_replace_hint("UTF-16LE · 36 B → 40 B · +4 B, later bytes shift".into());
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\strings-replace.png");

    // Empty replacement deletes the run.
    ui.set_string_replace("".into());
    ui.set_string_replace_hint("UTF-16LE · 36 B → 0 B · -36 B, later bytes shift".into());
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\strings-delete.png");
    ui.set_string_selected_offset(-1);
    ui.set_string_replace_hint("Select a run above to replace it.".into());

    // Go-to-offset dialog.
    ui.set_view(0);
    ui.set_goto_open(true);
    ui.set_goto_value("1A2B".into());
    ui.set_goto_error("".into());
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\goto.png");
    ui.set_goto_open(false);

    // Add-bytes panel and light theme.
    ui.set_has_file(true);
    ui.set_view(0);
    ui.set_hex_add_open(true);
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\hex-add.png");
    ui.set_hex_add_open(false);
    ui.set_dark(false);
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\hex-light.png");
    ui.set_dark(true);

    // Welcome screen with recent files, left-aligned rows.
    ui.set_has_file(false);
    ui.set_view(0);
    ui.set_recents(ModelRc::new(VecModel::from(vec![
        RecentRow {
            name: "kernel32.dll".into(),
            path: "C:\\Windows\\System32\\kernel32.dll".into(),
            kind: "PE".into(),
        },
        RecentRow {
            name: "notepad.exe".into(),
            path: "C:\\Windows\\System32\\notepad.exe".into(),
            kind: "PE".into(),
        },
        RecentRow {
            name: "setup.exe".into(),
            path: "C:\\Users\\zanhs\\Downloads\\setup.exe".into(),
            kind: "PE".into(),
        },
    ])));
    render(&ui, &window, r"C:\Users\zanhs\AppData\Local\Temp\opencode\outcrop-snapshots\welcome.png");
}
