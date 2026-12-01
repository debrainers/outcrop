<p align="center">
  <img src="assets/readme/hero.svg" alt="Outcrop, a native Windows hex editor for PE files" width="100%">
</p>

<p align="center">
  <a href="https://github.com/debrainers/outcrop/actions/workflows/build.yml"><img src="https://github.com/debrainers/outcrop/actions/workflows/build.yml/badge.svg" alt="Build"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4.svg" alt="Platform: Windows 10/11 x64">
  <a href="https://github.com/debrainers/outcrop/releases"><img src="https://img.shields.io/badge/version-0.1.0-informational.svg" alt="Version 0.1.0"></a>
</p>

<p align="center">
  <a href="#install"><b>Install</b></a> &nbsp;·&nbsp;
  <a href="#see-it-work">Demo</a> &nbsp;·&nbsp;
  <a href="#what-it-does">Features</a> &nbsp;·&nbsp;
  <a href="#safety-and-limits">Safety</a> &nbsp;·&nbsp;
  <a href="#build-from-source">Build</a>
</p>

## See it work

<p align="center">
  <a href="assets/readme/outcrop-demo.gif"><img src="assets/readme/outcrop-demo.gif" alt="Jumping to offset 0x20, changing a byte, saving, and returning to the PE inspector" width="100%"></a>
</p>

The demo uses a copy of `outcrop.exe`, jumps to `0x20`, changes one byte, saves, and returns to the PE inspector. Outcrop still reads the file as a valid Rust executable, and the first save writes `demo-target_original.exe` next to it.

## Install

Download the latest release from [GitHub Releases](https://github.com/debrainers/outcrop/releases).

- **Installer:** per-user, no administrator rights. It adds a Start Menu shortcut and an entry in Settings, Apps, Installed apps. Files go to `%LOCALAPPDATA%\Programs\Outcrop`.
- **Portable ZIP:** unpack it anywhere and run `outcrop.exe`, or run `install.cmd` to install for the current user.

Outcrop requires Windows 10 or 11, x64. Recent files, the theme, and the nonsense threshold live in `%APPDATA%\Outcrop`.

## What it does

Outcrop is a hex editor first. It also understands the parts of a PE file that are painful to edit by hand: the section table, resources, strings, imports, exports, and overlay.

<p align="center">
  <a href="docs/screenshots/hex.png"><img src="docs/screenshots/hex.png" alt="Hex editor with offset, hex, and text columns" width="49%"></a>
  <a href="docs/screenshots/resources.png"><img src="docs/screenshots/resources.png" alt="Resource tree and editor" width="49%"></a>
  <br>
  <a href="docs/screenshots/strings.png"><img src="docs/screenshots/strings.png" alt="Strings scanner with selectable rows" width="49%"></a>
  <a href="docs/screenshots/bulk.png"><img src="docs/screenshots/bulk.png" alt="Bulk replacer with scanned folder results" width="49%"></a>
</p>

### Hex editor

The hex view shows 16 bytes per row with offset, hex, and text columns. Type over a byte in either column, insert or delete bytes, and undo or redo the change. Go to offset accepts `1A2B`, `0x1A2B`, `$1A2B`, and `1A2Bh`.

The inspector decodes the cursor or selection as signed and unsigned integers, 32- and 64-bit floats, ASCII, and UTF-16LE. Long padding runs collapse into labelled gap rows, and SHA-256 and CRC32 are shown for the open file.

Right-click for offset, hex, text, and combined copy options. **Ctrl+C** copies hex and **Ctrl+Shift+C** copies text. Add bytes and Fill selection handle larger edits.

### PE inspector

<p align="center">
  <img src="docs/screenshots/pe.png" alt="PE inspector with detection card, headers, sections, and data directories" width="100%">
</p>

The PE view lists format, machine, subsystem, timestamp, image base, entry point, and checksum. The section table includes entropy and flags, followed by data directories, imports, exports, and signed, .NET, and DLL badges.

The detection card names the file type, toolchain, packer, installer, runtime, signature state, overlay size, and section entropy. Each line includes the evidence behind the guess. It is a small signature set, not a full packer database, so an unknown result is normal.

### Resources

The resource tree is grouped by type, name, and language. Text resources open in a live editor that keeps the original UTF-8 or UTF-16 encoding and trailing terminator. VERSIONINFO and STRINGTABLE entries use structured fields.

Binary and image resources have **Edit in Hex**, which selects the payload in the hex view. **Replace** swaps the selected leaf. Icon files rebuild the matching icon group frame by frame, bitmap files drop their file header, and other types are imported byte for byte. **Add** creates a resource from a payload file, and **Export** writes a usable file where possible.

Resource changes stay pending until you save, and **Revert** discards them.

### Strings and search

Strings scans for printable ASCII/UTF-8 runs and UTF-16LE wide strings. Set the minimum run length, switch either encoding off, filter as you type, and select rows with Ctrl+click, Shift+click, or **Select all**. A replacement keeps each run's encoding and is one undo step. Same-length edits are enforced inside a PE image. The scan starts with 20,000 runs and can add more, up to 2,000,000.

Search has Text, Hex, Int, and Float modes. Text mode supports UTF-8, UTF-16LE, and ANSI, plus a case-sensitive toggle. Int and Float modes support 1, 2, 4, and 8 byte widths and either byte order. Replace all walks matches backwards so offsets stay valid, and **Text only** skips matches inside binary data.

### Patch and bulk

Build an IPS patch from two files, apply one to a target, or compare two files and list the differing hunks. Apply validates the patched section table, resource directory, and base relocations before writing.

Bulk replacer scans a folder, optionally recursive, for a hex byte pattern or a UTF-8 string, filtered by extension (`exe;dll;sys` by default). **Scan** is a dry run. **Replace all** writes each changed file with a backup first. The scan stops at 20,000 files and 1 GB per file.

### Interface

Dark by default, with a light theme. Custom title bar, left mode rail, toolbar, hex workspace, inspector, and status bar. The interface fonts are embedded in the binary. File and confirmation dialogs are native. About 11.5 MB private working set with a 352 KB executable open in the release build.

## Safety and limits

- Hex and resource edits cannot be pending at the same time. This prevents a resource rebuild from moving offsets under an unsaved byte edit.
- The first in-place save copies the file to `<name>_original<ext>`. If that name exists, it adds `_original_2`, `_original_3`, and so on. Save As writes a new file and does not create a backup.
- Plain hex saves keep the undo history.
- Text edits keep their original byte order mark and trailing NUL.
- Resource saves rebuild the PE by appending a `.brc` section and pointing the resource directory at it. The original `.rsrc` section is left untouched. Each rebuild adds roughly the size of the old resource section to the file.
- Authenticode is not preserved. Outcrop warns before saving a signed image.
- Bulk scan is read-only. Only **Replace all** writes files, and every changed file is backed up first. Bulk runs skip the file currently open in Outcrop.
- Raw length changes stop at the PE image. Inside an executable, only same-length edits are allowed before the overlay. Overlay bytes can still change length.
- IPS creation requires real byte changes. IPS apply checks the section table, resource tree, and base relocations before writing.

## Keyboard

| Action | Shortcut |
| --- | --- |
| Open file | Ctrl+O |
| Save | Ctrl+S |
| Save a copy | Ctrl+Shift+S |
| Undo | Ctrl+Z |
| Redo | Ctrl+Y or Ctrl+Shift+Z |
| Select all bytes | Ctrl+A (Hex view focused) |
| Copy selection as hex | Ctrl+C (Hex view focused) |
| Copy selection as text | Ctrl+Shift+C (Hex view focused) |
| Search | Ctrl+F |
| Go to offset | Ctrl+G |
| Next / previous match | F3 / Shift+F3 |
| Close search or Go to | Esc |
| Close window | Ctrl+W or Ctrl+Q |

## Build from source

Requirements:

- Rust stable with the MSVC toolchain (`x86_64-pc-windows-msvc`).
- Windows 10/11 SDK, for `rc.exe` used by `winres` to embed the icon and version metadata.

```powershell
git clone https://github.com/debrainers/outcrop.git
cd outcrop
cargo build --release
```

The executable is written to `target\release\outcrop.exe`. The build uses a statically linked C runtime (`.cargo/config.toml`), LTO, size optimization, symbol stripping, and `panic = "abort"`.

### Tests

```powershell
cargo test
```

Tests that need a real executable are ignored by default:

```powershell
$env:OUTCROP_TEST_PE = "C:\Windows\System32\charmap.exe"
cargo test -- --ignored --nocapture
```

Render the interface off-screen:

```powershell
cargo run --example snapshot
```

Snapshots are written to `%TEMP%\opencode\outcrop-snapshots`.

### Package a release

```powershell
powershell -ExecutionPolicy Bypass -File packaging\make-release.ps1
```

This writes `dist\Outcrop-0.1.0-win64.zip` and `dist\Outcrop-Setup-0.1.0.exe`.

## Project status

Outcrop is at `0.1.0`. It is vibecoded: built with heavy AI assistance. The code is tested, but it has not had years of review.

## Project layout

```text
core/       engine: PE parsing and rebuild, resources, export, strings, IPS, bulk, hashes, session
ui/         interface views: shell, hex, resources, PE, patch, bulk, strings, theme, icons
app/        Rust wiring: window, file dialogs, clipboard, persistence, input
assets/     readme art, fonts, icon generator, generated icon
packaging/  installer scripts and release pipeline
docs/       screenshots used by this README
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Outcrop is released under the [MIT License](LICENSE). Third-party notices are in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
