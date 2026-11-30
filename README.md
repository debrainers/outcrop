<p align="center">
  <img src="assets/outcrop-banner.png" alt="Outcrop" width="900">
</p>

<h1 align="center">Outcrop</h1>

<p align="center">A native Windows PE hex and resource editor.</p>

<p align="center">
  <a href="https://github.com/debrainers/outcrop/actions/workflows/build.yml"><img src="https://github.com/debrainers/outcrop/actions/workflows/build.yml/badge.svg" alt="Build"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4.svg" alt="Platform: Windows 10/11 x64">
  <a href="https://github.com/debrainers/outcrop/releases"><img src="https://img.shields.io/badge/version-0.1.0-informational.svg" alt="Version 0.1.0"></a>
</p>

Outcrop opens a Windows executable and shows its bytes, sections, resources, strings, imports, and overlay. You can edit them and save a file that still loads. The app is one Rust binary with a Slint interface.

Outcrop is vibecoded. It was built with heavy AI assistance. The code is tested, but it has not had years of review.

## Screenshots

| Hex editor | Resources |
| --- | --- |
| ![Hex editor](docs/screenshots/hex.png) | ![Resource editor](docs/screenshots/resources.png) |
| **Strings** | **Bulk replacer** |
| ![Strings scanner](docs/screenshots/strings.png) | ![Bulk replacer](docs/screenshots/bulk.png) |

<p align="center">
  <img src="docs/screenshots/pe.png" alt="PE inspector with detection card" width="900">
</p>

<p align="center">
  <img src="docs/screenshots/hex-light.png" alt="Outcrop in the light theme" width="900">
</p>

## Install

Download the latest release from [GitHub Releases](https://github.com/debrainers/outcrop/releases).

The installer runs per user, needs no administrator rights, and adds a Start Menu shortcut plus an entry in Settings, Apps, Installed apps. Files go to `%LOCALAPPDATA%\Programs\Outcrop`.

The portable ZIP can be unpacked anywhere. Run `outcrop.exe` directly, or run `install.cmd` to install it for the current user.

Recent files, the theme, and the nonsense threshold are stored in `%APPDATA%\Outcrop`. Outcrop requires Windows 10 or 11, x64.

## Quick start

1. Open a file with **Ctrl+O** or drop it on the window.
2. In **Hex**, click a byte and type two hex digits. **Ctrl+S** writes the change.
3. In **Strings**, press **Scan**, filter the results, select one or more rows, then type a replacement.
4. In **Resources**, expand a group and select a leaf. Text and structured fields can be edited in place, and binary or image resources open in Hex.
5. In **PE**, inspect headers, sections, imports, and exports, and check the detection card for toolchain and packer hints.
6. In **Patch**, create an IPS from two files, or apply one to a target.
7. In **Bulk**, choose a folder and a pattern, scan for matches, then replace them with backups.

## Features

### Hex editor

The hex view shows 16 bytes per row with offset, hex, and text columns. Type in the hex column to overwrite a byte, or type in the text column to replace characters. Insert shifts the rest of the file. Backspace and Delete remove bytes. Undo and redo cover nibble entry, inserts, deletes, and saves.

Add bytes and Fill selection handle larger edits. Go to offset accepts `1A2B`, `0x1A2B`, `$1A2B`, and `1A2Bh`.

Long runs of padding collapse into labelled gap rows. The threshold cycles through 16, 32, 64, 128, 256, and 512 bytes, and the choice is remembered. SHA-256 and CRC32 are shown for the open file.

The inspector decodes the cursor or selection as signed and unsigned integers, 32- and 64-bit floats, ASCII, and UTF-16LE. Section bands and string rows can be clicked to jump to their range without changing the byte selection.

Right-click the hex view for offset, hex, text, and combined copy options. The selection bar has the same choices. Offset copies use a range such as `0x00000000 to 0x000003FF`. Combined copies follow the hex view row by row, with the offset, 16 bytes, and the text column lined up. Text copy only runs when the selection is readable text, so it cannot paste control bytes or replacement characters. **Ctrl+C** copies hex and **Ctrl+Shift+C** copies text.

### Resources

The resource tree is grouped by type, name, and language, with sizes, codepages, and type icons. Text resources such as manifests, HTML, and RCDATA open in a live editor. Outcrop keeps the original UTF-8 or UTF-16 encoding and trailing terminator.

VERSIONINFO and STRINGTABLE entries are edited through structured fields. Values are re-encoded into the original block layout.

Binary and image resources have **Edit in Hex**, which selects the payload in the hex view. **Replace** swaps the selected leaf. Icon files rebuild the matching icon group frame by frame, bitmap files drop their file header, and other types are imported byte for byte.

**Add** creates a resource from a payload file. **Export** writes a usable file where possible: icons and cursors as `.ico`/`.cur`, bitmaps as `.bmp`, string tables and version blocks as `.txt`, HTML and manifests with their own extensions, and opaque data as `.bin`.

Pending changes are shown before saving, and Revert discards them. Hex edits and resource edits cannot be pending at the same time.

### PE inspector

Shows format, machine, subsystem, timestamp, image base, entry point, and checksum. The section table includes entropy and flags. Data directories, imports, exports, and signed, .NET, and DLL badges are listed below.

The detection card names the file type, toolchain, packer, installer, runtime, signature state, overlay size, and section entropy. Each line includes the evidence behind the guess, such as a section name, import, or marker string. It is a small signature set rather than a full packer database, so an unknown result is normal.

### Strings

Scans the open file for printable ASCII/UTF-8 runs and UTF-16LE wide strings. The minimum run length cycles through 3, 4, 6, 8, 12, 16, 24, and 32 characters, and either encoding can be switched off.

Each result keeps its offset and byte length. Click a row to highlight the run in Hex, or use the arrow button to jump to it. Select several runs with Ctrl+click, Shift+click, or **Select all**. Filter as you type, copy one row or all visible rows, or export a tab-separated text file.

With rows selected, type a replacement and press **Replace**. The replacement keeps each run's encoding and is one undo step. An empty replacement deletes the run. If the byte length changes, the list rescans and reselects the edited runs. A length change inside a PE image is refused because it would move the sections.

The scan starts with 20,000 runs. If the limit is reached, **Scan more** adds another 20,000, up to 2,000,000.

### Search

Text, Hex, Int, and Float modes. Text mode supports UTF-8, UTF-16LE, and ANSI, plus a case-sensitive toggle. UTF-16LE search matches spaced hex such as `4C 00 49 00 43 00 45`. Int and Float modes support 1, 2, 4, and 8 byte widths and either byte order.

Replace and Replace all sit in the same bar. An empty replacement deletes the match. Replace all walks matches backwards so offsets stay valid, and each replacement is its own undo step. **Text only** skips matches inside binary data.

Every hit is selected as a whole match. The status shows the position, total, and offset. Find again or Enter advances, and the previous and next buttons wrap through the results.

### IPS patcher

Create an IPS patch from two files, apply one to a target, or compare two files and list the differing hunks. Apply validates the patched section table, resource directory, and base relocations before writing. Creation refuses identical files and truncation-only differences.

### Bulk replacer

Scan a folder, optionally recursive, for a hex byte pattern or a UTF-8 string, filtered by extension (`exe;dll;sys` by default). Matches do not overlap, so `AA AA` in `AA AA AA` is one match.

**Scan** is a dry run. **Replace all** backs up every changed file as `<name>_original<ext>` before the first write, then adds `_original_2`, `_original_3`, and so on for later runs. Results show the match count, backup name, or error, and clicking a row opens that file in Hex.

The scan stops at 20,000 files and 1 GB per file.

### Interface

Dark by default, with a light theme. Custom title bar, left mode rail, toolbar, hex workspace, inspector, and status bar. IBM Plex Sans and IBM Plex Mono are embedded in the binary. File and confirmation dialogs are native. About 11.5 MB private working set with a 352 KB executable open in the release build.

## Safety model

- Hex and resource edits cannot be pending at the same time. This prevents a resource rebuild from moving offsets under an unsaved byte edit.
- The first in-place save copies the file to `<name>_original<ext>`. If that name exists, it adds `_original_2`, `_original_3`, and so on. Save As writes a new file and does not create a backup.
- Plain hex saves keep the undo history.
- Text edits keep their original byte order mark and trailing NUL.
- Resource saves rebuild the PE by appending a `.brc` section and pointing the resource directory at it. The original `.rsrc` section is left untouched.
- Authenticode is not preserved. Outcrop warns before saving a signed image.
- Bulk scan is read-only. Only **Replace all** writes files, and every changed file is backed up first.
- Bulk runs skip the file currently open in Outcrop.
- Raw length changes stop at the PE image. Inside an executable, only same-length edits are allowed before the overlay. Overlay bytes can still change length.
- IPS creation requires real byte changes.
- IPS apply checks the section table, resource tree, and base relocations before writing.

Resource rebuilds add roughly the size of the old resource section to the file on each save. This is the cost of the append-only rebuild.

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

The executable is written to `target\release\outcrop.exe`.

The build uses a statically linked C runtime (`.cargo/config.toml`), LTO, size optimization, symbol stripping, and `panic = "abort"`.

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

## Project layout

```text
core/       engine: PE parsing and rebuild, resources, previews, export, strings, IPS, bulk replace, hashes, session
ui/         Slint views: shell, hex, resources, PE, patch, bulk, strings, theme, icons
app/        Rust wiring: window, file dialogs, clipboard, persistence, input
assets/     IBM Plex fonts, icon generator, generated icon and banner
packaging/  installer scripts and release pipeline
docs/       screenshots used by this README
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Outcrop is released under the [MIT License](LICENSE).

Outcrop is built with [Slint](https://slint.dev) under its royalty-free license. The required AboutSlint attribution is in the app's About dialog. The IBM Plex fonts are licensed under the SIL Open Font License 1.1. Some interface icons are adapted from [Lucide](https://lucide.dev) under the ISC License. See [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) for details.
