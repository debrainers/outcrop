# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-11-30

First public release.

### Added

- Hex editor with 16 bytes per row, offset/hex/text columns, nibble entry, text entry, insert and delete, undo and redo, fill, add bytes, and go-to-offset.
- Nonsense remover for long runs of padding bytes, with a remembered threshold.
- Selection band across hex and text, a themed right-click copy menu, and Ctrl+C / Ctrl+Shift+C copies.
- PE inspector with headers, section entropy, data directories, imports, exports, and signed/.NET/DLL badges.
- Resource tree with text, VERSIONINFO, STRINGTABLE, image, and binary editing.
- Resource replace, add, export, and delete, including icon group and bitmap reconstruction.
- Strings scanner for ASCII/UTF-8 and UTF-16LE runs, with filtering, multi-select, replacement, and TSV export.
- Text, hex, integer, and float search with UTF-8, UTF-16LE, and ANSI modes and in-place replacement.
- IPS patch creation, application, and comparison.
- Folder-wide bulk replacer with dry-run scanning, extension filters, and backups.
- SHA-256 and CRC32 for the open file.
- Dark and light themes, custom title bar, embedded IBM Plex fonts, and a Slint interface.
- Per-user installer, portable ZIP, Start Menu shortcut, and uninstall entry.

### Safety

- Raw length-changing edits inside a PE image are refused; overlay edits are still allowed.
- IPS output is refused if the patched file has a broken section table, resource directory, or base relocations.
- The first in-place save creates a numbered backup and never overwrites an existing one.
- Hex and resource edits are mutually exclusive while either is pending.
- Bulk replace refuses length-changing replacements inside a PE image and backs up every changed file.
- Saving a signed image warns that Authenticode will not survive the rebuild.

[Unreleased]: https://github.com/debrainers/outcrop/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/debrainers/outcrop/releases/tag/v0.1.0
