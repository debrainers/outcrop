# Roadmap

Outcrop is a Windows PE workbench. The roadmap follows the work that supports that job: open a file, inspect it, edit bytes or resources, and save a file that still loads.

## Focus

- Open a PE quickly.
- Inspect sections, imports, exports, resources, strings, and hashes in one window.
- Edit bytes, text resources, version fields, and strings in place.
- Refuse writes that would break the PE.
- Back up, diff, and bulk replace from the same app.

A feature belongs here if it supports that loop or makes an edit safer.

## 0.1.0: Foundation

Shipped:

- Hex editor with undo, selection, insert/delete, fill, and add.
- PE inspector with sections, entropy, data directories, imports, and exports.
- Resource tree with text, version, string table, image, and binary editing.
- Strings scanner with UTF-16LE detection and multi-run replacement.
- Text, hex, integer, and float search with replacement.
- IPS create, apply, compare, and output validation.
- Folder-wide hex/text bulk replacer with dry-run and backups.
- PE edit guards for length changes, broken section tables, resources, and relocations.

## 0.2: Analysis

The next release adds analysis for the code already in the file.

- x86 and x64 disassembly view for a selected range or function.
- Recursive traversal from the entry point, exports, and chosen addresses.
- Function boundaries from prologues, call targets, and exception data.
- Cross-references: who calls, who jumps, who reads or writes an address.
- Symbol and string references shown next to instructions.
- Comments, bookmarks, and function names saved in a sidecar file beside the binary.
- Address navigation shared between Hex, disassembly, strings, and imports.

Out of scope for 0.2: ARM, MIPS, decompilation, and a full type system.

## 0.3: Comparison

- Section-aware and byte-aware diff between two PEs.
- Function-level diff once 0.2 lands.
- Patch-set export that can be reviewed, applied, and reverted as a unit.
- A rebuilt image hash and a short report of every changed structure.
- Clearer IPS diagnostics: name the directory or relocation that failed instead of only the file.

## 0.4: Workflow

- Signature scanning and a small signature library for common runtimes and packers.
- CLI for headless inspection, hashing, string scans, and patch application.
- Script hooks for repeatable edits, with the same PE guards as the UI.
- Import and export of address and name lists so work can move between sessions.
- Session restore that is explicit and easy to clear.

## 0.5 and later: Deeper analysis

These are research directions, not promises:

- Type recovery for common Windows APIs and structures.
- Pseudo-C for small, well-structured functions.
- Optional import of existing name and comment lists.
- A narrow decompiler built on a permissively licensed engine, if one fits the safety and size budget.

## Non-goals

- Support for architectures other than x86 and x64 in the near term.
- A plugin marketplace in the core app.
- Writing a decompiler before the disassembler, xrefs, and diffing are solid.
- Editing signed binaries while preserving Authenticode. Outcrop warns; it does not re-sign.
