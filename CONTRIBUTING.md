# Contributing

Thanks for taking a look. Outcrop edits real executables, so the first rule is simple: a change must not make a save less safe.

## Set up

Requirements:

- Windows 10 or 11, x64.
- Rust stable with the MSVC toolchain.
- Windows 10/11 SDK, for `rc.exe` used to embed the icon and version metadata.

```powershell
git clone https://github.com/debrainers/outcrop.git
cd outcrop
cargo build
cargo test
```

The debug build is enough for interface work. Use `cargo build --release` before measuring memory or producing a package.

## Tests

`cargo test` runs the unit tests in `core` and `app`. Tests that need a real executable are ignored by default:

```powershell
$env:OUTCROP_TEST_PE = "C:\Windows\System32\charmap.exe"
cargo test -- --ignored --nocapture
```

These cover PE rebuilds, save backups, resource edits, icon replacement, and strings scans. Run them before touching `core/src/session.rs`, `core/src/pe.rs`, or `core/src/bulk.rs`.

The interface can be rendered off-screen without opening a window:

```powershell
cargo run --example snapshot
```

Snapshots land in `%TEMP%\opencode\outcrop-snapshots`. Check both themes when changing layout or colour.

## Safety invariants

Keep these true unless a change is explicitly about relaxing one, in which case add a failing test first and explain the trade-off in the pull request.

1. Inside a PE image, a raw hex edit may not change the file length. Overlay bytes after the last section may.
2. Insert, delete, fill, text replacement, strings replacement, and bulk replacement must all respect the image boundary.
3. A resource save rebuilds the PE conservatively and must leave a loadable file.
4. IPS apply validates the section table, resource directory, and base relocations before writing.
5. The first in-place save creates a backup and never overwrites an existing backup.
6. Hex edits and resource edits stay mutually exclusive while either is pending.
7. Bulk scan is read-only; only the explicit replace writes.

If a guard is bypassed, treat it as a bug even if the output happens to load.

## Code layout

```text
core/       PE parsing and rebuild, resources, previews, export, strings, IPS, bulk, hashes, session
ui/         Slint views and theme
app/        window wiring, file dialogs, clipboard, persistence, input
assets/     fonts, icon generator, generated icon and banner
packaging/  installer scripts and the release pipeline
```

- Put file-format logic in `core`. The UI should not parse PE structures.
- Keep UI state in the Slint view or the thin app controller; keep durable logic testable in `core`.
- Match the surrounding naming and formatting. The codebase uses four spaces, `snake_case`, and direct error strings that a user can act on.
- Avoid new dependencies unless they replace more code than they add. The release is deliberately small and statically linked.

## Pull requests

- Keep the change focused. Separate a refactor from a behaviour change.
- Say what you tested and on which file. A system DLL is a good public test subject; do not attach proprietary binaries.
- Add or update tests for parser changes and for every safety guard.
- Update `CHANGELOG.md` under "Unreleased" for user-visible changes.
- Do not bump the version in a pull request; releases do that.

By contributing, you agree that your contribution is licensed under the MIT License.
