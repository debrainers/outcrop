# Security policy

Outcrop opens and rewrites untrusted binary files. Parser robustness, path handling, and the PE edit guards are security-relevant.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

Only the latest release receives fixes.

## Reporting a vulnerability

Do not open a public issue. Report privately through GitHub:

<https://github.com/debrainers/outcrop/security/advisories/new>

Include:

- The Outcrop version and Windows version.
- The smallest file or byte sequence that reproduces the problem. Use a synthetic file when possible so you do not have to share proprietary data.
- What happens: crash, hang, out-of-bounds read, write outside the document, backup overwrite, or a guard bypass that writes an invalid PE.
- The exact steps, including offset, resource, or patch path.

You should get an acknowledgement within seven days. If the report is valid, a fix and an advisory will be prepared before public details are posted. Credit is given unless you prefer otherwise.

## Scope

In scope:

- Crashes or memory errors while parsing PE headers, sections, resources, imports, exports, relocations, or version blocks.
- Writes outside the selected file, including backup-name collisions and path traversal from a file name.
- IPS apply writing a PE that bypasses the documented section, resource, or relocation checks.
- Bulk replace writing a file without its backup.
- Installer or uninstaller behaviour that writes outside `%LOCALAPPDATA%\Programs\Outcrop`.

Out of scope:

- The app failing to preserve an Authenticode signature. This is documented; rebuilt PEs cannot keep a valid signature.
- A modified binary failing a vendor's own hash or anti-tamper check.
- Denial of service from an intentionally enormous file beyond the documented limits.
- Issues that require the user to run a modified build.

## No bounty

This is a small open-source project. There is no paid bug bounty, but confirmed reports are credited in the release notes and advisory.
