# Changelog

## 0.1.2 — 2026-11-30

## Unreleased

- Add `audit --pip-report REPORT --wheelhouse DIRECTORY` and `audit_pip_report()` to consume pip's resolved install-report selection without resolving, downloading, installing, or executing packages.
- Match local wheel artifacts by PEP 503 name, normalized PEP 440 version, and SHA-256; report missing, duplicate, incompatible, and hash-mismatched wheels as ERROR.
- Report the selected dependency closure, pip target-environment provenance, and default/explicit scheme plus wheel category provenance in JSON and HTML.
- Add offline, harmless pip dry-run dependency fixtures on available CI platforms, RED/GREEN edge-case coverage, and a `v*` tag trigger while preserving branch and pull-request checks.

## 0.1.1 — 2026-11-28

- Complete independent scoped re-review of the Windows reparse-point, anchored-parent and cleanup-handle fixes.
- Current source version. Publication status and supported environments are documented in [README.md](README.md).

- Align public governance, bilingual quickstarts, issue templates, and documentation validation.
- Add explicit POSIX/macOS/Windows destination equivalence, NFC handling for macOS, and UTF-16-aware Windows component/device validation.
- Anchor POSIX report publication to a no-follow parent directory descriptor; on Windows, reject reparse points, hold a no-delete-share parent handle through publication, and delete failed temporaries only after handle identity verification.
- Pin external CI Actions to immutable commit SHAs while retaining built-wheel verification.

## 0.1.0

- Current source version. Publication status and supported environments are documented in [README.md](README.md).
