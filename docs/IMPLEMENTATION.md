# Implementation evidence

2026-11-18, owner-run Windows x64 / Python 3.12.3, standard-library runtime.

- Core RED: 17 unittest methods produced 24 failures including subtests because audit_wheels was absent. Local ignored evidence is artifacts/core-red.log.
- Core GREEN: the same 17 tests passed after actual archive parsing, RECORD validation, destination mapping and ownership analysis were implemented.
- Additional RED: directory-count mismatch was accepted, member-count limits ran after ZipFile allocation, and a failed input reset the effective remaining-budget accounting. A fixture initially searched for literal backslash escape text instead of ZIP signature bytes; it was corrected first, then the actual product failure was reproduced.
- Added bounded central-directory preflight before ZipFile; reject ZIP64/multi-disk directory records; stop on the first invalid wheel, preserving previous evidence. The 20-test core suite passed.
- CLI/report RED: three tests failed for missing CLI/report behavior. After implementation, the combined 23 tests passed and `python -m installscope demo --output artifacts/demo` produced real CLEAR/CONFLICT reports.
- Independent installer oracle: `PYTHONPATH=src python -m unittest discover -s tests -p test_installer.py -v` passed. pip installed only two self-generated harmless packages into separate temporary targets with --no-index --no-deps --no-compile; their root and .data/purelib files reached the same relative path, matching the analyzer.
- Report-limit retention had a separate failing assertion before the limits fields were added.

The analyzer does not run pip or execute .pth contents. Its no-execution test starts with an absent marker, audits an input containing a harmless marker-writing import line, confirms absence, and separately executes the exact test line as a positive control. No existing environment is modified.

Limits: declared virtual payload destinations only; no generated wrappers/pyc, installed-environment snapshot, dependency/ABI/CVE analysis or complete filesystem/installer model. Windows casefold is explicitly a policy, not exact OS behavior. Independent code review, final full-suite run, build and visual checks follow separately.

## Independent review and correction round

The reviewer found three concrete parser-boundary problems and a CI omission. The owner reproduced all defects with named red tests: a ZIP64 directory concealed inside an ordinary central-directory entry could override preflight; ZipExtFile clipped a much larger deflate stream to a forged one-byte length, hiding expansion; Windows ambiguity rejection applied to members but not scheme roots; CI lacked a built-wheel outside-checkout verification step.

Corrections: reject a ZIP64 locator exactly where Python's directory selector recognizes it, then verify the selected directory range/count; decode stored/deflate payloads with a bounded raw reader before any declared-size clipping, validating headers, extents, actual output, CRC, end-of-stream and data descriptors; use the same Windows component validation for scheme roots and members, with ordinary-drive roots only; add scripts/check_distribution.py and execute it after wheel build in CI.

Controls include a standard-parser positive demonstration of hidden directory selection and clipped output, valid stored/deflated seekable and streaming-descriptor wheels, CRC corruption, and a guard proving the analyzer no longer calls ZipExtFile.open for payloads. The owner additionally reproduced and rejected unsupported encryption/patch flags during the new raw-reader transition.

The attempted independent fix re-review did **not start**: the agent service returned a daily billing/count limit (zero tool calls). It was not silently rerouted to another identity. Therefore the first independent review occurred, but the corrected version has owner verification rather than a second independent approval.

The owner added raw-record controls independent of the wheel fixture builder: stored/deflated and data-descriptor combinations, empty and large random/compressible data across 64-KiB boundaries, trailing compressed bytes, truncated streams, wrong descriptors and output-budget refusal. Latest full-suite command `PYTHONPATH=src python -m unittest discover -s tests -v`: 38 tests passed. The distribution checker was exercised on a freshly built correction-stage wheel and confirmed source bytes, payload allowlist and installed CLI outside the checkout. Final wheel verification is recorded separately below.

This review gap remains explicit. No full ZIP-security or filesystem-sandbox certification is claimed.

## Final installed-package verification

The owner rebuilt only this still-unreleased project, checked packaged module bytes against current source, installed into a temporary target, and ran all 38 tests outside the source checkout. Disabling file-collision handling in an isolated copy was caught by `test_root_and_data_remap_collide`; original source hashes were unchanged. The repository's own distribution verifier then passed its payload allowlist, source-byte and outside-checkout CLI checks.

The final installed CLI's collision report was opened in Chrome at actual emulated 360 and 1200 CSS pixel viewports, with the page visibly selected. Root horizontal overflow was absent, details changed from closed to open, both owners and eight inventory rows were visible, and no external resource timing entries were observed. No saved screenshot asset or cross-browser/accessibility certification is claimed.

Machine-readable source/wheel fingerprints, generator fingerprint, mutation evidence, visual observations and the independent-review limitation: [verification.json](verification.json).

## Platform policy and report publication hardening

2026-11-27, owner-run Windows x64 / Python 3.12.3. The POSIX-native control is included in the Ubuntu CI matrix but was not executed on this Windows host.

- Destination mapping now declares `posix`, `macos` and `windows` policies in API, CLI and report scope. POSIX preserves exact case and Unicode bytes; macOS normalizes destinations to NFC while retaining case distinctions; Windows retains conservative Unicode casefold.
- Windows validation applies to scheme roots and archive-derived components before they become collision keys. It rejects traversal, UNC/device roots, ADS/colon, trailing dot/space, controls, invalid characters, reserved devices (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`, `CONIN$`, `CONOUT$`) and superscript-digit device forms. The component limit is 255 UTF-16 code units, not Python characters. Accepted mixed root separators have one canonical `/` representation.
- Archive names remain slash-only. Backslashes are rejected by the wheel-inspection boundary rather than reinterpreted by a platform mapper.
- POSIX report writes open the existing parent with `O_NOFOLLOW`, create a unique temporary with `O_EXCL` relative to that descriptor, revalidate directory identity and destination type, then replace through `src_dir_fd`/`dst_dir_fd`. Cleanup also uses the open descriptor.
- Windows report writes reject reparse-point parents using the complete stat result, then open the parent with `CreateFileW` and read/write sharing without delete sharing. Windows therefore rejects parent rename/replacement until publication or cleanup finishes. Temporary cleanup opens the exact file, verifies volume/file-index identity, and deletes through `SetFileInformationByHandle`; a pathname replacement is never unlinked merely because an earlier stat matched.

The parent-race regression performs real directory operations after temporary writing. On POSIX it substitutes a symlink parent; on Windows the anchored parent handle blocks directory rename/replacement and the operation fails closed. A separate POSIX-native control substitutes the pathname at the replace call and confirms the open directory descriptor still publishes only into the original, renamed directory. Windows controls also create a real junction without administrator privileges and prove it is rejected, and inject a temporary-file replacement during failed-publication cleanup to prove the victim file is not deleted. Privileged Windows symlink-positive controls skip explicitly when symlink creation is unavailable; the junction, substitution and cleanup regressions do not skip.

## Third independent review and correction round

2026-11-30, owner-run Windows x64 / Python 3.12.3. Five review findings were reproduced before production edits with this command:

```sh
PYTHONPATH='src;tests' python -m unittest -v \
  test_pip_report.PipReportTests.test_real_offline_pip_cross_target_uses_declared_selection_not_host_environment \
  test_pip_report.PipReportTests.test_report_requires_dist_must_match_inspected_wheel_metadata \
  test_pip_report.PipReportTests.test_report_closure_must_include_unconditional_wheel_dependency \
  test_pip_report.PipReportTests.test_archive_inspection_failure_does_not_leave_selected_provenance \
  test_pip_report.PipReportTests.test_wheelhouse_junction_ancestor_is_rejected
```

RED result: 5 tests ran and all 5 failed for the reviewed behavior. The cross-target CLI rejected the new target-selection arguments; forged report dependencies and an omitted unconditional dependency both returned CLEAR; a corrupt hash-matching wheel reported `selected_count=3`; and a real junction in the wheelhouse ancestry returned CLEAR.

Corrections:

- Pip-report mode now accepts caller-declared `target_python_version` and `target_platform`. `pip_report.environment` remains pip's host environment; `target_environment` and `target_selection` separately represent the effective compatibility target and its caller/report source. A real offline pip dry-run with `--python-version 3.10 --platform win_amd64 --implementation cp --abi cp310 --only-binary=:all:` selects a `cp310-cp310-win_amd64` wheel on the Python 3.12 host. The host-only control is incompatible; the explicit-target control is CLEAR with one inspected selection.
- Wheelhouse validation checks every existing ancestor for Windows reparse points as well as the final directory. Real `cmd /c mklink /J` controls cover both a junction wheelhouse and `<junction>/wheelhouse`.
- Archive inspection returns METADATA `Requires-Dist`. Pip-report auditing compares it exactly with each report entry, records `metadata_verified`, and rejects unconditional wheel dependencies absent from the report closure. Marker-bearing dependency selection remains pip's resolver responsibility and is not reimplemented.
- Artifact status remains `pending_inspection` until `audit_wheels` commits an input. `selected_count` counts committed inputs only. A hash-matching wheel with a destroyed local ZIP header is ERROR with `selected_count=0`, no selected closure entries, and `inspection_failed`; later unattempted artifacts are `not_inspected`.

GREEN evidence: the cross-target test passed 1/1; the two junction controls passed 2/2; dependency metadata/closure plus the real pip closure passed 3/3; archive-failure provenance plus selected/hash-mismatch controls passed 3/3. The full source command `PYTHONPATH=src python -m unittest discover -s tests -v` then passed 100 tests with 4 explicit platform skips. No version bump, commit, push, network resolution or package execution was performed.

A standalone offline reproduction repeated the real pip cross-target dry-run and real `mklink /J` ancestor control. Its observed results were: pip host Python 3.12; host-only audit ERROR with `incompatible_wheel`; explicit 3.10/win_amd64 audit CLEAR with `selected_count=1`; junction-ancestor audit ERROR with `invalid_request` and `wheelhouse ancestors must not contain reparse points`.

Distribution verification used `python -m build --wheel` and `python scripts/check_distribution.py`. The unchanged-version `installscope-0.1.2-py3-none-any.whl` had SHA-256 `c760a17522d03f1c7770631542842ec7b62e8e7a30a3b35a9ff55f1727ab886a`; payload allowlist, source-byte equality and isolated installed CLI all passed. A temporary `pip install --no-index --no-deps --target` installation was imported from that target outside the checkout, then `python -m unittest discover -s <repo>/tests -v` passed all 100 tests with the same 4 explicit skips. `python scripts/check_docs.py` passed with 8 required files and 7 local links.
