# InstallScope

[![CI](https://github.com/gedouluhui/installscope/actions/workflows/ci.yml/badge.svg)](https://github.com/gedouluhui/installscope/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/tag/gedouluhui/installscope?label=release&sort=semver)](https://github.com/gedouluhui/installscope/releases)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://github.com/gedouluhui/installscope/blob/main/pyproject.toml)
[![License](https://img.shields.io/github/license/gedouluhui/installscope)](LICENSE)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/gedouluhui/installscope/badge)](https://securityscorecards.dev/viewer/?uri=github.com/gedouluhui/installscope)


![Recorded terminal session](docs/assets/demo.svg)

*The demo builds a wheelhouse where two wheels claim the same destination. pip resolves the pair without complaint; `audit` reads the same pip report and exits 1 because installing both would overwrite one file. Paths shortened; every other character is the recorded output. Raw transcript: [docs/assets/demo.txt](docs/assets/demo.txt).*

**Different wheel paths can install to the same file. See the owners before installing.**

InstallScope reads local Python wheels, validates their declared payloads and maps them into a **declared virtual installation scheme**. It explains cross-package file ownership conflicts without installing, importing or executing the supplied packages.

[中文说明](README.zh-CN.md)

## Try it in one minute

```sh
python -m pip install .
installscope demo --output demo
```

Open `demo/collision.html`. One package owns `shared/config.py`; another puts it under `.data/purelib/`. Both end up at the same destination. `demo/clear.html` shows the legitimate shared-namespace-directory control. The tiny wheels and reports are generated locally from actual analysis; choose a new output directory.

## Audit a wheelhouse selection

```sh
installscope audit first.whl second.whl --platform posix --json result.json --html result.html
```

```python
from installscope import audit_wheels
report = audit_wheels(["first.whl", "second.whl"], platform="windows")
assert report["status"] == "CLEAR", report["findings"]
```

Runtime dependencies: **Python standard library only**. No server, vulnerability database, API key or package-index request.

## Audit pip's resolved dependency selection

Generate a report and wheelhouse in a separate, trusted step, then give both to InstallScope:

```sh
python -m pip install --dry-run --ignore-installed --report pip-report.json \
  --find-links wheelhouse --no-index your-package
installscope audit --pip-report pip-report.json --wheelhouse wheelhouse \
  --platform windows --json result.json --html result.html
```

For a cross-target dry-run, repeat the resolver target explicitly when auditing; pip's report environment still describes the host running pip:

```sh
python -m pip install --dry-run --ignore-installed --only-binary=:all: \
  --python-version 3.10 --platform win_amd64 --implementation cp --abi cp310 \
  --find-links wheelhouse --no-index --report pip-report.json your-package
installscope audit --pip-report pip-report.json --wheelhouse wheelhouse \
  --target-python-version 3.10 --target-platform win_amd64 \
  --platform windows --json result.json --html result.html
```

The pip commands above are optional and are **never run by InstallScope**. The analyzer only reads the local JSON report and matching local `.whl` files; it does not resolve requirements, contact indexes, fetch report URLs, install packages, or import/execute package code. Reports use pip's install-report schema version 1. `--pip-report` and `--wheelhouse` must be supplied together and cannot be combined with positional wheel paths. `--target-python-version` and `--target-platform` also require pip-report mode.

Pip remains authoritative for the selected dependency closure. InstallScope matches each report entry to a wheelhouse artifact by PEP 503 normalized project name, normalized PEP 440 version, and the report's SHA-256. Missing wheels, multiple artifacts for one identity, wrong versions, incompatible interpreter/ABI/platform tags, and hash mismatches are **ERROR** findings. Duplicate report identities/projects, malformed or oversized reports, missing SHA-256 values, and disagreeing pip hash fields are also errors. Only report-selected wheels are hashed and audited; unrelated wheelhouse files are not opened as package payloads. Filename-tag compatibility is a conservative check against the effective target environment, not a replacement for pip's complete platform-tag or libc machinery.

After archive inspection, every report `Requires-Dist` list must equal the inspected wheel's METADATA. Unconditional wheel dependencies must also have a report-closure entry; marker-bearing dependency selection remains pip's resolver responsibility. Wheelhouse paths and every existing ancestor are checked for Windows reparse points, including junctions. `selected_count` counts only wheels that completed archive inspection; failed or unattempted closure artifacts use `inspection_failed` or `not_inspected` and remain unselected.

JSON output adds:

- `pip_report`: report/wheelhouse provenance, pip version, host `environment`, effective `target_environment`, caller/report `target_selection` source, and successfully inspected selected count. `resolver_executed` is always false.
- `dependency_closure`: every report artifact, normalized identity/version, root versus dependency role, verified `Requires-Dist`, original artifact URL as inert evidence, local wheel/status, SHA-256, and metadata-verification result. The URL is never fetched.
- `scheme`: `default` or `explicit` root source and `pip_scheme_used: false`; pip reports do not declare destination roots.
- Inventory `scheme_key`, `scheme_source`, and `scheme_provenance`: whether `Root-Is-Purelib` or a `.data/<category>` declaration chose the root, plus platform, category, root source, and actual virtual root.

HTML includes the selected closure and scheme provenance. The same API is available as `audit_pip_report(report_path, wheelhouse, ...)` with the existing platform, scheme, and resource-limit options. The default report-size limit is the existing 2 MiB metadata limit; lower it with `--max-metadata-bytes` when desired.

## The result is deliberately scoped

| Status / exit | Meaning |
|---|---|
| CLEAR / 0 | No conflict in the **declared payload write set**. Not an environment-safety certificate. |
| CONFLICT / 1 | Two payloads claim the same destination, or a file occupies a required directory. |
| ERROR / 2 | Invalid input, failed integrity checks, unsupported format or exceeded limits. Earlier findings remain visible. |
| INCOMPLETE / 3 | Reserved for future explicit partial-scan modes; v0.1 stops with ERROR rather than truncating. |

The report includes original paths, virtual destinations, owners, content hashes, input fingerprints, limits and coverage. Equal-content files with different owners still conflict: uninstalling one owner may remove a file another expects. Merely sharing a namespace **directory** is not a collision.

`.pth` import lines are reported as information with line number and hash, without executing or embedding the code. They are not automatically malicious; automatic loading depends on location and the interpreter's site processing.

### Where we are stricter than pip

PEP 427 requires every wheel filename component to be non-empty. `pip` 26.1.2 (via
`packaging`) accepts names that break that rule — an empty distribution name
(`-1.0-py3-none-any.whl`), empty compatibility tags (`pkg-1.0---any.whl`), doubled dots and
non-identifier Python tags. InstallScope rejects all of them and reports `ERROR`.

The divergence is deliberate and tested: `tests/test_quality_inputs.py` lists every case in
`PACKAGING_DIVERGENCES` and fails if either side changes, and CI pins `pip==26.1.2` so the
comparison cannot drift silently. If you need pip's lenient parsing, that is pip's behaviour,
not a contract this tool will reproduce.

## Declare the destination layout

`--platform` selects an explicit lexical policy; it does not emulate the host filesystem or a particular installer.

| Platform | Case | Unicode destination equivalence | Roots and components |
|---|---|---|---|
| `posix` | Sensitive | None: NFC and NFD remain distinct | Absolute POSIX virtual roots; no traversal |
| `macos` | Sensitive | NFC normalization: canonically equivalent destinations collide | POSIX-style roots; no traversal |
| `windows` | Conservative Unicode casefold | No additional normalization | Ordinary drive roots only; mixed separators normalize to `/`; UNC/device roots and traversal are rejected |

Windows component validation rejects `CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`, `CONIN$`, `CONOUT$` and their superscript-digit device forms, including names with extensions. It also rejects ADS/colon, trailing dots/spaces, control or invalid characters, and components longer than **255 UTF-16 code units** (a non-BMP character counts as two). Names are rejected rather than trimmed or rewritten. This is a conservative policy, **not an exact Win32 installer/filesystem emulator**.

Wheel archive member names are always slash-only. Backslashes and mixed separators are rejected, never interpreted as alternate separators. Every JSON/HTML report includes this three-platform policy in `scope.platform_policy` together with the selected virtual roots.

Defaults are virtual layouts printed in every report, not detected paths on your machine. Override with `--scheme scheme.json`:

```json
{
  "purelib": "/env/lib/python/site-packages",
  "platlib": "/env/lib64/python/site-packages",
  "scripts": "/env/bin",
  "headers": "/env/include",
  "data": "/env"
}
```

All five roots are required. Header and script destinations in real installers can be package-/installer-specific; provide the actual policy rather than assuming this example matches pip on every platform.

## Integrity and resource boundaries

- Checks duplicate names, traversal/absolute/backslash paths, metadata identity, supported digest/size records, symlinks, encryption and unsupported compression.
- A bounded central-directory scan runs **before** ZipFile creates its member objects; declared and observed counts must match. A ZIP64 locator at the position recognized by Python is rejected, including a hidden-directory override inside another entry's extra data.
- Payload decoding uses a bounded raw stored/deflate reader, not ZipExtFile's declared-length-clipped output. It checks local/central agreement, record extents, actual decoded size, CRC, end-of-stream and supported data descriptors. An output-size sentinel detects excess without materializing the hidden expansion.
- Defaults: 256 MiB total compressed input, 512 MiB expanded valid-input budget, 20,000 members, 2 MiB per metadata/`.pth` inspection buffer. Command options can lower/raise these explicit limits; this is not a process-RSS or time sandbox.
- Scanning stops at the first invalid input so an aborted input cannot repeatedly reuse the remaining byte budget. Summary bytes count validated inventories, not partial reads from the aborted input.
- v0.1 supports Wheel-Version 1.0, stored/deflated payloads and SHA-256/384/512 RECORD hashes. ZIP64 central directories and multi-disk archives are rejected. Input bytes must remain stable during inspection.
- CRC/RECORD consistency and SHA-256 identify bytes; **they do not prove origin, trustworthiness or absence of malware**. Python's ZIP implementation remains part of the trust boundary.

## Report output race boundary

Report destinations must have an existing ordinary parent directory. Symlink/reparse-point parents and symlink/non-file destinations are rejected before writing; temporary files are removed on failure.

On POSIX, `atomic_write()` opens the parent with `O_NOFOLLOW`, creates and replaces the report through that directory descriptor, and revalidates parent identity before publication. Once open, the descriptor remains the anchor even if the parent's pathname is renamed. On Windows, `atomic_write()` opens and verifies an ordinary non-reparse parent with `CreateFileW`, sharing read/write but **not delete**; Windows then rejects parent rename/replacement until the handle closes. Temporary cleanup opens and verifies the exact file identity before handle-based deletion. This anchors the parent-replacement boundary without claiming a general `dir_fd` emulator. Operations still fail closed if the host cannot open or verify the required handles.

**Not checked:** installed environments, generated console wrappers, rewritten script contents, `.pyc` files, dependency resolution, full ABI/platform-tag compatibility, arbitrary installer side effects or vulnerabilities. In pip-report mode, pip's already-resolved selection is checked for local artifact availability, archive/METADATA integrity and unconditional closure presence; InstallScope does not reproduce dependency resolution or evaluate marker-bearing dependency selection. No deletion, automatic repair or package execution is performed by the analyzer.

## Verify it

```sh
python -m unittest discover -s tests -v
python -m pip install build
python -m build --wheel
python scripts/check_distribution.py
```

Tests cover actual ZIP corruption, remapping collisions, platform policy, legal namespaces, ownership of equal bytes, file/directory prefixes and no-execution controls. An independent pip oracle installs **only self-generated harmless wheels into separate temporary targets** and confirms root/`.data/purelib` mapping. This installation occurs only in the test, never in the analyzer. A separate offline fixture uses `pip install --dry-run --report --no-index` to produce a real three-package dependency closure on each available CI platform; the analyzer is then guarded against subprocess, network, and package-code execution. A real offline cross-target dry-run proves that caller-declared `--target-python-version`/`--target-platform` selection is checked without rewriting pip's host environment. Windows controls create real junctions at the wheelhouse and at an ancestor. See [implementation evidence](docs/IMPLEMENTATION.md).

## Related work

[Wheel specification](https://packaging.python.org/en/latest/specifications/binary-distribution-format/), [check-wheel-contents](https://pypi.org/project/check-wheel-contents/), wheel-inspect and pip-audit solve important adjacent problems. InstallScope focuses on declared **multi-wheel destination ownership**, not replacing these tools or claiming a new scanning algorithm.

Small reproducible bug reports and additional installer-policy fixtures are welcome. Do not upload private wheels or sensitive reports. AI-assisted implementation; MIT. No PyPI publication, broad security certification or real-user adoption is claimed.

## Quickstart and support

### Problem
Map local wheel payloads into a declared installation scheme and expose cross-package destination conflicts before installing anything.

### Install
```sh
python -m pip install .
```

### Success
```sh
installscope demo --output demo
```
Expected: The self-generated clear and collision controls are both classified correctly; exit 0.

### Deliberate failure
```sh
installscope audit demo/demo_a-1.0-py3-none-any.whl demo/demo_b-1.0-py3-none-any.whl --platform posix
```
Expected: The two payloads claim the same destination and the command exits 1.

### Evidence and coverage boundaries
Evidence includes actual ZIP corruption, remapping collisions, platform policy, legal namespaces, equal-byte ownership, file/directory prefixes, no-execution controls, an independent pip oracle using only self-generated harmless wheels, real offline pip dry-run dependency and cross-target reports, dependency-METADATA mismatch controls, archive-failure selection provenance, and real Windows wheelhouse/ancestor junctions. CLEAR covers the declared payload write set, not overall environment safety.

### Support status
Version 0.1.2 supports Python 3.10+ with the standard library only. No PyPI publication or broad security certification is claimed. Maintenance is best-effort with no SLA.

### Limitations
Installed environments, generated wrappers, rewritten scripts, .pyc files, independent dependency resolution, full ABI/platform-tag compatibility, marker-bearing dependency selection, arbitrary installer side effects, and vulnerabilities are not checked. Pip-report mode verifies pip's already-resolved local selection and unconditional closure presence; it does not resolve dependencies itself. CRC/RECORD and SHA-256 do not prove origin or absence of malware.
