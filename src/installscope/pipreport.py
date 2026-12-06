"""Read pip's resolved install report and select matching local wheel artifacts.

This module never invokes pip, resolves requirements, opens report URLs, writes
wheelhouse files, or imports package code. The report is the closure authority.
"""
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from . import __version__
from .analysis import audit_wheels
from .archive import normalize_identity, normalize_version, wheel_filename
from .scheme import PLATFORM_POLICY

_SHA256_RE = re.compile(r'[0-9a-fA-F]{64}\Z')
_REQUIREMENT_NAME_RE = re.compile(r'\s*([A-Za-z0-9][A-Za-z0-9._-]*)')
_MARKER_RE = re.compile(r'\s*;\s*(?=[A-Za-z_(])')


class PipReportError(ValueError):
    def __init__(self, message, rule='invalid_pip_report'):
        super().__init__(message)
        self.rule = rule


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON object key: ' + key)
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError('non-finite JSON number: ' + value)


def _text(value, field, limit=4096):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(c) < 32 for c in value):
        raise ValueError('invalid ' + field)
    return value


def _environment(value):
    if not isinstance(value, dict):
        raise ValueError('pip report environment must be an object')
    required = ('implementation_name', 'python_version', 'sys_platform', 'platform_machine')
    result = {key: _text(value.get(key), 'environment.' + key, 128) for key in required}
    if not re.fullmatch(r'[0-9]+\.[0-9]+', result['python_version']):
        raise ValueError('invalid environment.python_version')
    return result


def load_pip_report(path, max_bytes):
    path = Path(path)
    with path.open('rb') as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError('pip report size limit exceeded')
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError('malformed pip report JSON') from exc
    if not isinstance(data, dict) or data.get('version') != '1' or not isinstance(data.get('install'), list):
        raise ValueError('unsupported pip report schema')
    installs = data['install']
    if not 1 <= len(installs) <= 1024:
        raise ValueError('pip report must select 1..1024 artifacts')
    _text(data.get('pip_version'), 'pip_version', 128)
    environment = _environment(data.get('environment'))
    closure, seen, seen_projects = [], set(), set()
    for item in installs:
        if not isinstance(item, dict):
            raise ValueError('pip install entry must be an object')
        metadata = item.get('metadata')
        download = item.get('download_info')
        if not isinstance(metadata, dict) or not isinstance(download, dict):
            raise ValueError('pip install entry lacks metadata or download_info')
        name = _text(metadata.get('name'), 'metadata.name', 256)
        version = _text(metadata.get('version'), 'metadata.version', 256)
        normalized_name, normalized_version = normalize_identity(name), normalize_version(version)
        if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?', name):
            raise ValueError('invalid metadata.name')
        key = (normalized_name, normalized_version)
        if key in seen:
            raise PipReportError('duplicate report artifact: ' + normalized_name + '==' + normalized_version,
                                 'duplicate_report_artifact')
        seen.add(key)
        if normalized_name in seen_projects:
            raise PipReportError('multiple selected versions for project: ' + normalized_name,
                                 'duplicate_report_project')
        seen_projects.add(normalized_name)
        if type(item.get('requested')) is not bool:
            raise ValueError('requested must be a boolean')
        archive = download.get('archive_info')
        hashes = archive.get('hashes') if isinstance(archive, dict) else None
        if not isinstance(hashes, dict):
            raise ValueError('pip artifact lacks archive_info.hashes')
        digest = hashes.get('sha256')
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise ValueError('pip artifact lacks a valid SHA-256')
        digest = digest.lower()
        if isinstance(archive, dict) and 'hash' in archive:
            declared = archive['hash']
            if not isinstance(declared, str) or declared.lower() != 'sha256=' + digest:
                raise ValueError('pip artifact hash fields disagree')
        url = _text(download.get('url'), 'download_info.url', 8192)
        requires = metadata.get('requires_dist', [])
        if not isinstance(requires, list) or len(requires) > 1024:
            raise ValueError('metadata.requires_dist must be a list')
        requires = [_text(req, 'Requires-Dist', 4096) for req in requires]
        closure.append({'name': name, 'normalized_name': normalized_name, 'version': version,
                        'normalized_version': normalized_version, 'requested': item['requested'],
                        'is_direct': item.get('is_direct') if type(item.get('is_direct')) is bool else False,
                        'requires_dist': requires, 'artifact_url': url,
                        'artifact': {'status': 'pending', 'sha256': digest, 'wheel': None, 'candidates': [],
                                     'metadata_verified': False},
                        'selected': False})
    return {'path': str(path.resolve()), 'pip_version': data['pip_version'], 'environment': environment,
            'resolver_executed': False, 'report_entries': len(closure)}, closure


def _requirement_name(value):
    match = _REQUIREMENT_NAME_RE.match(value)
    if match is None:
        raise ValueError('invalid Requires-Dist project name')
    return normalize_identity(match.group(1))


def _validate_dependency_metadata(report, audited):
    inspected = {item['input']: item for item in audited['inputs']}
    closure_by_name = {item['normalized_name']: item for item in report['dependency_closure']}
    for item in report['dependency_closure']:
        artifact = item['artifact']
        wheel = inspected.get(artifact.get('wheel'))
        if wheel is None:
            continue
        if item['requires_dist'] != wheel['requires_dist']:
            artifact['metadata_verified'] = False
            report['findings'].append({
                'rule': 'dependency_metadata_mismatch', 'severity': 'error', 'input': wheel['input'],
                'owner': item['normalized_name'] + '@' + item['version'],
                'detail': 'Report Requires-Dist disagrees with inspected wheel METADATA.',
                'report_requires_dist': item['requires_dist'],
                'wheel_requires_dist': wheel['requires_dist'],
            })
        else:
            artifact['metadata_verified'] = True
    missing = set()
    for wheel in inspected.values():
        for requirement in wheel['requires_dist']:
            # Pip's report retains marker-bearing metadata even when the resolver
            # did not select that dependency for its target. Unconditional
            # dependencies, however, must have a corresponding closure artifact.
            if _MARKER_RE.search(requirement):
                continue
            dependency = _requirement_name(requirement)
            if dependency not in closure_by_name:
                missing.add((wheel['owner'], dependency))
    for owner, dependency in sorted(missing):
        report['findings'].append({
            'rule': 'missing_closure_dependency', 'severity': 'error', 'owner': owner,
            'dependency': dependency,
            'detail': 'Inspected wheel has an unconditional Requires-Dist absent from the report closure.',
        })


def _machine(value):
    value = value.lower()
    return {'amd64': 'x86_64', 'x86_64': 'x86_64', 'x64': 'x86_64', 'arm64': 'arm64', 'aarch64': 'arm64',
            'i386': 'x86', 'i686': 'x86', 'x86': 'x86'}.get(value, value)


def _target_platform(value):
    """Derive the marker/tag environment fields pip --platform does not report."""
    for platform in value.lower().split('.'):
        if platform.startswith('win_'):
            arch = platform[4:]
            machine = {'win32': 'x86', 'amd64': 'x86_64', 'x64': 'x86_64',
                       'arm64': 'arm64'}.get(arch, arch)
            return 'win32', 'Windows', 'nt', machine
        if platform.startswith(('manylinux', 'musllinux', 'linux_')):
            return 'linux', 'Linux', 'posix', _machine(platform.rsplit('_', 1)[-1])
        if platform.startswith('macosx_'):
            arch = platform.rsplit('_', 1)[-1]
            machine = {'universal2': 'universal2', 'fat64': 'x86_64', 'fat32': 'x86'}.get(arch, _machine(arch))
            return 'darwin', 'Darwin', 'posix', machine
    raise ValueError('unsupported target platform tag: ' + value)


def _target_environment(environment, python_version, platform):
    target = dict(environment)
    if python_version is not None:
        if not isinstance(python_version, str) or not re.fullmatch(r'[0-9]+\.[0-9]+(?:\.[0-9]+)?', python_version):
            raise ValueError('target_python_version must be a major.minor[.patch] version')
        target['python_version'] = '.'.join(python_version.split('.')[:2])
        target['python_full_version'] = python_version
    if platform is not None:
        if not isinstance(platform, str) or not platform.strip():
            raise ValueError('target_platform must be a pip-compatible platform tag')
        sys_platform, system, os_name, machine = _target_platform(platform)
        target.update(sys_platform=sys_platform, platform_system=system, os_name=os_name,
                      platform_machine=machine)
    source = 'caller' if python_version is not None or platform is not None else 'pip_report_environment'
    selection = {'source': source, 'python_version': python_version, 'platform': platform,
                 'meaning': 'Effective resolver target selection; pip report environment remains the host environment.'}
    return target, selection


def _compatible_tags(identity, environment):
    """Conservative filename-tag check against the report's target environment.

    It rejects demonstrably foreign interpreter/ABI/OS/architecture tags. It is
    not a replacement for pip's full platform tag ordering or libc checks.
    """
    python = environment['python_version'].split('.')
    major, minor = python[0], str(int(python[1]))
    implementation = environment['implementation_name'].lower()
    for python_tag in identity['python_tag'].split('.'):
        match = re.fullmatch(r'(py|cp|ip|pp|jy)([0-9])([0-9]*)', python_tag.lower())
        if not match:
            continue
        prefix, tag_major, tag_minor = match.groups()
        if tag_major != major or (prefix != 'py' and (tag_minor and tag_minor != minor)):
            continue
        if prefix != 'py' and prefix != {'cpython': 'cp', 'pypy': 'pp', 'jython': 'jy', 'ironpython': 'ip'}.get(implementation):
            continue
        for abi in identity['abi_tag'].split('.'):
            abi = abi.lower()
            abi_ok = abi == 'none' or (abi == 'abi3' and prefix == 'cp' and implementation == 'cpython'
                                      and (int(major), int(minor)) >= (3, 2)) or abi in (
                                          prefix + major + minor, prefix + major + minor + 'm')
            if not abi_ok:
                continue
            for platform in identity['platform_tag'].split('.'):
                platform = platform.lower()
                if platform == 'any':
                    return True
                system = environment['sys_platform'].lower()
                machine = _machine(environment['platform_machine'])
                if system.startswith('win') and platform.startswith('win_'):
                    arch = platform[4:]
                    if arch == machine or (arch == 'win32' and machine == 'x86') or (
                            arch == 'amd64' and machine == 'x86_64') or (arch == 'arm64' and machine == 'arm64'):
                        return True
                elif system.startswith('linux') and platform.startswith(('linux_', 'manylinux', 'musllinux')):
                    if platform.endswith('_' + machine):
                        return True
                elif system == 'darwin' and platform.startswith('macosx_'):
                    arch = platform.rsplit('_', 1)[-1]
                    if arch == machine or (arch == 'universal2' and machine in ('x86_64', 'arm64')):
                        return True
    return False


def _ordinary_directory(path):
    path = Path(os.path.abspath(path))
    try:
        info = path.lstat()
    except OSError as exc:
        raise ValueError('wheelhouse must be an existing ordinary directory') from exc
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)):
        raise ValueError('wheelhouse must be an existing ordinary directory')
    # Windows junctions are reported as ordinary directories by lstat(). Check
    # every existing ancestor as well, otherwise <junction>/wheelhouse bypasses
    # the final-component reparse-point policy.
    reparse_attribute = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)
    for ancestor in path.parents:
        try:
            ancestor_info = ancestor.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError('cannot validate wheelhouse ancestors') from exc
        if getattr(ancestor_info, 'st_file_attributes', 0) & reparse_attribute:
            raise ValueError('wheelhouse ancestors must not contain reparse points')
    return path


def wheelhouse_paths(wheelhouse):
    wheelhouse = _ordinary_directory(wheelhouse)
    try:
        return sorted((path for path in wheelhouse.iterdir() if path.name.endswith('.whl')), key=lambda path: path.name)
    except OSError as exc:
        raise ValueError('cannot enumerate wheelhouse: ' + type(exc).__name__) from exc


def _file_sha256(path, limit):
    digest = hashlib.sha256()
    size = 0
    with path.open('rb') as stream:
        while True:
            block = stream.read(min(1048576, limit - size + 1))
            if not block:
                break
            size += len(block)
            if size > limit:
                raise ValueError('wheel exceeds archive byte limit')
            digest.update(block)
    return digest.hexdigest()


def _empty_report(platform) -> dict[str, Any]:
    return {'schema_version': 1, 'tool': 'installscope', 'version': __version__, 'status': 'ERROR',
            'inputs': [], 'inventory': [], 'findings': [], 'scheme': {}, 'dependency_closure': [],
            'pip_report': {}, 'summary': {'expanded_bytes': 0, 'archive_bytes': 0, 'members': 0},
            'scope': {'existing_environment_checked': False, 'installer_generated_files_checked': False,
                      'inventory_complete': False, 'dependency_resolution_performed': False,
                      'network_access_performed': False, 'package_execution_performed': False,
                      'meaning': 'CLEAR covers only pip-report-selected wheel payloads in the declared virtual scheme.',
                      'platform_policy': {name: {**policy} for name, policy in PLATFORM_POLICY.items()}}}


def audit_pip_report(report_path, wheelhouse, *, platform='posix', scheme=None, max_archive_bytes=268435456,
                     max_uncompressed_bytes=536870912, max_members=20000, max_metadata_bytes=2097152,
                     target_python_version=None, target_platform=None):
    report: dict[str, Any] = _empty_report(platform)
    try:
        for name, value in [('max_archive_bytes', max_archive_bytes), ('max_uncompressed_bytes', max_uncompressed_bytes),
                            ('max_members', max_members), ('max_metadata_bytes', max_metadata_bytes)]:
            if type(value) is not int or value <= 0:
                raise ValueError(name + ' must be a positive integer')
        report['limits'] = dict(max_archive_bytes=max_archive_bytes, max_uncompressed_bytes=max_uncompressed_bytes,
                                max_members=max_members, max_metadata_bytes=max_metadata_bytes)
        wheelhouse = _ordinary_directory(wheelhouse)
        try:
            provenance, closure = load_pip_report(report_path, max_metadata_bytes)
        except ValueError as exc:
            report['findings'].append({'rule': getattr(exc, 'rule', 'invalid_pip_report'),
                                      'severity': 'error', 'detail': str(exc)})
            return report
        provenance['wheelhouse'] = str(wheelhouse.resolve())
        target_environment, target_selection = _target_environment(
            provenance['environment'], target_python_version, target_platform)
        provenance['target_environment'] = target_environment
        provenance['target_selection'] = target_selection
        report['pip_report'] = provenance
        report['dependency_closure'] = closure
        index: dict[tuple[str, str], list[tuple[Path, dict[str, str]]]] = {}
        try:
            entries = wheelhouse_paths(wheelhouse)
        except OSError as exc:
            raise ValueError('cannot enumerate wheelhouse: ' + type(exc).__name__) from exc
        for path in entries:
            if not path.name.endswith('.whl'):
                continue
            try:
                if path.is_symlink() or not path.is_file():
                    raise ValueError('wheelhouse wheel must be an ordinary file')
                identity = wheel_filename(path)
                key = (normalize_identity(identity['distribution']), normalize_version(identity['version']))
                index.setdefault(key, []).append((path, identity))
            except ValueError as exc:
                report['findings'].append({'rule': 'invalid_wheel', 'severity': 'error', 'input': path.name,
                                          'detail': str(exc)})
        paths, expected, path_items = [], {}, {}
        hashed_bytes = 0
        for item in closure:
            key = (item['normalized_name'], item['normalized_version'])
            candidates = index.get(key, [])
            artifact = item['artifact']
            artifact['candidates'] = [path.name for path, _ in candidates]
            if len(candidates) > 1:
                artifact['status'] = 'duplicate'
                report['findings'].append({'rule': 'duplicate_wheel', 'severity': 'error',
                                          'owner': item['normalized_name'] + '@' + item['version'],
                                          'detail': 'Multiple wheelhouse artifacts match the report identity.',
                                          'candidates': artifact['candidates']})
                continue
            if not candidates:
                same_name = [path.name for (name, _), values in index.items() if name == key[0] for path, _ in values]
                artifact['candidates'] = same_name
                artifact['status'] = 'incompatible' if same_name else 'missing'
                rule = 'incompatible_wheel' if same_name else 'missing_wheel'
                report['findings'].append({'rule': rule, 'severity': 'error',
                                          'owner': item['normalized_name'] + '@' + item['version'],
                                          'detail': 'No wheelhouse artifact matches the report identity.' if not same_name else
                                          'Wheelhouse has this project only at versions incompatible with the report.',
                                          'candidates': same_name})
                continue
            path, identity = candidates[0]
            if not _compatible_tags(identity, target_environment):
                artifact['status'] = 'incompatible'
                report['findings'].append({'rule': 'incompatible_wheel', 'severity': 'error', 'input': path.name,
                                          'detail': 'Wheel compatibility tags disagree with the effective target environment.'})
                continue
            size = path.stat().st_size
            if size > max_archive_bytes - hashed_bytes:
                artifact['status'] = 'incompatible'
                report['findings'].append({'rule': 'incompatible_wheel', 'severity': 'error', 'input': path.name,
                                          'detail': 'Selected wheels exceed the shared compressed archive budget.'})
                continue
            actual = _file_sha256(path, max_archive_bytes - hashed_bytes)
            hashed_bytes += size
            if actual != artifact['sha256']:
                artifact['status'] = 'hash_mismatch'
                artifact['actual_sha256'] = actual
                report['findings'].append({'rule': 'hash_mismatch', 'severity': 'error', 'input': path.name,
                                          'owner': item['normalized_name'] + '@' + item['version'],
                                          'detail': 'Wheel SHA-256 disagrees with the pip install report.'})
                continue
            artifact.update(status='pending_inspection', wheel=path.name)
            paths.append(path)
            path_items[path.name] = item
            expected[path.name] = actual
        provenance['selected_count'] = 0
        if paths:
            selection_findings = list(report['findings'])
            audited = audit_wheels(paths, platform=platform, scheme=scheme, max_archive_bytes=max_archive_bytes,
                                   max_uncompressed_bytes=max_uncompressed_bytes, max_members=max_members,
                                   max_metadata_bytes=max_metadata_bytes, expected_sha256=expected)
            inspected_names = {item['input'] for item in audited['inputs']}
            failed_names = {finding.get('input') for finding in audited['findings']
                            if finding['rule'] == 'invalid_wheel'}
            for name, item in path_items.items():
                if name in inspected_names:
                    item['selected'] = True
                    item['artifact']['status'] = 'selected'
                else:
                    item['selected'] = False
                    item['artifact']['status'] = 'inspection_failed' if name in failed_names else 'not_inspected'
            provenance['selected_count'] = len(inspected_names)
            for section in ('inputs', 'inventory', 'scheme', 'summary', 'limits'):
                report[section] = audited[section]
            report['findings'] = selection_findings + audited['findings']
            report['scope'].update(audited['scope'])
            _validate_dependency_metadata(report, audited)
        else:
            # Validate the declared scheme even when no artifact could be selected.
            from .scheme import Scheme
            mapper = Scheme(platform, scheme)
            report['scheme'] = {'platform': platform, 'roots': mapper.values,
                                'source': 'explicit' if scheme is not None else 'default', 'pip_scheme_used': False}
        severities = {finding['severity'] for finding in report['findings']}
        report['scope']['inventory_complete'] = 'error' not in severities
        report['status'] = 'ERROR' if 'error' in severities else 'CONFLICT' if 'conflict' in severities else 'CLEAR'
    except Exception as exc:
        report['findings'].append({'rule': 'invalid_request', 'severity': 'error',
                                  'detail': str(exc) if type(exc) is ValueError else type(exc).__name__})
        report['status'] = 'ERROR'
        report['scope']['inventory_complete'] = False
    return report
