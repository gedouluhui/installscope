"""Portable escaped evidence, safe local output, no JavaScript."""
import json
import os
import secrets
import stat
import tempfile
from html import escape
from pathlib import Path

# These flags are POSIX-only; typeshed does not declare them on Windows, and the
# POSIX writer is unreachable there. getattr keeps the module importable and typed.
_O_DIRECTORY = getattr(os, 'O_DIRECTORY', 0)
_O_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)


def _is_reparse_point(info):
    return bool(getattr(info, 'st_file_attributes', 0) &
                getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400))


def _same_identity(first, second):
    return (first.st_dev, first.st_ino) == (second.st_dev, second.st_ino)


def _validate_parent(path, expected=None):
    try:
        current = os.lstat(path)
    except FileNotFoundError:
        raise ValueError('report parent must be an existing directory') from None
    if stat.S_ISLNK(current.st_mode) or _is_reparse_point(current) or not stat.S_ISDIR(current.st_mode):
        raise ValueError('report parent must be an ordinary directory, not a symlink or reparse point')
    if expected is not None and not _same_identity(current, expected):
        raise ValueError('report parent identity changed during write')
    return current


def _validate_file_info(info):
    if stat.S_ISLNK(info.st_mode) or _is_reparse_point(info) or not stat.S_ISREG(info.st_mode):
        raise ValueError('report destination must be an ordinary file, not a symlink or directory')


def _validate_destination(path):
    _validate_parent(path.parent)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    _validate_file_info(info)
    return info


def _validate_posix_destination(parent_fd, name):
    try:
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    _validate_file_info(info)
    return info


def validate_outputs(paths, inputs=()):
    outputs = [Path(p) for p in paths if p is not None]
    known = [Path(p) for p in inputs]
    for path in outputs:
        _validate_destination(path)
        if any(path.resolve() == p.resolve() or
               (path.exists() and p.exists() and os.path.samefile(path, p)) for p in known):
            raise ValueError('report path aliases an input or another output')
        known.append(path)


def _revalidate_posix_parent(parent_fd, parent, expected):
    if not _same_identity(os.fstat(parent_fd), expected):
        raise ValueError('report parent identity changed during write')
    _validate_parent(parent, expected)


def _atomic_write_posix(path, content):
    parent, name = path.parent, path.name
    _validate_destination(path)
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW
    parent_fd = os.open(parent, flags)
    temporary = None
    fd = None
    try:
        expected = os.fstat(parent_fd)
        _revalidate_posix_parent(parent_fd, parent, expected)
        _validate_posix_destination(parent_fd, name)
        temporary = '.installscope-' + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600, dir_fd=parent_fd)
        stream = os.fdopen(fd, 'w', encoding='utf-8', newline='\n')
        fd = None
        with stream:
            stream.write(content)
        _revalidate_posix_parent(parent_fd, parent, expected)
        _validate_posix_destination(parent_fd, name)
        os.replace(temporary, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        temporary = None
    finally:
        if fd is not None:
            os.close(fd)
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        os.close(parent_fd)


def _windows_file_info(handle):
    import ctypes
    from ctypes import wintypes

    class Information(ctypes.Structure):
        _fields_ = [('attributes', wintypes.DWORD), ('creation', wintypes.FILETIME),
                    ('access', wintypes.FILETIME), ('write', wintypes.FILETIME),
                    ('volume', wintypes.DWORD), ('size_high', wintypes.DWORD),
                    ('size_low', wintypes.DWORD), ('links', wintypes.DWORD),
                    ('index_high', wintypes.DWORD), ('index_low', wintypes.DWORD)]

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)  # type: ignore[attr-defined, unused-ignore]
    kernel.GetFileInformationByHandle.argtypes = (wintypes.HANDLE, ctypes.POINTER(Information))
    kernel.GetFileInformationByHandle.restype = wintypes.BOOL
    information = Information()
    if not kernel.GetFileInformationByHandle(handle, ctypes.byref(information)):
        raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined, unused-ignore]
    identity = (information.volume, (information.index_high << 32) | information.index_low)
    return information.attributes, identity


def _open_windows_parent(path, expected):
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)  # type: ignore[attr-defined, unused-ignore]
    kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    handle = kernel.CreateFileW(str(path), 0x80000000, 0x00000003, None, 3, 0x02200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined, unused-ignore]
    try:
        attributes, identity = _windows_file_info(handle)
        if attributes & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400):
            raise ValueError('report parent must be an ordinary directory, not a reparse point')
        if identity != (expected.st_dev & 0xFFFFFFFF, expected.st_ino):
            raise ValueError('report parent identity changed during write')
        return handle, kernel
    except BaseException:
        kernel.CloseHandle(handle)
        raise


def _delete_windows_temporary(path, expected):
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)  # type: ignore[attr-defined, unused-ignore]
    kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.SetFileInformationByHandle.argtypes = (wintypes.HANDLE, ctypes.c_int,
                                                  wintypes.LPVOID, wintypes.DWORD)
    kernel.SetFileInformationByHandle.restype = wintypes.BOOL
    handle = kernel.CreateFileW(str(path), 0x00010080, 0x00000007, None, 3, 0x02200000, None)
    if handle == wintypes.HANDLE(-1).value:
        error = ctypes.get_last_error()  # type: ignore[attr-defined, unused-ignore]
        if error in (2, 3):
            return
        raise ctypes.WinError(error)  # type: ignore[attr-defined, unused-ignore]
    try:
        attributes, identity = _windows_file_info(handle)
        if attributes & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400):
            raise OSError('temporary file identity changed during cleanup')
        if identity != (expected.st_dev & 0xFFFFFFFF, expected.st_ino):
            raise OSError('temporary file identity changed during cleanup')
        delete = wintypes.BOOL(True)
        if not kernel.SetFileInformationByHandle(handle, 4, ctypes.byref(delete), ctypes.sizeof(delete)):
            raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined, unused-ignore]
    finally:
        kernel.CloseHandle(handle)


def _atomic_write_windows(path, content):
    _validate_destination(path)
    expected = _validate_parent(path.parent)
    parent_handle, kernel = _open_windows_parent(path.parent, expected)
    fd = None
    temporary = None
    try:
        fd, name = tempfile.mkstemp(prefix='.installscope-', dir=path.parent)
        temporary = Path(name)
        temporary_identity = os.fstat(fd)
        stream = os.fdopen(fd, 'w', encoding='utf-8', newline='\n')
        fd = None
        with stream:
            stream.write(content)
        _validate_parent(path.parent, expected)
        _validate_destination(path)
        os.replace(temporary, path)
        temporary = None
    finally:
        try:
            if fd is not None:
                os.close(fd)
            if temporary is not None:
                _delete_windows_temporary(temporary, temporary_identity)
        finally:
            kernel.CloseHandle(parent_handle)


def atomic_write(path, content):
    path = Path(path)
    if os.name == 'nt':
        _atomic_write_windows(path, content)
    else:
        _atomic_write_posix(path, content)


def to_html(report):
    def e(x):
        return escape(str(x), quote=True)

    findings = []
    for f in report['findings']:
        owners = ''.join('<li><b>' + e(i['owner']) + '</b> <code>' + e(i['member']) + '</code></li>' for i in f.get('owners', []))
        findings.append('<article><span class="tag">' + e(f['severity']) + '</span><h3>' + e(f['rule']) + '</h3><p>' + e(f['detail']) +
                        '</p><ul>' + owners + '</ul><div class="destination">' + e(f.get('destination', f.get('input', f.get('member', '')))) + '</div></article>')
    rows = ''.join('<tr><td>' + e(i['owner']) + '</td><td><code>' + e(i['member']) + '</code></td><td><code>' + e(i['destination']) +
                   '</code></td><td>' + e(i['kind']) + '</td></tr>' for i in report['inventory'])
    raw = e(json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False))
    closure_rows = ''.join(
        '<tr><td>' + ('root' if item.get('requested') else 'dependency') + '</td><td><code>' +
        e(item.get('normalized_name', '')) + '</code><td>' + e(item.get('version', '')) + '</td><td><code>' +
        e(item.get('artifact', {}).get('wheel') or item.get('artifact', {}).get('status', '')) +
        '</code></td><td>' + e(', '.join(item.get('requires_dist', []))) + '</td></tr>'
        for item in report.get('dependency_closure', []))
    closure = ''
    if report.get('pip_report'):
        scheme = report.get('scheme', {})
        closure = ('<h2>Selected dependency closure</h2><p>Pip resolved this selection; InstallScope did not resolve, '
                   'download, install or execute it.</p><div class="scroll"><table><tr><th>Role</th><th>Normalized identity</th>'
                   '<th>Version</th><th>Local wheel / status</th><th>Requires-Dist</th></tr>' + closure_rows +
                   '</table></div><h2>Scheme provenance</h2><p class="scope">Source: ' + e(scheme.get('source', '')) +
                   '; platform: ' + e(scheme.get('platform', '')) + '; pip scheme used: ' +
                   e(scheme.get('pip_scheme_used', False)) + '. Roots: <code>' +
                   e(json.dumps(scheme.get('roots', {}), sort_keys=True)) + '</code></p>')
    return '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>InstallScope · Destination ownership</title><style>*{box-sizing:border-box}body{margin:0;background:#f5f7fa;color:#1d2b43;font:16px/1.6 system-ui,sans-serif}main{max-width:1160px;margin:auto;padding:48px 24px}.brand{font:600 14px ui-monospace,monospace;letter-spacing:.12em;color:#425aa2}header{border-bottom:2px solid #425aa2;padding-bottom:24px}h1{font:500 clamp(32px,6vw,56px)/1.15 Georgia,serif;margin:20px 0}.status{background:#1d2b43;color:#fff;display:inline-block;padding:7px 16px}h2{margin-top:36px}.scope{background:#e8edf6;padding:18px;border-left:3px solid #425aa2}article{background:white;padding:20px;margin:16px 0;border:1px solid #d7deeb}h3{margin:6px 0}article ul{list-style:none;margin:12px 0;padding:0}article li{padding:9px;border-left:2px solid #425aa2;background:#f5f7fa;margin:6px 0}.destination{border-top:2px solid #9b431a;padding:10px;color:#9b431a;font:14px ui-monospace,monospace;overflow-wrap:anywhere}.tag{font:12px ui-monospace,monospace;color:#9b431a}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;background:white}th,td{border-bottom:1px solid #d7deeb;text-align:left;padding:11px;vertical-align:top}th{font-size:13px}code{font:12px/1.6 ui-monospace,monospace;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#e8edf6;padding:20px;font-size:12px}summary{cursor:pointer}summary:focus-visible{outline:3px solid #425aa2}footer{margin-top:36px;font-size:13px;color:#52637d}@media(max-width:600px){main{padding:24px 14px}}</style><main><header><div class="brand">INSTALLSCOPE / PAYLOAD OWNERSHIP</div><h1>Different packages.<br>The same destination?</h1><span class="status">''' + e(report['status']) + '''</span></header><p class="scope">''' + e(report['scope']['meaning']) + '''</p>''' + closure + '''<h2>Ownership findings</h2>''' + (''.join(findings) or '<p>No conflict in the declared payload write set.</p>') + '''<h2>Installation map</h2><div class="scroll"><table><tr><th>Owner</th><th>Inside wheel</th><th>Virtual destination</th><th>Kind</th></tr>''' + rows + '''</table></div><details><summary>Scope, hashes, limits and complete JSON</summary><pre>''' + raw + '''</pre></details><footer>Inspected locally without installing or executing the supplied wheels. RECORD consistency does not prove package trustworthiness.</footer></main></html>'''
