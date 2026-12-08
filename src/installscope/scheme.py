"""Pure lexical destination mapping, never a filesystem write."""
import re
import unicodedata
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

from .archive import member_name

KEYS = {'purelib', 'platlib', 'scripts', 'headers', 'data'}
PLATFORMS = ('posix', 'macos', 'windows')
PLATFORM_POLICY: dict[str, dict[str, Any]] = {
    'posix': {
        'case_sensitive': True,
        'unicode_normalization': 'none',
        'equivalence': 'Exact lexical strings; filesystem bytes and case remain distinct.',
    },
    'macos': {
        'case_sensitive': True,
        'unicode_normalization': 'NFC',
        'equivalence': 'NFC-normalized lexical strings; case remains distinct.',
    },
    'windows': {
        'case_sensitive': False,
        'unicode_normalization': 'none',
        'equivalence': 'Conservative Unicode casefold; not an exact Win32 installer/filesystem emulator.',
        'component_policy': 'Reject reserved/device names (including superscript digits), ADS/colon, trailing dot/space, controls, invalid characters and components over 255 UTF-16 code units.',
        'root_policy': 'Ordinary drive roots only; UNC/device namespaces and traversal are rejected; separators normalize to /. ',
    },
}
ARCHIVE_SEPARATOR_POLICY = 'Wheel member names are slash-only; backslashes are rejected, not interpreted as separators.'


def validate_windows_component(part):
    if (not isinstance(part, str) or not part or part in ('.', '..')
            or part.endswith((' ', '.'))
            or any(ord(c) < 32 or c in ':<>"/\\|?*' or 0xD800 <= ord(c) <= 0xDFFF for c in part)
            or len(part.encode('utf-16-le', errors='surrogatepass')) // 2 > 255):
        raise ValueError('unsupported or ambiguous Windows path component')
    base = part.split('.')[0].casefold().translate(str.maketrans('\u00b9\u00b2\u00b3', '123'))
    if re.fullmatch(r'con|prn|aux|nul|com[1-9]|lpt[1-9]|conin\$|conout\$', base):
        raise ValueError('reserved or device Windows path component')


class Scheme:
    def __init__(self, platform='posix', values=None):
        if platform not in PLATFORMS:
            raise ValueError('platform must be posix, macos or windows')
        self.platform = platform
        if values is None:
            if platform in ('posix', 'macos'):
                values = dict(purelib='/venv/lib/python/site-packages', platlib='/venv/lib/python/site-packages',
                              scripts='/venv/bin', headers='/venv/include', data='/venv')
            else:
                values = dict(purelib='C:/venv/Lib/site-packages', platlib='C:/venv/Lib/site-packages',
                              scripts='C:/venv/Scripts', headers='C:/venv/Include', data='C:/venv')
        if not isinstance(values, dict) or set(values) != KEYS:
            raise ValueError('scheme must explicitly supply purelib, platlib, scripts, headers and data')
        cls = PurePosixPath if platform in ('posix', 'macos') else PureWindowsPath
        normalized = {}
        for key, value in values.items():
            if not isinstance(value, str) or not cls(value).is_absolute() or '..' in cls(value).parts:
                raise ValueError('scheme roots must be absolute virtual paths without traversal')
            if platform == 'windows':
                parsed = cls(value)
                if not re.fullmatch(r'[A-Za-z]:', parsed.drive):
                    raise ValueError('Windows scheme supports ordinary drive roots only, not UNC/device namespaces')
                for component in parsed.parts[1:]:
                    validate_windows_component(component)
            canonical = cls(value).as_posix().rstrip('/')
            if platform == 'windows' and re.fullmatch(r'[A-Za-z]:', canonical):
                canonical += '/'
            normalized[key] = unicodedata.normalize('NFC', canonical) if platform == 'macos' else canonical
        self.values = normalized

    def classify(self, wheel, item):
        """Return the scheme category and the wheel declaration that chose it."""
        name = member_name(item['member'])
        pieces = name.split('/')
        if self.platform == 'windows':
            for part in pieces:
                validate_windows_component(part)
        top = pieces[0]
        key = 'purelib' if wheel['root_is_purelib'] else 'platlib'
        source = 'wheel-root-is-purelib'
        if top.endswith('.data'):
            if top != wheel['distribution'] + '-' + wheel['version'] + '.data':
                raise ValueError('unexpected .data root')
            if len(pieces) == 1 and item['kind'] == 'directory':
                return None
            if len(pieces) < 2 or pieces[1] not in KEYS:
                raise ValueError('unsupported .data installation category')
            key = pieces[1]
            source = 'wheel-data-category'
            pieces = pieces[2:]
            if not pieces and item['kind'] == 'file':
                raise ValueError('file cannot replace an installation scheme root')
        return {'scheme_key': key, 'scheme_source': source}

    def destination(self, wheel, item):
        classification = self.classify(wheel, item)
        if classification is None:
            return None
        name = member_name(item['member'])
        pieces = name.split('/')
        if pieces[0].endswith('.data'):
            pieces = pieces[2:]
        key = classification['scheme_key']
        path = self.values[key].rstrip('/') + ('/' + '/'.join(pieces) if pieces else '')
        if self.platform == 'windows':
            return path.casefold()
        return unicodedata.normalize('NFC', path) if self.platform == 'macos' else path
