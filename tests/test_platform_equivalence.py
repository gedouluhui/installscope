"""Explicit lexical equivalence policies, independent of the host filesystem."""
import json
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path

from test_analysis import wheel

from installscope import audit_wheels
from installscope.archive import member_name
from installscope.scheme import Scheme, validate_windows_component


def destination(platform, member):
    mapper = Scheme(platform)
    return mapper.destination({'distribution': 'a', 'version': '1.0', 'root_is_purelib': True},
                              {'member': member, 'kind': 'file'})


def windows_scheme(root):
    return dict.fromkeys(('purelib', 'platlib', 'scripts', 'headers', 'data'), root)


class PlatformEquivalenceTests(unittest.TestCase):
    def test_posix_is_case_sensitive_and_byte_sensitive_for_unicode_forms(self):
        composed = 'Caf\u00e9.py'
        decomposed = unicodedata.normalize('NFD', composed)
        self.assertNotEqual(composed.encode('utf-8'), decomposed.encode('utf-8'))
        self.assertEqual(destination('posix', composed), '/venv/lib/python/site-packages/Caf\u00e9.py')
        self.assertNotEqual(destination('posix', composed), destination('posix', decomposed))
        self.assertNotEqual(destination('posix', 'Pkg.py'), destination('posix', 'pkg.py'))

    def test_macos_normalizes_nfc_but_keeps_case_distinct(self):
        composed = 'Caf\u00e9.py'
        decomposed = unicodedata.normalize('NFD', composed)
        self.assertEqual(destination('macos', composed), '/venv/lib/python/site-packages/Caf\u00e9.py')
        self.assertEqual(destination('macos', composed), destination('macos', decomposed))
        self.assertNotEqual(destination('macos', composed), destination('macos', 'CAF\u00c9.py'))

    def test_windows_uses_unicode_casefold_for_destinations(self):
        self.assertEqual(destination('windows', 'Stra\u00dfe.py'), destination('windows', 'STRASSE.py'))

    def test_windows_rejects_reserved_devices_and_superscript_digit_forms(self):
        names = ['CON', 'con.txt', 'PRN', 'aux.log', 'NUL', 'CONIN$', 'CONOUT$']
        names += ['COM' + str(number) for number in range(1, 10)]
        names += ['LPT' + str(number) for number in range(1, 10)]
        names += ['COM\u00b9', 'COM\u00b2.txt', 'LPT\u00b3', 'COM\u00b3']
        for name in names:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    validate_windows_component(name)
                with self.assertRaises(ValueError):
                    destination('windows', name)

    def test_windows_rejects_ads_trailing_marks_controls_and_invalid_characters(self):
        for name in ('file:stream', 'name.', 'name ', 'bad\x01name', 'bad<name', 'bad>name',
                     'bad"name', 'bad|name', 'bad?name', 'bad*name', 'bad/name'):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    validate_windows_component(name)

    def test_windows_component_limit_counts_utf16_code_units_not_python_characters(self):
        at_limit = '\U0001f600' * 127 + 'a'
        over_limit = '\U0001f600' * 128
        self.assertEqual(len(at_limit), 128)
        self.assertEqual(len(at_limit.encode('utf-16-le', errors='surrogatepass')) // 2, 255)
        self.assertEqual(len(over_limit.encode('utf-16-le', errors='surrogatepass')) // 2, 256)
        self.assertEqual(validate_windows_component(at_limit), None)
        with self.assertRaises(ValueError):
            validate_windows_component(over_limit)
        with self.assertRaises(ValueError):
            destination('windows', over_limit)

    def test_windows_accepts_drive_roots_and_canonicalizes_mixed_separators(self):
        mapper = Scheme('windows', windows_scheme(r'C:\venv/Lib\site-packages'))
        self.assertEqual(mapper.values['purelib'], 'C:/venv/Lib/site-packages')
        self.assertEqual(destination('windows', 'pkg/module.py'),
                         'c:/venv/lib/site-packages/pkg/module.py')

    def test_windows_drive_root_remains_absolute_in_reported_scheme(self):
        mapper = Scheme('windows', windows_scheme('C:/'))
        self.assertEqual(mapper.values['purelib'], 'C:/')
        self.assertEqual(destination('windows', 'pkg/module.py'),
                         'c:/venv/lib/site-packages/pkg/module.py')

    def test_windows_rejects_unc_and_device_namespace_roots(self):
        for root in ('//server/share/venv', r'\\server\share\venv', r'\\?\C:\venv',
                     r'\\.\C:\venv', r'\Device\HarddiskVolume1\venv'):
            with self.subTest(root=root):
                with self.assertRaises(ValueError):
                    Scheme('windows', windows_scheme(root))

    def test_windows_rejects_relative_and_traversing_roots(self):
        for root in ('C:venv', '/venv', 'C:/venv/../outside'):
            with self.subTest(root=root):
                with self.assertRaises(ValueError):
                    Scheme('windows', windows_scheme(root))

    def test_windows_validates_scheme_root_components_before_mapping(self):
        for component in ('CON', 'COM\u00b9', 'name.', 'file:ads', '\U0001f600' * 128):
            with self.subTest(component=component):
                with self.assertRaises(ValueError):
                    Scheme('windows', windows_scheme('C:/venv/' + component))

    def test_archive_member_names_remain_slash_only(self):
        self.assertEqual(member_name('pkg/sub/module.py'), 'pkg/sub/module.py')
        for name in (r'pkg\module.py', r'pkg\sub/module.py', r'pkg/sub\module.py'):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    member_name(name)
                with self.assertRaises(ValueError):
                    destination('windows', name)

    def test_macos_audit_reports_nfc_collision_and_explicit_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            composed = 'Caf\u00e9.py'
            decomposed = unicodedata.normalize('NFD', composed)
            a = wheel(root, 'a', {composed: b'a'})
            b = wheel(root, 'b', {decomposed: b'b'})
            report = audit_wheels([a, b], platform='macos')
            self.assertEqual(report['status'], 'CONFLICT')
            self.assertIn('file_collision', {finding['rule'] for finding in report['findings']})
            self.assertEqual(report['scheme']['platform'], 'macos')
            policy = report['scope']['platform_policy']
            self.assertEqual(policy['macos']['unicode_normalization'], 'NFC')
            self.assertEqual(policy['macos']['case_sensitive'], True)
            self.assertEqual(policy['posix']['unicode_normalization'], 'none')
            self.assertEqual(policy['windows']['case_sensitive'], False)

    def test_windows_invalid_member_is_an_error_not_a_collision_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = wheel(root, 'a', {'COM\u00b9': b'a'})
            b = wheel(root, 'b', {'other.py': b'b'})
            report = audit_wheels([a, b], platform='windows')
            self.assertEqual(report['status'], 'ERROR')
            self.assertEqual(report['inventory'], [])
            self.assertIn('invalid_wheel', {finding['rule'] for finding in report['findings']})

    def test_cli_accepts_macos_platform(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = wheel(root, 'a', {'pkg.py': b'a'})
            result = subprocess.run([sys.executable, '-m', 'installscope', 'audit', str(a),
                                     '--platform', 'macos', '--json', str(root / 'report.json')],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report['status'], 'CLEAR')
            self.assertEqual(report['scheme']['platform'], 'macos')
            self.assertEqual(json.loads((root / 'report.json').read_text())['status'], 'CLEAR')


if __name__ == '__main__':
    unittest.main()
