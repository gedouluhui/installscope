"""Regression controls for explicit policies and descriptor interpretation."""
import io
import json
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

from pip._internal.exceptions import InvalidWheelFilename as PipInvalidWheelFilename
from pip._internal.models.wheel import Wheel as PipWheel

from installscope import audit_wheels
from installscope.archive import inspect_wheel
from installscope.zipstream import iter_member

try:
    from packaging.utils import InvalidWheelFilename, parse_wheel_filename
except ImportError:
    InvalidWheelFilename = parse_wheel_filename = None
from test_analysis import wheel
from test_zipstream import record


class ExplicitPolicyTests(unittest.TestCase):
    def test_supplied_nonobject_schemes_are_not_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = wheel(root, 'a', {'pkg.py': b'a'})
            b = wheel(root, 'b', {'b-1.0.data/scripts/pkg.py': b'b'})
            for value in (None, [], 'default', False, 1):
                with self.subTest(value=value):
                    scheme = root / 'scheme.json'
                    scheme.write_text(json.dumps(value), encoding='utf-8')
                    p = subprocess.run([sys.executable, '-m', 'installscope', 'audit', str(a), str(b), '--scheme', str(scheme)],
                                       capture_output=True, text=True)
                    self.assertEqual(p.returncode, 2, p.stdout)
                    self.assertEqual(json.loads(p.stdout)['status'], 'ERROR')
            explicit = dict(purelib='/env/shared', platlib='/env/shared', scripts='/env/shared',
                            headers='/env/include', data='/env')
            self.assertEqual(audit_wheels([a, b], scheme=explicit)['status'], 'CONFLICT')
            self.assertEqual(audit_wheels([a, b])['status'], 'CLEAR')


class DescriptorTests(unittest.TestCase):
    def test_magic_crc_unsigned_and_signed_are_valid(self):
        payload = bytes.fromhex('ac0a7ad5')
        self.assertEqual(zlib.crc32(payload), 0x08074b50)
        data, info = record(payload, descriptor=True)
        for unsigned in (False, True):
            with self.subTest(unsigned=unsigned):
                raw = data[:-16] + data[-12:] if unsigned else data
                try:
                    result = b''.join(iter_member(io.BytesIO(raw), info, len(raw), len(payload)))
                except ValueError as exc:
                    self.fail('valid descriptor rejected: ' + str(exc))
                self.assertEqual(result, payload)

    def test_descriptor_reads_do_not_cross_record_boundary(self):
        payload = b'ordinary'
        data, info = record(payload, descriptor=True)
        unsigned = data[:-16] + data[-12:]
        end = len(unsigned)

        class BoundaryReader(io.BytesIO):
            def read(self, n=-1):
                if self.tell() >= end - 12:
                    if n < 0 or self.tell() + n > end:
                        raise AssertionError('descriptor read crossed into next record')
                return super().read(n)

        result = b''.join(iter_member(BoundaryReader(unsigned + b'next record'), info, end, len(payload)))
        self.assertEqual(result, payload)

    def test_full_wheel_with_magic_crc_unsigned_descriptor(self):
        class NonSeekable(io.BytesIO):
            def seek(self, *args):
                raise io.UnsupportedOperation()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = wheel(root, 'a', {'payload.bin': bytes.fromhex('ac0a7ad5')})
            with zipfile.ZipFile(path) as z:
                members = {i.filename: z.read(i) for i in z.infolist()}
            buffer = NonSeekable()
            with zipfile.ZipFile(buffer, 'w', compression=zipfile.ZIP_STORED) as z:
                for name, content in members.items():
                    z.writestr(name, content)
            data = bytearray(buffer.getvalue())
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                item = z.getinfo('payload.bin')
            header = struct.unpack('<4s5H3L2H', data[item.header_offset:item.header_offset + 30])
            descriptor = item.header_offset + 30 + header[9] + header[10] + item.compress_size
            self.assertEqual(bytes(data[descriptor:descriptor + 4]), bytes([80, 75, 7, 8]))
            del data[descriptor:descriptor + 4]
            end = data.rfind(bytes([80, 75, 5, 6]))
            old_offset = struct.unpack_from('<L', data, end + 16)[0]
            offset = old_offset - 4
            struct.pack_into('<L', data, end + 16, offset)
            cursor = offset
            while cursor < end:
                fields = struct.unpack('<4s6H3L5H2L', data[cursor:cursor + 46])
                if fields[16] > descriptor:
                    struct.pack_into('<L', data, cursor + 42, fields[16] - 4)
                cursor += 46 + sum(fields[10:13])
            path.write_bytes(data)
            with zipfile.ZipFile(path) as z:
                self.assertIsNone(z.testzip())
                self.assertEqual(z.read('payload.bin'), bytes.fromhex('ac0a7ad5'))
            report = audit_wheels([path])
            self.assertEqual(report['status'], 'CLEAR', report['findings'])


class FilenameAccepted(Exception):
    """Stop immediately after filename validation, before reading ZIP bytes."""


class WheelFilenameTests(unittest.TestCase):
    # Literal expectations derived from the wheel filename grammar, PEP 440,
    # and pip's compatibility-tag parser. Keeping normal compatibility tags in
    # the existing cases isolates distribution, version and build edges.
    CORPUS = (
        ('demo_pkg-v1.0-py3-none-any.whl', True),
        ('demo_pkg-v1.0-1-py3-none-any.whl', True),
        ('demo_pkg-v1.0-py2.py3-none-any.whl', True),
        ('Demo.PKG-v1.0-cp311-cp311-manylinux_2_17_x86_64.whl', True),
        ('demo_pkg-v1.0-py3-none-any.WHL', False),
        ('demo_pkg-v1.0-py3-none-any.tar.gz', False),
        ('demo_pkg-v1.0-none-any.whl', False),
        ('demo_pkg-v1.0-py3-none-any-extra.whl', False),

        ('_demo-v1.0-py3-none-any.whl', True),
        ('Démo.Pkg-v1.0-py3-none-any.whl', True),
        ('a-v1.0-py3-none-any.whl', True),
        ('demo..pkg-v1.0-py3-none-any.whl', True),
        ('-v1.0-py3-none-any.whl', False),
        ('demo__pkg-v1.0-py3-none-any.whl', False),
        ('demo___pkg-v1.0-py3-none-any.whl', False),
        ('demo$pkg-v1.0-py3-none-any.whl', False),
        ('demo pkg-v1.0-py3-none-any.whl', False),
        ('demo!pkg-v1.0-py3-none-any.whl', False),
        ('demo+pkg-v1.0-py3-none-any.whl', False),
        ('demo-pkg-v1.0-py3-none-any.whl', False),

        ('demo_pkg-2.3.4-py3-none-any.whl', True),
        ('demo_pkg-v2.0-py3-none-any.whl', True),
        ('demo_pkg-01.002-py3-none-any.whl', True),
        ('demo_pkg-1!2.0-py3-none-any.whl', True),
        ('demo_pkg-1.0alpha-py3-none-any.whl', True),
        ('demo_pkg-1.0_beta2-py3-none-any.whl', True),
        ('demo_pkg-1.0preview-py3-none-any.whl', True),
        ('demo_pkg-1.0c1-py3-none-any.whl', True),
        ('demo_pkg-1.0_1-py3-none-any.whl', False),
        ('demo_pkg-1.0post-py3-none-any.whl', True),
        ('demo_pkg-1.0rev2-py3-none-any.whl', True),
        ('demo_pkg-1.0r3-py3-none-any.whl', True),
        ('demo_pkg-1.0.dev-py3-none-any.whl', True),
        ('demo_pkg-1.0a1.post2.dev3-py3-none-any.whl', True),
        ('demo_pkg-1.0+ABC_001-py3-none-any.whl', True),
        ('demo_pkg-1.0+linux_x86-py3-none-any.whl', True),
        ('demo_pkg-1.0+abc.def-py3-none-any.whl', True),
        ('demo_pkg--py3-none-any.whl', False),
        ('demo_pkg-1..0-py3-none-any.whl', False),
        ('demo_pkg-1.0_foo-py3-none-any.whl', False),
        ('demo_pkg-1.0+-py3-none-any.whl', False),
        ('demo_pkg-1.0+foo..bar-py3-none-any.whl', False),
        ('demo_pkg-1.0+foo_-py3-none-any.whl', False),
        ('demo_pkg-1.0+abc-def-py3-none-any.whl', False),
        ('demo_pkg-1.0a1a2-py3-none-any.whl', False),
        ('demo_pkg-1.0+ä-py3-none-any.whl', False),
        ('demo_pkg-1.0.post1-py3-none-any.whl', True),
        ('demo_pkg-1.0~-py3-none-any.whl', False),

        ('demo_pkg-v1.0-0-py3-none-any.whl', True),
        ('demo_pkg-v2.0-1-py3-none-any.whl', True),
        ('demo_pkg-v1.0-01abc-py3-none-any.whl', True),
        ('demo_pkg-v1.0-1abc-py3-none-any.whl', True),
        ('demo_pkg-v1.0-1+local-py3-none-any.whl', True),
        ('demo_pkg-v1.0-1!-py3-none-any.whl', True),
        ('demo_pkg-v1.0-1_-py3-none-any.whl', True),
        ('demo_pkg-v1.0-1abc.def-py3-none-any.whl', True),
        ('demo_pkg-v1.0--py3-none-any.whl', False),
        ('demo_pkg-v1.0-x!-py3-none-any.whl', False),
        ('demo_pkg-v1.0-x-py3-none-any.whl', False),
        ('demo_pkg-v1.0-a1-py3-none-any.whl', False),
        ('demo_pkg-v1.0-!1-py3-none-any.whl', False),
        ('demo_pkg-v1.0--1-py3-none-any.whl', False),
        ('demo_pkg-v1.0-1-abc-py3-none-any.whl', False),
        ('demo_pkg-v1.0-١abc-py3-none-any.whl', False),

        # Empty compatibility components, including empty members of a
        # dot-separated compressed tag set, are rejected by pip 26.3.
        ('demo_pkg-v1.0---any.whl', False),
        ('demo_pkg-v1.0--none-any.whl', False),
        ('demo_pkg-v1.0-py3--any.whl', False),
        ('demo_pkg-v1.0-py3-none-.whl', False),
        ('demo_pkg-v1.0-.py3-none-any.whl', False),
        ('demo_pkg-v1.0-py3.-none-any.whl', False),
        ('demo_pkg-v1.0-py3..py2-none-any.whl', False),
        ('demo_pkg-v1.0-py3-none..abi3-any.whl', False),
        ('demo_pkg-v1.0-py3-none-.any.whl', False),
        ('demo_pkg-v1.0-py3-none-any..win32.whl', False),
        ('demo_pkg-v1.0-py3-none-any..whl', False),

        # pip requires every Python tag value to be a Python identifier.
        ('demo_pkg-v1.0-py$3-none-any.whl', False),
        ('demo_pkg-v1.0-py 3-none-any.whl', False),
    )

    # packaging 26.1 and pip 26.1.2 both accept an empty distribution name and permit
    # empty tag values, doubled dots and non-identifier Python tags. PEP 427 requires
    # every component to be non-empty, so InstallScope keeps rejecting them on purpose.
    # The divergence is declared here rather than papered over, and
    # `test_pip_divergences_are_real` fails if pip ever tightens its parser.
    PACKAGING_DIVERGENCES = {
        '-v1.0-py3-none-any.whl',
        'demo_pkg-v1.0---any.whl',
        'demo_pkg-v1.0--none-any.whl',
        'demo_pkg-v1.0-py3--any.whl',
        'demo_pkg-v1.0-py3-none-.whl',
        'demo_pkg-v1.0-.py3-none-any.whl',
        'demo_pkg-v1.0-py3.-none-any.whl',
        'demo_pkg-v1.0-py3..py2-none-any.whl',
        'demo_pkg-v1.0-py3-none..abi3-any.whl',
        'demo_pkg-v1.0-py3-none-.any.whl',
        'demo_pkg-v1.0-py3-none-any..win32.whl',
        'demo_pkg-v1.0-py3-none-any..whl',
        'demo_pkg-v1.0-py$3-none-any.whl',
        'demo_pkg-v1.0-py 3-none-any.whl',
    }

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def accepts_filename(self, filename):
        path = self.root / filename
        path.touch()
        try:
            with patch('installscope.archive.preflight_directory', side_effect=FilenameAccepted):
                inspect_wheel(path, max_archive_bytes=1024, max_uncompressed_bytes=1024,
                              max_members=10, max_metadata_bytes=1024)
        except FilenameAccepted:
            return True
        except ValueError:
            return False
        self.fail('filename parser returned without accepting or rejecting ' + repr(filename))

    def test_corpus_matches_literal_wheel_grammar(self):
        for filename, expected in self.CORPUS:
            with self.subTest(filename=filename):
                self.assertEqual(self.accepts_filename(filename), expected)

    # pip parses these with the same lenient `packaging` code path, so the pip
    # divergence set is identical to the packaging one.
    PIP_DIVERGENCES = PACKAGING_DIVERGENCES

    def pip_accepts(self, filename):
        try:
            PipWheel(filename)
        except PipInvalidWheelFilename:
            return False
        return True

    def test_corpus_matches_pip_except_documented_divergences(self):
        for filename, expected in self.CORPUS:
            if filename in self.PIP_DIVERGENCES:
                continue
            with self.subTest(filename=filename):
                self.assertEqual(self.pip_accepts(filename), expected)

    def test_pip_divergences_are_real(self):
        for filename in self.PIP_DIVERGENCES:
            with self.subTest(filename=filename):
                self.assertNotEqual(self.pip_accepts(filename), self.accepts_filename(filename),
                                    'declared pip divergence no longer diverges: ' + filename)

    def test_corpus_matches_packaging(self):
        if parse_wheel_filename is None:
            self.skipTest('standalone packaging is not installed')
        for filename, expected in self.CORPUS:
            if filename in self.PACKAGING_DIVERGENCES:
                continue
            with self.subTest(filename=filename):
                try:
                    parse_wheel_filename(filename)
                except InvalidWheelFilename:
                    actual = False
                else:
                    actual = True
                self.assertEqual(actual, expected)

    def test_renamed_wheel_with_empty_compatibility_tags_is_error(self):
        path = wheel(self.root, 'demo', {'pkg.py': b'x=1'})
        renamed = path.with_name('demo-1.0---any.whl')
        path.rename(renamed)
        # pip 26.1.2 accepts this name; InstallScope rejects it per PEP 427. Assert the
        # divergence explicitly so a change in either side is visible.
        self.assertTrue(self.pip_accepts(renamed.name))
        self.assertFalse(self.accepts_filename(renamed.name))
        report = audit_wheels([renamed])
        self.assertEqual(report['status'], 'ERROR', report['findings'])
        self.assertEqual(report['inputs'], [])

    def test_legal_distribution_name_spellings_audit(self):
        for name, owner in (('demo_pkg', 'demo_pkg@1.0'), ('Démo.Pkg', 'démo_pkg@1.0')):
            with self.subTest(name=name):
                path = wheel(self.root, name, {'pkg.py': b'x=1'})
                report = audit_wheels([path])
                self.assertEqual(report['status'], 'CLEAR', report['findings'])
                self.assertEqual(report['inputs'][0]['owner'], owner)


if __name__ == '__main__':
    unittest.main()
