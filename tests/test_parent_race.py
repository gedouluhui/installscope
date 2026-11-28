"""Report publication must not follow a replaced destination parent."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from installscope.report import atomic_write, validate_outputs


class ParentRaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def make_symlink(self, target, link):
        try:
            link.symlink_to(target, target_is_directory=target.is_dir())
        except OSError as exc:
            self.skipTest('symlink creation is unavailable without platform privileges: ' + type(exc).__name__)

    def assert_no_temporary_files(self, directory):
        self.assertEqual(list(directory.glob('.installscope-*')), [])

    def test_symlink_destination_is_rejected_without_touching_target(self):
        target = self.root / 'target.json'
        target.write_text('original', encoding='utf-8')
        link = self.root / 'report.json'
        self.make_symlink(target, link)
        with self.assertRaises(ValueError):
            atomic_write(link, 'replacement')
        self.assertEqual(target.read_text(encoding='utf-8'), 'original')
        self.assertTrue(link.is_symlink())
        self.assert_no_temporary_files(self.root)

    def test_symlink_parent_is_rejected_without_writing_outside(self):
        intended = self.root / 'reports'
        outside = self.root / 'outside'
        outside.mkdir()
        self.make_symlink(outside, intended)
        with self.assertRaises(ValueError):
            atomic_write(intended / 'report.json', 'secret')
        self.assertEqual(list(outside.iterdir()), [])
        self.assert_no_temporary_files(outside)

    def test_output_preflight_rejects_symlink_parent(self):
        intended = self.root / 'reports'
        outside = self.root / 'outside'
        outside.mkdir()
        self.make_symlink(outside, intended)
        with self.assertRaises(ValueError):
            validate_outputs([intended / 'report.json'])

    def test_missing_and_non_directory_parents_fail_before_output(self):
        with self.assertRaises((ValueError, OSError)):
            atomic_write(self.root / 'missing' / 'report.json', 'content')
        parent = self.root / 'ordinary-file'
        parent.write_text('keep', encoding='utf-8')
        with self.assertRaises((ValueError, OSError)):
            atomic_write(parent / 'report.json', 'content')
        self.assertEqual(parent.read_text(encoding='utf-8'), 'keep')

    def test_normal_atomic_replacement_preserves_old_file_on_failure(self):
        report = self.root / 'report.json'
        report.write_text('old', encoding='utf-8')
        atomic_write(report, 'new')
        self.assertEqual(report.read_text(encoding='utf-8'), 'new')
        self.assert_no_temporary_files(self.root)

        def fail_replace(*args, **kwargs):
            raise OSError('injected publication failure')

        with patch('installscope.report.os.replace', side_effect=fail_replace):
            with self.assertRaises(OSError):
                atomic_write(report, 'not published')
        self.assertEqual(report.read_text(encoding='utf-8'), 'new')
        self.assert_no_temporary_files(self.root)

    def test_parent_substitution_at_publication_cannot_create_report_outside(self):
        intended = self.root / 'reports'
        hostile = self.root / 'hostile'
        retired = self.root / 'retired'
        intended.mkdir()
        hostile.mkdir()
        report = intended / 'report.json'
        real_fdopen = os.fdopen
        substituted = False

        class SubstituteAfterWrite:
            def __init__(self, stream):
                self.stream = stream

            def __enter__(self):
                self.stream.__enter__()
                return self

            def write(self, content):
                return self.stream.write(content)

            def __exit__(self, exc_type, exc, traceback):
                nonlocal substituted
                self.stream.__exit__(exc_type, exc, traceback)
                if not substituted:
                    # Substitute only after the temporary is closed. Windows must
                    # block the rename while the anchored parent handle is open.
                    substituted = True
                    try:
                        intended.rename(retired)
                    except OSError:
                        if os.name == 'nt':
                            raise ValueError('parent substitution blocked by anchored handle') from None
                        raise
                    if os.name == 'posix':
                        intended.symlink_to(hostile, target_is_directory=True)
                    else:
                        hostile.rename(intended)
                        temporary = next(retired.glob('.installscope-*'))
                        os.rename(temporary, intended / temporary.name)

        def substitute_on_close(*args, **kwargs):
            return SubstituteAfterWrite(real_fdopen(*args, **kwargs))

        with patch('installscope.report.os.fdopen', side_effect=substitute_on_close):
            with self.assertRaises((ValueError, OSError)):
                atomic_write(report, 'must stay anchored')
        self.assertTrue(substituted, 'the injection must reach the publication boundary')
        self.assertEqual(list(self.root.rglob('report.json')), [],
                         'a substituted parent must not receive the report')
        for directory in (intended, hostile, retired):
            self.assert_no_temporary_files(directory)

    @unittest.skipUnless(os.name == 'nt', 'Windows junction/reparse-point control')
    def test_windows_junction_parent_is_rejected_without_writing_target(self):
        outside = self.root / 'outside'
        junction = self.root / 'reports'
        outside.mkdir()
        result = subprocess.run(['cmd', '/c', 'mklink', '/J', str(junction), str(outside)],
                                capture_output=True, text=True, encoding='utf-8', errors='replace')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        try:
            with self.assertRaises(ValueError):
                atomic_write(junction / 'report.json', 'must not escape')
            self.assertEqual(list(outside.iterdir()), [])
        finally:
            os.rmdir(junction)

    @unittest.skipUnless(os.name == 'nt', 'Windows cleanup handle control')
    def test_failed_publication_cleanup_does_not_unlink_a_replacement_file(self):
        report = self.root / 'report.json'
        report.write_text('old', encoding='utf-8')
        victim = self.root / 'victim'
        victim.write_bytes(b'victim')
        owned = self.root / 'owned-temporary'
        real_unlink = os.unlink
        temporary = []

        def fail_replace(source, destination):
            temporary.append(Path(source))
            raise OSError('injected publication failure')

        def replace_then_unlink(path):
            if temporary and Path(path) == temporary[0]:
                Path(path).rename(owned)
                victim.rename(path)
            return real_unlink(path)

        with patch('installscope.report.os.replace', side_effect=fail_replace), \
                patch('installscope.report.os.unlink', side_effect=replace_then_unlink):
            with self.assertRaises(OSError):
                atomic_write(report, 'not published')
        self.assertTrue(victim.exists(), 'cleanup deleted a replacement file it did not own')
        self.assertEqual(victim.read_bytes(), b'victim')
        self.assertEqual(report.read_text(encoding='utf-8'), 'old')

    @unittest.skipUnless(os.name == 'nt', 'Windows anchored-handle cleanup control')
    def test_cleanup_failure_still_releases_anchored_parent(self):
        parent = self.root / 'reports'
        retired = self.root / 'retired'
        parent.mkdir()
        report = parent / 'report.json'
        report.write_text('old', encoding='utf-8')
        with patch('installscope.report.os.replace', side_effect=OSError('injected publication failure')), \
                patch('installscope.report._delete_windows_temporary',
                      side_effect=OSError('injected cleanup failure')):
            with self.assertRaises(OSError):
                atomic_write(report, 'not published')
        parent.rename(retired)
        self.assertEqual((retired / 'report.json').read_text(encoding='utf-8'), 'old')

    @unittest.skipUnless(os.name == 'posix', 'native dir_fd replacement is POSIX-only')
    def test_posix_native_replace_stays_in_opened_parent_after_last_check(self):
        intended = self.root / 'reports'
        hostile = self.root / 'hostile'
        retired = self.root / 'retired'
        intended.mkdir()
        hostile.mkdir()
        real_replace = os.replace
        substituted = False

        def substitute_after_validation(source, destination, *args, **kwargs):
            nonlocal substituted
            if not substituted:
                intended.rename(retired)
                hostile.rename(intended)
                substituted = True
            return real_replace(source, destination, *args, **kwargs)

        with patch('installscope.report.os.replace', side_effect=substitute_after_validation):
            atomic_write(intended / 'report.json', 'anchored')
        self.assertTrue(substituted)
        self.assertEqual((retired / 'report.json').read_text(encoding='utf-8'), 'anchored')
        self.assertFalse((intended / 'report.json').exists(), 'hostile replacement parent must remain untouched')
        self.assert_no_temporary_files(retired)


if __name__ == '__main__':
    unittest.main()
