"""Offline pip install-report fixtures; pip runs only in dry-run mode, never the analyzer."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_analysis import wheel


@unittest.skipUnless(importlib.util.find_spec('pip'), 'local pip is required for report fixtures')
class PipReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = tempfile.TemporaryDirectory(prefix='installscope-pip-fixture-')
        cls.addClassCleanup(cls.fixture.cleanup)
        root = Path(cls.fixture.name)
        source = root / 'source'
        source.mkdir()
        marker = root / 'package-executed.txt'
        startup = "import pathlib; pathlib.Path(" + repr(str(marker)) + ").write_text('executed')\n"
        wheel(source, 'scope_root', {
            'scope_root.py': b"raise RuntimeError('fixture modules must never be imported')\n",
            'scope_root-1.0.data/scripts/scope-tool': b'#!/usr/bin/env python\nraise RuntimeError("never execute")\n',
            'scope_root-1.0.data/purelib/startup.pth': startup.encode(),
        }, requires=('Scope.Dep>=1.0',))
        wheel(source, 'scope_dep', {'scope_dep/__init__.py': b'VALUE = 2\n'}, requires=('scope-leaf~=1.0',))
        wheel(source, 'scope_leaf', {'scope_leaf/__init__.py': b'VALUE = 3\n'})
        wheelhouse = root / 'wheelhouse'
        wheelhouse.mkdir()
        for path in source.glob('*.whl'):
            shutil.copy2(path, wheelhouse / path.name)
        report = root / 'pip-report.json'
        environment = dict(os.environ, PIP_NO_INDEX='1', PIP_DISABLE_PIP_VERSION_CHECK='1',
                           PIP_CONFIG_FILE=os.devnull)
        result = subprocess.run([
            sys.executable, '-m', 'pip', 'install', '--dry-run', '--ignore-installed', '--no-index',
            '--no-cache-dir', '--disable-pip-version-check', '--find-links', str(wheelhouse),
            '--report', str(report), str(source / 'scope_root-1.0-py3-none-any.whl'),
        ], capture_output=True, text=True, env=environment)
        if result.returncode:
            raise AssertionError('local harmless pip fixture failed:\n' + result.stdout + result.stderr)
        cls.marker = marker
        cls.base = root

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='installscope-pip-test-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        shutil.copytree(self.base, self.root, dirs_exist_ok=True)
        self.report_path = self.root / 'pip-report.json'
        self.wheelhouse = self.root / 'wheelhouse'
        # The report's URLs point at the original source directory. Selection
        # must use the separate wheelhouse, not fetch or reuse those URLs.
        for path in (self.root / 'source').glob('*.whl'):
            path.unlink()

    def report_data(self):
        return json.loads(self.report_path.read_text(encoding='utf-8'))

    def write_report(self, data):
        self.report_path.write_text(json.dumps(data), encoding='utf-8')

    def artifact(self, name):
        return next(item for item in self.report_data()['install'] if item['metadata']['name'] == name)

    def audit(self, **kwargs):
        from installscope import audit_pip_report
        return audit_pip_report(self.report_path, self.wheelhouse, **kwargs)

    def rules(self, report):
        return {finding['rule'] for finding in report['findings']}

    def test_real_pip_dependency_closure_is_selected_by_identity_and_sha256(self):
        report = self.audit()
        self.assertEqual(report['status'], 'CLEAR', report['findings'])
        closure = report['dependency_closure']
        self.assertEqual(len(closure), 3)
        by_name = {item['normalized_name']: item for item in closure}
        self.assertEqual(set(by_name), {'scope-root', 'scope-dep', 'scope-leaf'})
        self.assertTrue(by_name['scope-root']['requested'])
        self.assertFalse(by_name['scope-dep']['requested'])
        self.assertEqual(by_name['scope-dep']['requires_dist'], ['scope-leaf~=1.0'])
        for item in closure:
            self.assertTrue(item['selected'])
            self.assertEqual(item['artifact']['status'], 'selected')
            self.assertEqual(item['artifact']['sha256'],
                             hashlib.sha256((self.wheelhouse / item['artifact']['wheel']).read_bytes()).hexdigest())
        self.assertEqual(report['pip_report']['resolver_executed'], False)
        self.assertEqual(report['pip_report']['selected_count'], 3)
        self.assertFalse(self.marker.exists())

    def test_normalized_names_and_equivalent_pep440_versions_match(self):
        data = self.report_data()
        data['install'][0]['metadata']['name'] = 'SCOPE.ROOT'
        data['install'][0]['metadata']['version'] = '1.0.0'
        self.write_report(data)
        report = self.audit()
        self.assertEqual(report['status'], 'CLEAR', report['findings'])
        self.assertEqual(report['dependency_closure'][0]['normalized_name'], 'scope-root')
        self.assertEqual(report['dependency_closure'][0]['normalized_version'], '1')

    def test_scheme_provenance_distinguishes_default_explicit_and_data_categories(self):
        default = self.audit()
        self.assertEqual(default['scheme']['source'], 'default')
        self.assertFalse(default['scheme']['pip_scheme_used'])
        scripts = [item for item in default['inventory'] if item['member'].endswith('/scripts/scope-tool')]
        self.assertEqual(len(scripts), 1)
        self.assertEqual(scripts[0]['scheme_key'], 'scripts')
        self.assertEqual(scripts[0]['scheme_source'], 'wheel-data-category')
        self.assertEqual(scripts[0]['scheme_provenance']['category'], 'scripts')
        scheme = {'purelib': 'C:/env/Pure', 'platlib': 'C:/env/Plat', 'scripts': 'C:/env/Tools',
                  'headers': 'C:/env/Include', 'data': 'C:/env/Data'}
        explicit = self.audit(platform='windows', scheme=scheme)
        self.assertEqual(explicit['status'], 'CLEAR', explicit['findings'])
        self.assertEqual(explicit['scheme']['source'], 'explicit')
        tool = next(item for item in explicit['inventory'] if item['member'].endswith('/scripts/scope-tool'))
        self.assertEqual(tool['destination'], 'c:/env/tools/scope-tool')
        self.assertEqual(tool['scheme_provenance']['root_source'], 'explicit')
        pure = next(item for item in explicit['inventory'] if item['member'] == 'scope_root.py')
        self.assertEqual(pure['scheme_key'], 'purelib')
        self.assertEqual(pure['scheme_source'], 'wheel-root-is-purelib')

    def test_missing_dependency_wheel_is_error(self):
        (self.wheelhouse / 'scope_leaf-1.0-py3-none-any.whl').unlink()
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('missing_wheel', self.rules(report))
        self.assertFalse(report['scope']['inventory_complete'])
        leaf = next(item for item in report['dependency_closure'] if item['normalized_name'] == 'scope-leaf')
        self.assertFalse(leaf['selected'])
        self.assertEqual(leaf['artifact']['status'], 'missing')

    def test_duplicate_wheel_identity_is_error_even_with_identical_bytes(self):
        original = self.wheelhouse / 'scope_dep-1.0-py3-none-any.whl'
        shutil.copy2(original, self.wheelhouse / 'scope_dep-1.0-1-py3-none-any.whl')
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('duplicate_wheel', self.rules(report))
        dep = next(item for item in report['dependency_closure'] if item['normalized_name'] == 'scope-dep')
        self.assertEqual(dep['artifact']['status'], 'duplicate')
        self.assertEqual(len(dep['artifact']['candidates']), 2)

    def test_wrong_version_is_incompatible_not_silently_selected(self):
        (self.wheelhouse / 'scope_dep-1.0-py3-none-any.whl').unlink()
        wheel(self.wheelhouse, 'scope_dep', {'scope_dep/__init__.py': b'VALUE = 99\n'}, version='2.0')
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('incompatible_wheel', self.rules(report))
        dep = next(item for item in report['dependency_closure'] if item['normalized_name'] == 'scope-dep')
        self.assertEqual(dep['artifact']['status'], 'incompatible')
        self.assertEqual(dep['artifact']['candidates'], ['scope_dep-2.0-py3-none-any.whl'])

    def test_generic_python_tag_cannot_claim_abi3(self):
        path = self.wheelhouse / 'scope_dep-1.0-py3-none-any.whl'
        path.rename(self.wheelhouse / 'scope_dep-1.0-py3-abi3-any.whl')
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('incompatible_wheel', self.rules(report))

    def test_invalid_project_name_in_report_is_rejected(self):
        data = self.report_data()
        data['install'][0]['metadata']['name'] = '!!!'
        self.write_report(data)
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('invalid_pip_report', self.rules(report))

    def test_incompatible_python_tag_is_error(self):
        original = self.wheelhouse / 'scope_dep-1.0-py3-none-any.whl'
        original.rename(self.wheelhouse / 'scope_dep-1.0-cp27-cp27m-win32.whl')
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('incompatible_wheel', self.rules(report))

    def test_compressed_compatible_tags_accept_any_matching_combination(self):
        path = self.wheelhouse / 'scope_dep-1.0-py3-none-any.whl'
        path.rename(self.wheelhouse / 'scope_dep-1.0-py2.py3-none-any.whl')
        report = self.audit()
        self.assertEqual(report['status'], 'CLEAR', report['findings'])

    def test_unselected_wheelhouse_artifacts_are_not_opened_or_validated(self):
        (self.wheelhouse / 'unselected-1.0-py3-none-any.whl').write_bytes(b'not a zip')
        wheel(self.wheelhouse, 'unselected_foreign', {'module.py': b'x'}, version='2.0')
        report = self.audit()
        self.assertEqual(report['status'], 'CLEAR', report['findings'])
        self.assertEqual(len(report['inputs']), 3)

    def test_real_offline_pip_cross_target_uses_declared_selection_not_host_environment(self):
        source = self.root / 'cross-source'
        source.mkdir()
        wheelhouse = self.root / 'cross-wheelhouse'
        wheelhouse.mkdir()
        original = wheel(source, 'scope_cross', {'scope_cross.py': b'VALUE = 1\n'})
        cross_wheel = wheelhouse / 'scope_cross-1.0-cp310-cp310-win_amd64.whl'
        original.rename(cross_wheel)
        report_path = self.root / 'cross-pip-report.json'
        environment = dict(os.environ, PIP_NO_INDEX='1', PIP_DISABLE_PIP_VERSION_CHECK='1',
                           PIP_CONFIG_FILE=os.devnull)
        result = subprocess.run([
            sys.executable, '-m', 'pip', 'install', '--dry-run', '--ignore-installed', '--no-index',
            '--no-cache-dir', '--disable-pip-version-check', '--only-binary=:all:',
            '--python-version', '3.10', '--platform', 'win_amd64', '--implementation', 'cp', '--abi', 'cp310',
            '--find-links', str(wheelhouse), '--report', str(report_path), str(cross_wheel),
        ], capture_output=True, text=True, env=environment)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        pip_data = json.loads(report_path.read_text(encoding='utf-8'))
        host_python = pip_data['environment']['python_version']
        self.assertNotIn('target_environment', pip_data, 'pip reports the host environment, not resolver overrides')

        command = [sys.executable, '-m', 'installscope', 'audit', '--pip-report', str(report_path),
                   '--wheelhouse', str(wheelhouse)]
        host = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(host.returncode, 2, host.stdout + host.stderr)
        self.assertIn('incompatible_wheel', {finding['rule'] for finding in json.loads(host.stdout)['findings']})

        targeted = subprocess.run(command + ['--target-python-version', '3.10', '--target-platform', 'win_amd64'],
                                  capture_output=True, text=True)
        self.assertEqual(targeted.returncode, 0, targeted.stdout + targeted.stderr)
        report = json.loads(targeted.stdout)
        self.assertEqual(report['status'], 'CLEAR', report['findings'])
        self.assertEqual(report['pip_report']['environment']['python_version'], host_python)
        self.assertEqual(report['pip_report']['target_environment']['python_version'], '3.10')
        self.assertEqual(report['pip_report']['target_environment']['sys_platform'], 'win32')
        self.assertEqual(report['pip_report']['target_environment']['platform_machine'], 'x86_64')
        self.assertEqual(report['pip_report']['target_selection']['source'], 'caller')
        self.assertFalse(report['pip_report']['resolver_executed'])
        self.assertEqual(report['pip_report']['selected_count'], 1)
        self.assertTrue(report['dependency_closure'][0]['selected'])

    def test_report_requires_dist_must_match_inspected_wheel_metadata(self):
        data = self.report_data()
        root = next(item for item in data['install'] if item['metadata']['name'] == 'scope_root')
        root['metadata']['requires_dist'] = ['missing-artifact>=1']
        self.write_report(data)
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('dependency_metadata_mismatch', self.rules(report))

    def test_report_closure_must_include_unconditional_wheel_dependency(self):
        data = self.report_data()
        data['install'] = [item for item in data['install'] if item['metadata']['name'] != 'scope_dep']
        self.write_report(data)
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('missing_closure_dependency', self.rules(report))

    def test_archive_inspection_failure_does_not_leave_selected_provenance(self):
        path = self.wheelhouse / 'scope_root-1.0-py3-none-any.whl'
        corrupt = bytearray(path.read_bytes())
        corrupt[:4] = b'BAD!'
        path.write_bytes(corrupt)
        data = self.report_data()
        root = next(item for item in data['install'] if item['metadata']['name'] == 'scope_root')
        root['download_info']['archive_info']['hashes']['sha256'] = hashlib.sha256(corrupt).hexdigest()
        if 'hash' in root['download_info']['archive_info']:
            root['download_info']['archive_info']['hash'] = 'sha256=' + hashlib.sha256(corrupt).hexdigest()
        self.write_report(data)
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('invalid_wheel', self.rules(report))
        self.assertEqual(report['pip_report']['selected_count'], 0)
        self.assertEqual(report['inputs'], [])
        root = next(item for item in report['dependency_closure'] if item['normalized_name'] == 'scope-root')
        self.assertFalse(root['selected'])
        self.assertEqual(root['artifact']['status'], 'inspection_failed')
        self.assertTrue(all(not item['selected'] for item in report['dependency_closure']))

    def test_hash_mismatched_wheel_is_error_before_archive_inspection(self):
        path = self.wheelhouse / 'scope_dep-1.0-py3-none-any.whl'
        with path.open('ab') as stream:
            stream.write(b'tampered')
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('hash_mismatch', self.rules(report))
        self.assertNotIn('invalid_wheel', self.rules(report))
        dep = next(item for item in report['dependency_closure'] if item['normalized_name'] == 'scope-dep')
        self.assertEqual(dep['artifact']['status'], 'hash_mismatch')

    def test_duplicate_report_project_at_different_versions_is_error(self):
        data = self.report_data()
        duplicate = json.loads(json.dumps(data['install'][0]))
        duplicate['metadata']['version'] = '2.0'
        data['install'].append(duplicate)
        self.write_report(data)
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('duplicate_report_project', self.rules(report))

    def test_duplicate_report_identity_is_error(self):
        data = self.report_data()
        data['install'].append(dict(data['install'][0]))
        self.write_report(data)
        report = self.audit()
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('duplicate_report_artifact', self.rules(report))

    def test_missing_or_disagreeing_sha256_is_invalid_report(self):
        original = self.report_data()
        for mutate in (
                lambda data: data['install'][0]['download_info']['archive_info']['hashes'].pop('sha256'),
                lambda data: data['install'][0]['download_info']['archive_info'].update(hash='sha256=' + '0' * 64)):
            with self.subTest(mutate=mutate):
                data = json.loads(json.dumps(original))
                mutate(data)
                self.write_report(data)
                report = self.audit()
                self.assertEqual(report['status'], 'ERROR')
                self.assertIn('invalid_pip_report', self.rules(report))

    def test_malformed_json_duplicate_keys_and_nonfinite_numbers_are_errors(self):
        original = self.report_path.read_text(encoding='utf-8')
        for raw in ('{', '{"version":"1","version":"1"}', '{"version":NaN}'):
            with self.subTest(raw=raw):
                self.report_path.write_text(raw, encoding='utf-8')
                report = self.audit()
                self.assertEqual(report['status'], 'ERROR')
                self.assertIn('invalid_pip_report', self.rules(report))
        self.report_path.write_text(original, encoding='utf-8')

    def test_report_limit_and_invalid_wheelhouse_are_structured_errors(self):
        self.assertEqual(self.audit(max_metadata_bytes=10)['status'], 'ERROR')
        from installscope import audit_pip_report
        report = audit_pip_report(self.report_path, self.root / 'absent')
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('invalid_request', self.rules(report))

    def test_selection_hashing_obeys_cumulative_archive_budget(self):
        from installscope import pipreport
        sizes = {path.name: path.stat().st_size for path in self.wheelhouse.glob('*.whl')}
        from urllib.parse import urlsplit
        ordered_names = [Path(urlsplit(item['download_info']['url']).path).name for item in self.report_data()['install']]
        budget = sum(sizes[name] for name in ordered_names[:2])
        original = pipreport._file_sha256
        limits = []

        def tracked(path, limit):
            limits.append(limit)
            return original(path, limit)

        with patch.object(pipreport, '_file_sha256', side_effect=tracked):
            report = self.audit(max_archive_bytes=budget)
        self.assertEqual(report['status'], 'ERROR')
        self.assertEqual(len(limits), 2, 'do not hash a third wheel after the shared archive budget is exhausted')
        self.assertTrue(all(limit <= budget for limit in limits))

    def test_analyzer_never_invokes_pip_network_or_package_code(self):
        from installscope import audit_pip_report
        with patch('subprocess.Popen', side_effect=AssertionError('must not spawn pip')), \
                patch('os.system', side_effect=AssertionError('must not spawn a shell')), \
                patch('urllib.request.urlopen', side_effect=AssertionError('must not download')), \
                patch('socket.create_connection', side_effect=AssertionError('must not connect')):
            report = audit_pip_report(self.report_path, self.wheelhouse)
        self.assertEqual(report['status'], 'CLEAR', report['findings'])
        self.assertFalse(self.marker.exists())

    @unittest.skipUnless(os.name == 'nt', 'Windows junction ancestor control')
    def test_wheelhouse_junction_ancestor_is_rejected(self):
        target = self.root / 'junction-ancestor-target'
        target.mkdir()
        shutil.copytree(self.wheelhouse, target / 'wheelhouse')
        junction = self.root / 'junction-ancestor'
        subprocess.run(['cmd', '/c', 'mklink', '/J', str(junction), str(target)], check=True, capture_output=True)
        from installscope import audit_pip_report
        report = audit_pip_report(self.report_path, junction / 'wheelhouse')
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('invalid_request', self.rules(report))

    @unittest.skipUnless(os.name == 'nt', 'Windows junction control')
    def test_wheelhouse_junction_is_rejected(self):
        import subprocess
        target = self.root / 'junction-target'
        target.mkdir()
        junction = self.root / 'junction'
        subprocess.run(['cmd', '/c', 'mklink', '/J', str(junction), str(target)], check=True, capture_output=True)
        from installscope import audit_pip_report
        report = audit_pip_report(self.report_path, junction)
        self.assertEqual(report['status'], 'ERROR')
        self.assertIn('invalid_request', self.rules(report))

    def test_html_exposes_closure_and_scheme_provenance(self):
        from installscope.report import to_html
        page = to_html(self.audit())
        self.assertIn('Selected dependency closure', page)
        self.assertIn('scope-leaf', page)
        self.assertIn('Scheme provenance', page)
        self.assertIn('wheel-data-category', page)

    def test_cli_accepts_report_mode_and_protects_wheel_inputs(self):
        output = self.root / 'audit.json'
        command = [sys.executable, '-m', 'installscope', 'audit', '--pip-report', str(self.report_path),
                   '--wheelhouse', str(self.wheelhouse), '--json', str(output)]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(output.read_text())['pip_report']['selected_count'], 3)
        wheel_path = self.wheelhouse / 'scope_dep-1.0-py3-none-any.whl'
        before = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
        result = subprocess.run(command[:-1] + [str(wheel_path)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)['status'], 'ERROR')
        self.assertEqual(hashlib.sha256(wheel_path.read_bytes()).hexdigest(), before)

    def test_cli_requires_pip_report_and_wheelhouse_together(self):
        for args in (
                ['--pip-report', str(self.report_path)],
                ['--wheelhouse', str(self.wheelhouse)],
                ['--pip-report', str(self.report_path), '--wheelhouse', str(self.wheelhouse), 'extra.whl']):
            with self.subTest(args=args):
                result = subprocess.run([sys.executable, '-m', 'installscope', 'audit', *args],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(json.loads(result.stdout)['status'], 'ERROR')


if __name__ == '__main__':
    unittest.main()
