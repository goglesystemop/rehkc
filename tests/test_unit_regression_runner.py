"""Unit and negative tests for tests/run_unit_regression.py."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import run_unit_regression as runner


EXPECTED_EXCLUDED = {
    'test_distribution.py',
    'test_managed_engines_live.py',
    'test_published_install.py',
}


class UnitRegressionRunnerTests(unittest.TestCase):
    def test_repo_discovery_excludes_exact_three_standalone_cli_scripts(self):
        discovery = runner.discover_unit_test_modules(TESTS_DIR)
        excluded_paths = {item.rel_path for item in discovery.excluded}
        selected_paths = {item.rel_path for item in discovery.selected}

        self.assertEqual(excluded_paths, EXPECTED_EXCLUDED)
        self.assertEqual(discovery.missing_exclusions, ())
        self.assertTrue(selected_paths.isdisjoint(EXPECTED_EXCLUDED))

        for item in discovery.excluded:
            self.assertTrue(item.reason.strip())
            self.assertIn(item.rel_path, item.command)

        disk_files = {
            p.relative_to(TESTS_DIR).as_posix()
            for p in TESTS_DIR.rglob('test_*.py')
            if '__pycache__' not in p.parts
        }
        self.assertEqual(selected_paths | excluded_paths, disk_files)

        # Spot-check real unit/integration modules are selected.
        for must_include in (
            'test_windows_w4d.py',
            'test_x64dbg_gui_integration.py',
            'test_lab_tools_integration.py',
            'test_lab_permanent_hash.py',
            'test_unit_regression_runner.py',
        ):
            self.assertIn(must_include, selected_paths)

    def test_future_unit_modules_are_included_and_excluded_cli_scripts_never_imported(self):
        with tempfile.TemporaryDirectory(prefix='ankare-runner-ok-') as tmp:
            tdir = Path(tmp)
            # Simulate the 3 excluded standalone CLI scripts failing hard if imported.
            for name in EXPECTED_EXCLUDED:
                (tdir / name).write_text('import sys\nsys.exit(2)\n', encoding='utf-8')
            # Existing + newly added genuine test module.
            (tdir / 'test_alpha.py').write_text(
                'import unittest\n'
                'class Alpha(unittest.TestCase):\n'
                '    def test_ok(self): self.assertEqual(1 + 1, 2)\n',
                encoding='utf-8',
            )
            (tdir / 'test_future_module.py').write_text(
                'import unittest\n'
                'class Future(unittest.TestCase):\n'
                '    def test_future(self): self.assertTrue(True)\n',
                encoding='utf-8',
            )
            # Genuine subpackage test module.
            subpkg = tdir / 'nested_suite'
            subpkg.mkdir()
            (subpkg / '__init__.py').write_text('', encoding='utf-8')
            (subpkg / 'test_nested_ok.py').write_text(
                'import unittest\n'
                'class Nested(unittest.TestCase):\n'
                '    def test_nested(self): self.assertEqual(2 * 3, 6)\n',
                encoding='utf-8',
            )

            summary_path = tdir / 'summary.json'
            proc = subprocess.run(
                [
                    sys.executable,
                    str(TESTS_DIR / 'run_unit_regression.py'),
                    '--tests-dir',
                    str(tdir),
                    '--json-summary',
                    str(summary_path),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(summary_path.read_text(encoding='utf-8'))
            self.assertEqual(summary['status'], 'passed')
            self.assertEqual(summary['tests_run'], 3)
            self.assertEqual(summary['passed'], 3)
            self.assertEqual(summary['failures'], 0)
            self.assertEqual(summary['errors'], 0)
            self.assertEqual(
                summary['selected_modules'],
                ['nested_suite/test_nested_ok.py', 'test_alpha.py', 'test_future_module.py'],
            )
            self.assertEqual(
                {e['rel_path'] for e in summary['excluded_standalone_cli_scripts']},
                EXPECTED_EXCLUDED,
            )

    def test_strict_discovery_fails_on_import_error(self):
        with tempfile.TemporaryDirectory(prefix='ankare-runner-importerr-') as tmp:
            tdir = Path(tmp)
            (tdir / 'test_good.py').write_text(
                'import unittest\n'
                'class Good(unittest.TestCase):\n'
                '    def test_ok(self): self.assertTrue(True)\n',
                encoding='utf-8',
            )
            (tdir / 'test_broken_import.py').write_text(
                'import definitely_nonexistent_ankare_module_xyz\n',
                encoding='utf-8',
            )
            summary_path = tdir / 'summary.json'
            proc = subprocess.run(
                [
                    sys.executable,
                    str(TESTS_DIR / 'run_unit_regression.py'),
                    '--tests-dir',
                    str(tdir),
                    '--json-summary',
                    str(summary_path),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn('STRICT DISCOVERY FAILED', proc.stderr)
            self.assertIn('test_broken_import.py', proc.stderr)
            summary = json.loads(summary_path.read_text(encoding='utf-8'))
            self.assertEqual(summary['status'], 'load_error')
            self.assertEqual(len(summary['load_errors']), 1)

    def test_strict_runner_fails_on_genuine_test_failure(self):
        with tempfile.TemporaryDirectory(prefix='ankare-runner-fail-') as tmp:
            tdir = Path(tmp)
            (tdir / 'test_failing.py').write_text(
                'import unittest\n'
                'class Failing(unittest.TestCase):\n'
                '    def test_boom(self): self.assertEqual(1, 2)\n',
                encoding='utf-8',
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(TESTS_DIR / 'run_unit_regression.py'),
                    '--tests-dir',
                    str(tdir),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn('FAILED (failures=1)', proc.stderr)

    def test_strict_discovery_rejects_non_package_subdirectory_test(self):
        with tempfile.TemporaryDirectory(prefix='ankare-runner-nonpkg-') as tmp:
            tdir = Path(tmp)
            nested = tdir / 'subdir_no_init'
            nested.mkdir()
            (nested / 'test_hidden.py').write_text(
                'import unittest\n'
                'class Hidden(unittest.TestCase):\n'
                '    def test_x(self): self.assertTrue(True)\n',
                encoding='utf-8',
            )
            with self.assertRaisesRegex(runner.DiscoveryError, 'missing __init__.py'):
                runner.discover_unit_test_modules(tdir)

    def test_filter_rejects_excluded_cli_script_and_missing_module(self):
        with self.assertRaisesRegex(runner.DiscoveryError, 'standalone CLI acceptance'):
            runner.discover_unit_test_modules(TESTS_DIR, module_filter=['test_distribution'])
        with self.assertRaisesRegex(runner.DiscoveryError, 'was not found'):
            runner.discover_unit_test_modules(TESTS_DIR, module_filter=['test_does_not_exist_xyz'])

    def test_list_mode_outputs_selected_modules_only(self):
        proc = subprocess.run(
            [
                sys.executable,
                str(TESTS_DIR / 'run_unit_regression.py'),
                '--list',
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        self.assertIn('test_windows_w4d.py', lines)
        self.assertIn('test_x64dbg_gui_integration.py', lines)
        for excluded in EXPECTED_EXCLUDED:
            self.assertNotIn(excluded, lines)
            self.assertIn(excluded, proc.stderr)


if __name__ == '__main__':
    unittest.main()
