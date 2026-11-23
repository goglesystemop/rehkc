#!/usr/bin/env python3
"""Strict unit/integration regression runner for AnkaRe / REHKC.

Discovers every ``test_*.py`` module under ``tests/`` (including future modules)
while excluding ONLY the three standalone CLI acceptance scripts that parse
required CLI arguments at import time and perform package installation, large
network downloads (~975 MB), or clean-VM sudo system setup.

Discovery is strict: genuine import errors, syntax errors, non-package nested
test files, unittest loader errors, empty suites, and test failures/errors all
fail loudly with a non-zero exit code.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import fnmatch
import importlib
import json
import os
from pathlib import Path
import sys
import time
import traceback
from typing import Mapping, Sequence
import unittest


DEFAULT_TESTS_DIR = Path(__file__).resolve().parent

# Exact, explicit exclusion list: ONLY the three standalone CLI acceptance
# scripts that are NOT unittest-discoverable modules. Never add real unit or
# integration test modules here.
STANDALONE_CLI_ACCEPTANCE_SCRIPTS: dict[str, dict[str, str]] = {
    'test_distribution.py': {
        'reason': (
            'Standalone CLI package-installation acceptance script: parses '
            'required --package argument at import time and executes install.sh '
            'against a built release tree.'
        ),
        'command': 'python3 tests/test_distribution.py --package /path/to/unpacked-release',
    },
    'test_managed_engines_live.py': {
        'reason': (
            'Standalone CLI network/real-engine acceptance script: parses '
            'required --package argument at import time and downloads/installs '
            '~975 MB of official engine archives.'
        ),
        'command': (
            'python3 tests/test_managed_engines_live.py '
            '--package /path/to/unpacked-release [--report /path/to/report.json]'
        ),
    },
    'test_published_install.py': {
        'reason': (
            'Standalone CLI clean-VM published-release acceptance script: parses '
            'required --work-dir, --expected-version, and --family arguments at '
            'import time and runs real git clone, downloads, and sudo system installs.'
        ),
        'command': (
            'python3 tests/test_published_install.py '
            '--work-dir /path/to/workdir --expected-version <version> --family {debian,arch}'
        ),
    },
}


class DiscoveryError(RuntimeError):
    """Raised when strict test discovery or module loading fails."""


@dataclass(frozen=True)
class SelectedModule:
    rel_path: str
    module_name: str


@dataclass(frozen=True)
class ExcludedScript:
    rel_path: str
    reason: str
    command: str


@dataclass(frozen=True)
class DiscoveryResult:
    tests_dir: Path
    selected: tuple[SelectedModule, ...]
    excluded: tuple[ExcludedScript, ...]
    missing_exclusions: tuple[str, ...]


def _normalize_filter_token(token: str) -> str:
    cleaned = token.strip().replace('\\', '/')
    if cleaned.startswith('./'):
        cleaned = cleaned[2:]
    if cleaned.startswith('tests/'):
        cleaned = cleaned[len('tests/'):]
    if cleaned.endswith('.py'):
        cleaned = cleaned[:-3]
    return cleaned.replace('/', '.')


def discover_unit_test_modules(
    tests_dir: Path = DEFAULT_TESTS_DIR,
    *,
    pattern: str = 'test_*.py',
    exclusions: Mapping[str, Mapping[str, str]] = STANDALONE_CLI_ACCEPTANCE_SCRIPTS,
    module_filter: Sequence[str] | None = None,
) -> DiscoveryResult:
    """Strictly discover unit/integration test modules under ``tests_dir``."""
    root = Path(tests_dir).resolve()
    if not root.is_dir():
        raise DiscoveryError(f'Tests directory does not exist: {root}')

    selected: list[SelectedModule] = []
    excluded: list[ExcludedScript] = []
    seen_exclusions: set[str] = set()

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d != '__pycache__' and not d.startswith('.')
        )
        current = Path(dirpath)
        for filename in sorted(filenames):
            if not fnmatch.fnmatch(filename, pattern):
                continue
            full_path = current / filename
            rel_path = full_path.relative_to(root)
            rel_posix = rel_path.as_posix()

            if rel_posix in exclusions:
                meta = exclusions[rel_posix]
                excluded.append(
                    ExcludedScript(
                        rel_path=rel_posix,
                        reason=meta['reason'],
                        command=meta['command'],
                    )
                )
                seen_exclusions.add(rel_posix)
                continue

            if rel_path.parent == Path('.'):
                module_name = rel_path.stem
            else:
                pkg_dir = root
                for part in rel_path.parent.parts:
                    pkg_dir = pkg_dir / part
                    if not (pkg_dir / '__init__.py').is_file():
                        raise DiscoveryError(
                            f'Discovered test file {rel_posix!r} inside non-package '
                            f'directory {pkg_dir.relative_to(root).as_posix()!r} '
                            f'(missing __init__.py); refusing to skip silently.'
                        )
                module_name = '.'.join((*rel_path.parent.parts, rel_path.stem))

            selected.append(SelectedModule(rel_path=rel_posix, module_name=module_name))

    selected.sort(key=lambda item: item.rel_path)
    excluded.sort(key=lambda item: item.rel_path)
    missing_exclusions = tuple(sorted(set(exclusions) - seen_exclusions))

    if module_filter:
        by_module = {item.module_name: item for item in selected}
        excluded_by_module = {
            _normalize_filter_token(item.rel_path): item for item in excluded
        }
        filtered: list[SelectedModule] = []
        seen_selected: set[str] = set()
        for raw_token in module_filter:
            token = _normalize_filter_token(raw_token)
            if token in excluded_by_module:
                ex = excluded_by_module[token]
                raise DiscoveryError(
                    f'{raw_token!r} is an excluded standalone CLI acceptance script '
                    f'({ex.rel_path}). Run it directly instead: {ex.command}'
                )
            if token not in by_module:
                raise DiscoveryError(
                    f'Requested test module {raw_token!r} (normalized: {token!r}) '
                    f'was not found under {root}.'
                )
            if token not in seen_selected:
                filtered.append(by_module[token])
                seen_selected.add(token)
        selected = filtered

    if not selected:
        raise DiscoveryError(f'No unit test modules discovered under {root} matching {pattern!r}.')

    return DiscoveryResult(
        tests_dir=root,
        selected=tuple(selected),
        excluded=tuple(excluded),
        missing_exclusions=missing_exclusions,
    )


def load_strict_suite(
    tests_dir: Path,
    selected: Sequence[SelectedModule],
) -> tuple[unittest.TestSuite, list[dict[str, str]]]:
    """Import every selected module strictly and build a unittest.TestSuite.

    Returns ``(suite, load_errors)``. Any import failure, syntax error,
    SystemExit during import, loader error, or zero-test module is recorded in
    ``load_errors`` and never silently ignored.
    """
    root_str = str(Path(tests_dir).resolve())
    if sys.path[:1] != [root_str]:
        if root_str in sys.path:
            sys.path.remove(root_str)
        sys.path.insert(0, root_str)

    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    load_errors: list[dict[str, str]] = []

    for item in selected:
        try:
            module = importlib.import_module(item.module_name)
        except BaseException as exc:
            if isinstance(exc, KeyboardInterrupt):
                raise
            load_errors.append(
                {
                    'module': item.module_name,
                    'rel_path': item.rel_path,
                    'kind': type(exc).__name__,
                    'error': str(exc),
                    'traceback': traceback.format_exc(),
                }
            )
            continue

        before_loader_errors = len(loader.errors)
        try:
            mod_suite = loader.loadTestsFromModule(module)
        except BaseException as exc:
            if isinstance(exc, KeyboardInterrupt):
                raise
            load_errors.append(
                {
                    'module': item.module_name,
                    'rel_path': item.rel_path,
                    'kind': type(exc).__name__,
                    'error': str(exc),
                    'traceback': traceback.format_exc(),
                }
            )
            continue

        if len(loader.errors) > before_loader_errors:
            for err_text in loader.errors[before_loader_errors:]:
                load_errors.append(
                    {
                        'module': item.module_name,
                        'rel_path': item.rel_path,
                        'kind': 'TestLoaderError',
                        'error': err_text,
                        'traceback': err_text,
                    }
                )
            continue

        if mod_suite.countTestCases() == 0:
            load_errors.append(
                {
                    'module': item.module_name,
                    'rel_path': item.rel_path,
                    'kind': 'EmptyTestModule',
                    'error': f'Test module {item.rel_path} loaded 0 unittest cases.',
                    'traceback': '',
                }
            )
            continue

        suite.addTests(mod_suite)

    return suite, load_errors


def _print_banner(discovery: DiscoveryResult, stream=sys.stderr) -> None:
    print(
        f'[unit-regression] python={sys.executable} tests_dir={discovery.tests_dir}',
        file=stream,
    )
    print(
        f'[unit-regression] selected_modules={len(discovery.selected)} '
        f'excluded_standalone_cli_scripts={len(discovery.excluded)}',
        file=stream,
    )
    for ex in discovery.excluded:
        print(
            f'[unit-regression] EXCLUDED (standalone CLI acceptance): {ex.rel_path}\n'
            f'  reason:  {ex.reason}\n'
            f'  command: {ex.command}',
            file=stream,
        )
    stream.flush()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            'Run all unit/integration unittest modules under tests/, excluding '
            'only the 3 standalone CLI acceptance scripts.'
        ),
    )
    parser.add_argument(
        'modules',
        nargs='*',
        help='Optional module names or tests/<name>.py paths to run (default: all discovered unit modules).',
    )
    parser.add_argument(
        '--tests-dir',
        type=Path,
        default=DEFAULT_TESTS_DIR,
        help='Directory containing test modules (default: repository tests/).',
    )
    parser.add_argument(
        '--pattern',
        default='test_*.py',
        help='Filename glob pattern for test discovery (default: test_*.py).',
    )
    parser.add_argument(
        '--list',
        action='store_true',
        help='List selected unit modules and excluded standalone CLI scripts without executing tests.',
    )
    parser.add_argument(
        '--json-summary',
        type=Path,
        help='Optional path to write a structured JSON summary of discovery and execution.',
    )
    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument('-v', '--verbose', action='store_true', help='Verbose unittest output (verbosity=2).')
    verbosity.add_argument('-q', '--quiet', action='store_true', help='Quiet unittest output (verbosity=0).')
    parser.add_argument('-f', '--failfast', action='store_true', help='Stop on first test failure or error.')
    parser.add_argument('-b', '--buffer', action='store_true', help='Buffer stdout/stderr during test runs.')
    return parser


def _write_summary(path: Path | None, payload: dict) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        discovery = discover_unit_test_modules(
            args.tests_dir,
            pattern=args.pattern,
            module_filter=args.modules or None,
        )
    except DiscoveryError as exc:
        print(f'[unit-regression] DISCOVERY ERROR: {exc}', file=sys.stderr)
        _write_summary(
            args.json_summary,
            {
                'status': 'discovery_error',
                'exit_code': 2,
                'error': str(exc),
                'python': sys.executable,
            },
        )
        return 2

    if args.list:
        _print_banner(discovery, stream=sys.stderr)
        for item in discovery.selected:
            print(item.rel_path)
        _write_summary(
            args.json_summary,
            {
                'status': 'listed',
                'exit_code': 0,
                'python': sys.executable,
                'tests_dir': str(discovery.tests_dir),
                'selected_modules': [item.rel_path for item in discovery.selected],
                'excluded_standalone_cli_scripts': [
                    {
                        'rel_path': ex.rel_path,
                        'reason': ex.reason,
                        'command': ex.command,
                    }
                    for ex in discovery.excluded
                ],
                'missing_exclusions': list(discovery.missing_exclusions),
            },
        )
        return 0

    _print_banner(discovery, stream=sys.stderr)

    suite, load_errors = load_strict_suite(discovery.tests_dir, discovery.selected)
    if load_errors:
        print(
            f'[unit-regression] STRICT DISCOVERY FAILED: {len(load_errors)} module(s) failed to load.',
            file=sys.stderr,
        )
        for err in load_errors:
            print('=' * 70, file=sys.stderr)
            print(f"LOAD ERROR: {err['rel_path']} ({err['kind']}: {err['error']})", file=sys.stderr)
            if err['traceback']:
                print(err['traceback'], file=sys.stderr)
        _write_summary(
            args.json_summary,
            {
                'status': 'load_error',
                'exit_code': 2,
                'python': sys.executable,
                'tests_dir': str(discovery.tests_dir),
                'selected_modules': [item.rel_path for item in discovery.selected],
                'excluded_standalone_cli_scripts': [
                    {
                        'rel_path': ex.rel_path,
                        'reason': ex.reason,
                        'command': ex.command,
                    }
                    for ex in discovery.excluded
                ],
                'load_errors': load_errors,
            },
        )
        return 2

    verbosity = 2 if args.verbose else (0 if args.quiet else 1)
    started = time.monotonic()
    runner = unittest.TextTestRunner(
        stream=sys.stderr,
        verbosity=verbosity,
        failfast=args.failfast,
        buffer=args.buffer,
    )
    result = runner.run(suite)
    elapsed = round(time.monotonic() - started, 3)

    ok = result.wasSuccessful() and result.testsRun > 0
    exit_code = 0 if ok else 1

    passed = (
        result.testsRun
        - len(result.failures)
        - len(result.errors)
        - len(result.skipped)
        - len(result.unexpectedSuccesses)
    )
    summary = {
        'status': 'passed' if ok else 'failed',
        'exit_code': exit_code,
        'python': sys.executable,
        'tests_dir': str(discovery.tests_dir),
        'selected_module_count': len(discovery.selected),
        'selected_modules': [item.rel_path for item in discovery.selected],
        'excluded_standalone_cli_count': len(discovery.excluded),
        'excluded_standalone_cli_scripts': [
            {
                'rel_path': ex.rel_path,
                'reason': ex.reason,
                'command': ex.command,
            }
            for ex in discovery.excluded
        ],
        'missing_exclusions': list(discovery.missing_exclusions),
        'tests_run': result.testsRun,
        'passed': passed,
        'failures': len(result.failures),
        'errors': len(result.errors),
        'skipped': len(result.skipped),
        'skipped_details': [
            {'test': str(test), 'reason': reason} for test, reason in result.skipped
        ],
        'expected_failures': len(result.expectedFailures),
        'unexpected_successes': len(result.unexpectedSuccesses),
        'elapsed_seconds': elapsed,
    }
    _write_summary(args.json_summary, summary)
    return exit_code


if __name__ == '__main__':
    raise SystemExit(main())
