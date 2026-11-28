"""Build the reviewed Windows x64 fixture with MinGW binutils, without a CRT."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

FIXTURES = Path(__file__).resolve().parent / 'fixtures'


def build(destination, prefix, semantic=False, *, branch=False, advanced=False, watchpoint=False):
    def run(tool, *args):
        subprocess.run([prefix + tool, *map(str, args)], check=True)
    with TemporaryDirectory() as directory:
        work = Path(directory)
        exports = work/'kernel32.def'
        exports.write_text('LIBRARY KERNEL32.dll\nEXPORTS\n GetStdHandle\n ReadFile\n WriteFile\n ExitProcess\n')
        run('dlltool', '--as', prefix+'as', '-m', 'i386:x86-64', '-d', exports, '-l', work/'kernel32.a')
        source = FIXTURES/'windows_frida_fixture.s'
        if branch or advanced or watchpoint:
            text = source.read_text()
            start = text.index('rea_fixture_eval:\n')
            end = text.index('    .p2align', start)
            source = work/'windows_debug_fixture.s'
            source.write_text(text[:start] + (FIXTURES/('windows_debug_watchpoint.s' if watchpoint else 'windows_debug_advanced.s' if advanced else 'windows_debug_branch.s')).read_text() + text[end:])
        run('as', *(['--defsym','W3D=1'] if semantic or branch or advanced or watchpoint else []), '-o', work/'fixture.o', source)
        output=work/'rea-frida-fixture.exe'
        run('ld', '--no-insert-timestamp', '--disable-auto-import', '--subsystem', 'console', '--entry',
            'rea_fixture_entry', '-s', '-o', output, work/'fixture.o',
            FIXTURES/('windows_debug_watchpoint.def' if watchpoint else 'windows_debug_advanced.def' if advanced else 'windows_frida_fixture.def'), work/'kernel32.a')
        shutil.copyfile(output,destination)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('destination', type=Path)
    p.add_argument('--prefix', default='x86_64-w64-mingw32-')
    p.add_argument('--semantic', action='store_true', help='Build the pinned W3-D variant')
    p.add_argument('--branch', action='store_true', help='Build the independent W5-A branch fixture')
    p.add_argument('--advanced', action='store_true', help='Build W5-B watchpoint and unwind fixture')
    p.add_argument('--watchpoint', action='store_true', help='Build the separate W5-B-R pure-read fixture')
    a = p.parse_args()
    build(a.destination.resolve(), os.path.expanduser(a.prefix), a.semantic, branch=a.branch, advanced=a.advanced, watchpoint=a.watchpoint)
