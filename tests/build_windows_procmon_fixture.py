"""CRT-free reviewed PE/DLL using host gcc MS ABI + existing MinGW binutils.

The deterministic translation only removes ELF metadata directives. Instruction
assembly is retained as an artifact. No binary/source is downloaded or run.
"""
import argparse,json,hashlib,re,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parent/'fixtures'
KERNEL=('GetStdHandle ReadFile WriteFile ExitProcess GetEnvironmentVariableA SetEnvironmentVariableA CreateFileA SetFilePointer CloseHandle LoadLibraryExA GetProcAddress FreeLibrary GetModuleFileNameA Sleep WaitForSingleObject GetExitCodeProcess CreateProcessA').split()
REGISTRY=('RegCreateKeyExA RegSetValueExA RegQueryValueExA RegDeleteValueA RegCloseKey RegDeleteKeyA').split()


def build(work,prefix):
    work.mkdir(mode=0o700,parents=True,exist_ok=False)
    def tool(name,*args):subprocess.run([prefix+name,*map(str,args)],check=True)
    subprocess.run(['gcc','-S','-O1','-masm=intel','-fpie','-ffreestanding','-fno-builtin','-fno-tree-loop-distribute-patterns','-fno-asynchronous-unwind-tables','-fno-stack-protector','-mno-red-zone','-maccumulate-outgoing-args',str(ROOT/'windows_procmon_fixture.c'),'-o',str(work/'host.s')],check=True)
    source=(work/'host.s').read_text();lines=[]
    for line in source.splitlines():
        if re.match(r'\s*\.(type|size|ident|hidden|local|cfi_)\b',line) or '.note.GNU-stack' in line:continue
        common=re.match(r'\s*\.comm\s+(\w+),(\d+),(\d+)',line)
        if common:
            name,size,alignment=common.groups();lines.extend(('.bss','.balign '+alignment,name+':','.zero '+size,'.text'));continue
        if re.match(r'\s*\.section\s+\.rodata',line):line='.section .rdata,"dr"'
        lines.append(line.replace('@PLT',''))
    (work/'fixture.s').write_text('\n'.join(lines)+'\n')
    for dll,names in (('kernel32',KERNEL),('advapi32',REGISTRY)):
        defs=work/(dll+'.def');defs.write_text('LIBRARY '+dll+'.dll\nEXPORTS\n '+'\n '.join(names)+'\n')
        tool('dlltool','--as',prefix+'as','-m','i386:x86-64','-d',defs,'-l',work/(dll+'.a'))
    exports=work/'fixture.def';exports.write_text('EXPORTS\n rea_fixture_eval\n rea_fixture_io\n rea_fixture_cell\n')
    tool('as','-o',work/'fixture.o',work/'fixture.s')
    tool('ld','--no-insert-timestamp','--disable-auto-import','--subsystem','console','--entry','rea_fixture_entry','-s','-o',work/'fixture.exe',work/'fixture.o',exports,work/'kernel32.a',work/'advapi32.a')
    exports=work/'witness.def';exports.write_text('LIBRARY witness.dll\nEXPORTS\n rea_witness\n')
    tool('as','-o',work/'witness.o',ROOT/'windows_procmon_witness.s')
    tool('ld','--no-insert-timestamp','--dll','--entry','DllMain','-s','-o',work/'witness.dll',work/'witness.o',exports)
    report=dict(schema='rea.procmon-fixture-build/1',compiler=subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],sources={},outputs={})
    for p in (ROOT/'windows_procmon_fixture.c',ROOT/'windows_procmon_witness.s',work/'fixture.s'):report['sources'][p.name]=hashlib.sha256(p.read_bytes()).hexdigest()
    for name in ('fixture.exe','witness.dll'):report['outputs'][name]=hashlib.sha256((work/name).read_bytes()).hexdigest()
    (work/'build.json').write_text(json.dumps(report,indent=2)+'\n');return report


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--prefix',required=True);a=p.parse_args();print(json.dumps(build(a.work,a.prefix)))
