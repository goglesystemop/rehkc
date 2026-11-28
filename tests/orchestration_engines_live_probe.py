"""Real static engine probe. Known C is compiled, never executed."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]


def affine_expression(source):
    """Compare a tiny affine arithmetic subset without eval/exec or native execution."""
    expression=re.search(r'\breturn\s+([^;]+);',source).group(1)
    def visit(node):
        if isinstance(node,ast.Name) and node.id=='value':return (1,0)
        if isinstance(node,ast.Constant) and type(node.value) is int:return (0,node.value)
        if isinstance(node,ast.BinOp):
            a,b=visit(node.left),visit(node.right)
            if isinstance(node.op,ast.Add):return (a[0]+b[0],a[1]+b[1])
            if isinstance(node.op,ast.Mult) and not a[0]*b[0]:
                return (a[0]*b[1]+a[1]*b[0],a[1]*b[1])
        raise ValueError('Outside independently supported affine expression subset')
    return visit(ast.parse(expression,mode='eval').body)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--package',type=Path,required=True);p.add_argument('--work',type=Path,required=True)
    a=p.parse_args();a.work.mkdir(parents=True,exist_ok=False,mode=0o700)
    os.environ['REHKC_DATA_DIR']=str(a.work/'isolated-data')
    sys.path.insert(0,str(a.package/'app'))
    import rehkc_boot
    rehkc_boot.tool_environment()
    sys.path.insert(0,str(ROOT/'app'))
    from rea_orchestrator import EvidenceStore,MasterOrchestrator,Task
    from rea_agent_tools import AgentTools
    source=ROOT/'tests/fixtures/orchestration_sample.c';target=a.work/'known-source.elf'
    subprocess.run(['cc','-g','-O0','-no-pie','-o',str(target),str(source)],check=True)
    before=hashlib.sha256(target.read_bytes()).hexdigest()
    store=EvidenceStore(a.work/'evidence.sqlite');tools=AgentTools(str(a.package/'app/rea-engine'))
    results={}
    try:
        master=MasterOrchestrator(target,store,timeout=900)
        def worker(op,key):
            def run(ctx):
                result=tools.execute(ctx,{'operation':op,'procedure':'transform'})
                results[key]=result;ctx.publish('native_result',{'operation':op,'result':result})
            return run
        tasks=[Task(op,worker(op,op),resource='ghidra' if op=='ghidra_decompile' else '')
               for op in ('ghidra_decompile','radare_disassemble','retdec_decompile')]
        report=master.run(tasks)
        assert report['status']=='completed'
        warm=master.run([Task('warm-ghidra',worker('ghidra_decompile','warm'),resource='ghidra')])
        assert warm['status']=='completed'
        assert results['warm']['session_reused']
        assert results['warm']['pid']==results['ghidra_decompile']['pid']
        expected=affine_expression(source.read_text())
        assert expected==(3,7)
        assert affine_expression(results['ghidra_decompile']['result']['normalized_result'])==expected
        assert affine_expression(results['retdec_decompile']['observed_result'])==expected
        independent=subprocess.check_output(['objdump','-d','--disassemble=transform',str(target)],text=True)
        assert '<transform>:' in independent
        (a.work/'objdump.txt').write_text(independent)
        report.update(results=results,affine_coefficients=expected,
            validation_scope='Affine expression agreement with known C, not full machine-code equivalence',
            target_unchanged=before==hashlib.sha256(target.read_bytes()).hexdigest(),
            native_cleanup_confirmed=tools.close(),warm_evidence=warm['evidence'])
        assert report['target_unchanged'] and report['native_cleanup_confirmed']
        (a.work/'report.json').write_text(json.dumps(report,indent=2))
        print('Ghidra, radare2, RetDec, warm lease, cleanup, known-source expression: PASS')
    finally:tools.close();store.close()


if __name__=='__main__':main()
