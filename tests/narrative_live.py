"""Real three-ELF acceptance, reusing the existing driver; cut after narrative commit."""
import copy,hashlib,json,re,sys,time
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app'),str(Path(__file__).resolve().parent)]
import claim_validation_live as base


def child(work,archive,args):
    from rea_claims import ABI
    from rea_run_coordinator import RunCoordinator
    from rea_llm_orchestration import LlmAnalysis
    initialize=RunCoordinator.__init__;once=RunCoordinator.once;decide=LlmAnalysis.decide
    def admitted(self,role,instruction,**kw):
        # Explicit operator/test admission, logged in Invocation.constraints and
        # model_request. Real model still selects or declines; no response/action
        # is rewritten. This is an engine integration test, not a routing eval.
        if role in ('planner','analyst') and kw.get('allowed_actions') is None:
            procedure=re.search(r'procedure ([A-Za-z_][A-Za-z0-9_]*)',self.goal).group(1)
            kw['allowed_actions']=[dict(operation='ghidra_decompile',procedure=procedure)]
        return decide(self,role,instruction,**kw)
    def start(self,*a,**kw):
        initialize(self,*a,**kw)
        if not archive:return
        original=json.loads(Path(archive).read_text());assert original['target_sha256']==self.master.digest
        decision=original['critic_assessment'];assert '15' in decision['rationale'] and 'decompiler' in decision['rationale']
        source=next(e for e in reversed(original['evidence']) if e['kind']=='agent_decision'
                    and e['agent']=='critic' and e['payload']['decision']==decision)
        def imported():
            ref=self.master.record('archive-import','archived_agent_assertion',dict(origin_run=original['run_id'],
                origin_evidence=source['id'],original=source,report_sha256=hashlib.sha256(Path(archive).read_bytes()).hexdigest(),
                transcription='Historical inconsistent prose imported unchanged. Typed checksum(3)=15 is an explicit test transcription, not generic extraction.'))
            value=copy.deepcopy(decision);value['evidence_refs']=[ref];value['actions']=[]
            value['claims']=[dict(kind='function_return',abi=ABI,procedure='checksum',arguments=[3],expected_return=15,evidence_refs=[ref])]
            return self.master.record('critic-archive','agent_decision',dict(decision=value,
                historical_transcription=True,origin_run=original['run_id'],origin_evidence=source['id']),[ref])
        self.once('historical-claim-import',imported)
    def checkpoint(self,key,callback,**kw):
        result=once(self,key,callback,**kw)
        if archive and key.startswith('narrative-report/') and not (work/'killed').exists():
            (work/'ready.json').write_text(json.dumps(dict(run_id=self.run_id,narrative_ref=result['evidence_ref'])))
            while True:time.sleep(.05)
        return result
    with patch.object(RunCoordinator,'__init__',start),patch.object(RunCoordinator,'once',checkpoint),\
            patch.object(LlmAnalysis,'decide',admitted):
        # The outer wrapper owns the archive and narrative gate. Base keeps real
        # model/Ghidra/decoder tracing and test-owned native-pool drain behavior.
        base.child(work,None,args)


def main():
    base.__file__=str(Path(__file__).resolve())
    base.main()
    work=Path(sys.argv[sys.argv.index('--work')+1]).resolve()
    proof=json.loads((work/'proof.json').read_text());results=[]
    for row in proof:
        report=json.loads((work/row['name']/'final.json').read_text());n=report['narrative']
        assert n['approved_text_origin']=='deterministic evidence-only templates'
        assert not n['raw_model_notes_verified'] and report['goal_verified'] is False
        assert 'would yield 15' not in n['text'] and 'decompiler inaccuracy' not in n['text']
        audits=[e for e in report['evidence'] if e['kind']=='narrative_audit']
        if row['name']=='loop':
            archived=[e['id'] for e in report['evidence'] if e['kind']=='agent_decision' and e['agent']=='critic-archive']
            findings=[f for a in audits if a['payload']['target_source'] in archived for f in a['payload']['findings']]
            kinds={f['kind'] for f in findings}
            assert {'numeric_conflict','unsupported_tool_attribution'}<=kinds,kinds
            assert 'sonuç 18' in n['text'] and row['sigkill']
            assert (work/'loop/ready.json').exists(),'No narrative checkpoint SIGKILL'
        results.append(dict(name=row['name'],run_id=row['run_id'],narrative=n,
            effective_critic_assessment=report['effective_critic_assessment'],audits=audits,counts=row['counts'],
            raw_critic=report['critic_assessment'],repeated_resume_unchanged=row['repeated_resume_unchanged']))
    (work/'narrative-proof.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
    print(json.dumps(dict(narrative_acceptance='passed',runs=[r['run_id'] for r in results])),flush=True)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--child':child(Path(sys.argv[2]),None if sys.argv[3]=='-' else sys.argv[3],sys.argv[4:])
    else:main()
