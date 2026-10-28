"""Replay two real saved review inputs concurrently through the Ollama admission gate."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import threading
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_model_adapter import LocalModelAdapter
from rea_llm_orchestration import POLICY, DECISION_SCHEMA


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--prior-report',type=Path,required=True);p.add_argument('--base',required=True)
    p.add_argument('--model',required=True);p.add_argument('--report',type=Path,required=True)
    a=p.parse_args();prior=json.loads(a.prior_report.read_text())
    requests={e['agent']:e for e in prior['evidence'] if e['kind']=='model_request' and e['agent'] in ('analyst-review','critic')}
    adapter=LocalModelAdapter('ollama',a.base,a.model,output_tokens=1024)
    metadata=adapter.request('/api/show',{'model':a.model},timeout=20)
    tags=adapter.request('/api/tags',None,timeout=20)
    report={'scope':'Real replay of the last review pair; no native tools executed and no full-goal recovery claimed',
            'model':a.model,'model_metadata':metadata.get('model_info'),
            'model_digest':next(m['digest'] for m in tags['models'] if m['name']==a.model),'rows':[]}
    barrier=threading.Barrier(2);started=time.monotonic()
    def check():
        if time.monotonic()-started>900:raise TimeoutError('Live replay total budget expired')
    def work(role):
        item=requests[role];inputs=item['payload']['input'];barrier.wait(timeout=5)
        row={'role':role,'source_request_id':item['id'],'thread_id':threading.get_native_id(),'started':time.monotonic()-started}
        try:
            result=adapter.complete([{'role':'system','content':POLICY},
                {'role':'user','content':json.dumps(inputs,ensure_ascii=False)}],DECISION_SCHEMA,check=check)
            refs=set(result['value']['evidence_refs']);allowed={e['id'] for e in inputs['evidence']}
            assert refs and refs<=allowed,'Invalid evidence references'
            row.update(status='completed',response=result)
        except Exception as exc:row.update(status='failed',error=str(exc))
        row['finished']=time.monotonic()-started
        return row
    with ThreadPoolExecutor(2) as pool:
        futures=[pool.submit(work,role) for role in ('analyst-review','critic')]
        for future in futures:
            row=future.result();report['rows'].append(row)
            a.report.write_text(json.dumps(report,indent=2));print(row['role'],row['status'],flush=True)
    report['both_completed']=all(r['status']=='completed' for r in report['rows'])
    a.report.write_text(json.dumps(report,indent=2))
    assert report['both_completed'],'Live review replay failed; sanitized report retained'


if __name__=='__main__':main()
