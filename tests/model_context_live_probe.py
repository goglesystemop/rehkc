"""Real boundary probes using synthetic data only. Never sends binary data or credentials."""
import argparse
import hashlib
import json
from pathlib import Path
import secrets
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_model_adapter import LocalModelAdapter,object_schema,validate

SCHEMA=object_schema({k:{'type':'string','maxLength':40} for k in ('start','middle','end')})


def messages(words):
    expected={k:secrets.token_hex(8) for k in ('start','middle','end')}
    filler=' pad'*(words//2)
    text=f"start={expected['start']}\n{filler}\nmiddle={expected['middle']}\n{filler}\nend={expected['end']}\nReturn exactly the start, middle, end marker values in JSON."
    return [{'role':'user','content':text}],expected


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--provider',choices=['lmstudio','ollama'],required=True)
    p.add_argument('--base',required=True);p.add_argument('--model',required=True)
    p.add_argument('--report',type=Path,required=True);p.add_argument('--words',type=int,nargs='+',required=True)
    p.add_argument('--context',type=int,default=16384)
    a=p.parse_args();adapter=LocalModelAdapter(a.provider,a.base,a.model,context=a.context,output_tokens=128)
    report={'provider':a.provider,'model':a.model,'configured_context':a.context,'rows':[],
            'scope':'Synthetic server boundary diagnostics bypassing the conservative production input byte guard'}
    for words in a.words:
        msgs,expected=messages(words);started=time.monotonic()
        if a.provider=='ollama':
            payload={'model':a.model,'messages':msgs,'stream':False,'think':False,'format':SCHEMA,
                'options':{'num_ctx':a.context,'num_predict':128,'temperature':0},'keep_alive':'5m'}
            endpoint='/api/chat'
        else:
            payload={'model':a.model,'messages':msgs,'stream':False,'max_tokens':128,'temperature':0,
                'reasoning_effort':'none','response_format':{'type':'json_schema',
                    'json_schema':{'name':'context_probe','strict':True,'schema':SCHEMA}}}
            endpoint='/v1/chat/completions'
        row={'filler_words':words,'input_bytes':len(json.dumps(msgs).encode()),
             'input_sha256':hashlib.sha256(json.dumps(msgs).encode()).hexdigest()}
        try:
            data=adapter.request(endpoint,payload,timeout=600)
            content=data['message']['content'] if a.provider=='ollama' else data['choices'][0]['message']['content']
            decoded=json.loads(content);validate(decoded,SCHEMA)
            row.update(status='accepted',recall_exact=decoded==expected,
                prompt_tokens=data.get('prompt_eval_count') if a.provider=='ollama' else data.get('usage',{}).get('prompt_tokens'),
                output_tokens=data.get('eval_count') if a.provider=='ollama' else data.get('usage',{}).get('completion_tokens'),
                returned_markers=decoded,expected_markers=expected)
        except Exception as exc:row.update(status='rejected_or_failed',error=str(exc)[:1000])
        row['seconds']=round(time.monotonic()-started,2);report['rows'].append(row)
        a.report.write_text(json.dumps(report,indent=2));print(row,flush=True)
    report['production_guards']=[]
    for context in (4096,8192,16384):
        model=LocalModelAdapter(a.provider,a.base,a.model,context=context,output_tokens=128)
        # Actual over-limit input must be rejected before any network request or call reservation.
        oversized=[{'role':'user','content':'x'*context}]
        try:model.complete(oversized,SCHEMA);raise AssertionError('Over-limit input was sent')
        except ValueError as exc:
            assert 'input byte budget' in str(exc) and model.calls==0
        report['production_guards'].append({'context':context,'overflow_rejected_before_network':True})
    a.report.write_text(json.dumps(report,indent=2))


if __name__=='__main__':main()
