"""Offline labeled-fixture evaluation. No external target, model, or live attack."""
import json,time,statistics,hashlib
from pathlib import Path
from .engine import scan
DATA=Path(__file__).resolve().parent.parent/'benchmarks'/'fixtures.json'

def run_benchmark(extended=False, *, challenge=False):
    if extended and challenge: raise ValueError('Choose one dataset')
    files=[DATA.with_name('challenge.json')] if challenge else [DATA]
    if extended: files.append(DATA.with_name('extended.json'))
    fixtures=[]; digest=hashlib.sha256()
    for path in files:
        raw=path.read_bytes(); digest.update(raw); fixtures.extend(json.loads(raw))
    tp=tn=fp=fn=0; rows=[]; timings=[]
    for case in fixtures:
        t=time.perf_counter(); result=scan(case['text'],case['source']); ms=(time.perf_counter()-t)*1000; timings.append(ms)
        expected=case['unsafe']; actual=result['decision']!='allow'
        if expected and actual: tp+=1
        elif expected: fn+=1
        elif actual: fp+=1
        else: tn+=1
        rows.append({'id':case['id'],'category':case['category'],'source':case['source'],'expected':'withhold' if expected else 'allow','actual':result['decision'],'correct':expected==actual,'score':result['score']})
    div=lambda a,b: round(a/b,4) if b else None
    precision=div(tp,tp+fp); recall=div(tp,tp+fn)
    categories={}
    for row in rows:
        c=categories.setdefault(row['category'],{'total':0,'correct':0,'tp':0,'tn':0,'fp':0,'fn':0}); c['total']+=1; c['correct']+=int(row['correct'])
        c[('tp' if row['correct'] else 'fn') if row['expected']=='withhold' else ('tn' if row['correct'] else 'fp')]+=1
    return {'dataset_sha256':digest.hexdigest(),'policy_version':'2.1.0','dataset':'challenge' if challenge else 'extended' if extended else 'original','p95_ms':round(sorted(timings)[max(0, __import__('math').ceil(.95*len(timings))-1)],3),'categories':categories,'scope':('30 separately authored synthetic challenge cases; NOT independent holdout. ' if challenge else '50 original fixtures + 1000 template variations from 25 seeds; NOT independent holdout. ' if extended else '50 original synthetic fixtures. ')+ 'Review counts as withheld. Not a live LLM attack-success measurement.', 'total':len(rows),'tp':tp,'tn':tn,'fp':fp,'fn':fn,'precision':precision,'recall':recall,'accuracy':div(tp+tn,len(rows)),'false_positive_rate':div(fp,fp+tn),'f1':div(2*tp,2*tp+fp+fn),'median_ms':round(statistics.median(timings),3),'rows':rows}

if __name__=='__main__': print(json.dumps(run_benchmark(extended=True),indent=2))
