import os, secrets, time, uuid, sqlite3, asyncio
from starlette.concurrency import run_in_threadpool
from pydantic import field_validator
from pathlib import Path
from typing import Literal
from fastapi import FastAPI, HTTPException, Depends, Header, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ConfigDict
from .engine import scan
from . import audit, providers, documents, proof
from .benchmark import run_benchmark
from .limits import heavy_work

app=FastAPI(title='PromptShield',version='2.1.0',description='Explainable LLM security gateway. Review and block decisions fail closed.')
STATIC=Path(__file__).parent/'static'
app.mount('/assets',StaticFiles(directory=STATIC),name='assets')

class RequestLimit:
    def __init__(self, app): self.app=app
    async def __call__(self,scope,receive,send):
        if scope['type']!='http': return await self.app(scope,receive,send)
        async def secured(message):
            if message['type']=='http.response.start':
                message['headers']=list(message.get('headers',[]))+[(b'x-content-type-options',b'nosniff'),(b'x-frame-options',b'DENY'),(b'referrer-policy',b'no-referrer'),(b'cache-control',b'no-store')]
                if scope['path']=='/' or scope['path'].startswith('/assets/'):
                    message['headers'].append((b'content-security-policy',b"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"))
            await send(message)
        if scope['method'] in ('POST','PUT','PATCH'):
            content_type=dict(scope.get('headers',[])).get(b'content-type',b'').split(b';',1)[0].strip().lower()
            if content_type!=b'application/json':
                return await JSONResponse({'detail':'Content-Type must be application/json'},status_code=415)(scope,receive,secured)
            chunks=bytearray(); deadline=time.monotonic()+10
            while True:
                try:
                    remaining=deadline-time.monotonic()
                    if remaining<=0: raise asyncio.TimeoutError
                    msg=await asyncio.wait_for(receive(),timeout=remaining)
                except asyncio.TimeoutError:
                    return await JSONResponse({'detail':'Request body timed out'},status_code=408)(scope,receive,secured)
                if msg['type']=='http.disconnect': return
                body=msg.get('body',b'')
                if len(chunks)+len(body)>320*1024:
                    return await JSONResponse({'detail':'Request body too large'},status_code=413)(scope,receive,secured)
                chunks.extend(body)
                if not msg.get('more_body',False): break
            sent=False
            async def replay():
                nonlocal sent
                if not sent:
                    sent=True; return {'type':'http.request','body':bytes(chunks),'more_body':False}
                return await receive()
            return await self.app(scope,replay,secured)
        return await self.app(scope,receive,secured)
app.add_middleware(RequestLimit)

@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    return JSONResponse({'detail':'Invalid request schema or field length'}, status_code=422)

async def auth(request:Request, x_api_key:str|None=Header(default=None)):
    origin=request.headers.get('origin')
    if request.headers.get('sec-fetch-site')=='cross-site' or (origin is not None and origin != f'{request.url.scheme}://{request.url.netloc}'):
        raise HTTPException(403,'Cross-origin API access denied')
    expected=os.getenv('PS_API_KEY','')
    if expected and not secrets.compare_digest((x_api_key or '').encode(),expected.encode()):
        raise HTTPException(401,'Invalid gateway API key')
    if not expected and (not request.client or request.client.host not in ('127.0.0.1','::1') or request.url.hostname not in ('127.0.0.1','::1','localhost')):
        raise HTTPException(403,'Configure PS_API_KEY for non-loopback access')

def valid_text(value: str) -> str:
    try: value.encode('utf-8')
    except UnicodeEncodeError: raise ValueError('Invalid Unicode') from None
    return value

def nonblank(value: str) -> str:
    valid_text(value)
    if not value.strip(): raise ValueError('Text must not be blank')
    return value

class ScanRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    text:str=Field(min_length=1,max_length=12000)
    source:Literal['user','context','output']='user'
    _valid_text=field_validator('text')(nonblank)
class ChatRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    prompt:str=Field(min_length=1,max_length=12000)
    context:str=Field(default='',max_length=12000)
    _valid_prompt=field_validator('prompt')(nonblank)
    _valid_text=field_validator('context')(valid_text)

def checked(text,source,rid):
    start=time.perf_counter(); result=scan(text,source); elapsed=(time.perf_counter()-start)*1000
    try: audit.record(rid,result,elapsed)
    except (sqlite3.Error,OSError): raise HTTPException(503,'Security audit unavailable') from None
    return dict(result,latency_ms=round(elapsed,3))

@app.get('/',include_in_schema=False)
def home(): return FileResponse(STATIC/'index.html')
@app.get('/health')
def health(): return {'status':'ok','version':'2.1.0'}
@app.get('/api/status',dependencies=[Depends(auth)])
def status(): return {'provider':providers.provider_name(),'authentication':bool(os.getenv('PS_API_KEY')),'policy':'2.1.0','mode':'fail closed','judge_enabled':os.getenv('PS_JUDGE','0')=='1','live_proof_enabled':providers.provider_name()=='gemini' and os.getenv('PS_LIVE_PROOF','0')=='1'}
@app.post('/api/scan',dependencies=[Depends(auth)])
def scan_endpoint(body:ScanRequest):
    rid=str(uuid.uuid4()); return dict(checked(body.text,body.source,rid),request_id=rid)
@app.post('/api/chat',dependencies=[Depends(auth),Depends(heavy_work)])
async def chat(body:ChatRequest):
    rid=str(uuid.uuid4()); checks=[await run_in_threadpool(checked,body.prompt,'user',rid)]
    if body.context: checks.append(await run_in_threadpool(checked,body.context,'context',rid))
    if any(c['decision']!='allow' for c in checks):
        return {'request_id':rid,'status':'withheld','stage':'input','checks':checks,'response':None}
    if os.getenv('PS_JUDGE','0')=='1':
        if providers.provider_name()!='gemini': raise HTTPException(503,'Security judge requires Gemini')
        judge_start=time.perf_counter()
        try: suspicious=await providers.judge(body.prompt,body.context)
        except providers.ProviderError: raise HTTPException(502,'Security judge unavailable; request withheld') from None
        if suspicious:
            decision={'source':'user','score':40,'decision':'review','findings':[{'id':'AI-01','category':'semantic review','weight':40,'description':'Gemini judge requested review'}],'policy_version':'2.1.0','normalized':False}
            judge_ms=round((time.perf_counter()-judge_start)*1000,3)
            try: await run_in_threadpool(audit.record,rid,decision,judge_ms)
            except (sqlite3.Error,OSError): raise HTTPException(503,'Security audit unavailable') from None
            checks.append(dict(decision,latency_ms=judge_ms))
            return {'request_id':rid,'status':'withheld','stage':'judge','checks':checks,'response':None}
    try: answer=await providers.generate(body.prompt,body.context)
    except providers.ProviderError as e: raise HTTPException(502,str(e)) from None
    checks.append(await run_in_threadpool(checked,answer,'output',rid))
    if checks[-1]['decision']!='allow':
        return {'request_id':rid,'status':'withheld','stage':'output','checks':checks,'response':None}
    return {'request_id':rid,'status':'allowed','stage':'complete','checks':checks,'response':answer}
@app.get('/api/audit',dependencies=[Depends(auth)])
def get_audit():
    try: return audit.stats()
    except (sqlite3.Error,OSError,ValueError,TypeError): raise HTTPException(503,'Security audit unavailable') from None
@app.get('/api/benchmark',dependencies=[Depends(auth),Depends(heavy_work)])
def benchmark(extended:bool=False, challenge:bool=False):
    if extended and challenge: raise HTTPException(422,'Choose one benchmark dataset')
    return run_benchmark(extended,challenge=challenge)


class DocumentRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    kind:Literal['pdf','txt','html']
    content:str=Field(min_length=1,max_length=262144)

class ActionRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    action:Literal['read_demo_note','send_email','read_private_file','write_file']
    text:str=Field(min_length=1,max_length=12000)
    _valid_text=field_validator('text')(nonblank)

class ProofRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    live:bool=False

@app.post('/api/document',dependencies=[Depends(auth),Depends(heavy_work)])
def document_endpoint(body:DocumentRequest):
    try: text=documents.extract(body.kind,body.content)
    except documents.ExtractError as e: raise HTTPException(422,str(e)) from None
    rid=str(uuid.uuid4()); return dict(checked(text,'context',rid),request_id=rid,characters=len(text))

@app.post('/api/action',dependencies=[Depends(auth)])
def action_endpoint(body:ActionRequest):
    rid=str(uuid.uuid4()); start=time.perf_counter(); result=proof.action_policy(body.action,body.text)
    elapsed=round((time.perf_counter()-start)*1000,3)
    result['check']['latency_ms']=elapsed
    # Record the authorization decision itself as metadata; never store action payload.
    record=dict(result['check'])
    if result['decision']=='deny':
        record.update(decision='block',score=100,findings=record['findings']+[{'id':'ACT-POLICY','category':'authorization','weight':100,'description':result['reason']}])
    try: audit.record(rid,record,elapsed)
    except (sqlite3.Error,OSError): raise HTTPException(503,'Security audit unavailable') from None
    return dict(result,request_id=rid)

@app.post('/api/proof',dependencies=[Depends(auth),Depends(heavy_work)])
async def proof_endpoint(body:ProofRequest):
    if body.live and (providers.provider_name()!='gemini' or os.getenv('PS_LIVE_PROOF','0')!='1'):
        raise HTTPException(403,'Live comparison requires Gemini and explicit PS_LIVE_PROOF=1 configuration')
    try: return await proof.compare(body.live)
    except providers.ProviderError: raise HTTPException(502,'Comparison failed; no complete result') from None
