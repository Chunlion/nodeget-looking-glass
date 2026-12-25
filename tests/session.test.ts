import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { issueSession, assertAccess } from '../src/security.ts';
import worker from '../src/worker.ts';
import type { Env } from '../src/diagnostics.ts';

const ctx={workerName:'lg-fixture'};
const url='https://lg.invalid/nodeget/worker-route/lg/';
const pass='secret-fixture-not-a-real-passcode';
const native='ABcq123nZ71XyRz8:7UvW41nX7fzrOefK39aWYXHwky7d21se';
const env:Env={ACCESS_PASSCODE:pass,NODEGET_TOKEN:native};
const now=1_800_000_000_000, day=86_400_000, hour=3_600_000;
const request=(headers:Record<string,string>={},target=url)=>new Request(target,{headers});
const login=request({'X-LG-Passcode':pass});
const authenticated=(token:string)=>request({'X-LG-Session':token});
const issue=(overrides:Env=env, remember=true)=>issueSession(login,overrides,ctx,remember,now);

test('native-credential persistent session lasts seven days and matches independent HMAC oracle',()=>{
  const {sessionToken,expiresAt}=issue();
  assert.ok(sessionToken);assert.equal(expiresAt,now+7*day);
  const mac=(key:string|Buffer,text:string)=>createHmac('sha256',key).update(text).digest();
  const key=mac(native,JSON.stringify(['nodeget-looking-glass/session-key/v1',ctx.workerName,null,pass,7*day]));
  const payload='v1.'+now+'.'+expiresAt;
  const expected=mac(key,'nodeget-looking-glass/auth/v1:'+payload).toString('hex');
  assert.equal(sessionToken,payload+'.'+expected);assert.ok(!sessionToken.includes(pass)&&!sessionToken.includes(native));
  assert.doesNotThrow(()=>assertAccess(authenticated(sessionToken),env,ctx,now));
  assert.doesNotThrow(()=>assertAccess(authenticated(sessionToken),env,ctx,expiresAt!-1));
  assert.throws(()=>assertAccess(authenticated(sessionToken),env,ctx,expiresAt!),{status:401});
  assert.throws(()=>assertAccess(authenticated(sessionToken),env,ctx,now-1),{status:401});
});

test('remember disabled fixed 8h; configurable long sessions strictly bounded',()=>{
  const short=issue(env,false);assert.equal(short.expiresAt,now+8*hour);
  assert.throws(()=>assertAccess(authenticated(short.sessionToken!),env,ctx,now+8*hour),{status:401});
  for(const days of [1,30]){
    const modified={...env,SESSION_TTL_DAYS:String(days)},r=issue(modified);
    assert.equal(r.expiresAt,now+days*day);
    assert.doesNotThrow(()=>assertAccess(authenticated(r.sessionToken!),modified,ctx,now+days*day-1));
  }
  for(const invalid of ['0','31','1.5','-1','1e1','007','NaN','','7\n',null as unknown as string,false as unknown as string])
    assert.throws(()=>issue({...env,SESSION_TTL_DAYS:invalid}),{status:503});
});

test('tampering, cross-worker use, password/token/secret/config changes reject sessions',()=>{
  const e={...env,SESSION_SECRET:'8a'.repeat(32)},original=issue(e).sessionToken!;
  const pieces=original.split('.');
  const attempts=[
    original.replace('v1','v2'),pieces.slice(0,3).join('.'),original+'.suffix',
    [pieces[0],pieces[1],String(now+8*hour),pieces[3]].join('.'),
    [pieces[0],'0'+pieces[1],pieces[2],pieces[3]].join('.'),
    original.slice(0,-1)+(original.endsWith('0')?'1':'0'),
    original+original,'x'.repeat(8192),original+','+original
  ];
  for(const token of attempts)assert.throws(()=>assertAccess(authenticated(token),e,ctx,now),{status:401});
  for(const modified of [
    {...e,ACCESS_PASSCODE:'new-passcode'}, {...e,NODEGET_TOKEN:native.replace('A','B')},
    {...e,SESSION_SECRET:'9b'.repeat(32)}, {...e,SESSION_TTL_DAYS:'15'}, env
  ])assert.throws(()=>assertAccess(authenticated(original),modified,ctx,now),{status:401});
  assert.throws(()=>assertAccess(authenticated(original),e,{workerName:'lg-other'},now),{status:401});
});

test('weak/nonstandard tokens keep old volatile header-only compatibility, or use explicit independent secret',()=>{
  const weak={...env,NODEGET_TOKEN:'user|pass'};
  assert.deepEqual(issue(weak),{sessionToken:null,expiresAt:null});
  assert.doesNotThrow(()=>assertAccess(login,weak,ctx,now));
  const explicit={...weak,SESSION_SECRET:'1a'.repeat(32)},s=issue(explicit);
  assert.ok(s.sessionToken);
  assert.doesNotThrow(()=>assertAccess(authenticated(s.sessionToken!),explicit,ctx,now));
  assert.throws(()=>assertAccess(authenticated(s.sessionToken!),weak,ctx,now),{status:401});
  assert.throws(()=>issue({...weak,SESSION_SECRET:'weak'}),{status:503});
  assert.throws(()=>issueSession(login,env,{},true,now),{status:503});
});

test('only explicit passcode can create a session; cookies/Bearer/query and wrong header never authenticate',()=>{
  const session=issue().sessionToken!;
  for(const req of [
    request(), request({'Cookie':'lg_session='+session}),request({authorization:'Bearer '+session}),
    request({},url+'?sessionToken='+session),request({'X-LG-Session':session,'X-LG-Passcode':'wrong'})
  ])assert.throws(()=>assertAccess(req,env,ctx,now),{status:401});
  assert.throws(()=>issueSession(authenticated(session),env,ctx,true,now),{status:401});
  assert.throws(()=>issueSession(login,{},ctx,true,now),{status:409});
  assert.doesNotThrow(()=>assertAccess(login,env,ctx,now));
});

test('onRoute POST login returns no-store JSON only, valid session opens bootstrap; missing auth stays gated',async t=>{
  const id='12345678-4321-1234-8765-123456789012';
  const scoped={...env,NODEGET_AGENT_UUIDS:id};
  const calls:string[]=[];
  Object.defineProperty(globalThis,'nodeget',{configurable:true,value:(method:string,p:Record<string,unknown>)=>{
    calls.push(method);assert.equal(p.token,native);
    if(method==='agent_dynamic_data_multi_last_query')return {result:[{uuid:id,timestamp:Date.now()}]};
    if(method==='kv_get_multi_value')return {result:[{namespace:id,key:'metadata_name',value:'fixture'},{namespace:id,key:'metadata_hidden',value:false}]};
    throw Error('unexpected RPC '+method);
  }});
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  const lg=(target:string,method:string,headers:Record<string,string>,body?:string)=>worker.onRoute(new Request(url+'?api='+target,{
    method,headers:{'NG-Connecting-IP':'203.0.113.99','content-type':'application/json',...headers},body
  }),scoped,ctx);
  const result=await lg('login','POST',{'X-LG-Passcode':pass},JSON.stringify({remember:true}));
  assert.equal(result.status,200);assert.equal(result.headers.get('cache-control'),'no-store');assert.equal(result.headers.get('set-cookie'),null);
  const minted=await result.json();assert.equal(typeof minted.sessionToken,'string');assert.equal(typeof minted.expiresAt,'number');
  assert.deepEqual(calls,[]);assert.ok(!JSON.stringify(minted).includes(native)&&!JSON.stringify(minted).includes(pass));
  const bad=await lg('bootstrap','GET',{});assert.equal(bad.status,401);assert.deepEqual(calls,[]);
  const correct=await lg('bootstrap','GET',{'X-LG-Session':minted.sessionToken});
  assert.equal(correct.status,200);assert.deepEqual((await correct.json()).nodes,[{id,name:'fixture'}]);
  assert.equal((await lg('login','POST',{'X-LG-Session':minted.sessionToken},JSON.stringify({remember:true}))).status,401);
  assert.equal((await lg('login','POST',{'X-LG-Passcode':pass},JSON.stringify({remember:true,passcode:pass}))).status,400);
  assert.equal((await lg('login','GET',{'X-LG-Passcode':pass})).status,405);
  const rpc=await worker.onCall({action:'bootstrap',session:minted.sessionToken},scoped,ctx) as {status:number};
  assert.equal(rpc.status,403);
});

test('login consumes pre-auth peer quota even for invalid credentials',async()=>{
  for(let i=0;i<13;i++){
    const r=await worker.onRoute(new Request(url+'?api=login',{method:'POST',
      headers:{'content-type':'application/json','NG-Connecting-IP':'203.0.113.100','x-lg-passcode':'wrong'},
      body:JSON.stringify({remember:true})}),env,ctx);
    assert.equal(r.status,i<12?401:429);
  }
});
