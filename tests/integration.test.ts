import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

// Import the exact file a user pastes into NodeGet, not the TypeScript entry.
const artifact = new URL('../dist/worker.js', import.meta.url);
const worker = (await import(artifact.href)).default as {
  onRoute(request: Request, env: Record<string, string>, ctx: object): Promise<Response>;
  onCall(params: Record<string, unknown>, env: Record<string, string>, ctx: object): Promise<unknown>;
};
const base = 'https://lg.example/nodeget/worker-route/lg';
// Mirrors e6df6bd server/src/subcommands/serve.rs ALLOWED_RESPONSE_HEADERS.
const allowedHeaders = new Set(['content-type','content-length','cache-control','last-modified','etag','access-control-allow-origin','access-control-allow-methods','access-control-allow-headers']);
const forwarded = (r:Response) => new Headers([...r.headers].filter(([name])=>allowedHeaders.has(name.toLowerCase())));
const ctx = { workerName: 'lg', runType: 'onRoute', inlineCaller: null };
const env = { NODEGET_TOKEN: 'unit-test-key:unit-test-only-6c8', ACCESS_PASSCODE: 'fixture-only-4ke', SESSION_SECRET:'ab'.repeat(32) };
const secretFree = (text: string) => {
  for (const secret of Object.values(env)) assert(!text.includes(secret), 'Credential leaked in response');
};
const hash = (s: string) => "'sha256-" + createHash('sha256').update(s).digest('base64') + "'";
test('direct URL and iframe entry deliver the same standalone page with a hash-only CSP', async () => {
  const direct = await worker.onRoute(new Request(base + '/'), env, ctx);
  const embedded = await worker.onRoute(new Request(base.replace('/nodeget/','/') + '/index.html#?node=fixture&theme=light'), env, ctx);
  assert.equal(direct.status, 200);
  assert.match(direct.headers.get('Content-Type') || '', /text\/html/i);
  const html = await direct.text();
  assert.equal(html, await embedded.text());
  assert.equal(forwarded(direct).get('content-security-policy'),null);
  assert.equal(forwarded(direct).get('cache-control'),'no-store');
  const match=/<meta http-equiv="Content-Security-Policy" content="([^"]*)">/i.exec(html);
  assert.ok(match);const csp=match[1];
  assert.ok(html.indexOf(match[0])<html.indexOf('<style>'));
  assert.ok(html.indexOf(match[0])<html.indexOf('<script>'));
  secretFree(html + csp);
  const script = /<script>([\s\S]*?)<\/script>/i.exec(html);
  const style = /<style>([\s\S]*?)<\/style>/i.exec(html);
  assert.ok(script && style, 'script and CSS must be inlined in the HTML');
  assert.match(html, /开始诊断/);
  assert(csp.includes('script-src ' + hash(script[1])) && csp.includes('style-src ' + hash(style[1]) + ' https://fonts.googleapis.com'));
  assert.match(csp, /(?:^|; )font-src 'self' https:\/\/fonts\.gstatic\.com(?:;|$)/);
  assert(!csp.includes('frame-ancestors') && csp.includes("connect-src 'self'"));
  assert(!csp.includes("'unsafe-inline'") && !csp.includes("'unsafe-eval'"));
  assert.match(html, /<link rel="preconnect" href="https:\/\/fonts\.googleapis\.com">/);
  assert.match(html, /<link rel="preconnect" href="https:\/\/fonts\.gstatic\.com" crossorigin>/);
  assert.match(html, /<link rel="stylesheet" href="https:\/\/fonts\.googleapis\.com\/css2\?family=Inter:wght@400;500;600;700&family=JetBrains\+Mono:wght@400;500;600&display=swap">/);
  assert(!/<script\s+src\b/i.test(html));
  assert.equal([...html.matchAll(/<link\s+[^>]*rel=["']stylesheet["'][^>]*>/gi)].length, 1);
});

test('HTML inlines the SVG favicon and Worker serves it for /favicon.ico and /favicon.svg', async () => {
  const page = await worker.onRoute(new Request(base + '/'), env, ctx);
  const html = await page.text();
  const icon = /<link rel="icon" type="image\/svg\+xml" href="(data:image\/svg\+xml,[^"]+)">/.exec(html);
  assert.ok(icon, 'standalone page must inline an SVG favicon data URI');
  const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]*)">/i.exec(html);
  assert.ok(csp);
  assert.match(csp[1], /(?:^|; )img-src 'self' data:(?:;|$)/);
  const decoded = decodeURIComponent(icon[1].slice('data:image/svg+xml,'.length));
  assert.match(decoded, /fill="#09090b"/);
  assert.match(decoded, /stroke="#27272a"/);
  assert.match(decoded, /stroke="#fafafa"/);
  assert.match(decoded, /M7 17\.5h4\.2l2\.6-6\.4 3\.6 12\.2 2\.8-7\.4H25/);
  secretFree(html + decoded);
  for (const url of [base + '/favicon.ico', base + '/favicon.svg', 'https://lg.example/favicon.ico', 'https://lg.example/favicon.svg']) {
    const r = await worker.onRoute(new Request(url), env, ctx);
    assert.equal(r.status, 200, url);
    assert.equal(r.headers.get('content-type'), 'image/svg+xml; charset=utf-8');
    assert.equal(r.headers.get('cache-control'), 'public, max-age=86400');
    assert.equal(await r.text(), decoded);
  }
});

test('missing or wrong access passcode fails before any NodeGet RPC', async () => {
  const marker = 'unexpected-test-RPC';
  let calls = 0;
  Object.defineProperty(globalThis, 'nodeget', { configurable: true, value: () => { calls++; throw Error(marker); } });
  try {
    for (const headers of [{}, { 'X-LG-Passcode': 'incorrect' }, {cookie:'lg_session='+env.ACCESS_PASSCODE}] as HeadersInit[]) {
      const r = await worker.onRoute(new Request(base + '/?api=bootstrap', { headers }), env, ctx);
      assert.equal(r.status, 401);
      const text = await r.text();
      assert.equal(typeof JSON.parse(text).error, 'string');
      assert(!text.includes(marker));
      secretFree(text);
    }
    assert.equal(calls, 0);
  } finally { Reflect.deleteProperty(globalThis, 'nodeget'); }
});

test('bootstrap isolates Worker env from a client even when upstream throws with credentials', async () => {
  let calls = 0;
  Object.defineProperty(globalThis, 'nodeget', { configurable: true, value: () => {
    calls++;
    throw new Error('RPC fixture: token=' + env.NODEGET_TOKEN);
  } });
  try {
    const r = await worker.onRoute(new Request(base + '/?api=bootstrap', {headers:{'X-LG-Passcode':env.ACCESS_PASSCODE}}), env, ctx);
    assert.ok(calls > 0);
    assert(r.status >= 400);
    secretFree(await r.text());
  } finally { Reflect.deleteProperty(globalThis, 'nodeget'); }
});

test('built public Worker: one approved target goes through create/query and returns a report', async (t) => {
  const agent = 'f7d8c311-c0bb-4a56-9a05-87ff24905124';
  const scope = {NODEGET_TOKEN: env.NODEGET_TOKEN, NODEGET_AGENT_UUIDS: agent};
  const calls: string[] = [];
  let id = 0;
  t.mock.method(globalThis, 'fetch', () => { throw Error('External I/O is forbidden in this fixture'); });
  const rpc = (method: string, p: Record<string, unknown>) => {
    calls.push(method);
    assert.equal(p.token, scope.NODEGET_TOKEN);
    switch (method) {
      case 'agent_dynamic_data_multi_last_query':
        return {result: [{uuid: agent, timestamp: Date.now()}]};
      case 'kv_get_multi_value':
        return {result: [{namespace:agent,key:'metadata_name',value:'fixture-node'}, {namespace:agent,key:'metadata_hidden',value:false}]};
      case 'task_create_task':
        assert.equal(p.target_uuid, agent);
        assert.deepEqual(p.task_type, {ping:'1.1.1.1'});
        return {result: {id: ++id}};
      case 'task_query':
        return {result:[{task_id:id, uuid:agent, task_event_type:{ping:'1.1.1.1'}, success:true, task_event_result:{ping:12.5}}]};
      default: throw Error('Unexpected method: '+method);
    }
  };
  Object.defineProperty(globalThis, 'nodeget', {configurable:true,value:rpc});
  const run = (target: string) => worker.onRoute(new Request(base+'/?api=run', {
    method:'POST', headers:{'content-type':'application/json','NG-Connecting-IP':'192.0.2.15'},
    body:JSON.stringify({node:agent,mode:'ping',target})
  }), scope, ctx);
  try {
    assert.equal((await run('example.org')).status, 403);
    assert.deepEqual(calls, [], 'reject before resolving, enumerating peers or dispatching a task');
    const r = await run('1.1.1.1');
    assert.equal(r.status, 200);
    const text = await r.text();
    secretFree(text);
    const {result} = JSON.parse(text);
    assert.equal(result.source, 'ping');
    assert.equal(result.received, 5);
    assert.equal(result.avgMs, 12.5);
    assert.equal(result.lossPct, 0);
    assert.equal(id, 5);
    assert.equal(calls.filter(n=>n==='task_query').length, 5);
  } finally { Reflect.deleteProperty(globalThis, 'nodeget'); }
});

test('RPC refuses passcode-protected work and never exposes a generic command dispatcher', async () => {
  const callCtx = {...ctx, runType:'onCall'};
  const noPass = await worker.onCall({action:'bootstrap'}, env, callCtx) as Record<string, unknown>;
  assert.equal(noPass.status,403);
  const unknown = await worker.onCall({action:'execute'}, {NODEGET_TOKEN:env.NODEGET_TOKEN}, callCtx) as Record<string,unknown>;
  assert.equal(unknown.status,400);
  secretFree(JSON.stringify([noPass,unknown]));
});

type Session = {sessionToken:string,expiresAt:number};
type WorkerModule = typeof worker;
function authReq(endpoint:string,peer:string,headers:Record<string,string>={},data?:unknown,route=base){
  return new Request(route+(route.includes('?')?'&':'?')+'api='+endpoint,{
    method:data===undefined?'GET':'POST',
    headers:{'NG-Connecting-IP':peer,...headers,...(data===undefined?{}:{'content-type':'application/json'})},
    body:data===undefined?undefined:JSON.stringify(data)
  });
}
async function remember(app:WorkerModule,peer:string,scope:Record<string,string>=env,keep=true,route=base){
  const login=await app.onRoute(authReq('login',peer,{'X-LG-Passcode':scope.ACCESS_PASSCODE},{remember:keep},route),scope,ctx);
  assert.equal(login.status,200);assert.equal(login.headers.get('set-cookie'),null);
  assert.equal(forwarded(login).get('cache-control'),'no-store');
  const raw=await login.text();secretFree(raw);
  const payload:Session=JSON.parse(raw);
  assert.equal(typeof payload.sessionToken,'string');assert.ok(payload.sessionToken.length>32);
  assert.equal(typeof payload.expiresAt,'number');return payload;
}
const authHeader=(sessionToken:string)=>({'X-LG-Session':sessionToken});
test('legacy iframe login issues opaque header credential; both route aliases survive NodeGet header filtering',async()=>{
  const legacy=base.replace('/nodeget/','/')+'/index.html', peer='192.0.2.41';
  let calls=0;
  Object.defineProperty(globalThis,'nodeget',{ configurable:true,value:()=>{calls++;return {result:[]};} });
  try{
    const without=await worker.onRoute(authReq('bootstrap',peer,{cookie:'lg_session='+env.ACCESS_PASSCODE},undefined,legacy),env,ctx);
    assert.equal(without.status,401);assert.equal(calls,0);
    const wrong=await worker.onRoute(authReq('login',peer,{'X-LG-Passcode':'wrong-passcode'},{remember:true},legacy),env,ctx);
    assert.equal(wrong.status,401);secretFree(await wrong.text());assert.equal(calls,0);
    const credential=await remember(worker,peer,env,true,legacy);
    assert.equal(calls,0,'login must not require enumerating NodeGet agents');
    for(const route of [legacy,base+'/']){
      const r=await worker.onRoute(authReq('bootstrap',peer,authHeader(credential.sessionToken),undefined,route),env,ctx);
      assert.equal(r.status,200);assert.equal(forwarded(r).get('cache-control'),'no-store');
      assert.equal(forwarded(r).get('set-cookie'),null);
      const text=await r.text();secretFree(text);assert.ok(!text.includes(credential.sessionToken));
      assert.equal(JSON.parse(text).publicMode,false);
    }
    assert.equal(calls,2);
  }finally{Reflect.deleteProperty(globalThis,'nodeget');}
});

test('remembered session works in a fresh Worker runtime and expires exactly at its deadline',async(t)=>{
  let now=Date.now();
  t.mock.method(Date,'now',()=>now);
  Object.defineProperty(globalThis,'nodeget',{ configurable:true,value:()=>({result:[]}) });
  try{
    const keep=await remember(worker,'192.0.2.42'), transient=await remember(worker,'192.0.2.42',env,false);
    assert.equal(keep.expiresAt-now,7*86400_000);
    assert.equal(transient.expiresAt-now,8*3600_000);
    // Load the bundled entry under a fresh module URL to mimic module-state loss after
    // NodeGet evicts the QuickJS runtime or the operator restarts the server.
    const reloaded=(await import(artifact.href+'?runtime=fixture-restarted')).default as WorkerModule;
    const load=(s:Session)=>reloaded.onRoute(authReq('bootstrap','192.0.2.42',authHeader(s.sessionToken)),env,ctx);
    now=transient.expiresAt-1;
    assert.equal((await load(keep)).status,200);
    assert.equal((await load(transient)).status,200);
    now=transient.expiresAt;
    assert.equal((await load(transient)).status,401);
    now=keep.expiresAt;
    assert.equal((await load(keep)).status,401);
  }finally{Reflect.deleteProperty(globalThis,'nodeget');}
});

test('session signing binds current config and Worker identity; forged, URL and cookie credentials fail closed',async()=>{
  const peer='192.0.2.43', credential=await remember(worker,peer);
  let calls=0;
  Object.defineProperty(globalThis,'nodeget',{ configurable:true,value:()=>{calls++;return {result:[]};} });
  try{
    const load=(headers:Record<string,string>,scope:Record<string,string>=env,context=ctx,route=base)=>worker.onRoute(authReq('bootstrap',peer,headers,undefined,route),scope,context);
    const token=credential.sessionToken, at=Math.floor(token.length*0.75);
    const tampered=token.slice(0,at)+(token[at]==='a'?'b':'a')+token.slice(at+1);
    const attempts=[
      load(authHeader(tampered)),
      load(authHeader(token),{...env,ACCESS_PASSCODE:'new-fixture-passcode'}),
      load(authHeader(token),{...env,NODEGET_TOKEN:'fixture-token-rotated'}),
      load(authHeader(token),{...env,SESSION_SECRET:'cd'.repeat(32)}),
      load(authHeader(token),{...env,SESSION_TTL_DAYS:'8'}),
      load(authHeader(token),env,{...ctx,workerName:'another-worker'}),
      load({cookie:'lg_session='+token}),
      load({Authorization:'Bearer '+token}),
      load({},env,ctx,base+'?sessionToken='+encodeURIComponent(token))
    ];
    for(const response of await Promise.all(attempts)){
      assert.equal(response.status,401);const text=await response.text();secretFree(text);assert.ok(!text.includes(token));
    }
    assert.equal(calls,0,'invalid credentials must not touch the NodeGet API');
    assert.equal((await load(authHeader(token))).status,200);
    assert.equal(calls,1);
  }finally{Reflect.deleteProperty(globalThis,'nodeget');}
});

test('login retries are rate-limited without upstream traffic; valid public panel needs no session',async(t)=>{
  let now=Date.now(),calls=0;
  t.mock.method(Date,'now',()=>now);
  Object.defineProperty(globalThis,'nodeget',{ configurable:true,value:()=>{calls++;return {result:[]};} });
  try{
    const peer='192.0.2.44';
    const login=(code:string,scope:Record<string,string>=env,p=peer)=>
      worker.onRoute(authReq('login',p,{'X-LG-Passcode':code},{remember:true}),scope,ctx);
    for(let i=0;i<12;i++) assert.equal((await login('wrong')).status,401);
    const limited=await login(env.ACCESS_PASSCODE);assert.equal(limited.status,429);
    secretFree(await limited.text());assert.equal(calls,0);
    now+=60_001;
    assert.equal((await login(env.ACCESS_PASSCODE)).status,200);
    assert.equal(calls,0);
    const pub={NODEGET_TOKEN:env.NODEGET_TOKEN};
    assert.equal((await login(env.ACCESS_PASSCODE,pub,'192.0.2.45')).status,409);
    for(const headers of [{},{'X-LG-Session':'stale-from-before-public-mode'}] as Record<string,string>[]){
      const r=await worker.onRoute(authReq('bootstrap','192.0.2.45',headers),pub,ctx);
      assert.equal(r.status,200);const text=await r.text();secretFree(text);assert.equal(JSON.parse(text).publicMode,true);
    }
    assert.equal(calls,2);
  }finally{Reflect.deleteProperty(globalThis,'nodeget');}
});

test('temporary NodeGet bootstrap failures do not invalidate a previously issued session',async()=>{
  const peer='192.0.2.46', credential=await remember(worker,peer);
  let outage=true;
  Object.defineProperty(globalThis,'nodeget',{ configurable:true,value:()=>{
    if(outage)throw Error('fixture upstream '+env.NODEGET_TOKEN);
    return {result:[]};
  }});
  try{
    const load=()=>worker.onRoute(authReq('bootstrap',peer,authHeader(credential.sessionToken)),env,ctx);
    const fail=await load();assert.equal(fail.status,502);secretFree(await fail.text());
    outage=false;assert.equal((await load()).status,200);
  }finally{Reflect.deleteProperty(globalThis,'nodeget');}
});

test('built legacy trace: completed usage JSON failure falls back; denied or timed-out tool never does',async()=>{
  const agent='c60f7a16-7b6c-4aae-9195-1bbef161da24';
  const scope={...env,NODEGET_AGENT_UUIDS:agent};
  const session=await remember(worker,'192.0.2.34',scope,true,base.replace('/nodeget/','/')+'/index.html');
  let nextMode='usage',cmd='',id=0;const created:string[]=[];
  Object.defineProperty(globalThis,'nodeget',{configurable:true,value:(method:string,p:Record<string,unknown>)=>{
    if(method==='agent_dynamic_data_multi_last_query')return {result:[{uuid:agent,timestamp:Date.now()}]};
    if(method==='kv_get_multi_value')return {result:[{namespace:agent,key:'metadata_name',value:'fixture-node'},{namespace:agent,key:'metadata_hidden',value:false}]};
    if(method==='task_create_task'){
      const task=p.task_type as {execute:{cmd:string;args:string[]}};
      cmd=task.execute.cmd;created.push(cmd);
      if(nextMode==='permission')return {error:{code:102,message:'Permission Denied: Missing Task Create (execute) permission for this Agent'}};
      return {result:{id:++id}};
    }
    assert.equal(method,'task_query');
    const output=cmd==='nexttrace'?(nextMode==='timeout'?'operation timed out\n\n[Process exited with code 1]':'Usage: nexttrace unknown option'):JSON.stringify({report:{hubs:[{count:1,host:'1.1.1.1',Avg:7,'Loss%':0}]}});
    return {result:[{uuid:agent,task_id:id,task_event_type:{execute:{}},success:true,task_event_result:{execute:output}}]};
  }});
  try{
    async function run(){return worker.onRoute(new Request(base.replace('/nodeget/','/')+'/index.html?api=run',{
      method:'POST',headers:{...authHeader(session.sessionToken),'content-type':'application/json','NG-Connecting-IP':'192.0.2.34'},
      body:JSON.stringify({node:agent,mode:'trace',target:'1.1.1.1'})
    }),scope,ctx);}
    const ok=await run();assert.equal(ok.status,200);assert.equal((await ok.json()).result.source,'mtr');
    assert.deepEqual(created,['nexttrace','mtr']);
    created.length=0;nextMode='permission';const denied=await run();assert.equal(denied.status,403);assert.deepEqual(created,['nexttrace']);secretFree(await denied.text());
    created.length=0;nextMode='timeout';const timeout=await run();assert.equal(timeout.status,504);assert.deepEqual(created,['nexttrace']);secretFree(await timeout.text());
  }finally{Reflect.deleteProperty(globalThis,'nodeget');}
});

// Fixtures exercising the real bundled peer route without an external RPC or Agent.
const peerA='10000000-0000-4000-8000-000000000001';
const peerB='10000000-0000-4000-8000-000000000002';
const peerHidden='10000000-0000-4000-8000-000000000003';
const peerOffline='10000000-0000-4000-8000-000000000004';
const peerUnknown='10000000-0000-4000-8000-000000000005';
const peerIds=[peerA,peerB,peerHidden,peerOffline];
const peerScope={...env,NODEGET_AGENT_UUIDS:JSON.stringify(peerIds)};
const peerV4='8.8.4.4', peerV6='2606:4700:4700::1111';
const taskSecret='task-result-secret-fixture';
const mapFor=(uuid:string,fields:unknown)=>JSON.stringify({[uuid]:fields});
function ipResult(ip:unknown,extra:Record<string,unknown>={}){
  return {result:{task_id:41,agent_uuid:peerB,task_token:taskSecret,timestamp:Date.now(),
    success:true,error_message:null,task_event_result:{ip},...extra}};
}
function mockPeerRPC(blocking:()=>unknown=()=>ipResult([peerV4,peerV6])){
  const calls:{method:string;params:Record<string,unknown>}[]=[];
  Object.defineProperty(globalThis,'nodeget',{configurable:true,value:(method:string,p:Record<string,unknown>)=>{
    calls.push({method,params:p});assert.equal(p.token,peerScope.NODEGET_TOKEN);
    if(method==='agent_dynamic_data_multi_last_query'){
      assert.ok(Array.isArray(p.uuids));
      assert.ok(p.uuids.every(u=>peerIds.includes(u)));
      return {result:p.uuids.map(uuid=>({uuid,timestamp:Date.now()-(uuid===peerOffline?900_000:0)}))};
    }
    if(method==='kv_get_multi_value'){
      assert.ok(Array.isArray(p.namespace_key));
      return {result:p.namespace_key.map((r:{namespace:string,key:string})=>{
        assert.ok(peerIds.includes(r.namespace)&&r.namespace!==peerOffline);
        assert.ok(['metadata_name','metadata_hidden'].includes(r.key));
        return {...r,value:r.key==='metadata_hidden'?r.namespace===peerHidden:'fixture-'+r.namespace.slice(-1)};
      })};
    }
    if(method==='task_create_task_blocking'){
      assert.deepEqual(p,{token:peerScope.NODEGET_TOKEN,target_uuid:peerB,task_type:'ip',timeout_ms:8000});
      return blocking();
    }
    throw Error('Unexpected peer RPC '+method);
  }});
  return {calls,ipCalls:()=>calls.filter(x=>x.method==='task_create_task_blocking')};
}
let peerRuntime=0;
async function freshPeerApp():Promise<WorkerModule>{
  return (await import(artifact.href+'?runtime=peer-'+(++peerRuntime))).default as WorkerModule;
}
function peerCall(app:WorkerModule,scope:Record<string,string>,headers:Record<string,string>,payload:unknown,
  address='192.0.2.61'){
  return app.onRoute(authReq('peer',address,headers,payload,base+'/index.html'),scope,ctx);
}
test('peer IP stays protected: public panel and invalid sessions cannot enumerate or disclose target addresses',async(t)=>{
  const app=await freshPeerApp();
  t.mock.method(globalThis,'fetch',()=>{throw Error('external network forbidden')});
  const m=mockPeerRPC();
  const map=mapFor(peerB,{ipv4:peerV4,ipv6:peerV6});
  const pub={NODEGET_TOKEN:env.NODEGET_TOKEN,NODEGET_AGENT_UUIDS:peerScope.NODEGET_AGENT_UUIDS,PEER_TARGETS:map};
  const protectedEnv={...peerScope,PEER_TARGETS:map};
  const denied=await peerCall(app,pub,{}, {node:peerA,peer:peerB});
  assert.equal(denied.status,403);
  const none=await peerCall(app,protectedEnv,{}, {node:peerA,peer:peerB});
  assert.equal(none.status,401);
  const forged=await peerCall(app,protectedEnv,authHeader('forged-fixture'), {node:peerA,peer:peerB});
  assert.equal(forged.status,401);
  for(const r of [denied,none,forged]){
    const raw=await r.text();secretFree(raw);assert.ok(!raw.includes(peerV4)&&!raw.includes(peerV6));
  }
  assert.equal(m.calls.length,0);
  const publicBootstrap=await app.onRoute(authReq('bootstrap','192.0.2.62'),pub,ctx);
  assert.equal(publicBootstrap.status,200);
  const raw=await publicBootstrap.text();secretFree(raw);
  assert.ok(!raw.includes(peerV4)&&!raw.includes(peerV6),'bootstrap cannot enumerate peer IP map');
  assert.equal(JSON.parse(raw).publicMode,true);
  assert.equal(m.ipCalls().length,0);
  const rpc=await app.onCall({action:'peer',node:peerA,peer:peerB},pub,{...ctx,runType:'onCall'}) as Record<string,unknown>;
  assert.ok(Number(rpc.status)>=400);assert.equal(m.ipCalls().length,0);
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
});

test('one authorized selection obtains only its configured public literal pair, with no IP task',async(t)=>{
  const app=await freshPeerApp();
  const m=mockPeerRPC(()=>{throw Error('override must not dispatch')});
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  const scope={...peerScope,PEER_TARGETS:JSON.stringify({
    [peerA]:{ipv4:'8.8.8.8'},[peerB]:{ipv4:peerV4,ipv6:peerV6},[peerHidden]:{ipv4:'9.9.9.9'}
  })};
  const s=await remember(app,'192.0.2.63',scope);
  const bootstrap=await app.onRoute(authReq('bootstrap','192.0.2.63',authHeader(s.sessionToken)),scope,ctx);
  assert.equal(bootstrap.status,200);
  const initial=await bootstrap.text();secretFree(initial);
  assert.ok(!initial.includes(peerV4)&&!initial.includes(peerV6)&&!initial.includes(peerHidden));
  m.calls.length=0;
  const r=await peerCall(app,scope,authHeader(s.sessionToken),{node:peerA,peer:peerB});
  assert.equal(r.status,200);
  assert.equal(forwarded(r).get('cache-control'),'no-store');
  const raw=await r.text();secretFree(raw);
  assert.deepEqual(JSON.parse(raw),{ipv4:peerV4,ipv6:peerV6,source:'override'});
  assert.equal(m.ipCalls().length,0);
  assert.ok(m.calls.some(x=>x.method==='agent_dynamic_data_multi_last_query'));
  assert.ok(!raw.includes('8.8.8.8')&&!raw.includes('9.9.9.9')&&!raw.includes(s.sessionToken));
});

test('peer selection rejects own, hidden, offline and unscoped nodes before address discovery',async(t)=>{
  const app=await freshPeerApp(), m=mockPeerRPC();
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  const scope={...peerScope,PEER_TARGETS:JSON.stringify(Object.fromEntries(peerIds.map(id=>[id,{ipv4:peerV4}])))};
  const s=await remember(app,'192.0.2.64',scope);
  for(const [request,status] of [
    [{node:peerA,peer:peerA},400],
    [{node:peerA,peer:peerHidden},404],
    [{node:peerHidden,peer:peerB},404],
    [{node:peerA,peer:peerOffline},404],
    [{node:peerOffline,peer:peerB},404],
    [{node:peerA,peer:peerUnknown},404],
    [{node:peerUnknown,peer:peerB},404],
    [{node:peerA,peer:[peerB]},400],
    [{node:peerA,peer:peerB,target:'10.0.0.1'},400],
    [{node:peerA,peer:'bad-fixture-id'},400],
  ] as const){
    const r=await peerCall(app,scope,authHeader(s.sessionToken),request);
    assert.equal(r.status,status,JSON.stringify(request));
    const raw=await r.text();secretFree(raw);assert.ok(!raw.includes(peerV4));assert.equal(m.ipCalls().length,0);
  }
});

test('configured peer override refuses nonpublic and wrong-family literals, malformed maps and hostnames',async(t)=>{
  const bad=[
    {ipv4:'127.0.0.1'},{ipv4:'169.254.169.254'},{ipv4:'10.0.0.1'},
    {ipv4:'100.64.0.1'},{ipv4:'192.0.2.7'},{ipv4:'localhost'},
    {ipv4:peerV6},{ipv6:peerV4},{ipv6:'fe80::1'},{ipv6:'::ffff:8.8.8.8'},
  ];
  const m=mockPeerRPC(()=>{throw Error('invalid override must not fall through to native IP task')});
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  for(const raw of [...bad.map(x=>mapFor(peerB,x)),'[not-json]']){
    const app=await freshPeerApp(), scope={...peerScope,PEER_TARGETS:raw};
    const r=await peerCall(app,scope,{'X-LG-Passcode':env.ACCESS_PASSCODE},{node:peerA,peer:peerB});
    assert.equal(r.status,503,raw);secretFree(await r.text());
    assert.equal(m.ipCalls().length,0);
  }
});

test('native peer discovery uses exactly one blocking singleton ip task for the selected destination',async(t)=>{
  const app=await freshPeerApp(), m=mockPeerRPC();
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  t.mock.method(globalThis,'fetch',()=>{throw Error('external network forbidden')});
  const s=await remember(app,'192.0.2.65',peerScope);
  const r=await peerCall(app,peerScope,authHeader(s.sessionToken),{node:peerA,peer:peerB});
  assert.equal(r.status,200);
  const raw=await r.text();secretFree(raw);
  assert.ok(!raw.includes(taskSecret)&&!raw.includes(s.sessionToken));
  assert.deepEqual(JSON.parse(raw),{ipv4:peerV4,ipv6:peerV6,source:'ip'});
  assert.equal(m.ipCalls().length,1);
});

test('native peer task results are validated for shape, family, public addresses and destination identity',async(t)=>{
  const entries:[unknown,number,Record<string,unknown>?][]=[
    [[null,peerV6],200,{ipv4:null,ipv6:peerV6,source:'ip'}],
    [[peerV4,null],200,{ipv4:peerV4,ipv6:null,source:'ip'}],
    [[null,null],422],
    [['127.0.0.1','::1'],422],
    [['127.0.0.1',peerV6],200,{ipv4:null,ipv6:peerV6,source:'ip'}],
    [[peerV6,peerV4],502],
    [{'ipv4':peerV4,'ipv6':peerV6},502],
    [[peerV4],502],
    [[peerV4,peerV6,'extra'],502],
    [[42,null],502],
  ];
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  for(const [ip,status,expected] of entries){
    const app=await freshPeerApp(), m=mockPeerRPC(()=>ipResult(ip));
    const r=await peerCall(app,peerScope,{'X-LG-Passcode':env.ACCESS_PASSCODE},{node:peerA,peer:peerB});
    const raw=await r.text();
    assert.equal(r.status,status,JSON.stringify(ip)+' '+raw);
    secretFree(raw);assert.ok(!raw.includes(taskSecret));
    if(expected)assert.deepEqual(JSON.parse(raw),expected);
    else assert.ok(!raw.includes(peerV4)&&!raw.includes(peerV6)&&!raw.includes('127.0.0.1'));
    assert.equal(m.ipCalls().length,1);
  }
  for(const malformed of [{agent_uuid:peerA},{task_id:0},{task_event_result:{execute:'forged-result'}}]){
    const app=await freshPeerApp(), m=mockPeerRPC(()=>ipResult([peerV4,peerV6],malformed));
    const r=await peerCall(app,peerScope,{'X-LG-Passcode':env.ACCESS_PASSCODE},{node:peerA,peer:peerB});
    assert.equal(r.status,502);secretFree(await r.text());assert.equal(m.ipCalls().length,1);
  }
});

test('peer denied, disabled, timed-out or lost RPC never dispatches a second task or fallback',async(t)=>{
  const fails:[()=>unknown,number][]=[
    [()=>({error:{code:102,message:'Permission Denied: Missing permission '+env.NODEGET_TOKEN}}),503],
    [()=>ipResult(null,{success:false,error_message:'Task not allowed',task_event_result:null}),403],
    [()=>({error:{code:999,message:'Task 41 timed out after 8000ms'}}),504],
    [()=>{throw Error('fixture transport disconnected '+env.NODEGET_TOKEN);},502],
  ];
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  for(const [answer,status] of fails){
    const app=await freshPeerApp(), m=mockPeerRPC(answer);
    const r=await peerCall(app,peerScope,{'X-LG-Passcode':env.ACCESS_PASSCODE},{node:peerA,peer:peerB});
    const raw=await r.text();assert.equal(r.status,status,raw);secretFree(raw);assert.ok(!raw.includes(taskSecret));
    assert.equal(m.ipCalls().length,1);
    assert.ok(!m.calls.some(x=>x.method==='task_create_task'||x.method==='task_query'));
  }
});

test('peer IP task in flight or uncertain after timeout keeps a destination-specific lease; completed task releases it',async(t)=>{
  const app=await freshPeerApp();
  let resolveFirst:(v:unknown)=>void=()=>{};
  let firstDispatched:()=>void=()=>{};
  const ready=new Promise<void>(r=>{firstDispatched=r;});
  let attempts=0,now=Date.now();
  t.mock.method(Date,'now',()=>now);
  const m=mockPeerRPC(()=>{
    if(++attempts===1)return new Promise(r=>{resolveFirst=r;firstDispatched();});
    if(attempts===2)return {error:{code:999,message:'Task 41 timed out after 8000ms'}};
    return ipResult([peerV4,null]);
  });
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  const load=(socket:string)=>peerCall(app,peerScope,{'X-LG-Passcode':env.ACCESS_PASSCODE},{node:peerA,peer:peerB},socket);
  const first=load('192.0.2.66');
  try{
    await ready;
    const duplicate=await load('192.0.2.67');assert.equal(duplicate.status,429);
    assert.equal(m.ipCalls().length,1);
  }finally{resolveFirst(ipResult([peerV4,null]));}
  assert.equal((await first).status,200);
  assert.equal((await load('192.0.2.66')).status,504);
  assert.equal((await load('192.0.2.67')).status,429);
  assert.equal(m.ipCalls().length,2,'unknown completion must not permit retry');
  now+=600_001;
  assert.equal((await load('192.0.2.67')).status,200);
  assert.equal(m.ipCalls().length,3);
});

const inboundV4='9.9.9.9';
const inboundV6='2001:4860:4860::8888';
test('custom inbound address overrides server mapping without requiring native ip permissions or persisting on server',async(t)=>{
  const app=await freshPeerApp();
  const m=mockPeerRPC(()=>{throw Error('custom or configured addresses must never dispatch an ip task')});
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  t.mock.method(globalThis,'fetch',()=>{throw Error('external network forbidden')});
  const scope={...peerScope,PEER_TARGETS:mapFor(peerB,{ipv4:peerV4,ipv6:peerV6})};
  const s=await remember(app,'192.0.2.71',scope);
  const headers=authHeader(s.sessionToken);
  const load=(override?:unknown)=>peerCall(app,scope,headers,
    override===undefined?{node:peerA,peer:peerB}:{node:peerA,peer:peerB,override});
  for(const [override,expected] of [
    [{ipv4:inboundV4},{ipv4:inboundV4,ipv6:null,source:'custom'}],
    [{ipv6:'2001:4860:4860:0000:0000:0000:0000:8888'},{ipv4:null,ipv6:inboundV6,source:'custom'}],
    [{ipv4:inboundV4,ipv6:inboundV6},{ipv4:inboundV4,ipv6:inboundV6,source:'custom'}],
    [undefined,{ipv4:peerV4,ipv6:peerV6,source:'override'}]
  ] as const){
    const r=await load(override);
    const raw=await r.text();secretFree(raw);
    assert.equal(r.status,200,raw);assert.deepEqual(JSON.parse(raw),expected);
    assert.equal(forwarded(r).get('cache-control'),'no-store');
    assert.ok(!raw.includes(s.sessionToken)&&!raw.includes(taskSecret));
  }
  assert.equal(m.ipCalls().length,0);
  assert.ok(m.calls.some(x=>x.method==='agent_dynamic_data_multi_last_query'));
  assert.ok(m.calls.every(x=>['agent_dynamic_data_multi_last_query','kv_get_multi_value'].includes(x.method)),
    'custom address selection may read the directory but must not write metadata or dispatch any task');
  const bootstrap=await app.onRoute(authReq('bootstrap','192.0.2.71',headers),scope,ctx);
  const raw=await bootstrap.text();secretFree(raw);
  assert.equal(bootstrap.status,200);
  assert.ok(!raw.includes(inboundV4)&&!raw.includes(inboundV6)&&!raw.includes(peerV4),
    'neither custom nor configured IPs belong in a bootstrap-wide listing');
});

test('custom inbound override rejects malformed, private, reserved and wrong-family addresses, never falling back silently',async(t)=>{
  const scope={...peerScope,PEER_TARGETS:mapFor(peerB,{ipv4:peerV4,ipv6:peerV6})};
  const m=mockPeerRPC(()=>{throw Error('invalid override must not fall through to native IP lookup')});
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  const app=await freshPeerApp(), headers={'X-LG-Passcode':env.ACCESS_PASSCODE};
  const invalid=[
    null,[],{},'',{ipv4:null},{ipv4:''},{ipv4:27},{ipv4:'localhost'},
    {ipv4:'https://9.9.9.9'},{ipv4:'9.9.9.9:443'},{ipv4:'9.9.9.9;id'},
    {ipv4:'169.254.169.254'},{ipv4:'127.0.0.1'},{ipv4:'192.168.10.1'},
    {ipv4:'100.64.0.1'},{ipv4:'192.0.2.2'},{ipv6:'::1'},{ipv6:'fc00::1'},{ipv6:'fe80::1'},
    {ipv6:'::ffff:9.9.9.9'},{ipv4:inboundV6},{ipv6:inboundV4},
    {ipv4:inboundV4,ipv6:'::1'},{ipv4:inboundV4,port:443},
    JSON.parse('{"ipv4":"9.9.9.9","__proto__":{}}')
  ];
  for(const [i,override] of invalid.entries()){
    const r=await peerCall(app,scope,headers,{node:peerA,peer:peerB,override},'192.0.2.'+(80+i));
    const raw=await r.text();secretFree(raw);
    assert.equal(r.status,400,JSON.stringify(override)+' '+raw);
    assert.ok(!raw.includes(peerV4)&&!raw.includes(peerV6));
    assert.equal(m.ipCalls().length,0);
  }
  assert.equal(m.calls.length,0,'malformed user input must be rejected before the NodeGet directory is read');
});

test('custom inbound never bypasses current node eligibility or protected mode',async(t)=>{
  const app=await freshPeerApp(), m=mockPeerRPC();
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  const custom={ipv4:inboundV4};
  const pub={NODEGET_TOKEN:env.NODEGET_TOKEN,NODEGET_AGENT_UUIDS:peerScope.NODEGET_AGENT_UUIDS};
  const invalidAuth=await peerCall(app,peerScope,authHeader('invalid-session-fixture'),{node:peerA,peer:peerB,override:custom});
  assert.equal(invalidAuth.status,401);
  const publicMode=await peerCall(app,pub,{}, {node:peerA,peer:peerB,override:custom});
  assert.equal(publicMode.status,403);
  const noAuth=await peerCall(app,peerScope,{}, {node:peerA,peer:peerB,override:custom});
  assert.equal(noAuth.status,401);
  assert.equal(m.calls.length,0);
  const s=await remember(app,'192.0.2.72',peerScope);
  for(const [source,dest,status] of [
    [peerA,peerA,400],
    [peerA,peerHidden,404],[peerHidden,peerB,404],
    [peerA,peerOffline,404],[peerOffline,peerB,404],
    [peerA,peerUnknown,404],[peerUnknown,peerB,404]
  ] as const){
    const r=await peerCall(app,peerScope,authHeader(s.sessionToken),{node:source,peer:dest,override:custom});
    const raw=await r.text();secretFree(raw);
    assert.equal(r.status,status,`${source} -> ${dest}`);
    assert.ok(!raw.includes(inboundV4));
  }
  assert.equal(m.ipCalls().length,0);
  assert.ok(m.calls.every(x=>['agent_dynamic_data_multi_last_query','kv_get_multi_value'].includes(x.method)));
});

test('custom inbound still works after native lookup denial or timeout; clearing uses normal discovery and never duplicates an uncertain task',async(t)=>{
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  const headers={'X-LG-Passcode':env.ACCESS_PASSCODE};
  const cases:[()=>unknown,number,number][]=[
    [()=>({error:{code:102,message:'Permission Denied: Missing Task Create or Read (ip) permission for this Agent'}}),503,200],
    [()=>({error:{code:999,message:'Task 41 timed out after 8000ms'}}),504,429]
  ];
  for(const [first,firstStatus,clearStatus] of cases){
    const app=await freshPeerApp();
    let hits=0;
    const m=mockPeerRPC(()=>++hits===1?first():ipResult([peerV4,peerV6]));
    const normal={node:peerA,peer:peerB};
    const load=(payload:unknown)=>peerCall(app,peerScope,headers,payload);
    const denied=await load(normal);
    assert.equal(denied.status,firstStatus);secretFree(await denied.text());
    assert.equal(m.ipCalls().length,1);
    const custom=await load({...normal,override:{ipv4:inboundV4}});
    const customRaw=await custom.text();secretFree(customRaw);
    assert.equal(custom.status,200,customRaw);
    assert.deepEqual(JSON.parse(customRaw),{ipv4:inboundV4,ipv6:null,source:'custom'});
    assert.equal(m.ipCalls().length,1,'manual inbound address must work even without ip permission or a free task lease');
    const cleared=await load(normal);
    const clearedRaw=await cleared.text();secretFree(clearedRaw);
    assert.equal(cleared.status,clearStatus,clearedRaw);
    if(clearStatus===200)assert.deepEqual(JSON.parse(clearedRaw),{ipv4:peerV4,ipv6:peerV6,source:'ip'});
    assert.equal(m.ipCalls().length,clearStatus===200?2:1);
  }
});
