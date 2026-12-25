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
