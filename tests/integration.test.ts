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
const env = { NODEGET_TOKEN: 'unit-test-key:unit-test-only-6c8', ACCESS_PASSCODE: 'fixture-only-4ke' };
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

test('legacy iframe routes keep auth after header filtering; no obsolete login endpoint or Set-Cookie',async()=>{
  const legacy=base.replace('/nodeget/','/')+'/index.html';
  let calls=0;
  Object.defineProperty(globalThis,'nodeget',{ configurable:true,value:()=>{calls++;return {result:[]};} });
  try{
    const without=await worker.onRoute(new Request(legacy+'?api=bootstrap',{headers:{cookie:'lg_session='+env.ACCESS_PASSCODE}}),env,ctx);
    assert.equal(without.status,401);assert.equal(calls,0);
    const login=await worker.onRoute(new Request(legacy+'?api=login',{method:'POST',headers:{'X-LG-Passcode':env.ACCESS_PASSCODE}}),env,ctx);
    assert.equal(login.status,404);assert.equal(login.headers.get('set-cookie'),null);assert.equal(calls,0);
    const protectedResponse=await worker.onRoute(new Request(legacy+'?api=bootstrap',{headers:{'X-LG-Passcode':env.ACCESS_PASSCODE}}),env,ctx);
    assert.equal(protectedResponse.status,200);assert.equal(calls,1);
    assert.equal(forwarded(protectedResponse).get('cache-control'),'no-store');
    assert.equal(forwarded(protectedResponse).get('set-cookie'),null);
    secretFree(await protectedResponse.text());
  }finally{Reflect.deleteProperty(globalThis,'nodeget');}
});

test('built legacy trace: completed usage JSON failure falls back; denied or timed-out tool never does',async()=>{
  const agent='c60f7a16-7b6c-4aae-9195-1bbef161da24';
  const scope={...env,NODEGET_AGENT_UUIDS:agent};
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
      method:'POST',headers:{'X-LG-Passcode':env.ACCESS_PASSCODE,'content-type':'application/json','NG-Connecting-IP':'192.0.2.34'},
      body:JSON.stringify({node:agent,mode:'trace',target:'1.1.1.1'})
    }),scope,ctx);}
    const ok=await run();assert.equal(ok.status,200);assert.equal((await ok.json()).result.source,'mtr');
    assert.deepEqual(created,['nexttrace','mtr']);
    created.length=0;nextMode='permission';const denied=await run();assert.equal(denied.status,403);assert.deepEqual(created,['nexttrace']);secretFree(await denied.text());
    created.length=0;nextMode='timeout';const timeout=await run();assert.equal(timeout.status,504);assert.deepEqual(created,['nexttrace']);secretFree(await timeout.text());
  }finally{Reflect.deleteProperty(globalThis,'nodeget');}
});
