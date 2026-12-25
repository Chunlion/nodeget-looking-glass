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
const ctx = { workerName: 'lg', runType: 'onRoute', inlineCaller: null };
const env = { NODEGET_TOKEN: 'unit-test-key:unit-test-only-6c8', ACCESS_PASSCODE: 'fixture-only-4ke' };
const secretFree = (text: string) => {
  for (const secret of Object.values(env)) assert(!text.includes(secret), 'Credential leaked in response');
};
const hash = (s: string) => "'sha256-" + createHash('sha256').update(s).digest('base64') + "'";
test('direct URL and iframe entry deliver the same standalone page with a hash-only CSP', async () => {
  const direct = await worker.onRoute(new Request(base + '/'), env, ctx);
  const embedded = await worker.onRoute(new Request(base + '/#?node=fixture&theme=light'), env, ctx);
  assert.equal(direct.status, 200);
  assert.match(direct.headers.get('Content-Type') || '', /text\/html/i);
  const html = await direct.text();
  assert.equal(html, await embedded.text());
  const csp = direct.headers.get('Content-Security-Policy') || '';
  secretFree(html + csp);
  const script = /<script>([\s\S]*?)<\/script>/i.exec(html);
  const style = /<style>([\s\S]*?)<\/style>/i.exec(html);
  assert.ok(script && style, 'script and CSS must be inlined in the HTML');
  assert.match(html, /开始诊断/);
  assert(csp.includes('script-src ' + hash(script[1])) && csp.includes('style-src ' + hash(style[1])));
  assert(csp.includes("frame-ancestors 'self'") && csp.includes("connect-src 'self'"));
  assert(!csp.includes("'unsafe-inline'") && !csp.includes("'unsafe-eval'"));
  assert(!/<script\s+src\b|<link\s+[^>]*rel=["']stylesheet/i.test(html));
});

test('missing or wrong access passcode fails before any NodeGet RPC', async () => {
  const marker = 'unexpected-test-RPC';
  let calls = 0;
  Object.defineProperty(globalThis, 'nodeget', { configurable: true, value: () => { calls++; throw Error(marker); } });
  try {
    for (const headers of [{}, { 'X-LG-Passcode': 'incorrect' }] as HeadersInit[]) {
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

test('quick Extension index route permits exactly the configured HTTPS Dashboard frame origin', async () => {
  const page = new Request(base + '/index.html');
  const r = await worker.onRoute(page, {...env, DASHBOARD_ORIGIN:'https://dashboard.example:8443'}, ctx);
  assert.equal(r.status, 200);
  const csp = r.headers.get('content-security-policy') || '';
  const ancestor = csp.split(';').map(d=>d.trim()).find(d=>d.startsWith('frame-ancestors'));
  assert.equal(ancestor, "frame-ancestors 'self' https://dashboard.example:8443");
  assert.doesNotMatch(csp, /connect-src[^;]*dashboard\.example/);
  const denied = await worker.onRoute(page, {...env,DASHBOARD_ORIGIN:'https://bad.example; script-src *'}, ctx);
  assert.equal(denied.status, 503);
  assert(!denied.headers.get('content-security-policy')?.includes('script-src *'));
});
