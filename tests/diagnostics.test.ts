import test from 'node:test';
import assert from 'node:assert/strict';
import {diagnose,config,type Env} from '../src/diagnostics';
import {NodeGet,NodeGetError} from '../src/nodeget';
import {Limits} from '../src/security';
import worker from '../src/worker';
import type {TaskInput} from '../src/types';
const id='11111111-2222-4333-8444-555555555555',env:Env={NODEGET_TOKEN:'DO_NOT_ECHO',ACCESS_PASSCODE:'only-for-tests'};
type Fixture=(task:TaskInput)=>unknown;
function run(mode:string,target:string,f:Fixture,e:Env=env,ips=['1.1.1.1']){
  const port={listNodes:async()=>[{id,name:'node',lastSeen:Date.now()}],runTask:async(_id:string,t:TaskInput)=>f(t)} as Pick<NodeGet,'listNodes'|'runTask'>;
  return diagnose({node:id,mode,target},e,port,new Limits(),async()=>ips);
}
const okCurl=JSON.stringify({http_code:200,http_version:'2',remote_ip:'1.1.1.1',time_namelookup:0.0001,time_connect:0.02,time_appconnect:0.03,time_starttransfer:0.04,time_total:0.05});
test('HTTP pins harmless argv, disables config/proxy/redirect and distinguishes agent DNS from cached curl timing',async()=>{
  const tasks:TaskInput[]=[];
  const r=await run('http','chatgpt.com',t=>{tasks.push(t);if('dns' in t)return [{record_type:'a',data:'1.1.1.1',time:4}];return okCurl;});
  assert.equal(r.source,'curl');assert.equal('dnsMs' in r&&r.dnsMs,4);
  const c=tasks[1];assert.ok('execute' in c);assert.equal(c.execute.cmd,'curl');
  assert.equal(c.execute.args[0],'-q');assert.ok(c.execute.args.includes('--noproxy'));assert.ok(c.execute.args.includes('chatgpt.com:443:1.1.1.1'));assert.ok(!c.execute.args.includes('-L'));assert.equal(c.execute.args.at(-1),'https://chatgpt.com/');
});
test('mixed public/private probe DNS is never handed to curl; trusted DNS failure dispatches nothing',async()=>{
  let sends=0;await assert.rejects(run('http','chatgpt.com',()=>{sends++;return [{record_type:'aaaa',data:'fd00::7',time:1},{record_type:'a',data:'1.1.1.1',time:2}];}));assert.equal(sends,1);
  await assert.rejects(run('ping','chatgpt.com',()=>{sends++;return 1;},env,['1.1.1.1','169.254.169.254']));assert.equal(sends,1);
});
test('native default fallback is bounded TCP; does not claim a HTTP result or follow redirects',async()=>{
  const types:string[]=[];const r=await run('http','1.1.1.1',t=>{types.push(Object.keys(t)[0]);if('execute' in t)throw new NodeGetError('EXECUTE_DISABLED');return 5;});
  assert.deepEqual(types,['execute','tcp_ping']);assert.equal(r.source,'tcp_ping');assert.equal('status' in r&&r.status,null);
});
test('ping real ICMP failures count as loss, RPC delivery errors do not',async()=>{
  let i=0;const r=await run('ping','1.1.1.1',()=>{if(++i===3)throw new NodeGetError('PROBE_FAILED');return i;});
  assert.equal('lossPct' in r&&r.lossPct,20);await assert.rejects(run('ping','1.1.1.1',()=>{throw new NodeGetError('RPC_DENIED');}),/Token/);
});
test('public single-target and literal-root guards reject before any agent task',async()=>{
  const no=()=>assert.fail('should not dispatch');
  for(const t of ['https://1.1.1.1/a/..','https://1.1.1.1/?','https://1.1.1.1:8080','https://www.not-in-presets.net/','http://[::1]/'])await assert.rejects(run('http',t,no,{}));
  await assert.rejects(run('tcp','chatgpt.com:22',no,{}));await assert.rejects(run('trace','8.8.8.8',no,{}));
  assert.equal((await run('tcp','[2606:4700:4700::1111]:443',t=>{assert.deepEqual(t,{tcp_ping:'[2606:4700:4700::1111]:443'});return 1;})).source,'tcp_ping');
  assert.equal(config({}).carriers.length,9);
});
test('three-network batch uses operator presets only and still returns ping if trace unavailable',async()=>{
  const targets=JSON.stringify([{label:'A',target:'1.1.1.1'},{label:'B',target:'8.8.8.8'}]);
  const r=await run('carriers','',t=>{if('execute'in t)throw new NodeGetError('EXECUTE_DISABLED');return 9;},{CARRIER_TARGETS:targets});
  assert.ok('rows'in r&&r.rows?.length===2);assert.equal(r.rows[1].avgMs,9);assert.equal(r.rows[1].asns.length,0);assert.ok(r.rows[1].notice);
});
test('dig unavailable falls back to native DNS on each fixed resolver, with no fake TTL',async()=>{
  const resolvers:string[]=[];const r=await run('dns','chatgpt.com',t=>{if('execute'in t)throw new NodeGetError('TOOL_MISSING');assert.ok('dns'in t);resolvers.push(t.dns.dns_server!);return [{record_type:'a',data:'1.1.1.1',time:2}];});
  assert.equal(resolvers.length,5);assert.equal(r.source,'NodeGet dns');assert.ok('sources'in r&&r.sources);assert.equal(r.sources[1].answers[0].ttl,null);
});
test('trace tries each missing tool in declared order; no hostnames/commands accepted from client',async()=>{
  const commands:string[]=[];const r=await run('trace','chatgpt.com',t=>{assert.ok('execute'in t);commands.push(t.execute.cmd);assert.equal(t.execute.args.at(-1),'1.1.1.1');if(t.execute.cmd!=='traceroute')throw new NodeGetError('TOOL_UNAVAILABLE');return '1  1.1.1.1  2.4 ms';});
  assert.deepEqual(commands,['nexttrace','mtr','traceroute']);assert.ok('hops'in r&&r.hops);assert.equal(r.hops[0].avgMs,2.4);
});
test('mounted HTTP and onCall entry points enforce same auth and sanitize failures',async()=>{
  const url='https://lg.invalid/nodeget/worker-route/lg/?api=run';
  const ask=(body:string,pass=false)=>new Request(url,{method:'POST',headers:{'content-type':'application/json','NG-Connecting-IP':'203.0.113.44',...(pass?{'X-LG-Passcode':env.ACCESS_PASSCODE!}:{})},body});
  assert.equal((await worker.onRoute(ask('{}'),env,{})).status,401);
  assert.equal((await worker.onRoute(ask('notjson',true),env,{})).status,400);
  assert.equal((await worker.onRoute(ask(' '.repeat(4100),true),env,{})).status,413);
  assert.deepEqual(await worker.onCall({action:'run',input:{node:id,mode:'ping',target:'1.1.1.1'}},env,{}),{status:403,error:'口令模式请使用 Worker HTTP 路由，不要在 RPC 参数中填写口令。'});
  assert.equal((await worker.onCall({action:'run',passcode:env.ACCESS_PASSCODE,input:{node:id,mode:'execute',target:'1.1.1.1'}},env,{}) as {status:number}).status,403);
  const r=await worker.onRoute(ask(JSON.stringify({node:id,mode:'tcp',target:'1.1.1.1:443'}),true),env,{});assert.ok(!(await r.text()).includes(env.NODEGET_TOKEN!));
});
test('native DNS disabled is distinct from unsafe/failed DNS: keep vetted DoH pin but no fake DNS stage',async()=>{
  const r=await run('http','chatgpt.com',t=>{if('dns' in t)throw new NodeGetError('NATIVE_DISABLED');assert.ok('execute'in t);assert.ok(t.execute.args.includes('chatgpt.com:443:1.1.1.1'));return okCurl;});
  assert.equal(r.source,'curl');assert.ok('dnsMs'in r);assert.equal(r.dnsMs,null);assert.match(r.notice!,/未提供 DNS/);
});
test('optional enrichment submits only public IPs, deduplicates, and labels unknown operators from RIPEstat',async t=>{
  const fetched:string[]=[];
  t.mock.method(globalThis,'fetch',async(url:string)=>{fetched.push(String(url));return Response.json({data:url.includes('network-info')?{asns:['6453']}:{holder:'TATA COMMUNICATIONS'}});});
  const result=await run('trace','1.1.1.1',q=>{
    if(!('execute'in q))return assert.fail('unexpected task');
    if(q.execute.cmd!=='traceroute')throw new NodeGetError('TOOL_MISSING');
    return '1  10.77.0.1  0.4 ms\n2  8.8.8.8  3.2 ms\n3  8.8.8.8  4.1 ms';
  },{...env,ASN_ENRICHMENT:'ripe'});
  assert.equal(fetched.length,2);assert.ok(!fetched.some(s=>s.includes('10.77.0.1')));
  assert.ok('hops'in result&&result.hops);assert.equal(result.hops[0].asn,null);assert.equal(result.hops[2].operator,'TATA COMMUNICATIONS');
});
test('execute-create permission denial safely downgrades; polling permission denial never duplicates a live task',async()=>{
  for(const [phase,wanted] of [['task_create_task','EXECUTE_DISABLED'],['task_query','RPC_DENIED']]){
    const calls:string[]=[];
    const n=new NodeGet(env,m=>{calls.push(m);return m===phase?{error:{code:102,message:'forbidden'}}:{result:{id:123}};});
    await assert.rejects(n.runTask(id,{execute:{cmd:'curl',args:[]}}),e=>e instanceof NodeGetError&&e.code===wanted);
    assert.deepEqual(calls,phase==='task_create_task'?['task_create_task']:['task_create_task','task_query']);
  }
});
