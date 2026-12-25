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
  assert.deepEqual(config({}).quickTargets.map(p=>p.label),['Cloudflare','OpenAI','Netflix','安徽联通','深圳联通','深圳移动']);
  assert.equal(config({}).quickTargets[3].target,'58.242.2.2');
  assert.deepEqual(config({}).carriers.map(p=>p.label),['深圳电信','深圳联通','深圳移动','上海电信','上海联通','上海移动','北京电信','北京联通','北京移动']);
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
test('exact execute-create permission absence is distinct from other RPC denials; neither permits more tracing tools',async()=>{
  for(const [phase,msg,wanted] of [
    ['task_create_task','Permission denied: Permission Denied: Missing Task Create (execute) permission for this Agent','EXECUTE_DENIED'],
    ['task_create_task','generic permission denied','RPC_DENIED'],
    ['task_query','Permission denied: Permission Denied: Missing Task Create (execute) permission for this Agent','RPC_DENIED'],
  ]){
    const calls:string[]=[];
    const n=new NodeGet(env,m=>{calls.push(m);return m===phase?{error:{code:102,message:msg}}:{result:{id:123}};});
    await assert.rejects(n.runTask(id,{execute:{cmd:'curl',args:[]}}),e=>e instanceof NodeGetError&&e.code===wanted);
    assert.deepEqual(calls,phase==='task_create_task'?['task_create_task']:['task_create_task','task_query']);
  }
  const tried:string[]=[];
  const r=await run('http','1.1.1.1',t=>{tried.push(Object.keys(t)[0]);if('execute' in t)throw new NodeGetError('EXECUTE_DENIED');return 5;});
  assert.equal(r.source,'tcp_ping');assert.deepEqual(tried,['execute','tcp_ping']);
});
test('NextTrace 1.7.x finite JSON path (nested Go Hops, ns RTT) uses exact legacy-compatible argv',async()=>{
  const commands:string[]=[];
  // Synthetic response from Go trace.Result/Hop and IPGeoData in v1.7.7:
  // Hops[][], net.IPAddr, time.Duration ns, optional StopReason, TraceMapUrl.
  const fixture=JSON.stringify({Hops:[
    [{Success:false,Address:null,Hostname:'',TTL:1,RTT:0,Error:{},Geo:null,Lang:'cn',MPLS:null}],
    [{Success:true,Address:{IP:'1.1.1.1',Zone:''},Hostname:'',TTL:2,RTT:12345678,Error:null,Geo:{asnumber:'13335',country:'美国',isp:'Cloudflare'},Lang:'cn',MPLS:null}],
  ],StopReason:{hop:2,reason:'destination_reached'},TraceMapUrl:''});
  const result=await run('trace','1.1.1.1',t=>{
    assert.ok('execute'in t);commands.push(t.execute.cmd);
    assert.deepEqual(t.execute.args,['--json','-M','--no-rdns','--language','cn','--queries','1','--max-hops','30','--timeout','1000','1.1.1.1']);
    return fixture;
  });
  assert.deepEqual(commands,['nexttrace']);assert.equal(result.source,'nexttrace');
  assert.ok('hops'in result&&result.hops);assert.equal(result.hops[0].avgMs,null);
  assert.equal(result.hops[1].avgMs,12.346);assert.equal(result.hops[1].asn,'AS13335');
});
test('terminal exit-0 usage/unknown argument, malformed JSON and incompatible Hops fall back through MTR to traceroute',async()=>{
  for(const bad of ['Usage: nexttrace [options] target\nUnknown argument --json','{BROKEN','{"unexpected":[]}',
    '{"Hops":[[{"Success":true,"Address":{"IP":"not-an-ip"},"RTT":12345}]]}']){
    const commands:string[]=[];
    const result=await run('trace','1.1.1.1',t=>{
      assert.ok('execute'in t);commands.push(t.execute.cmd);
      if(t.execute.cmd==='nexttrace')return bad;
      if(t.execute.cmd==='mtr')return JSON.stringify({report:{hubs:[{count:1,host:'1.1.1.1',ASN:'AS13335',Avg:7,'Loss%':0}]}});
      return assert.fail('MTR parsed, do not run traceroute');
    });
    assert.equal(result.source,'mtr');assert.deepEqual(commands,['nexttrace','mtr']);
  }
  const cmds:string[]=[];
  const r=await run('trace','1.1.1.1',t=>{
    assert.ok('execute'in t);cmds.push(t.execute.cmd);
    return t.execute.cmd==='traceroute'?'1  1.1.1.1  4.5 ms':'usage';
  });
  assert.equal(r.source,'traceroute');assert.deepEqual(cmds,['nexttrace','mtr','traceroute']);
});
test('explicit permissions, offline, queue full, RPC failures, timeout, and truncated data do not run alternative tools',async()=>{
  for(const code of ['EXECUTE_DENIED','EXECUTE_DISABLED','TOOL_DENIED','RPC_DENIED','NODE_OFFLINE','QUEUE_FULL','RPC_ERROR','TIMEOUT','TOOL_TIMEOUT','TASK_FAILED','DATA_TRUNCATED'] as const){
    const tried:string[]=[];
    await assert.rejects(run('trace','1.1.1.1',t=>{assert.ok('execute'in t);tried.push(t.execute.cmd);throw new NodeGetError(code);}),e=>e instanceof NodeGetError&&e.code===code);
    assert.deepEqual(tried,['nexttrace']);
  }
  for(const [output,code] of [['permission denied','TOOL_DENIED'],['network operation timed out','TOOL_TIMEOUT']]){
    let count=0;
    await assert.rejects(run('trace','1.1.1.1',()=>{count++;return output;}),e=>e instanceof NodeGetError&&e.code===code);
    assert.equal(count,1);
  }
  {let count=0; const ok=await run('trace','1.1.1.1',()=>{count++;return '{"Hops":[[{"Success":false,"Address":null,"RTT":0}]]}';});
    assert.equal(count,1);assert.equal(ok.source,'nexttrace');}
});
