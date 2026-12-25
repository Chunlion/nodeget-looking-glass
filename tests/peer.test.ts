import test from 'node:test';
import assert from 'node:assert/strict';
import {NodeGet,NodeGetError} from '../src/nodeget';
import {resolvePeer} from '../src/peer';
import {acquireTaskSlot,type Env} from '../src/diagnostics';
import {Limits} from '../src/security';
import worker from '../src/worker';

const id=(n:number)=>n.toString(16).padStart(8,'0')+'-abcd-4567-8123-456789012345';
const A=id(10),B=id(11),C=id(12);
const token='only-in-worker-env.secret',taskToken='private-agent-task-token';
const env:Env={ACCESS_PASSCODE:'lg-test-secret',NODEGET_TOKEN:token,NODEGET_AGENT_UUIDS:[A,B].join(',')};
const publicPair=['8.8.8.8','2606:4700:4700::1111'] as [string,string];
const peerInput={node:A,peer:B};
const clock=()=>({now:()=>1_800_000_000_000,sleep:async()=>{}});
const reply=(result:unknown)=>({result});
function event(uuid=B,ip:unknown=publicPair,updates:Record<string,unknown>={}){
  return {agent_uuid:uuid,task_id:41,task_token:taskToken,timestamp:1_800_000_000_000,success:true,error_message:null,task_event_result:{ip},...updates};
}
test('exact 0.6.0 blocking unit variant: one IP task to destination, no execute or task_query',async()=>{
  let sends=0;
  const n=new NodeGet(env,(m,p)=>{
    sends++;
    assert.equal(m,'task_create_task_blocking');
    assert.deepEqual(p,{token,target_uuid:B,task_type:'ip',timeout_ms:8000});
    return reply(event());
  },clock());
  assert.deepEqual(await n.lookupAgentIP(B),publicPair);
  await assert.rejects(n.lookupAgentIP(C),{code:'TARGET_DENIED'});
  assert.equal(sends,1);
});
test('reject mismatched/malformed blocking responses and family slots, no raw info leakage',async()=>{
  for(const payload of [
    event(A),event(B,publicPair,{task_id:0}),event(B,publicPair,{success:'true'}),
    event(B,publicPair,{task_event_result:{ping:1}}),event(B,publicPair,{task_token:null}),
    event(B,['not-an-ip',null]),event(B,['2606:4700::1111',null]),event(B,[null,'1.1.1.1']),
    event(B,[null,null,null]),event(B,publicPair,{agent_uuid:taskToken}),
    event(B,publicPair,{timestamp:-1})
  ]){
    const n=new NodeGet(env,()=>reply(payload),clock());
    await assert.rejects(n.lookupAgentIP(B),e=>e instanceof NodeGetError&&e.code==='BAD_RESPONSE'&&!e.message.includes(taskToken));
  }
});
test('blocking timeout never retries; explicit create/read denial and terminal allow_ip denial distinguished',async()=>{
  for(const [rpc,code] of [
    [{error:{code:999,message:'Other error: Task 41 timed out after 8000ms'}},'TIMEOUT'],
    [{error:{code:102,message:'Permission Denied: Missing Task Create or Read (ip) permission for this Agent'}},'IP_DENIED'],
    [{error:{code:102,message:'Permission denied: '+token}},'RPC_DENIED'],
    [reply(event(B,null,{success:false,error_message:'Permission Denied: Task not allowed',task_event_result:null})),'NATIVE_DISABLED'],
    [reply(event(B,null,{success:false,error_message:'failed '+token,task_event_result:null})),'TASK_FAILED']
  ] as const){
    let sends=0;const n=new NodeGet(env,()=>{sends++;return rpc},clock());
    await assert.rejects(n.lookupAgentIP(B),e=>e instanceof NodeGetError&&e.code===code&&!e.message.includes(token));
    assert.equal(sends,1);
  }
});
const port=(nodes:string[],answer:()=>Promise<[string|null,string|null]>|[string|null,string|null])=>({
  listNodes:async()=>nodes.map(id=>({id,name:'fixture',lastSeen:Date.now()})),
  lookupAgentIP:async(target:string)=>{assert.ok(nodes.includes(target));return answer();}
});
test('protected peer lookup checks current scoped visibility for BOTH distinct endpoints',async()=>{
  let calls=0;
  const backend=port([A,B],()=>{calls++;return publicPair;});
  for(const [input,scope,status] of [
    [peerInput,{...env,ACCESS_PASSCODE:undefined},403],
    [{node:A.toUpperCase(),peer:A},env,400],
    [{node:A,peer:B,extra:true},env,400],
    [{node:A,peer:C},env,404],
    [{node:C,peer:B},env,404],
    [{node:A,peer:'1.1.1.1'},env,400],
  ] as const)await assert.rejects(resolvePeer(input,scope,backend,new Limits()),{status});
  assert.equal(calls,0);
  assert.deepEqual(await resolvePeer(peerInput,env,backend,new Limits()),{ipv4:publicPair[0],ipv6:publicPair[1],source:'ip'});
  assert.equal(calls,1);
});
test('dual-stack override precedence, static missing family not queried, invalid config fails closed',async()=>{
  let calls=0;const backend=port([A,B],()=>{calls++;return publicPair;});
  for(const [p,expected] of [
    [{ipv4:'8.8.4.4',ipv6:'2606:4700:0:0:0:0:0:1111'},{ipv4:'8.8.4.4',ipv6:'2606:4700::1111',source:'override'}],
    [{ipv6:'2606:4700::1111'},{ipv4:null,ipv6:'2606:4700::1111',source:'override'}]
  ] as const)assert.deepEqual(await resolvePeer(peerInput,{...env,PEER_TARGETS:JSON.stringify({[B]:p})},backend,new Limits()),expected);
  for(const p of [{ipv4:'10.0.0.1'},{ipv4:'127.0.0.1',ipv6:'2606:4700::1111'},{ipv6:'::ffff:8.8.8.8'},{ipv4:'example.org'},{ipv6:'1.1.1.1'},{ipv4:'1.1.1.1:443'},{ipv4:null},[],{}])
    await assert.rejects(resolvePeer(peerInput,{...env,PEER_TARGETS:JSON.stringify({[B]:p})},backend,new Limits()),{status:503});
  await assert.rejects(resolvePeer({node:A,peer:C},{...env,PEER_TARGETS:JSON.stringify({[C]:{ipv4:'8.8.4.4'}})},backend,new Limits()),{status:404});
  assert.equal(calls,0);
});
test('private or absent reported family omitted, valid other family preserved; no usable address is 422',async()=>{
  for(const [answer,expected] of [
    [['10.0.0.1','2606:4700::1111'],{ipv4:null,ipv6:'2606:4700::1111',source:'ip'}],
    [['8.8.4.4','::ffff:8.8.8.8'],{ipv4:'8.8.4.4',ipv6:null,source:'ip'}],
    [[null,null],null],
    [['127.0.0.1','fd00::1'],null]
  ] as const){
    const backend=port([A,B],()=>[answer[0],answer[1]]);
    const check=resolvePeer(peerInput,env,backend,new Limits());
    if(expected)assert.deepEqual(await check,expected);else await assert.rejects(check,{status:422});
  }
});
test('peer shares diagnostic concurrent slots; same destination cannot duplicate pending task',async()=>{
  const limits=new Limits({maxConcurrent:1,leaseMs:600_000}),leave=acquireTaskSlot(limits);
  let sends=0;
  const backend=port([A,B],()=>{sends++;return publicPair;});
  await assert.rejects(resolvePeer(peerInput,env,backend,limits),{status:429});assert.equal(sends,0);leave();
  let resolve!:(x:[string,string])=>void;
  let entered!:(x?:unknown)=>void;
  const enteredPromise=new Promise(r=>entered=r);
  const started=port([A,B],()=>{sends++;entered();return new Promise<[string,string]>(r=>resolve=r);});
  const first=resolvePeer(peerInput,env,started,limits);
  await enteredPromise;
  await assert.rejects(resolvePeer(peerInput,env,backend,new Limits({maxConcurrent:4})),{status:429});
  assert.equal(sends,1);
  resolve(publicPair);await first;
  assert.equal((await resolvePeer(peerInput,env,backend,limits)).source,'ip');assert.equal(sends,2);
});
test('uncertain timeout keeps both destination and shared task lease; terminal denied releases both',async()=>{
  const target=id(90),source=id(91),input={node:source,peer:target};
  const limits=new Limits({maxConcurrent:1,leaseMs:600_000});
  for(const code of ['IP_DENIED','NATIVE_DISABLED'] as const){
    await assert.rejects(resolvePeer(input,env,port([source,target],()=>{throw new NodeGetError(code)}),limits));
    const release=limits.acquire();release();
  }
  await assert.rejects(resolvePeer(input,env,port([source,target],()=>{throw new NodeGetError('TIMEOUT')}),limits),{code:'TIMEOUT'});
  assert.throws(()=>limits.acquire(),{status:429});
  await assert.rejects(resolvePeer(input,env,port([source,target],()=>{throw Error('must not dispatch')}),new Limits()),{status:429});
});
test('actual HTTP peer route only protected and no GET, onCall or credential/raw metadata leakage',async t=>{
  const calls:string[]=[];
  Object.defineProperty(globalThis,'nodeget',{configurable:true,value:(m:string,p:Record<string,unknown>)=>{
    calls.push(m);assert.equal(p.token,token);
    if(m==='agent_dynamic_data_multi_last_query')return reply([A,B].map(uuid=>({uuid,timestamp:Date.now()})));
    if(m==='kv_get_multi_value')return reply([A,B].flatMap(namespace=>[{namespace,key:'metadata_name',value:'fixture'},{namespace,key:'metadata_hidden',value:false}]));
    assert.equal(m,'task_create_task_blocking');assert.equal(p.target_uuid,B);return reply(event());
  }});
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  const route=(scope:Env,auth:boolean,target='peer',method='POST',data:unknown=peerInput)=>worker.onRoute(new Request('https://lg.invalid/nodeget/worker-route/lg/?api='+target,{
    method,headers:{'NG-Connecting-IP':'203.0.113.92','content-type':'application/json',...(auth?{'X-LG-Passcode':env.ACCESS_PASSCODE!}:{})},body:method==='POST'?JSON.stringify(data):undefined
  }),scope,{workerName:'lg-fixture'});
  assert.equal((await route({...env,ACCESS_PASSCODE:undefined},false)).status,403);
  assert.equal((await route(env,false)).status,401);
  assert.equal((await route(env,true,'peer','GET')).status,405);assert.deepEqual(calls,[]);
  const r=await route(env,true);assert.equal(r.status,200);
  const text=await r.text();assert.deepEqual(JSON.parse(text),{ipv4:publicPair[0],ipv6:publicPair[1],source:'ip'});
  assert.ok(!text.includes(taskToken)&&!text.includes(token)&&!text.includes(env.ACCESS_PASSCODE!));
  assert.deepEqual(calls,['agent_dynamic_data_multi_last_query','kv_get_multi_value','task_create_task_blocking']);
  const before=calls.length;
  assert.equal((await worker.onCall({action:'peer',input:peerInput},env,{}) as {status:number}).status,403);
  assert.equal((await worker.onCall({action:'peer',input:peerInput},{...env,ACCESS_PASSCODE:undefined},{}) as {status:number}).status,400);
  assert.equal(calls.length,before);
});

test('custom per-browser inbound overrides take priority; only supplied family returned, never submit native task or mutate admin defaults',async()=>{
  let sends=0;
  const backend=port([A,B],()=>{sends++;return publicPair;});
  const scope={...env,PEER_TARGETS:JSON.stringify({[B]:{ipv4:'8.8.4.4',ipv6:'2606:4700::1111'}})};
  const original=scope.PEER_TARGETS;
  const result=await resolvePeer({...peerInput,override:{ipv4:'9.9.9.9'}},scope,backend,new Limits());
  assert.deepEqual(result,{ipv4:'9.9.9.9',ipv6:null,source:'custom'});
  const both=await resolvePeer({...peerInput,override:{ipv4:'9.9.9.9',ipv6:'2606:4700:0000:0000:0000:0000:0000:1111'}},scope,backend,new Limits());
  assert.deepEqual(both,{ipv4:'9.9.9.9',ipv6:'2606:4700::1111',source:'custom'});
  assert.equal(scope.PEER_TARGETS,original);
  assert.deepEqual(await resolvePeer(peerInput,scope,backend,new Limits()),{ipv4:'8.8.4.4',ipv6:'2606:4700::1111',source:'override'});
  assert.equal(sends,0);
  assert.deepEqual(await resolvePeer({...peerInput,override:{ipv6:'2606:4700::1111'}},env,backend,new Limits()),{ipv4:null,ipv6:'2606:4700::1111',source:'custom'});
  assert.equal((await resolvePeer(peerInput,env,backend,new Limits())).source,'ip');assert.equal(sends,1);
});

test('malformed explicit custom overrides never resolve directory or fall back to admin/native tasks',async()=>{
  const backend={listNodes:async()=>assert.fail('malformed input should fail before directory lookup'),
    lookupAgentIP:async()=>assert.fail('must not dispatch')};
  const scope={...env,PEER_TARGETS:JSON.stringify({[B]:{ipv4:'8.8.4.4'}})};
  const invalid=[
    null,undefined,'1.1.1.1',1,[],{}, {ipv4:null}, {ipv6:''}, {ipv4:123},
    {ipv4:'1.1.1.1',extra:'ignored'}, {ipv4:'1.1.1.1',ipv6:null},
    {ipv4:'10.0.0.1'}, {ipv4:'127.0.0.1'}, {ipv4:'169.254.169.254'},
    {ipv4:'192.0.2.1'}, {ipv4:'8.8.8.8:443'}, {ipv4:'8.8.8.8/32'},
    {ipv4:'example.org'}, {ipv4:'http://8.8.8.8'}, {ipv4:'008.008.008.008'},
    {ipv4:'8.8.8.8;command'}, {ipv4:'2606:4700::1111'}, {ipv6:'8.8.8.8'},
    {ipv6:'[2606:4700::1111]'}, {ipv6:'fe80::1%eth0'}, {ipv6:'2001:db8::1'},
    {ipv6:'::ffff:8.8.8.8'}, {ipv4:'9.9.9.9',ipv6:'::1'}
  ];
  for(const override of invalid){
    await assert.rejects(resolvePeer({...peerInput,override},scope,backend,new Limits()),{status:400});
  }
});

test('custom override requires current visible authorized distinct peers, protected mode and HTTP auth; never exposes or writes state',async t=>{
  const calls:string[]=[];
  Object.defineProperty(globalThis,'nodeget',{configurable:true,value:(m:string,p:Record<string,unknown>)=>{
    calls.push(m);assert.equal(p.token,token);
    if(m==='agent_dynamic_data_multi_last_query')return reply([A,B].map(uuid=>({uuid,timestamp:Date.now()})));
    if(m==='kv_get_multi_value')return reply([A,B].flatMap(namespace=>[{namespace,key:'metadata_name',value:'fixture'},{namespace,key:'metadata_hidden',value:namespace===B&&hidden}]));
    throw Error('native task or any mutation forbidden: '+m);
  }});
  t.after(()=>Reflect.deleteProperty(globalThis,'nodeget'));
  let hidden=false;
  const data={...peerInput,override:{ipv4:'9.9.9.9'}};
  const scope={...env,PEER_TARGETS:JSON.stringify({[B]:{ipv4:'8.8.4.4'}})};
  const route=(settings:Env,auth:boolean,value:unknown)=>worker.onRoute(new Request('https://lg.invalid/nodeget/worker-route/lg/?api=peer',{
    method:'POST',headers:{'NG-Connecting-IP':'203.0.113.93','content-type':'application/json',...(auth?{'X-LG-Passcode':env.ACCESS_PASSCODE!}:{})},body:JSON.stringify(value)
  }),settings,{workerName:'lg-fixture'});
  assert.equal((await route({...scope,ACCESS_PASSCODE:undefined},false,data)).status,403);
  assert.equal((await route(scope,false,data)).status,401);
  assert.equal((await route(scope,true,{...data,peer:A})).status,400);
  assert.equal((await route(scope,true,{...data,override:{ipv4:'192.168.10.55'}})).status,400);
  assert.deepEqual(calls,[]);
  hidden=true;
  const denied=await route(scope,true,data);assert.equal(denied.status,404);
  assert.ok(!(await denied.text()).includes('9.9.9.9'));
  hidden=false;
  assert.equal((await route(scope,true,{...data,node:C})).status,404);
  const r=await route(scope,true,data);assert.equal(r.status,200);
  assert.deepEqual(await r.json(),{ipv4:'9.9.9.9',ipv6:null,source:'custom'});
  assert.deepEqual(calls,['agent_dynamic_data_multi_last_query','kv_get_multi_value','agent_dynamic_data_multi_last_query','kv_get_multi_value','agent_dynamic_data_multi_last_query','kv_get_multi_value']);
  const before=calls.length;
  assert.equal((await worker.onCall({action:'peer',input:data},scope,{}) as {status:number}).status,403);
  assert.equal(calls.length,before);
});
