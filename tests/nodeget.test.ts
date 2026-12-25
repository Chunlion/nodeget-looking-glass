import {strict as assert} from 'node:assert';
import {test} from 'node:test';
import {NodeGet,NodeGetError} from '../src/nodeget';
import type {NodeGetRpc,TaskInput} from '../src/types';
const A='1247afbb-e83a-4a81-ac95-63769aba7594';
const B='c5a424c7-6532-4c44-852c-beaf20a4e7a2';
const C='10a67ed0-0eed-4a5a-af43-bec91f06a38d';
const token='only-in-worker-env.test';
const reply=(result:unknown)=>({jsonrpc:'2.0',id:1,result});
const clock=()=>{let now=500000;return {now:()=>now,sleep:async(n:number)=>{now+=n;}}};
const errorIs=(code:string)=>(e:unknown)=>e instanceof NodeGetError&&e.code===code&&!e.message.includes(token);
const ev={ping:'1.1.1.1'} as const;
const row=(update:Record<string,unknown>={})=>({uuid:A,task_id:41,task_event_type:ev,success:true,error_message:null,task_event_result:{ping:11.2},...update});
test('真实创建及轮询 envelope；条件同时带 task_id、uuid 和 type，未就绪不重复下发',async()=>{
  let queries=0,creates=0;
  const rpc:NodeGetRpc=(method,params)=>{
    assert.equal(params.token,token);
    if(method==='task_create_task'){creates++;assert.deepEqual(params,{token,target_uuid:A,task_type:ev});return reply({id:41});}
    assert.equal(method,'task_query');assert.deepEqual(params.task_data_query,{condition:[{uuid:A},{task_id:41},{type:'ping'},{limit:1}]});
    queries++;
    return reply(queries===1?[]:[row(queries===2?{success:null,task_event_result:null}:{})]);
  };
  const n = new NodeGet({NODEGET_TOKEN:token},rpc,clock());
  const ms:number=await n.runTask(A,ev);
  assert.equal(ms,11.2);assert.equal(creates,1);assert.equal(queries,3);
});
test('真实目录只用最近上报与指定元数据，隐藏/离线节点不导出',async()=>{
  const methods:string[]=[];
  const n=new NodeGet({NODEGET_TOKEN:token},(m,p)=>{
    methods.push(m);
    if(m==='agent-uuid_list_all')return reply([A,B,C]);
    if(m==='agent_dynamic_data_multi_last_query'){assert.deepEqual(p.fields,[]);return reply([{uuid:A,timestamp:499999},{uuid:B,timestamp:400000},{uuid:C,timestamp:499000}]);}
    assert.equal(m,'kv_get_multi_value');assert.deepEqual(p.namespace_key,[A,C].flatMap(namespace=>['metadata_name','metadata_hidden'].map(key=>({key,namespace}))));
    return reply([{namespace:A,key:'metadata_name',value:'广州'},{namespace:A,key:'metadata_hidden',value:null},{namespace:C,key:'metadata_name',value:'hidden'},{namespace:C,key:'metadata_hidden',value:true}]);
  },clock());
  assert.deepEqual(await n.listNodes(),[{id:A,name:'广州',lastSeen:499999}]);assert.equal(methods.length,3);
});
test('指定 UUID 范围完全不需要全局列出权限，也不向范围外节点下发任务',async()=>{
  let calls=0;
  const n=new NodeGet({NODEGET_TOKEN:token,NODEGET_AGENT_UUIDS:JSON.stringify([A])},(m,p)=>{
    calls++;assert.equal(m,'agent_dynamic_data_multi_last_query');assert.deepEqual(p.uuids,[A]);return reply([]);
  },clock());
  assert.deepEqual(await n.listNodes(),[]);await assert.rejects(n.runTask(B,ev),errorIs('TARGET_DENIED'));assert.equal(calls,1);
});
test('跨节点、跨任务、错结果类型及错误 task_id 返回 BAD_RESPONSE',async()=>{
  for(const onQuery of [row({uuid:B}),row({task_id:42}),row({task_event_type:{dns:{}}}),row({task_event_result:{ping:'4'}})]){
    const n=new NodeGet({NODEGET_TOKEN:token},m=>reply(m==='task_query'?[onQuery]:{id:41}),clock());
    await assert.rejects(n.runTask(A,ev),errorIs('BAD_RESPONSE'));
  }
});
test('RPC 离线、队列满、无权限均不是丢包；错误不得把 Token 带入界面',async()=>{
  for(const [code,msg,expect] of [[104,'agent is not connected','NODE_OFFLINE'],[104,'task queue is full','QUEUE_FULL'],[102,token,'RPC_DENIED'],[-1,token,'RPC_ERROR']] as const){
    const n=new NodeGet({NODEGET_TOKEN:token},()=>({error:{code,message:msg}}),clock());
    await assert.rejects(n.runTask(A,ev),errorIs(expect));
  }
});
test('DNS 实际结果不推断 TTL；任务终端失败按种类分类',async()=>{
  const example={record_type:'a',time:8.5,data:'1.1.1.1'};
  const dns:TaskInput<'dns'>={dns:{domain:'example.org',record_types:['a'],dns_server:'9.9.9.9:53'}};
  const go=(task:TaskInput, fields:Record<string,unknown>)=>new NodeGet({NODEGET_TOKEN:token},m=>reply(m==='task_query'?[row({...fields,task_event_type:task})]:{id:41}),clock()).runTask(A,task);
  assert.deepEqual(await go(dns,{task_event_result:{dns:[example]}}),[example]);
  const exec:TaskInput<'execute'>={execute:{cmd:'dig',args:['example.org']}};
  for(const [task,msg,code] of [[exec,'Permission denied: Permission Denied: Task not allowed','EXECUTE_DISABLED'],[exec,'Other error: Command execution failed','TOOL_UNAVAILABLE'],[ev,'Other error: Request timeout','PROBE_FAILED'],[ev,'Task pool wait timeout','TASK_FAILED'],[ev,'Permission Denied: Task not allowed','NATIVE_DISABLED'],[dns,'Permission Denied: Task not allowed','NATIVE_DISABLED']] as const){
    await assert.rejects(go(task,{success:false,error_message:msg,task_event_result:null}),errorIs(code));
  }
  await assert.rejects(go(exec,{task_event_result:{execute:'err\n\n[Process exited with code 9]'}}),errorIs('TOOL_FAILED'));
});
test('等待截止不等于任务取消；不将超时伪报成丢包',async()=>{
 const t=clock(),r=new NodeGet({NODEGET_TOKEN:token},m=>reply(m==='task_query'?[row({success:null})]:{id:41}),t);
 await assert.rejects(r.runTask(A,ev,200),errorIs('TIMEOUT'));assert.equal(t.now(),500200);
});
test('默认不下发任何会自动重定向的原生 HTTP、未固定的原生探测或私网 DNS',async()=>{
 let count=0;const r=new NodeGet({NODEGET_TOKEN:token},()=>{count++;throw Error('should not run');});
 for(const task of [{http_ping:'http://1.1.1.1/'},{ping:'example.org'},{tcp_ping:'localhost:80'},{dns:{domain:'example.org',record_types:['a'],dns_server:'127.0.0.1:53'}}] as TaskInput[]){
   await assert.rejects(r.runTask(A,task),errorIs('TARGET_DENIED'));
 }
 assert.equal(count,0);
});
test('新节点没有元数据键时，官方 KV 会返回显式 null，按 UUID 正常显示',async()=>{
 const get=(meta:unknown)=>new NodeGet({NODEGET_TOKEN:token,NODEGET_AGENT_UUIDS:A},m=>reply(m==='agent_dynamic_data_multi_last_query'?[{uuid:A,timestamp:499990}]:meta),clock());
 assert.deepEqual(await get(['metadata_name','metadata_hidden'].map(key=>({namespace:A,key,value:null}))).listNodes(),[{id:A,name:A,lastSeen:499990}]);
 await assert.rejects(get([]).listNodes(),errorIs('BAD_RESPONSE'));
});
