/** Wire reference: https://nodeget.com/api/task/crud and /api/js_worker/injected.
 * This module is private to the Worker. It is not a generic RPC or command endpoint.
 */
import type {AgentIpResult,AgentNode,NodeGetEnv,NodeGetRpc,TaskInput,TaskKind,TaskValues} from './types';
import {canonicalPeer,asDomain,isPublicIP,parseHostPort,RESOLVERS} from './validators';

const messages = {
  CONFIG:'检查 NodeGet Worker 环境配置。',
  TARGET_DENIED:'目标、节点或任务类型未获允许。',
  RPC_DENIED:'NodeGet Token 缺少此次操作所需的权限。',
  IP_DENIED:'NodeGet Token 未授权读取探针公网 IP。',
  RPC_ERROR:'NodeGet 调用失败。',
  BAD_RESPONSE:'NodeGet 返回了不符合接口规范的数据。',
  NODE_OFFLINE:'节点未连接任务通道。',
  QUEUE_FULL:'节点任务队列已满，请稍后再试。',
  NATIVE_DISABLED:'节点未允许此原生诊断任务。',
  EXECUTE_DENIED:'Token 未授权创建 execute 任务。',
  EXECUTE_DISABLED:'当前 Token 或节点未允许执行命令。',
  TOOL_MISSING:'节点找不到所需的诊断工具。',
  TOOL_UNAVAILABLE:'节点无法启动诊断工具，请检查是否已安装及可执行。',
  TOOL_TIMEOUT:'节点诊断工具超时；没有重复下发。',
  TOOL_DENIED:'节点诊断工具权限不足。',
  TOOL_FAILED:'诊断工具退出异常。',
  DATA_TRUNCATED:'节点截断了诊断输出，未作为完整报告展示。',
  PROBE_FAILED:'探测超时、被拒绝或目标不可达。',
  TASK_FAILED:'节点未能完成这项任务。',
  TIMEOUT:'等待节点结果超时；已下发的任务不会被重复提交。'
};
export class NodeGetError extends Error {
  code:keyof typeof messages;
  constructor(code:keyof typeof messages){super(messages[code]);this.name='NodeGetError';this.code=code;}
}
function fail(code:keyof typeof messages):never {throw new NodeGetError(code);}
const record=(o:unknown):o is Record<string,unknown>=>!!o&&typeof o==='object'&&!Array.isArray(o);
const numeric=(n:unknown):n is number=>typeof n==='number'&&Number.isFinite(n)&&n>=0;
const uuid=(s:unknown):s is string=>typeof s==='string'&&/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(s);
function listConfig(raw:unknown):Set<string>|null{
  if(raw===undefined||raw==='')return null;
  if(typeof raw!=='string')return fail('CONFIG');
  let a:unknown;
  try {a=raw.trim().startsWith('[')?JSON.parse(raw):raw.split(',').map(s=>s.trim());}catch{return fail('CONFIG');}
  if(!Array.isArray(a)||!a.length||!a.every(uuid))return fail('CONFIG');
  return new Set(a.map(s=>s.toLowerCase()));
}
interface Clock {now():number;sleep(ms:number):Promise<void>}
const clock:Clock={now:()=>Date.now(),sleep:ms=>new Promise(r=>setTimeout(r,ms))};
function rpcFailure(obj:Record<string,unknown>,creatingExecute:boolean,blockingIp:boolean):never {
  const code=obj.code??obj.error_id;
  // Do not surface messages from an external API; some errors echo request parameters.
  const text=String(obj.message??obj.error_message??'').slice(0,2000);
  if(blockingIp&&code===102&&/Missing Task Create or Read \(ip\) permission for this Agent/i.test(text))return fail('IP_DENIED');
  if(blockingIp&&/\bTask \d+ timed out after \d+ms\b/i.test(text))return fail('TIMEOUT');
  if(creatingExecute&&code===102&&/Missing Task Create \(execute\) permission for this Agent/i.test(text))return fail('EXECUTE_DENIED');
  if(code===102||/permission denied|insufficient permissions/i.test(text))return fail('RPC_DENIED');
  if(/task queue is full/i.test(text))return fail('QUEUE_FULL');
  if(/not connected/i.test(text))return fail('NODE_OFFLINE');
  return fail('RPC_ERROR');
}
function failure(k:TaskKind|'ip',error:unknown):never {
  const msg=typeof error==='string'?error.slice(0,4096):'';
  if(/task not allowed/i.test(msg))return fail(k==='execute'?'EXECUTE_DISABLED':'NATIVE_DISABLED');
  if(k==='execute'){
    if(/allow_execute.*(?:disabled|false)/i.test(msg))return fail('EXECUTE_DISABLED');
    if(/permission denied|operation not permitted|insufficient permissions/i.test(msg))return fail('TOOL_DENIED');
    if(/\btimed out\b|\bdeadline exceeded\b|\boperation timeout\b/i.test(msg))return fail('TOOL_TIMEOUT');
    if(/command execution failed/i.test(msg))return fail('TOOL_UNAVAILABLE');
    if(/no such file or directory|executable file not found/i.test(msg))return fail('TOOL_MISSING');
  }
  // An Agent's echo/connection failure is not a server error, a poll expiry or a queue failure.
  if((k==='ping'||k==='tcp_ping')&&!/task pool|pool.*timeout|task timed out|queue|resolving host|permission/i.test(msg)
     && /network is unreachable|host is unreachable|host unreachable|destination unreachable|no route to host|connection refused|tcp ping timeout|request timeout|request timed out|timeout\s*(?:\{|$)|timed out\s*$/i.test(msg))
    return fail('PROBE_FAILED');
  return fail('TASK_FAILED');
}
function unpack(k:TaskKind,raw:unknown):TaskValues[TaskKind] {
  if(!record(raw)||!Object.hasOwn(raw,k))return fail('BAD_RESPONSE');
  const v=raw[k];
  if(k==='execute'){
    if(typeof v!=='string')return fail('BAD_RESPONSE');
    if(v.length>256*1024||/\[\.\.\. Output truncated, \d+ bytes omitted/i.test(v))return fail('DATA_TRUNCATED');
    if(/\n\[Process exited with code -?\d+\]\s*$/.test(v)){
      if(/permission denied|operation not permitted|insufficient permissions/i.test(v))return fail('TOOL_DENIED');
      if(/\btimed out\b|\bdeadline exceeded\b|\boperation timeout\b/i.test(v))return fail('TOOL_TIMEOUT');
      return fail('TOOL_FAILED');
    }
    return v;
  }
  if(k==='dns'){
    if(!Array.isArray(v)||v.length>256)return fail('BAD_RESPONSE');
    return v.map(d=>{
      if(!record(d)||!['a','aaaa'].includes(String(d.record_type))||!numeric(d.time)||typeof d.data!=='string'||d.data.length>253)return fail('BAD_RESPONSE');
      return {record_type:String(d.record_type),time:d.time,data:d.data};
    });
  }
  if(!numeric(v))return fail('BAD_RESPONSE');
  return v;
}
const names:TaskKind[]=['ping','tcp_ping','http_ping','dns','execute'];
const tools=['curl','nexttrace','mtr','traceroute','dig'];
function checkInput(t:TaskInput):TaskKind{
  if(!record(t)||Object.keys(t).length!==1)return fail('TARGET_DENIED');
  const k=Object.keys(t)[0] as TaskKind;
  if(!names.includes(k))return fail('TARGET_DENIED');
  try{
    if('ping' in t&&!isPublicIP(t.ping))return fail('TARGET_DENIED');
    if('tcp_ping' in t&&!isPublicIP(parseHostPort(t.tcp_ping).host))return fail('TARGET_DENIED');
    // Native HTTP follows redirects and cannot pin TLS SNI. Refuse even a literal IP URL.
    if('http_ping' in t)return fail('TARGET_DENIED');
    if('dns' in t){asDomain(t.dns.domain);if(!Array.isArray(t.dns.record_types)||!t.dns.record_types.length||t.dns.record_types.length>2||!t.dns.record_types.every(s=>s==='a'||s==='aaaa'))return fail('TARGET_DENIED');
      if(t.dns.dns_server!=null&&!RESOLVERS.some(ip=>t.dns.dns_server===ip+':53'))return fail('TARGET_DENIED');}
    if('execute' in t&&(!tools.includes(t.execute.cmd)||!Array.isArray(t.execute.args)||t.execute.args.length>64||!t.execute.args.every(s=>typeof s==='string'&&s.length<=4096&&!/[\u0000-\u001f\u007f]/.test(s))))return fail('TARGET_DENIED');
  }catch{return fail('TARGET_DENIED');}
  return k;
}
export class NodeGet {
  private env:NodeGetEnv; private rpc:NodeGetRpc; private time:Clock; private ids:Set<string>|null;
  constructor(env:NodeGetEnv, rpc?:NodeGetRpc, time:Clock=clock){
    if(typeof env?.NODEGET_TOKEN!=='string'||!env.NODEGET_TOKEN.trim())throw new NodeGetError('CONFIG');
    this.env=env;this.ids=listConfig(env.NODEGET_AGENT_UUIDS);this.time=time;
    this.rpc=rpc??((m,p)=>{
      const api=(globalThis as typeof globalThis & {nodeget?:NodeGetRpc}).nodeget;
      if(typeof api!=='function')return fail('CONFIG');
      return api(m,p);
    });
  }
  private async call(method:string,params:Record<string,unknown>):Promise<unknown>{
    let obj:unknown;
    try{obj=await this.rpc(method,{...params,token:this.env.NODEGET_TOKEN});}catch(e){if(e instanceof NodeGetError)throw e;return fail('RPC_ERROR');}
    if(!record(obj))return fail('BAD_RESPONSE');
    const creatingExecute=method==='task_create_task'&&record(params.task_type)&&Object.hasOwn(params.task_type,'execute');
    const blockingIp=method==='task_create_task_blocking'&&params.task_type==='ip';
    if(record(obj.error))return rpcFailure(obj.error,creatingExecute,blockingIp);
    if(!Object.hasOwn(obj,'result'))return fail('BAD_RESPONSE');
    if(record(obj.result)&&typeof obj.result.error_id==='number')return rpcFailure(obj.result,creatingExecute,blockingIp);
    return obj.result;
  }
  async listNodes():Promise<AgentNode[]>{
    const all:unknown=this.ids?[...this.ids]:await this.call('agent-uuid_list_all',{});
    if(!Array.isArray(all)||!all.every(uuid))return fail('BAD_RESPONSE');
    const ids=[...new Set(all.map(s=>s.toLowerCase()))];
    const window=Number(this.env.ONLINE_WINDOW_MS??90000);
    if(!Number.isSafeInteger(window)||window<1000||window>3600000)return fail('CONFIG');
    const nodes:AgentNode[]=[];
    for(let i=0;i<ids.length;i+=64){
      const chunk=ids.slice(i,i+64);
      const data=await this.call('agent_dynamic_data_multi_last_query',{uuids:chunk,fields:[]});
      if(!Array.isArray(data))return fail('BAD_RESPONSE');
      const now=this.time.now(), recent=new Map<string,number>();
      for(const row of data){
        if(!record(row)||!uuid(row.uuid)||!numeric(row.timestamp)||!chunk.includes(row.uuid.toLowerCase()))return fail('BAD_RESPONSE');
        if(row.timestamp>=now-window&&row.timestamp<=now+5000)recent.set(row.uuid.toLowerCase(),row.timestamp);
      }
      if(!recent.size)continue;
      const keys=['metadata_name','metadata_hidden'];
      const meta=await this.call('kv_get_multi_value',{namespace_key:[...recent.keys()].flatMap(namespace=>keys.map(key=>({namespace,key})))});
      if(!Array.isArray(meta))return fail('BAD_RESPONSE');
      const label=new Map<string,string>(),hidden=new Map<string,boolean>();
      for(const row of meta){
        if(!record(row)||!uuid(row.namespace)||!recent.has(row.namespace.toLowerCase())||!keys.includes(String(row.key)))return fail('BAD_RESPONSE');
        const id=row.namespace.toLowerCase();
        if(row.key==='metadata_hidden')hidden.set(id,!(row.value===null||row.value===false||row.value==='false'||row.value===0));
        else if(typeof row.value==='string')label.set(id,row.value.replace(/[\x00-\x1f\x7f]/g,'').trim().slice(0,120));
      }
      for(const [id,lastSeen] of recent){
        // Missing exact keys have a row with value:null. An omitted row is a malformed
        // reply, not permission to expose a potentially hidden node.
        if(!hidden.has(id))return fail('BAD_RESPONSE');
        if(!hidden.get(id))nodes.push({id,lastSeen,name:label.get(id)||id});
      }
    }
    return nodes;
  }
  /**
   * Match 0.6.0 Dashboard's unit-enum "ip" task. The normal task_query type
   * filter is not reliable for the unit variant in SQLite; one bounded blocking
   * submission is the official native workflow. Never re-submit on timeout.
   */
  async lookupAgentIP(id:string):Promise<AgentIpResult>{
    if(!uuid(id)||(this.ids&&!this.ids.has(id.toLowerCase())))return fail('TARGET_DENIED');
    const r=await this.call('task_create_task_blocking',{target_uuid:id,task_type:'ip',timeout_ms:8000});
    if(!record(r)||!uuid(r.agent_uuid)||r.agent_uuid.toLowerCase()!==id.toLowerCase()||
       typeof r.task_id!=='number'||!Number.isSafeInteger(r.task_id)||r.task_id<1||
       !numeric(r.timestamp)||typeof r.task_token!=='string'||!r.task_token||r.task_token.length>4096||
       typeof r.success!=='boolean')return fail('BAD_RESPONSE');
    if(r.success===false)return failure('ip',r.error_message);
    if(!record(r.task_event_result)||Object.keys(r.task_event_result).length!==1)return fail('BAD_RESPONSE');
    const pair=r.task_event_result.ip;
    if(!Array.isArray(pair)||pair.length!==2)return fail('BAD_RESPONSE');
    for(let i=0;i<2;i++){
      const v:unknown=pair[i];
      if(v!==null&&(typeof v!=='string'||v.includes(':')!==(i===1)||!canonicalPeer(v)))return fail('BAD_RESPONSE');
    }
    // Private/special addresses may be legitimate Agent reports. The peer API
    // discards them, preserving a separately validated public other family.
    return [pair[0],pair[1]];
  }
  async runTask<K extends TaskKind>(id:string, task:{[P in K]:import('./types').TaskArgs[P]}, timeoutMs?:number):Promise<TaskValues[K]>;
  async runTask(id:string,task:TaskInput,timeoutMs?:number):Promise<TaskValues[TaskKind]>;
  async runTask(id:string,task:TaskInput,timeoutMs=15000):Promise<TaskValues[TaskKind]>{
    if(!uuid(id)||(this.ids&&!this.ids.has(id.toLowerCase())))return fail('TARGET_DENIED');
    if(!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>120000)return fail('CONFIG');
    const kind=checkInput(task);
    const stop=this.time.now()+timeoutMs;
    const created=await this.call('task_create_task',{target_uuid:id,task_type:task});
    if(!record(created)||typeof created.id!=='number'||!Number.isSafeInteger(created.id)||created.id<1)return fail('BAD_RESPONSE');
    const condition=[{uuid:id},{task_id:created.id},{type:kind},{limit:1}];
    let delay=150;
    while(this.time.now()<stop){
      const rows=await this.call('task_query',{task_data_query:{condition}});
      if(!Array.isArray(rows)||rows.length>1)return fail('BAD_RESPONSE');
      if(rows.length){
        const r=rows[0];
        if(!record(r)||r.task_id!==created.id||r.uuid!==id||!record(r.task_event_type)||!Object.hasOwn(r.task_event_type,kind))return fail('BAD_RESPONSE');
        if(r.success===true)return unpack(kind,r.task_event_result);
        if(r.success===false)return failure(kind,r.error_message);
        if(r.success!==null)return fail('BAD_RESPONSE');
      }
      const left=stop-this.time.now();if(left<=0)break;
      await this.time.sleep(Math.min(left,delay));delay=Math.min(900,delay*2);
    }
    return fail('TIMEOUT');
  }
}
