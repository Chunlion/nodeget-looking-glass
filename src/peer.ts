import {NodeGet,NodeGetError} from './nodeget';
import {acquireTaskSlot,type Env} from './diagnostics';
import {Limits,SecurityError} from './security';
import {TargetError,isPublicIP,normalizeHost} from './validators';

type Addresses={ipv4:string|null,ipv6:string|null};
export type PeerResult=Addresses & {source:'custom'|'override'|'ip'};
const uuid=(value:unknown):value is string=>typeof value==='string'&&value.length===36&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value);
const record=(o:unknown):o is Record<string,unknown>=>!!o&&typeof o==='object'&&!Array.isArray(o);
function publicLiteral(v:unknown,ipv6:boolean):string|null{
  return typeof v==='string'&&v.includes(':')===ipv6&&isPublicIP(v)?normalizeHost(v):null;
}
/** Shared strict literal policy for administrator and per-browser overrides. */
function explicitAddresses(p:unknown):Addresses|null{
  if(!record(p)||Object.keys(p).some(k=>k!=='ipv4'&&k!=='ipv6'))return null;
  const ipv4=publicLiteral(p.ipv4,false),ipv6=publicLiteral(p.ipv6,true);
  if(('ipv4'in p&&!ipv4)||('ipv6'in p&&!ipv6)||(!ipv4&&!ipv6))return null;
  return {ipv4,ipv6};
}
function overrides(raw:unknown):Map<string,Addresses>{
  const map=new Map<string,Addresses>();
  if(raw===undefined||raw==='')return map;
  try{
    if(typeof raw!=='string'||raw.length>65536)throw 0;
    const value:unknown=JSON.parse(raw);
    if(!record(value)||Object.keys(value).length>1024)throw 0;
    for(const [id,p] of Object.entries(value)){
      if(!uuid(id)||map.has(id.toLowerCase()))throw 0;
      const parsed=explicitAddresses(p);
      if(!parsed)throw 0;
      map.set(id.toLowerCase(),parsed);
    }
    return map;
  }catch{throw new SecurityError(503,'PEER_TARGETS 配置无效：目标必须是对应地址族的公网 IP。');}
}

// Prevent duplicate native IP tasks to the same destination while its previous
// lookup is still outstanding. Unknown completion keeps this small lease for
// the same 10-minute upper task limit as the shared global slots.
const pending=new Map<string,number>();
const leaseMs=600_000;
function reservePeer(id:string,limits:Limits):()=>void{
  const now=Date.now();
  for(const [key,until] of pending)if(until<=now)pending.delete(key);
  if(pending.has(id))throw new SecurityError(429,'该目标探针正在获取地址，请稍后再试。');
  const release=acquireTaskSlot(limits);
  const until=now+leaseMs;
  pending.set(id,until);
  return ()=>{if(pending.get(id)===until)pending.delete(id);release();};
}

/** Protected HTTP entry only. Peer IP lookup never initiates a diagnostic. */
export async function resolvePeer(input:unknown,env:Env,client:Pick<NodeGet,'listNodes'|'lookupAgentIP'>,limits:Limits):Promise<PeerResult>{
  if(typeof env.ACCESS_PASSCODE!=='string'||!env.ACCESS_PASSCODE)throw new SecurityError(403,'公开模式不提供探针互测地址。');
  if(!record(input)||Object.keys(input).some(k=>k!=='node'&&k!=='peer'&&k!=='override')||
    !uuid(input.node)||!uuid(input.peer))throw new TargetError('请指定两个有效的探针 UUID。');
  const custom=Object.hasOwn(input,'override')?explicitAddresses(input.override):null;
  if(Object.hasOwn(input,'override')&&!custom)throw new TargetError('自定义入站地址必须是对应地址族的公网 IP，至少填写一个地址。');
  const source=input.node.toLowerCase(),target=input.peer.toLowerCase();
  if(source===target)throw new TargetError('请选取另一台探针作为目标。');

  // Do not infer access from map membership or client-side node lists. The
  // current scoped directory excludes hidden and stale agents, for BOTH ends.
  const allowed=new Set((await client.listNodes()).map(n=>n.id));
  if(!allowed.has(source)||!allowed.has(target))throw new SecurityError(404,'探针不在线或不在此 Worker 的可见范围。');
  // The protected panel already allows a user-supplied public diagnostic
  // destination. Validate custom addresses for this request only; never save
  // them in NodeGet or supplement missing families with discovered addresses.
  if(custom)return {...custom,source:'custom'};
  const configured=overrides(env.PEER_TARGETS).get(target);
  if(configured)return {...configured,source:'override'};
  const release=reservePeer(target,limits);
  let result;
  try{
    result=await client.lookupAgentIP(target);
    release();
  }catch(e){
    // Known terminal responses / exact pre-dispatch denial release now; unknown
    // transport/timeouts retain the lease. Never automatically retry.
    if(e instanceof NodeGetError&&['NATIVE_DISABLED','IP_DENIED','TASK_FAILED','NODE_OFFLINE','QUEUE_FULL'].includes(e.code))release();
    if(e instanceof NodeGetError&&e.code==='NATIVE_DISABLED')throw new SecurityError(403,'目标探针未开启 allow_ip（或 allow_task_type 中的 ip）；也可配置 PEER_TARGETS。');
    throw e;
  }
  const ipv4=publicLiteral(result[0],false),ipv6=publicLiteral(result[1],true);
  if(!ipv4&&!ipv6)throw new SecurityError(422,'目标探针未返回可用的公网 IPv4/IPv6；请配置 PEER_TARGETS。');
  return {ipv4,ipv6,source:'ip'};
}
