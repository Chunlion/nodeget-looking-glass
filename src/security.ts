import { canonicalPeer } from './validators.ts';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';

export class SecurityError extends Error {
  readonly status:number;
  constructor(status:number,message:string) { super(message); this.status=status; }
}
export type AccessEnv = { ACCESS_PASSCODE?:string; NODEGET_TOKEN?:string; SESSION_SECRET?:string; SESSION_TTL_DAYS?:string };
function passcode(env:AccessEnv):string|undefined {
  const x = env.ACCESS_PASSCODE;
  if(x===undefined||x==='')return undefined;
  if(typeof x!=='string'||x.length>256||!/^[\x21-\x7e]+$/.test(x))throw new SecurityError(503,'访问口令配置无效。');
  return x;
}
function equalCode(a:string,b:string):boolean {
  if(a.length>256)return false;
  let diff=a.length^b.length;
  for(let i=0;i<b.length;i++)diff|=(a.charCodeAt(i)||0)^b.charCodeAt(i);
  return diff===0;
}
const deny=()=>new SecurityError(401,'请先输入访问口令。');
/** The socket peer is injected by NodeGet. X-Forwarded-For, X-Real-IP etc. never define quota keys. */
export function clientKey(request:Request):string {
  return canonicalPeer(request.headers.get('NG-Connecting-IP')??'')??'shared';
}
// NodeGet generates 16 alphanumeric key characters and 32 random secret characters.
// Username/password credentials may be much weaker; never sign with a low-entropy
// passcode or password. An optional independent 256-bit secret supports those deployments.
const NATIVE_TOKEN=/^[A-Za-z0-9]{16}:[A-Za-z0-9]{32}$/;
const HEX256=/^[0-9a-f]{64}$/i;
const LONG_TTL=86_400_000, SHORT_TTL=28_800_000;
function sessionPolicy(env:AccessEnv){
  const ttl=env.SESSION_TTL_DAYS===undefined?'7':env.SESSION_TTL_DAYS;
  if(typeof ttl!=='string'||!/^(?:[1-9]|[12][0-9]|30)$/.test(ttl)||String(Number(ttl))!==ttl)throw new SecurityError(503,'SESSION_TTL_DAYS 必须为 1–30 天的整数。');
  const explicit=env.SESSION_SECRET;
  if(explicit!==undefined&&(typeof explicit!=='string'||explicit.length!==64||!HEX256.test(explicit)))throw new SecurityError(503,'SESSION_SECRET 必须为随机 32 字节的 64 位十六进制字符串。');
  return {ttl:Number(ttl)*LONG_TTL,explicit};
}
function sessionKey(env:AccessEnv,secret:string,ctx:unknown){
  const {ttl,explicit}=sessionPolicy(env);
  const apiToken=env.NODEGET_TOKEN;
  if(typeof apiToken!=='string'||!apiToken||apiToken.length>4096)throw new SecurityError(503,'Worker 的 NODEGET_TOKEN 配置无效。');
  if(explicit===undefined&&(apiToken.length!==49||!NATIVE_TOKEN.test(apiToken)))return null;
  const name=ctx&&typeof ctx==='object'?(ctx as {workerName?:unknown}).workerName:null;
  if(typeof name!=='string'||!name.trim()||name.length>256||/[\x00-\x1f\x7f]/.test(name))throw new SecurityError(503,'无法建立此 Worker 的登录会话。');
  // Domain separate and bind the current configuration; JSON arrays avoid delimiter
  // ambiguity. Even with an explicit secret, changing the backing token/passcode,
  // Worker identity or expiration policy invalidates previous sessions.
  const key=hmac(sha256,explicit===undefined?apiToken:explicit.toLowerCase(),JSON.stringify([
    'nodeget-looking-glass/session-key/v1',name,explicit===undefined?null:apiToken,secret,ttl
  ]));
  return {key,ttl};
}
function signature(key:Uint8Array,payload:string):string {
  // Use established HMAC-SHA256 implementation; the fixed wire encoding is ASCII.
  return Array.from(hmac(sha256,key,'nodeget-looking-glass/auth/v1:'+payload),n=>n.toString(16).padStart(2,'0')).join('');
}
export function issueSession(request:Request,env:AccessEnv,ctx:unknown,remember:boolean,now=Date.now()):{sessionToken:string|null;expiresAt:number|null}{
  const secret=passcode(env);
  if(!secret)throw new SecurityError(409,'公开模式无需登录。');
  const header=request.headers.get('x-lg-passcode');
  if(header===null||!equalCode(header,secret))throw deny();
  const signing=sessionKey(env,secret,ctx);
  if(!signing)return {sessionToken:null,expiresAt:null};
  const expiresAt=now+(remember?signing.ttl:SHORT_TTL);
  const payload='v1.'+now+'.'+expiresAt;
  return {sessionToken:payload+'.'+signature(signing.key,payload),expiresAt};
}
function verifySession(token:string,env:AccessEnv,secret:string,ctx:unknown,now:number):boolean{
  // Reject malformed/oversized tokens before deriving or comparing a MAC; accept a
  // single canonical ASCII representation, exactly v1 + integer timestamps + MAC.
  if(token.length>113)return false;
  const match=/^v1\.([1-9][0-9]{0,15})\.([1-9][0-9]{0,15})\.([0-9a-f]{64})$/.exec(token);
  if(!match)return false;
  const signing=sessionKey(env,secret,ctx);
  if(!signing)return false;
  const issued=Number(match[1]),expires=Number(match[2]),duration=expires-issued;
  if(!Number.isSafeInteger(issued)||!Number.isSafeInteger(expires)||issued>now||expires<=now||
     (duration!==SHORT_TTL&&duration!==signing.ttl))return false;
  return equalCode(match[3],signature(signing.key,'v1.'+match[1]+'.'+match[2]));
}
export function assertAccess(request:Request,env:AccessEnv,ctx?:unknown,now=Date.now()):void {
  const secret=passcode(env);
  if(!secret)return;
  const header=request.headers.get('x-lg-passcode');
  if(header!==null){if(!equalCode(header,secret))throw deny();return;}
  const token=request.headers.get('x-lg-session');
  if(token===null||!verifySession(token,env,secret,ctx,now))throw deny();
}

type LimitOptions={perMinute?:number;maxConcurrent?:number;leaseMs?:number;maxPeers?:number};
const DEFAULTS={perMinute:12,maxConcurrent:4,leaseMs:90_000,maxPeers:2048} as const;
function within(n:number|undefined,f:number,cap:number):number{
  if(n===undefined)return f;
  if(!Number.isSafeInteger(n)||n<1||n>cap)throw new Error('限流配置不在允许范围内。');
  return n;
}
/** Single-runtime sliding windows, with bounded state. Runtime eviction resets state.
 * Acquire once for EACH outbound task; do not free an uncertain/timeout task until lease expiry.
 * Configure leaseMs >= the longest possible lifetime of the submitted agent task. */
export class Limits {
  private perMinute:number;
  private maxConcurrent:number;
  private maxPeers:number;
  private leaseMs:number;
  private visitors=new Map<string,number[]>();
  private leases=new Map<object,number>();
  constructor(opts:LimitOptions={}) {
    this.perMinute=within(opts.perMinute,DEFAULTS.perMinute,120);
    this.maxConcurrent=within(opts.maxConcurrent,DEFAULTS.maxConcurrent,32);
    this.maxPeers=within(opts.maxPeers,DEFAULTS.maxPeers,16384);
    this.leaseMs=within(opts.leaseMs,DEFAULTS.leaseMs,600_000);
  }
  charge(peer:string,now=Date.now(),weight=1):void {
    if(!Number.isSafeInteger(weight)||weight<1||weight>this.perMinute)throw new SecurityError(429,'本次诊断超过频率配额，请稍后再试。');
    const key=canonicalPeer(peer)??'shared', threshold=now-60_000;
    const history=(this.visitors.get(key)??[]).filter(t=>t>threshold);
    if(history.length+weight>this.perMinute)throw new SecurityError(429,'本分钟请求次数已用完，请稍后再试。');
    if(!this.visitors.has(key)&&this.visitors.size>=this.maxPeers){
      for(const [k,h] of this.visitors)if(h[h.length-1]<=threshold)this.visitors.delete(k);
      if(this.visitors.size>=this.maxPeers)throw new SecurityError(429,'访客较多，请稍后再试。');
    }
    for(let i=0;i<weight;i++)history.push(now);
    this.visitors.set(key,history);
  }
  acquire(now=Date.now()):()=>void {
    for(const [k,t] of this.leases)if(t<=now)this.leases.delete(k);
    if(this.leases.size>=this.maxConcurrent)throw new SecurityError(429,'探测任务已满，请稍后再试。');
    const key={};this.leases.set(key,now+this.leaseMs);
    return ()=>{this.leases.delete(key);};
  }
}
