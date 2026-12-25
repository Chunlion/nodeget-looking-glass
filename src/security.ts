import { canonicalPeer } from './validators.ts';

export class SecurityError extends Error {
  readonly status:number;
  constructor(status:number,message:string) { super(message); this.status=status; }
}
type AccessEnv = { ACCESS_PASSCODE?:string; PUBLIC_ORIGIN?:string };
const COOKIE='lg_session';
const sessions=new Map<string,{secret:string;expires:number}>();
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
function cookieScope(request:Request):string {
  const pathname=new URL(request.url).pathname;
  const found=/^(\/(?:nodeget\/)?worker-route\/[A-Za-z0-9._-]+)(?:\/|$)/.exec(pathname);
  if(!found)throw new SecurityError(403,'无法确定此 Worker 的 Cookie 路径。');
  return found[1]+'/';
}
function sameOrigin(request:Request,env:AccessEnv):boolean {
  const origin=request.headers.get('origin');
  if(request.headers.get('sec-fetch-site')==='cross-site')return false;
  if(!origin)return true;
  try {
    const expected=env.PUBLIC_ORIGIN?new URL(env.PUBLIC_ORIGIN).origin:new URL(request.url).origin;
    return expected===origin;
  } catch{return false;}
}
/** The socket peer is injected by NodeGet. X-Forwarded-For, X-Real-IP etc. never define quota keys. */
export function clientKey(request:Request):string {
  return canonicalPeer(request.headers.get('NG-Connecting-IP')??'')??'shared';
}
export function assertAccess(request:Request,env:AccessEnv):void {
  const secret=passcode(env);
  if(!secret)return;
  const header=request.headers.get('x-lg-passcode');
  if(header!==null){
    if(!equalCode(header,secret))throw deny();
    return;
  }
  if(!sameOrigin(request,env))throw new SecurityError(403,'拒绝跨站 Cookie 请求。');
  const all=request.headers.get('cookie')||'';
  if(all.length>4096)throw deny();
  const values=all.split(';').map(s=>s.trim()).filter(s=>s.startsWith(COOKIE+'='));
  if(values.length!==1)throw deny();
  const sid=values[0].slice(COOKIE.length+1), session=sessions.get(sid);
  if(!session||session.expires<=Date.now()||!equalCode(session.secret,secret)){sessions.delete(sid);throw deny();}
}
/** Header login -> short-lived opaque bearer. The shared passcode is never written into Cookie. */
export function issueAccessCookie(request:Request,env:AccessEnv):string {
  const secret=passcode(env);
  if(!secret||!equalCode(request.headers.get('x-lg-passcode')||'',secret))throw deny();
  if(!sameOrigin(request,env))throw new SecurityError(403,'拒绝跨站登录。');
  const path=cookieScope(request), now=Date.now();
  for(const [id,s] of sessions)if(s.expires<=now||s.secret!==secret)sessions.delete(id);
  if(sessions.size>=256)throw new SecurityError(429,'登录会话已满，请稍后再试。');
  // NodeGet injects randomUUID, not Node's crypto import; Web Crypto is useful in tests.
  const globals=globalThis as typeof globalThis & { randomUUID?:()=>string };
  const id=typeof globals.randomUUID==='function'?globals.randomUUID():globals.crypto?.randomUUID?.();
  if(typeof id!=='string'||!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(id))
    throw new SecurityError(503,'无法签发会话；请使用访问口令请求头。');
  sessions.set(id,{secret,expires:now+1_800_000});
  return COOKIE+'='+id+'; Path='+path+'; Max-Age=1800; Secure; HttpOnly; SameSite=Strict';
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
