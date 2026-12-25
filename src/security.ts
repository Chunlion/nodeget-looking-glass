import { canonicalPeer } from './validators.ts';

export class SecurityError extends Error {
  readonly status:number;
  constructor(status:number,message:string) { super(message); this.status=status; }
}
type AccessEnv = { ACCESS_PASSCODE?:string };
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
export function assertAccess(request:Request,env:AccessEnv):void {
  const secret=passcode(env);
  if(!secret)return;
  const header=request.headers.get('x-lg-passcode');
  if(header===null||!equalCode(header,secret))throw deny();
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
