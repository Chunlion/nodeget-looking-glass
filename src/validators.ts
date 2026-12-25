/** Only canonical public destinations reach diagnostics. No dependency on Node/net or DNS. */
export class TargetError extends Error {
  readonly status = 400;
}
function invalid(message = '请输入有效的公网 IP 或完整域名。'): never { throw new TargetError(message); }

export const RESOLVERS: readonly string[] = Object.freeze(['1.1.1.1','8.8.8.8','9.9.9.9','223.5.5.5','119.29.29.29']);
function octets(s: string): number[] | null {
  const parts = s.split('.');
  if (parts.length !== 4 || parts.some(p => !/^(?:0|[1-9][0-9]{0,2})$/.test(p) || +p > 255)) return null;
  return parts.map(Number);
}
function ipv6(s: string): number[] | null {
  if (!s.includes(':') || s.length > 45 || /[^0-9a-f:.]/i.test(s)) return null;
  if (s.includes('.')) {
    const cut = s.lastIndexOf(':'), v4 = octets(s.slice(cut+1));
    if (!v4) return null;
    s = s.slice(0,cut+1)+(v4[0]*256+v4[1]).toString(16)+':'+(v4[2]*256+v4[3]).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  const count = left.length + right.length;
  if (halves.length === 2 ? count >= 8 : count !== 8) return null;
  if ([...left,...right].some(p=> !/^[0-9a-f]{1,4}$/i.test(p))) return null;
  return [...left.map(p=>parseInt(p,16)),...Array(8-count).fill(0),...right.map(p=>parseInt(p,16))];
}
function compressed(w: number[]): string {
  let best=-1,size=1;
  for (let i=0;i<8;) {
    if (w[i]!==0) { i++; continue; }
    const a=i; while(i<8 && w[i]===0)i++;
    if (i-a>size) { best=a; size=i-a; }
  }
  const h=w.map(n=>n.toString(16));
  return best<0?h.join(':'):h.slice(0,best).join(':')+'::'+h.slice(best+size).join(':');
}
/** Only used for a server-supplied peer (includes loopback and mapped addresses behind proxies). */
export function canonicalPeer(s: string): string | null {
  if (typeof s!=='string' || s.length>45) return null;
  const v4=octets(s);
  if(v4)return v4.join('.');
  const v6=ipv6(s);
  if(!v6)return null;
  if(v6.slice(0,5).every(n=>n===0)&&v6[5]===65535)
    return [v6[6]>>>8,v6[6]&255,v6[7]>>>8,v6[7]&255].join('.');
  return compressed(v6);
}

// Conservative supersets of the IANA special-purpose registries, including transition ranges.
function public4(s: string): boolean {
  const p=octets(s);
  if(!p)return false;
  const [a,b,c]=p;
  return !(a===0||a===10||a===127||a>=224||
    a===100&&b>=64&&b<=127||a===169&&b===254||a===172&&b>=16&&b<=31||
    a===192&&(b===168||b===0&&(c===0||c===2)||b===31&&c===196||b===52&&c===193||b===88&&c===99||b===175&&c===48)||
    a===198&&(b===18||b===19||b===51&&c===100)||a===203&&b===0&&c===113||
    s==='168.63.129.16'); // Azure platform virtual address
}
function public6(s: string): boolean {
  const w=ipv6(s);
  if(!w || w[0]<0x2000 || w[0]>=0x4000)return false; // excludes mapped, ULA, NAT64, link-local, multicast
  return !(w[0]===0x2001&&(w[1]<=0x1ff||w[1]===0xdb8) || w[0]===0x2002 ||
    w[0]===0x2620&&w[1]===0x4f&&w[2]===0x8000 || w[0]===0x3ffe || w[0]===0x3fff&&w[1]<0x1000 ||
    (w[4]===0||w[4]===0x0200)&&w[5]===0x5efe);
}
export function isPublicIP(s: string): boolean {
  return typeof s==='string' && s.length<=45 && (s.includes(':') ? public6(s) : public4(s));
}
const specialDomain = /(?:^|\.)(?:localhost|local|localdomain|internal|intranet|lan|home|corp|arpa|test|invalid|example|onion|alt)$/i;
export function asDomain(raw: string): string {
  if(typeof raw!=='string'||raw.length>253||raw.length<3||!/^[A-Za-z0-9.-]+$/.test(raw))invalid();
  const host=raw.toLowerCase(), fields=host.split('.');
  if(fields.length<2||fields.some(p=> !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p))||
     !/^[a-z](?:[a-z0-9-]*[a-z0-9])?$/.test(fields[fields.length-1])||specialDomain.test(host))invalid();
  return host;
}
export function normalizeHost(raw: string): string {
  if(typeof raw!=='string'||raw.length>253)invalid();
  if (isPublicIP(raw)) return canonicalPeer(raw)!;
  // A dotted-decimal or legacy numeric address is never retried as a DNS name.
  if (raw.includes(':') || octets(raw) || /^(?:(?:0x[0-9a-f]+|[0-9]+)\.)*(?:0x[0-9a-f]+|[0-9]+)$/i.test(raw))invalid();
  return asDomain(raw);
}
function parseAuthority(raw: string): {host:string,port?:number} {
  const r=/^(?:\[([a-fA-F0-9:]+)\]|([a-zA-Z0-9.-]+))(?::([1-9][0-9]{0,4}))?$/.exec(raw);
  if(!r || r[1] && !r[1].includes(':'))invalid();
  const host=normalizeHost(r[1]||r[2]), p=r[3]===undefined?undefined:Number(r[3]);
  if(p!==undefined&&p>65535)invalid('端口必须是 1–65535 的单个数字。');
  return p===undefined?{host}:{host,port:p};
}
export function parseHostPort(raw:string): {host:string,port:number} {
  if(typeof raw!=='string'||raw.length>270||/\s/.test(raw))invalid();
  const {host,port}=parseAuthority(raw);
  if(port===undefined)invalid('请输入 host:port；IPv6 用 [地址]:端口。');
  return {host,port};
}
export type HttpTarget = {url:string,host:string,port:number,scheme:'http'|'https'};
export function parseHttpTarget(raw:string): HttpTarget {
  if(typeof raw!=='string'||!raw||raw.length>2048||!/^[\x21-\x7e]+$/.test(raw))invalid();
  if(isPublicIP(raw)&&raw.includes(':'))raw='['+raw+']';
  const m=/^(?:(https?):\/\/)?([^/?#]+)([/?][A-Za-z0-9._~%:/?=+,-]*)?$/i.exec(raw);
  if(!m)invalid('仅支持 HTTP/HTTPS；不接受用户凭据、片段或特殊字符。');
  const scheme=(m[1]||'https').toLowerCase() as 'https'|'http';
  const target=parseAuthority(m[2]), port=target.port??(scheme==='https'?443:80);
  const suffix=m[3]||'/';
  if(/%(?![\da-f]{2})/i.test(suffix)||/%(?:0[\da-f]|1[\da-f]|7f)/i.test(suffix)) invalid();
  const host=target.host, netloc=host.includes(':')?'['+host+']':host;
  const url=scheme+'://'+netloc+(target.port!==undefined?':'+port:'')+(suffix.startsWith('?')?'/':'')+suffix;
  return {url,host,port,scheme};
}

/** One bounded word inside a fixed POSIX command; flags, program selection and punctuation are static. */
export function shellArg(value:string): string {
  if(typeof value!=='string'||value.length>2400||!/^[A-Za-z0-9._~%:/?=+,@\[\]-]+$/.test(value)||value.startsWith('-'))invalid();
  return "'"+value+"'";
}
type Lookup = (host:string)=>Promise<string[]>;
type DnsJson = {Status?:number,TC?:boolean,Answer?:{type?:number,data?:string}[]};
async function fixedLookup(host:string,signal?:AbortSignal):Promise<string[]> {
  const query=async (type:'A'|'AAAA')=>{
    const url='https://cloudflare-dns.com/dns-query?name='+encodeURIComponent(host)+'.&type='+type;
    const r=await fetch(url,{headers:{accept:'application/dns-json'},redirect:'error',signal});
    if(!r.ok||r.redirected)invalid('公共 DNS 查询失败，未下发探测。');
    const text=await r.text();
    if(text.length>32768)invalid('DNS 答案过大。');
    const body:DnsJson=JSON.parse(text);
    if(body.Status!==0||body.TC||body.Answer!==undefined&&!Array.isArray(body.Answer))invalid('DNS 查询不完整，未下发探测。');
    const rows=body.Answer??[];
    if(rows.length>64)invalid();
    const out:string[]=[];
    for(const rr of rows){
      if(rr.type===5)asDomain(String(rr.data??'').replace(/\.$/,''));
      if(rr.type!==1&&rr.type!==28)continue;
      if(typeof rr.data!=='string'||(rr.type===1?!octets(rr.data):!ipv6(rr.data)))invalid();
      out.push(rr.data);
    }
    return out;
  };
  return (await Promise.all([query('A'),query('AAAA')])).flat();
}
/** The returned address, not the original hostname, is the actual socket destination for all tasks. */
export async function resolvePublic(raw:string,lookup:Lookup=fixedLookup):Promise<string> {
  const host=normalizeHost(raw);
  if(isPublicIP(host))return host;
  const controller=typeof AbortController==='function'?new AbortController():undefined;
  let timer:ReturnType<typeof setTimeout>|undefined;
  try {
    const query=lookup===fixedLookup?fixedLookup(host,controller?.signal):lookup(host);
    const answer=await Promise.race([query,new Promise<never>((_,reject)=>{
      timer=setTimeout(()=>reject(new TargetError('DNS 超时，未下发探测。')),5000);
    })]);
    if(!Array.isArray(answer)||answer.length===0||answer.length>128||!answer.every(isPublicIP))invalid('DNS 未返回纯公网地址；已阻止探测。');
    return canonicalPeer(answer[0])!;
  } catch(e) { if(e instanceof TargetError)throw e; return invalid('公共 DNS 查询失败，未下发探测。'); }
  finally { if(timer!==undefined)clearTimeout(timer); controller?.abort(); }
}
