import { invalid, ipOf, json, ms, record, round, shortText } from './common';

export interface PingReport {
  samples:(number|null)[]; sent:number; received:number; lossPct:number|null;
  minMs:number|null; avgMs:number|null; maxMs:number|null; jitterMs:number|null;
}
export function summarizePing(samples: readonly (number|null)[]): PingReport {
  if (samples.length > 128 || samples.some(x=>x !== null && ms(x) === null)) invalid('ping');
  const ok = samples.filter((n): n is number => n !== null);
  const sum = ok.reduce((a,b)=>a+b,0);
  // Mean absolute RTT difference of consecutive successful replies, not the standard deviation.
  const delta = ok.slice(1).reduce((a,b,i)=>a + Math.abs(b-ok[i]),0);
  return { samples:[...samples], sent:samples.length, received:ok.length,
    lossPct:samples.length ? round(100*(samples.length-ok.length)/samples.length) : null,
    minMs:ok.length ? Math.min(...ok) : null, avgMs:ok.length ? round(sum/ok.length) : null,
    maxMs:ok.length ? Math.max(...ok) : null, jitterMs:ok.length>1 ? round(delta/(ok.length-1)) : null };
}
function nativeMs(result:unknown, key:string): number {
  return ms(record(result)[key]) ?? invalid(key);
}
export function parseNativePing(result:unknown): number { return nativeMs(result,'ping'); }
export function parseNativeTcp(result:unknown): {connected:true;latencyMs:number} {
  return { connected:true, latencyMs:nativeMs(result,'tcp_ping') };
}
export interface HttpReport {
  status:number|null; version:string|null; ip:string|null; dnsMs:number|null; tcpMs:number|null;
  tlsMs:number|null; ttfbMs:number|null; totalMs:number; waitMs:number|null; transferMs:number|null;
}
export function parseNativeHttp(result:unknown): HttpReport {
  return { status:null,version:null,ip:null,dnsMs:null,tcpMs:null,tlsMs:null,ttfbMs:null,
    totalMs:nativeMs(result,'http_ping'),waitMs:null,transferMs:null };
}
export function parseCurl(raw:string): HttpReport {
  const v=json(raw,'curl');
  function seconds(k:string): number {
    const u=v[k], n=typeof u==='string' && /^\d+(?:\.\d+)?$/.test(u) ? Number(u) : u;
    return ms(n) ?? invalid('curl '+k);
  }
  const dns=seconds('time_namelookup'), connect=seconds('time_connect'), tls=seconds('time_appconnect'),
    ttfb=seconds('time_starttransfer'), total=seconds('time_total'), ready=tls || connect;
  const code=Number(v.http_code ?? v.response_code);
  if (!Number.isInteger(code) || code<100 || code>599 || connect<dns || tls!==0 && tls<connect || ttfb<ready || total<ttfb)
    invalid('curl 请求或时间线');
  const milli=(n:number)=>round(n*1000);
  return {status:code, version:shortText(String(v.http_version ?? '')), ip:ipOf(v.remote_ip),
    dnsMs:milli(dns),tcpMs:milli(connect-dns),tlsMs:tls ? milli(tls-connect) : null,
    ttfbMs:milli(ttfb),totalMs:milli(total),waitMs:milli(ttfb-ready),transferMs:milli(total-ttfb)};
}

