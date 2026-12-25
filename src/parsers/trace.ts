import { bounded, invalid, ipOf, json, ms, record, round, shortText } from './common';
import { asnBadge, normalizeAsn, type Badge } from './asn';

export interface TraceHop {
  ttl:number; ip:string|null; asn:string|null; operator:string|null; location:string|null;
  rtts:number[]; avgMs:number|null; asnSource:'nexttrace'|'mtr'|'enrichment'|null; badge:Badge|null;
}
function ttlOf(v:unknown): number|null { return typeof v==='number' && Number.isInteger(v) && v>=1 && v<=255 ? v : null; }
function make(ttl:number,ip:string|null): TraceHop {
  return {ttl,ip,asn:null,operator:null,location:null,rtts:[],avgMs:null,asnSource:null,badge:null};
}
function average(v: number[]): number|null {return v.length ? round(v.reduce((a,b)=>a+b,0)/v.length) : null;}
function geo(hop:TraceHop,raw:unknown):void {
  const g=record(raw), asn=normalizeAsn(g.asnumber);
  if (!hop.asn && asn) { hop.asn=asn;hop.asnSource='nexttrace';hop.badge=asnBadge(asn); }
  hop.operator=hop.operator ?? shortText(g.isp) ?? shortText(g.owner) ?? hop.badge?.label ?? null;
  const labels=[shortText(g.country) ?? shortText(g.country_en),shortText(g.prov) ?? shortText(g.prov_en),
    shortText(g.city) ?? shortText(g.city_en),shortText(g.district)].filter((x):x is string=>x!==null);
  if (!hop.location && labels.length) hop.location=[...new Set(labels)].join(' · ');
}
// NTrace-core trace.Result.Hops is [][]Hop; net.IPAddr has an IP field,
// and Go encodes the unmodified time.Duration RTT as integer nanoseconds.
export function parseNexttrace(raw:string): TraceHop[] {
  const groups=json(raw,'NextTrace',true).Hops;
  if (!Array.isArray(groups) || !groups.length || groups.length>255) invalid('NextTrace Hops');
  const hops=new Map<string,TraceHop>();
  function get(ttl:number,ip:string|null):TraceHop {
    const key=ttl+'/'+ip;
    if (!hops.has(key)) hops.set(key,make(ttl,ip));
    return hops.get(key)!;
  }
  let count=0;
  for(let n=0;n<groups.length;n++){
    const attempts:unknown=groups[n];
    if (attempts===null || Array.isArray(attempts) && !attempts.length) { get(n+1,null); continue; }
    if (!Array.isArray(attempts) || attempts.length>128) invalid('NextTrace Hop');
    for (const attempt of attempts){
      const o=record(attempt);count++;
      if (typeof o.Success!=='boolean') invalid('NextTrace Success');
      const ttl=ttlOf(o.TTL) ?? n+1;
      const ip=o.Success ? ipOf(record(o.Address).IP) ?? ipOf(o.Address) : null;
      const ns=ms(o.RTT);
      if(o.Success&&(!ip||ns===null))invalid('NextTrace address/RTT');
      const h=get(ttl,ip);
      if (!ip) continue;
      h.rtts.push(round(ns!/1e6));
      geo(h,o.Geo);
    }
  }
  if(!count)invalid('NextTrace attempts');
  const result=[...hops.values()];
  for (const h of result) h.avgMs=average(h.rtts);
  return result;
}
function hostIP(host:unknown):string|null {
  const h=shortText(host);
  if (!h) return null;
  return ipOf(h) ?? ipOf(/\(([^()\s]+)\)\s*$/.exec(h)?.[1]);
}
export function parseMtr(raw:string): TraceHop[] {
  const hubs=record(json(raw,'mtr',true).report).hubs;
  if (!Array.isArray(hubs) || !hubs.length || hubs.length>255) invalid('mtr report.hubs');
  return hubs.map((item:unknown)=>{
    const o=record(item), ttl=ttlOf(o.count);
    if (!ttl || typeof o.host!=='string') return invalid('mtr hop');
    const ip=hostIP(o.host), h=make(ttl,ip);
    const asn=ip ? normalizeAsn(o.ASN) : null;
    if (asn) {h.asn=asn;h.asnSource='mtr';h.badge=asnBadge(asn);h.operator=h.badge?.label ?? null;}
    // mtr report averages are aggregates, never pass them off as individual samples.
    if (ip && ms(o['Loss%'])!==100) h.avgMs=ms(o.Avg);
    return h;
  });
}
export function parseTraceroute(raw:string): TraceHop[] {
  const result:TraceHop[]=[];
  for(const line of bounded(raw,'traceroute').split(/\r?\n/)){
    const match=/^\s*(\d{1,3})\s+(.+)$/.exec(line);
    if (!match) continue;
    const ttl=ttlOf(Number(match[1]));
    if (!ttl) continue;
    const samples=new Map<string|null,TraceHop>();
    const row=(ip:string|null):TraceHop=>{
      if(!samples.has(ip)) samples.set(ip,make(ttl,ip));
      return samples.get(ip)!;
    };
    let current:string|null=null;
    const tokens=match[2].trim().split(/\s+/);
    for(let i=0;i<tokens.length;i++){
      const tok=tokens[i], ip=ipOf(tok.replace(/^\(|\)$/g,''));
      if (ip) { current=ip; row(ip); continue; }
      if (tok==='*') { row(null); continue; }
      if (current && /^\d+(?:\.\d+)?(?:ms)?$/.test(tok) && (tok.endsWith('ms') || /^ms(?:$|!)/.test(tokens[i+1] ?? ''))){
        const rtt=ms(Number(tok.replace(/ms$/,'')));
        if(rtt!==null) row(current).rtts.push(rtt);
      }
    }
    for (const h of samples.values()) { h.avgMs=average(h.rtts);result.push(h); }
    if (result.length>4096) invalid('traceroute 长度');
  }
  return result.length ? result : invalid('traceroute 跳点');
}

