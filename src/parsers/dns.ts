import { bounded, invalid, ipOf, ms, record } from './common';

export interface DnsAnswer {name:string;type:string;ttl:number|null;value:string;timeMs?:number}
export interface DnsSource {resolver:string;answers:DnsAnswer[];status:string}
export interface DnsComparison {sources:DnsSource[];consistent:boolean|null;note:string}
const allowedTypes=new Set(['A','AAAA','CNAME','MX','NS','TXT','PTR','SRV','SOA','CAA']);
function cleanValue(type:string, value:string):string|null {
  if(type==='A' || type==='AAAA'){
    const ip=ipOf(value);
    if (!ip || (type==='A' ? value.includes(':') : !value.includes(':'))) return null;
    return ip;
  }
  if(value.length>1024 || !value.trim()) return null;
  return /^(CNAME|NS|PTR)$/.test(type) ? value.toLowerCase().replace(/\.$/,'') : value;
}
// Accept "dig +noall +comments +answer"; ignore authority/additional RRs from a full dig report.
export function parseDig(raw:string,resolver='default'):DnsSource {
  const text=bounded(raw,'dig');
  const statuses:string[]=[], answers:DnsAnswer[]=[];
  let section='';
  for(const line of text.split(/\r?\n/)){
    const header=/^;;[^\n]*->>HEADER<<-[^\n]*\bstatus:\s*([A-Z0-9_]+)/i.exec(line);
    if (header){statuses.push(header[1].toUpperCase());section='';continue;}
    const sectionLine=/^;;\s*(\w+) SECTION:/i.exec(line);
    if(sectionLine){section=sectionLine[1].toUpperCase();continue;}
    if(line.startsWith(';') || (section && section!=='ANSWER')) continue;
    const rr=/^(\S+)\s+(\d{1,10})\s+IN\s+(\S+)\s+(.+)$/i.exec(line.trim());
    if(!rr || !allowedTypes.has(rr[3].toUpperCase()) || Number(rr[2])>4294967295) continue;
    const type=rr[3].toUpperCase(), value=cleanValue(type,rr[4].trim());
    if(value!==null) answers.push({name:rr[1].slice(0,254),ttl:Number(rr[2]),type,value});
    if(answers.length>1024) invalid('dig 答案长度');
  }
  if(!answers.length && !statuses.length) invalid('dig 应答');
  const unique=[...new Set(statuses)];
  return {resolver,answers,status:unique.length ? unique.join('/') : 'NOERROR'};
}
// Task.DnsRecordResult has a query time, NOT a DNS TTL; never invent a TTL.
export function parseNativeDns(payload:unknown,resolver='default',name=''):DnsSource {
  const rows=record(payload).dns;
  if (!Array.isArray(rows) || !rows.length || rows.length>1024) return invalid('NodeGet dns');
  const answers=rows.map((entry:unknown)=>{
    const r=record(entry), type=typeof r.record_type==='string'?r.record_type.toUpperCase():'';
    if (!allowedTypes.has(type)||typeof r.data!=='string') return invalid('NodeGet dns 记录');
    const value=cleanValue(type,r.data), timeMs=ms(r.time);
    if (value===null || timeMs===null) return invalid('NodeGet dns 数据');
    return {name,type,value,ttl:null,timeMs};
  });
  return {resolver,answers,status:'NOERROR'};
}
export function compareDns(sources:readonly DnsSource[]):DnsComparison {
  if(sources.length>32) invalid('DNS 来源数');
  const valid=sources.filter(s=>s.status==='NOERROR'||s.status==='NXDOMAIN');
  const unique=new Set(valid.map(s=>s.status+'|'+[...new Set(s.answers
    .filter(x=>x.type==='A'||x.type==='AAAA').map(x=>x.type+' '+x.value))].sort().join(',')));
  const partial=valid.length!==sources.length;
  const consistent=unique.size>1 ? false : valid.length<2 || partial ? null : true;
  const note=consistent===false?'解析结果有差异；CDN、地域调度和缓存都可能产生差异，单凭此结果不能判定污染。'
    : consistent===true?'各来源返回的地址集合一致（忽略 TTL 和顺序）。':'可比较的成功响应不足或有来源失败，不能确认一致性。';
  return {sources:[...sources],consistent,note};
}

