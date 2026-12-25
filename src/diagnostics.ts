import {NodeGet,NodeGetError} from './nodeget';
import {Limits,SecurityError} from './security';
import {normalizeHost,parseHostPort,parseHttpTarget,resolvePublic,isPublicIP,asDomain,RESOLVERS,TargetError} from './validators';
import {parseCurl,summarizePing,parseNativePing,parseNativeTcp,parseDig,parseNativeDns,compareDns,parseNexttrace,parseMtr,parseTraceroute,asnBadge,normalizeAsn,type TraceHop,type DnsSource} from './parsers';
export type Env = {NODEGET_TOKEN?:string;NODEGET_AGENT_UUIDS?:string;ONLINE_WINDOW_MS?:string;ACCESS_PASSCODE?:string;SESSION_SECRET?:string;SESSION_TTL_DAYS?:string;PEER_TARGETS?:string;QUICK_TARGETS?:string;CARRIER_TARGETS?:string;PUBLIC_TCP_PORTS?:string;ASN_ENRICHMENT?:string};
type Preset={label:string,target:string};
const quick:Preset[]=[
  {label:'Cloudflare',target:'1.1.1.1'},{label:'OpenAI',target:'chatgpt.com'},{label:'Netflix',target:'www.netflix.com'},
  {label:'安徽联通',target:'58.242.2.2'},{label:'深圳联通',target:'210.21.196.6'},{label:'深圳移动',target:'120.196.165.24'}];
const carriers:Preset[]=[
  {label:'深圳电信',target:'202.96.134.133'},{label:'深圳联通',target:'210.21.196.6'},{label:'深圳移动',target:'120.196.165.24'},
  {label:'上海电信',target:'202.96.209.133'},{label:'上海联通',target:'210.22.70.3'},{label:'上海移动',target:'211.136.150.66'},
  {label:'北京电信',target:'219.141.136.10'},{label:'北京联通',target:'202.106.0.20'},{label:'北京移动',target:'221.179.155.161'}];
function presets(raw:unknown,fallback:Preset[],max:number):Preset[]{
  if(raw===undefined||raw==='')return fallback;
  try {
    const rows:unknown=typeof raw==='string'&&raw.length<=16384?JSON.parse(raw):null;
    if(!Array.isArray(rows)||!rows.length||rows.length>max)throw 0;
    return rows.map(p=>{
      if(!p||typeof p.label!=='string'||!p.label.trim()||p.label.length>64||/[\x00-\x1f\x7f]/.test(p.label))throw 0;
      // A preset is a host, never an address range, URL template or shell fragment.
      return {label:p.label,target:normalizeHost(p.target)};
    });
  }catch{throw new SecurityError(503,'目标预设格式错误；请检查 Worker 环境配置。');}
}
export function config(env:Env){
  const ports=(env.PUBLIC_TCP_PORTS??'80,443').split(',').map(p=>p.trim());
  if(ports.length>16||ports.some(s=>!/^\d{1,5}$/.test(s)||+s<1||+s>65535))throw new SecurityError(503,'公开端口配置错误。');
  return {quickTargets:presets(env.QUICK_TARGETS,quick,24),carriers:presets(env.CARRIER_TARGETS,carriers,9),ports:ports.map(Number),publicMode:!env.ACCESS_PASSCODE};
}
export function publicError(e:unknown):{status:number,error:string}{
  if(e instanceof SecurityError||e instanceof TargetError)return {status:e.status,error:e.message};
  if(e instanceof NodeGetError){
    const map:Record<string,[number,string]>={
      NATIVE_DISABLED:[403,'节点未允许此类原生诊断任务。'], PROBE_FAILED:[422,'目标未响应或拒绝连接。'], EXECUTE_DISABLED:[403,'节点未允许执行工具；请检查 allow_task_type 或 allow_execute。'], EXECUTE_DENIED:[403,'Token 未授权创建 execute 任务。'], TOOL_DENIED:[403,'节点诊断工具权限不足。'], TOOL_TIMEOUT:[504,'节点诊断工具超时；没有重复下发。'],
      TOOL_MISSING:[422,'节点未安装所需工具。'], CONFIG:[503,'Worker 配置不完整，请检查 Token 及环境变量。'], TARGET_DENIED:[403,'节点或目标未获允许。'], TOOL_UNAVAILABLE:[422,'节点未安装所需工具，或此工具无法启动。'], TOOL_FAILED:[422,'诊断工具未正常完成。'],
      TIMEOUT:[504,'等待节点返回结果超时；没有重复下发。'], NODE_OFFLINE:[409,'节点不在线或没有订阅任务。'],
      QUEUE_FULL:[429,'节点队列已满，请稍后再试。'],RPC_DENIED:[503,'NodeGet 拒绝此操作，请管理员检查 Token 的权限。'],IP_DENIED:[503,'Token 未授权目标探针的 Task Create/Read (ip)；请检查权限或配置 PEER_TARGETS。'],
      BAD_RESPONSE:[502,'NodeGet 返回了无法识别的数据。'],DATA_TRUNCATED:[502,'节点输出被截断。']};
    const [status,error]=map[e.code]??[502,'NodeGet 未完成此任务，请检查节点及服务端记录。'];return {status,error};
  }
  return {status:502,error:'无法读取诊断结果，请检查节点工具的版本和返回格式。'};
}
const hasCode=(e:unknown,...keys:string[])=>e instanceof NodeGetError&&keys.includes(e.code);
const formatIP=(ip:string)=>ip.includes(':')?'['+ip+']':ip;
type Task = {ping:string}|{tcp_ping:string}|{dns:{domain:string,record_types:('a'|'aaaa')[],dns_server:string|null}}|{execute:{cmd:'curl'|'nexttrace'|'mtr'|'traceroute'|'dig',args:string[]}};
type Port=Pick<NodeGet,'listNodes'|'runTask'>;
const mods = ['ping','trace','http','tcp','dns','carriers'] as const;
type Mode=typeof mods[number];
function parseInput(b:unknown):{node:string,mode:Mode,target:string}{
  if(!b||typeof b!=='object'||Array.isArray(b))throw new TargetError('请求必须是 JSON 对象。');
  const q=b as Record<string,unknown>;
  if(Object.keys(q).some(k=>!['mode','node','target'].includes(k))||typeof q.node!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(q.node)||!mods.includes(q.mode as Mode))throw new TargetError('节点或诊断类型无效。');
  if(q.mode==='carriers' && (q.target===undefined||q.target===''))return {mode:'carriers',node:q.node,target:''};
  if(typeof q.target!=='string'||!q.target||q.target.length>2048||q.mode==='carriers')throw new TargetError('请输入单个合法目标；三网连测只使用预设。');
  return {mode:q.mode as Mode,node:q.node,target:q.target};
}
async function mapLimit<T,U>(items:readonly T[],n:number,work:(v:T)=>Promise<U>):Promise<U[]>{
  const out:U[]=new Array(items.length);let ix=0,stopped=false;
  await Promise.all(Array.from({length:Math.min(n,items.length)},async()=>{while(!stopped){
    const i=ix++;if(i>=items.length)break;
    try{out[i]=await work(items[i]);}catch(e){stopped=true;throw e;}
  }}));return out;
}
// Static RIPEstat endpoints; never send private hops or raw tool output. Disabled by default.
async function ripe(endpoint:'network-info'|'as-overview',resource:string):Promise<Record<string,unknown>|null>{
  let timer:ReturnType<typeof setTimeout>|undefined;
  const controller=typeof AbortController==='function'?new AbortController():undefined;
  try{
    return await Promise.race([(async()=>{
      const r=await fetch('https://stat.ripe.net/data/'+endpoint+'/data.json?resource='+encodeURIComponent(resource),
        {redirect:'error',...(controller?{signal:controller.signal}:{})});
      if(!r.ok||r.redirected)return null;
      const text=await r.text(); if(text.length>16384)return null;return JSON.parse(text)?.data??null;
    })(),new Promise<null>(r=>{timer=setTimeout(()=>{controller?.abort();r(null);},1500);})]);
  }catch{return null;}finally{if(timer!==undefined)clearTimeout(timer);}
}
async function enrich(hops:TraceHop[],enabled:boolean):Promise<void>{
  if(!enabled)return;
  const ips=[...new Set(hops.filter(h=>!h.asn&&h.ip&&isPublicIP(h.ip)).map(h=>h.ip!))].slice(0,12);
  await mapLimit(ips,3,async ip=>{
    const data=await ripe('network-info',ip);
    // Ambiguous multi-origin announcements are left unattributed.
    if(!Array.isArray(data?.asns)||data.asns.length!==1)return;
    const asn=normalizeAsn(data.asns[0]);if(!asn)return;
    for(const h of hops.filter(h=>h.ip===ip&&!h.asn)){h.asn=asn;h.asnSource='enrichment';h.badge=asnBadge(asn);h.operator??=h.badge?.label??null;}
  });
  const holders=[...new Set(hops.filter(h=>h.ip&&isPublicIP(h.ip)&&!h.operator&&h.asn).map(h=>h.asn!))].slice(0,6);
  await mapLimit(holders,3,async asn=>{
    const data=await ripe('as-overview',asn);
    const holder=typeof data?.holder==='string'?data.holder.replace(/[\x00-\x1f\x7f]/g,'').trim().slice(0,120):'';
    if(holder)for(const h of hops)if(!h.operator&&h.asn===asn)h.operator=holder;
  });
}
// Actual task throughput across all callers in this Worker runtime, independent of concurrent slots.
const taskRate=new Limits({perMinute:90});
/** Shared by diagnostic and peer IP submissions; quota includes failed attempts. */
export function acquireTaskSlot(limits:Limits):()=>void{
  const release=limits.acquire();
  try{taskRate.charge('shared');}catch{release();throw new SecurityError(429,'探针任务达到全局每分钟配额，请稍后再试。');}
  return release;
}
export async function diagnose(raw:unknown,env:Env,client:Port,limits:Limits,lookup?:(host:string)=>Promise<string[]>){
  const input=parseInput(raw),{node,mode,target}=input,options=config(env);
  const allow=new Set([...options.quickTargets,...options.carriers].map(p=>p.target));
  function gate(host:string,port?:number){
    if(options.publicMode && (!allow.has(host)||(port!==undefined&&!options.ports.includes(port))))throw new SecurityError(403,'公开面板只接受管理员预设的目标和端口。');
  }
  const http=mode==='http'?parseHttpTarget(target):null,tcp=mode==='tcp'?parseHostPort(target):null;
  const host=mode==='carriers'?'':http?.host??tcp?.host??(mode==='dns'?asDomain(target):normalizeHost(target));
  if(host)gate(host,http?.port??tcp?.port);
  if(options.publicMode&&http&&!/^https?:\/\/[^/?#]+\/$/.test(http.url))throw new SecurityError(403,'公开 HTTP 测试只支持目标根路径。');
  if(!(await client.listNodes()).some(n=>n.id===node))throw new SecurityError(404,'节点不在线或不在此 Worker 的可见范围。');
  const deadline=Date.now()+105_000; let taskCount=0;
  async function send(task:Task,ms=12_000):Promise<unknown>{
    const remain=deadline-Date.now();if(remain<1200)throw new SecurityError(504,'诊断已达到总时限。');
    if(++taskCount>64)throw new SecurityError(429,'单次诊断任务数已达上限。');
    const release=acquireTaskSlot(limits);
    try{const v=await client.runTask(node,task,Math.min(ms,remain));release();return v;}
    catch(e){if(hasCode(e,'PROBE_FAILED','NATIVE_DISABLED','EXECUTE_DISABLED','EXECUTE_DENIED','TOOL_DENIED','TOOL_TIMEOUT','TOOL_UNAVAILABLE','TOOL_MISSING','TOOL_FAILED','DATA_TRUNCATED','NODE_OFFLINE','QUEUE_FULL','TASK_FAILED'))release();throw e;}
  }
  const tool=async(cmd:'nexttrace'|'traceroute'|'mtr'|'dig'|'curl',args:string[],ms=20_000):Promise<string>=>{
    const v=await send({execute:{cmd,args}},ms);if(typeof v!=='string')throw new Error('Unexpected execute result');return v;
  };
  async function ping(ip:string,count:number){
    const samples:(number|null)[]=[];
    for(let i=0;i<count;i++)try{samples.push(parseNativePing({ping:await send({ping:ip})}));}
    catch(e){if(hasCode(e,'PROBE_FAILED'))samples.push(null);else throw e;}
    return summarizePing(samples);
  }
  async function trace(ip:string,brief=false){
    const max=brief?'18':'30', choices=[
      ['nexttrace',['--json','-M','--no-rdns','--language','cn','--queries','1','--max-hops',max,'--timeout','1000',ip],parseNexttrace],
      ['mtr',['-n','-r','-w','-z','-c',brief?'2':'5','--max-ttl',max,'--json',ip],parseMtr],
      ['traceroute',['-n','-m',max,'-q','1','-w','1',ip],parseTraceroute]] as const;
    for(const [which,argv,parse] of choices){
      let output:string;
      try{output=await tool(which,[...argv],35_000);}
      catch(e){
        // Only a known terminal tool failure allows another probe; a failed/uncertain
        // RPC, timeout or denied permission must not trigger more work.
        if(which==='traceroute'||!hasCode(e,'TOOL_UNAVAILABLE','TOOL_MISSING','TOOL_FAILED'))throw e;
        continue;
      }
      let hops:TraceHop[];
      try{hops=parse(output);}
      catch(e){
        if(/permission denied|operation not permitted|insufficient permissions/i.test(output))throw new NodeGetError('TOOL_DENIED');
        if(/\btimed out\b|\bdeadline exceeded\b|\boperation timeout\b/i.test(output))throw new NodeGetError('TOOL_TIMEOUT');
        if(which==='traceroute')throw e;
        // A terminal success can still contain CLI usage or a different JSON schema.
        continue;
      }
      await enrich(hops,env.ASN_ENRICHMENT==='ripe');
      return {source:which,hops,notice:which==='nexttrace'?'':('已回退至 '+which+'；上游未返回的 ASN 和地理位置保留为空。')};
    }
    throw new Error('trace');
  }
  if(mode==='carriers'){
    const rows=await mapLimit(options.carriers,3,async p=>{
      let avgMs:number|null=null,lossPercent:number|null=null;let asns:string[]=[],notice='';
      try{const ip=await resolvePublic(p.target,lookup),stats=await ping(ip,3);avgMs=stats.avgMs;lossPercent=stats.lossPct;
        const path=await trace(ip,true);asns=path.hops.map(h=>h.asn).filter((a,i,r):a is string=>!!a&&a!==r[i-1]);
        if(!asns.length)notice='路径未报告 ASN。';
      }catch(e){notice=publicError(e).error;}
      return {...p,avgMs,lossPercent,asns,notice};
    });
    return {mode,node,source:'ping + traceroute',rows};
  }
  if(mode==='dns'){
    let native=false;
    const nativeDns=async(resolver:string)=>parseNativeDns({dns:await send({dns:{domain:host,record_types:['a','aaaa'],dns_server:resolver+':53'}})},resolver,host);
    const dig=async(ip:string)=>parseDig(await tool('dig',['-r','+tries=1','+time=2','+noall','+comments','+answer','@'+ip,host+'.','A',host+'.','AAAA']),ip);
    const attempt=async(ip:string):Promise<DnsSource>=>{
      try{return native?await nativeDns(ip):await dig(ip);}catch(e){
        if(!native&&hasCode(e,'EXECUTE_DISABLED','EXECUTE_DENIED','TOOL_UNAVAILABLE','TOOL_MISSING')){native=true;try{return await nativeDns(ip);}catch(ex){e=ex;}}
        if(e instanceof SecurityError||hasCode(e,'NATIVE_DISABLED','RPC_DENIED','NODE_OFFLINE','QUEUE_FULL'))throw e;
        return {resolver:ip,status:'ERROR',answers:[]};
      }
    };
    const first=await attempt(RESOLVERS[0]),sources=[first,...await mapLimit(RESOLVERS.slice(1),3,attempt)];
    return {mode,node,target:host,source:native?'NodeGet dns':'dig',...compareDns(sources),notice:native?'已改用原生 DNS；各解析器仍独立查询，但原生结果不含 TTL。':''};
  }
  if(http){
    const pinned=await resolvePublic(host,lookup);
    let agentDns:number|null=null,ip=pinned;
    if(!isPublicIP(host)){
      // Obtain an actual probe-side DNS stage. Inspect the WHOLE A/AAAA set, never just the chosen address.
      try{const rows=await send({dns:{domain:host,record_types:['a','aaaa'],dns_server:null}});
      const answers=parseNativeDns({dns:rows},'system',host).answers;
      ip=await resolvePublic(host,async()=>answers.filter(a=>a.type==='A'||a.type==='AAAA').map(a=>a.value));
      const selected=answers.find(a=>a.value===ip);agentDns=selected?.timeMs??null;
      }catch(e){if(!hasCode(e,'NATIVE_DISABLED'))throw e;} // Keep the vetted Worker IP, no fabricated probe DNS timing.
    }
    const names=['http_code','http_version','remote_ip','time_namelookup','time_connect','time_appconnect','time_starttransfer','time_total'];
    const format='{'+names.map(n=>'"'+n+'":"%{'+n+'}"').join(',')+'}';
    const args=['-q','--noproxy','*','--globoff','--silent','--show-error','--proto','=http,https','--max-redirs','0','--connect-timeout','4','--max-time','10','--head','--output','/dev/null','--write-out',format];
    if(!isPublicIP(host))args.push('--resolve',host+':'+http.port+':'+formatIP(ip));args.push('--',http.url);
    try{const r=parseCurl(await tool('curl',args));if(!r.ip||normalizeHost(r.ip)!==ip)throw new Error('unexpected peer');
      return {mode,node,target:http.url,source:'curl',...r,dnsMs:agentDns,notice:agentDns===null?(isPublicIP(host)?'IP 直连，无 DNS 阶段。':'探针未提供 DNS 耗时，已固定 Worker 校验过的公网地址。'):'DNS 为探针独立查询耗时；其余阶段为固定解析 IP 后的 HEAD 请求。TTFB 和总耗时从 curl 启动计，不含前置 DNS。'};
    }catch(e){
      if(!hasCode(e,'EXECUTE_DISABLED','EXECUTE_DENIED','TOOL_UNAVAILABLE','TOOL_MISSING'))throw e;
      const value=parseNativeTcp({tcp_ping:await send({tcp_ping:formatIP(ip)+':'+http.port})});
      return {mode,node,target:http.url,source:'tcp_ping',status:null,version:null,ip,dnsMs:agentDns,tcpMs:value.latencyMs,tlsMs:null,ttfbMs:null,totalMs:null,waitMs:null,transferMs:null,notice:'此节点无法执行 curl。原生 http_ping 不能固定域名或禁止重定向；仅验证 TCP 握手，不代表 HTTP/TLS 成功。'};
    }
  }
  const ip=await resolvePublic(host,lookup);
  if(tcp){try{return {mode,node,target,ip,source:'tcp_ping',...parseNativeTcp({tcp_ping:await send({tcp_ping:formatIP(ip)+':'+tcp.port})})};}
    catch(e){if(hasCode(e,'PROBE_FAILED'))return {mode,node,target,ip,source:'tcp_ping',connected:false,latencyMs:null};throw e;}}
  if(mode==='ping')return {mode,node,target:host,ip,source:'ping',...await ping(ip,5)};
  return {mode,node,target:host,ip,...await trace(ip)};
}
