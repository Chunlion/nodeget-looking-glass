import {NodeGet} from './nodeget';
import {resolvePeer} from './peer';
import {diagnose,config,publicError,type Env} from './diagnostics';
import {assertAccess,issueSession,clientKey,Limits,SecurityError} from './security';
import {TargetError} from './validators';
import {renderPage} from './ui';
import {FAVICON_SVG} from './ui/favicon';

const limits=new Limits({perMinute:12,maxConcurrent:4,leaseMs:600_000});
// NodeGet 0.6.0 forwards only an explicit response-header allowlist.
const common={'cache-control':'no-store'};
const faviconHeaders={'cache-control':'public, max-age=86400','content-type':'image/svg+xml; charset=utf-8'};
function isFaviconPath(path:string){return path.endsWith('/favicon.svg')||path.endsWith('/favicon.ico');}
function json(value:unknown,status=200){
  return new Response(JSON.stringify(value),{status,headers:{...common,'content-type':'application/json; charset=utf-8'}});
}
type ReqData=Record<string,unknown>;
function object(v:unknown):ReqData {
  if(v===null||typeof v!=='object'||Array.isArray(v))throw new TargetError('请求必须是 JSON 对象。');
  return v as ReqData;
}
async function body(req:Request):Promise<ReqData>{
  const type=(req.headers.get('content-type')||'').split(';')[0].trim().toLowerCase();
  if(type!=='application/json')throw new SecurityError(415,'仅接受 application/json。');
  const limit=4096,declared=req.headers.get('content-length');
  if(declared!==null&&(!/^\d+$/.test(declared)||Number(declared)>limit))throw new SecurityError(413,'请求正文过大。');
  const reader=req.body?.getReader();if(!reader)throw new TargetError('缺少请求正文。');
  const parts:Uint8Array[]=[];let len=0;
  try{while(true){const {done,value}=await reader.read();if(done)break;len+=value.byteLength;
    if(len>limit){await reader.cancel();throw new SecurityError(413,'请求正文过大。');}parts.push(value);}}
  finally{reader.releaseLock();}
  const bytes=new Uint8Array(len);let off=0;for(const p of parts){bytes.set(p,off);off+=p.byteLength;}
  try{return object(JSON.parse(new TextDecoder().decode(bytes)));}catch{throw new TargetError('无法解析 JSON 请求。');}
}
async function bootstrap(env:Env){
  const cfg=config(env),nodes=await new NodeGet(env).listNodes();
  return {nodes:nodes.map(n=>({id:n.id,name:n.name})),quickTargets:cfg.quickTargets,publicMode:cfg.publicMode};
}
async function onRoute(req:Request,env:Env,_ctx:unknown):Promise<Response>{
  try{
    const url=new URL(req.url),api=url.searchParams.get('api'),method=req.method.toUpperCase();
    if((method==='GET'||method==='HEAD')&&isFaviconPath(url.pathname))
      return new Response(method==='HEAD'?null:FAVICON_SVG,{headers:faviconHeaders});
    if(!api){
      if(method!=='GET'&&method!=='HEAD')return json({error:'仅支持 GET / HEAD。'},405);
      return new Response(method==='HEAD'?null:renderPage(),{headers:{...common,'content-type':'text/html; charset=utf-8'}});
    }
    if(api!=='bootstrap'&&api!=='run'&&api!=='login'&&api!=='peer')return json({error:'接口不存在。'},404);
    const expected=api==='bootstrap'?'GET':'POST';
    if(method!==expected)return json({error:'请求方式错误。'},405);
    limits.charge(clientKey(req));
    if(api==='login'){
      const input=await body(req);
      if(Object.keys(input).length!==1||typeof input.remember!=='boolean')throw new TargetError('登录请求仅接受 remember 布尔值。');
      return json(issueSession(req,env,_ctx,input.remember));
    }
    assertAccess(req,env,_ctx);
    if(api==='bootstrap')return json(await bootstrap(env));
    if(api==='peer'){
      if(!env.ACCESS_PASSCODE)throw new SecurityError(403,'公开模式不提供探针互测地址。');
      return json(await resolvePeer(await body(req),env,new NodeGet(env),limits));
    }
    const input=await body(req);
    if(input.mode==='carriers')limits.charge(clientKey(req),Date.now(),5);
    return json({result:await diagnose(input,env,new NodeGet(env),limits)});
  }catch(e){const {error,status}=publicError(e);return json({error},status);}
}
// onCall has no trustworthy socket peer. It shares one quota bucket; no caller-supplied
// IP, credentials from params.env, task IDs, command arguments, or RPC method names.
async function onCall(params:unknown,env:Env,_ctx:unknown){
  try{
    limits.charge('shared');
    // NodeGet may persist js-worker_run's params in js_result. Never ask an RPC
    // caller to put the LG passcode there. Protected runs use the HTTP entry only.
    if(env.ACCESS_PASSCODE)throw new SecurityError(403,'口令模式请使用 Worker HTTP 路由，不要在 RPC 参数中填写口令。');
    const p=object(params);
    if(Object.keys(p).some(k=>!['action','input'].includes(k)))throw new TargetError('未知参数。');
    if(p.action==='bootstrap')return await bootstrap(env);
    if(p.action==='run'){
      const input=object(p.input);
      if(input.mode==='carriers')limits.charge('shared',Date.now(),5);
      return {result:await diagnose(input,env,new NodeGet(env),limits)};
    }
    throw new TargetError('action 必须为 bootstrap 或 run。');
  }catch(e){return publicError(e);}
}
export default {onRoute,onCall};
